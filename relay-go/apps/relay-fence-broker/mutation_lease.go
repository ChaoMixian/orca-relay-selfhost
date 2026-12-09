package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	leaseTTLMillis = 35 * 60 * 1000
	maxSafeInteger = int64(1)<<53 - 1
)

var (
	leaseGenerationPattern = regexp.MustCompile(`^[1-9][0-9]{0,30}$`)
	digestPattern          = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// ErrMutationLeaseConflict means another relay mutation owns the durable lease.
var ErrMutationLeaseConflict = errors.New("another relay mutation owns the durable lease")

// LeaseRecord is the durable lease payload.
type LeaseRecord struct {
	OperationID   string `json:"operationId"`
	RequestDigest string `json:"requestDigest"`
	ImageCommit   string `json:"imageCommit"`
	AcquiredAt    int64  `json:"acquiredAt"`
	ExpiresAt     int64  `json:"expiresAt"`
}

// MutationLease is an acquired lease with its object generation.
type MutationLease struct {
	Generation string
	Record     LeaseRecord
}

// MutationLeaseStore acquires and releases the durable mutation lease.
type MutationLeaseStore interface {
	Acquire(operationID string, requestJSON []byte, expected *ExpectedLease) (MutationLease, error)
	Release(lease MutationLease) error
}

func nowMillis() int64 { return time.Now().UnixMilli() }

// GoogleStorageMutationLease stores the lease in a Google Cloud Storage object,
// using generation preconditions for compare-and-swap.
type GoogleStorageMutationLease struct {
	Bucket      string
	ObjectName  string
	ImageCommit string
	Client      *http.Client
	Now         func() int64
	Metadata    *MetadataClient
	StorageBase string
}

// NewGoogleStorageMutationLease builds the production lease store.
func NewGoogleStorageMutationLease(bucket, objectName, imageCommit string) *GoogleStorageMutationLease {
	return &GoogleStorageMutationLease{
		Bucket:      bucket,
		ObjectName:  objectName,
		ImageCommit: imageCommit,
	}
}

func (l *GoogleStorageMutationLease) client() *http.Client {
	if l.Client != nil {
		return l.Client
	}
	return http.DefaultClient
}

func (l *GoogleStorageMutationLease) now() int64 {
	if l.Now != nil {
		return l.Now()
	}
	return nowMillis()
}

func (l *GoogleStorageMutationLease) metadata() *MetadataClient {
	if l.Metadata != nil {
		return l.Metadata
	}
	return defaultMetadata
}

func (l *GoogleStorageMutationLease) storageBase() string {
	if l.StorageBase != "" {
		return l.StorageBase
	}
	return "https://storage.googleapis.com"
}

func (l *GoogleStorageMutationLease) metadataURL() string {
	return l.storageBase() + "/storage/v1/b/" + jsEncodeURIComponent(l.Bucket) + "/o/" + jsEncodeURIComponent(l.ObjectName)
}

func (l *GoogleStorageMutationLease) uploadURL() string {
	return l.storageBase() + "/upload/storage/v1/b/" + jsEncodeURIComponent(l.Bucket) + "/o?uploadType=media&name=" + jsEncodeURIComponent(l.ObjectName)
}

// Acquire claims the lease. requestJSON is the canonical serialisation the
// digest covers.
func (l *GoogleStorageMutationLease) Acquire(operationID string, requestJSON []byte, expected *ExpectedLease) (MutationLease, error) {
	token, err := l.metadata().AccessToken()
	if err != nil {
		return MutationLease{}, err
	}
	existing, err := l.read(token)
	if err != nil {
		return MutationLease{}, err
	}
	digest := sha256.Sum256(requestJSON)
	requestDigest := hex.EncodeToString(digest[:])
	exactTakeover := existing != nil && expected != nil &&
		expected.Generation == existing.Generation &&
		expected.OperationID == existing.Record.OperationID &&
		expected.RequestDigest == existing.Record.RequestDigest
	if (existing == nil && expected != nil) ||
		(existing != nil && existing.Record.RequestDigest != requestDigest &&
			existing.Record.ExpiresAt > l.now() && !exactTakeover) {
		return MutationLease{}, ErrMutationLeaseConflict
	}
	acquiredAt := l.now()
	record := LeaseRecord{
		OperationID:   operationID,
		RequestDigest: requestDigest,
		ImageCommit:   l.ImageCommit,
		AcquiredAt:    acquiredAt,
		ExpiresAt:     acquiredAt + leaseTTLMillis,
	}
	generation := "0"
	if existing != nil {
		generation = existing.Generation
	}
	body, err := marshalJSON(record)
	if err != nil {
		return MutationLease{}, err
	}
	request, err := http.NewRequest(http.MethodPost, l.uploadURL()+"&ifGenerationMatch="+jsEncodeURIComponent(generation), bytes.NewReader(body))
	if err != nil {
		return MutationLease{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := l.client().Do(request)
	if err != nil {
		return MutationLease{}, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusPreconditionFailed {
		return MutationLease{}, ErrMutationLeaseConflict
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return MutationLease{}, fmt.Errorf("mutation lease acquisition failed: %d", response.StatusCode)
	}
	var metadata struct {
		Generation *string `json:"generation"`
	}
	if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
		return MutationLease{}, err
	}
	if metadata.Generation == nil || !leaseGenerationPattern.MatchString(*metadata.Generation) {
		return MutationLease{}, errors.New("mutation lease has no valid generation")
	}
	return MutationLease{Generation: *metadata.Generation, Record: record}, nil
}

// Release deletes the lease if it is still at the acquired generation.
func (l *GoogleStorageMutationLease) Release(lease MutationLease) error {
	token, err := l.metadata().AccessToken()
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodDelete, l.metadataURL()+"?ifGenerationMatch="+jsEncodeURIComponent(lease.Generation), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := l.client().Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if (response.StatusCode < 200 || response.StatusCode >= 300) && response.StatusCode != http.StatusNotFound {
		return fmt.Errorf("mutation lease release failed: %d", response.StatusCode)
	}
	return nil
}

func (l *GoogleStorageMutationLease) read(token string) (*MutationLease, error) {
	request, err := http.NewRequest(http.MethodGet, l.metadataURL(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := l.client().Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("mutation lease inspection failed: %d", response.StatusCode)
	}
	var metadata struct {
		Generation *string `json:"generation"`
	}
	if err := json.NewDecoder(response.Body).Decode(&metadata); err != nil {
		return nil, err
	}
	if metadata.Generation == nil || !leaseGenerationPattern.MatchString(*metadata.Generation) {
		return nil, errors.New("existing mutation lease has no valid generation")
	}

	bodyRequest, err := http.NewRequest(http.MethodGet, l.metadataURL()+"?alt=media", nil)
	if err != nil {
		return nil, err
	}
	bodyRequest.Header.Set("Authorization", "Bearer "+token)
	bodyResponse, err := l.client().Do(bodyRequest)
	if err != nil {
		return nil, err
	}
	defer bodyResponse.Body.Close()
	if bodyResponse.StatusCode < 200 || bodyResponse.StatusCode >= 300 {
		return nil, fmt.Errorf("mutation lease body read failed: %d", bodyResponse.StatusCode)
	}
	body, err := io.ReadAll(bodyResponse.Body)
	if err != nil {
		return nil, err
	}
	record, err := parseLeaseRecord(body)
	if err != nil {
		return nil, err
	}
	return &MutationLease{Generation: *metadata.Generation, Record: record}, nil
}

func parseLeaseRecord(body []byte) (LeaseRecord, error) {
	var raw struct {
		OperationID   *string     `json:"operationId"`
		RequestDigest *string     `json:"requestDigest"`
		ImageCommit   *string     `json:"imageCommit"`
		AcquiredAt    json.Number `json:"acquiredAt"`
		ExpiresAt     json.Number `json:"expiresAt"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&raw); err != nil {
		return LeaseRecord{}, errors.New("existing mutation lease is invalid")
	}
	acquiredAt, ok := safeInteger(raw.AcquiredAt)
	if !ok {
		return LeaseRecord{}, errors.New("existing mutation lease is invalid")
	}
	expiresAt, ok := safeInteger(raw.ExpiresAt)
	if !ok {
		return LeaseRecord{}, errors.New("existing mutation lease is invalid")
	}
	if raw.OperationID == nil || raw.RequestDigest == nil || raw.ImageCommit == nil ||
		!digestPattern.MatchString(*raw.RequestDigest) || !commitPattern.MatchString(*raw.ImageCommit) {
		return LeaseRecord{}, errors.New("existing mutation lease is invalid")
	}
	return LeaseRecord{
		OperationID:   *raw.OperationID,
		RequestDigest: *raw.RequestDigest,
		ImageCommit:   *raw.ImageCommit,
		AcquiredAt:    acquiredAt,
		ExpiresAt:     expiresAt,
	}, nil
}

func safeInteger(value json.Number) (int64, bool) {
	if value == "" {
		return 0, false
	}
	text := value.String()
	if strings.ContainsAny(text, ".eE") {
		return 0, false
	}
	parsed, err := strconv.ParseInt(text, 10, 64)
	if err != nil || parsed > maxSafeInteger || parsed < -maxSafeInteger {
		return 0, false
	}
	return parsed, true
}

// marshalJSON serialises without HTML escaping, matching JSON.stringify.
func marshalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	encoded := buffer.Bytes()
	if len(encoded) > 0 && encoded[len(encoded)-1] == '\n' {
		encoded = encoded[:len(encoded)-1]
	}
	return encoded, nil
}

const uriComponentUnreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"

// jsEncodeURIComponent matches encodeURIComponent.
func jsEncodeURIComponent(value string) string {
	var builder strings.Builder
	for i := range len(value) {
		char := value[i]
		if strings.IndexByte(uriComponentUnreserved, char) >= 0 {
			builder.WriteByte(char)
			continue
		}
		builder.WriteByte('%')
		const upper = "0123456789ABCDEF"
		builder.WriteByte(upper[char>>4])
		builder.WriteByte(upper[char&0x0f])
	}
	return builder.String()
}
