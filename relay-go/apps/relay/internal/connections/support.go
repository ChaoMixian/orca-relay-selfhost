package connections

// Shared types and helpers for the ported connections package.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/reservations"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
)

func defaultNow() int64 { return time.Now().UnixMilli() }

func elapsedMs(startedAt time.Time) float64 {
	return float64(time.Since(startedAt).Microseconds()) / 1000
}

func nonNegativeMs(value int64) int64 {
	if value < 0 {
		return 0
	}
	return value
}

func warnJSON(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	log.Print(string(encoded))
}

// SameHostIdentity reports that only the expiry may change across a refresh or
// a resume.
func SameHostIdentity(current, next authn.RelayTokenClaims) bool {
	return next.Sub == current.Sub &&
		next.Prof == current.Prof &&
		next.RelayHostID == current.RelayHostID &&
		equalOptionalString(next.Org, current.Org)
}

func equalOptionalString(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// RelayIdentityKey is a user/host pair.
type RelayIdentityKey struct {
	UserID      string
	RelayHostID string
}

func databaseCause(err error) observability.PhoneDatabaseCause {
	if database.IsRelayDatabaseTransientError(err) {
		return observability.PhoneDatabaseCauseTransient
	}
	return observability.PhoneDatabaseCauseError
}

// LeaseVerifyInput is the reserve hello's lease check.
type LeaseVerifyInput struct {
	Lease       *string
	UserID      string
	RelayHostID string
	HelloEpoch  int64
}

// CellReserveAdmission is the per-cell reserve switch and book.
type CellReserveAdmission interface {
	Mode() reservations.CellAdmitMode
	TicketEnforce() bool
	DryRunEnabled() bool
	DirectorContact()
	// ReregisterInFlight reports the switch file's flip-back pace, if set.
	ReregisterInFlight() *int64
	// PhonePath reports the switch file's phone path, if set.
	PhonePath() *string
	DatabaseShedding() bool
	Book() *reservations.CellReserveBook
	VerifyLease(input LeaseVerifyInput) (assignment.AssignmentLeaseClass, error)
}

// IdleRehomeInput names one idle regional rehome attempt.
type IdleRehomeInput struct {
	AttemptID             string
	UserID                string
	RelayHostID           string
	SourceAssignmentEpoch int64
	SourceGeneration      int64
	SourceCellIncarnation string
	TargetCellID          string
}

// Options configures optional registry dependencies.
type Options struct {
	Now                   func() int64
	Random                func() float64
	CellIncarnation       string
	AssignmentLeaseShadow *assignment.AssignmentLeaseShadow
	ReserveAdmission      CellReserveAdmission
}

// decodeCanonicalBase64 mirrors the TS canonical standard-base64 check.
func decodeCanonicalBase64(value string, bytes int) ([]byte, bool) {
	if len(value)%4 != 0 {
		return nil, false
	}
	for _, r := range value {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == '+' || r == '/' || r == '=') {
			return nil, false
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != bytes {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	return decoded, true
}

// relayHostID is sha256(publicKey) base64url, first 16 characters.
func relayHostID(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:16]
}

func randomBytes(length int) []byte {
	buffer := make([]byte, length)
	if _, err := rand.Read(buffer); err != nil {
		panic(err)
	}
	return buffer
}

func randomBase64URL(length int) string {
	return base64.RawURLEncoding.EncodeToString(randomBytes(length))
}

// newUUID returns a random (version 4) UUID, as node:crypto randomUUID.
func newUUID() string {
	buffer := randomBytes(16)
	buffer[6] = (buffer[6] & 0x0f) | 0x40
	buffer[8] = (buffer[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		buffer[0:4], buffer[4:6], buffer[6:8], buffer[8:10], buffer[10:16])
}

// payload strips the frame type before the strict schema parses the rest, as
// payload() does in TypeScript. It rejects non-text frames.
func payload(raw []byte, isBinary bool, expectedType string) ([]byte, bool) {
	if isBinary {
		return nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, false
	}
	typeRaw, ok := object["type"]
	if !ok {
		return nil, false
	}
	var frameType string
	if err := json.Unmarshal(typeRaw, &frameType); err != nil || frameType != expectedType {
		return nil, false
	}
	delete(object, "type")
	stripped, err := json.Marshal(object)
	if err != nil {
		return nil, false
	}
	return stripped, true
}

// ReregisterInFlightLimit keeps the switch-file override from taking the last
// two connections hellos and renewals need.
func ReregisterInFlightLimit(flag *int64, databasePoolMax int64) int64 {
	if flag == nil {
		return max(1, int64(float64(databasePoolMax)*ReregisterPoolShare))
	}
	return max(1, min(*flag, databasePoolMax-2))
}

// controlErrorCode maps an intentional store code or slug, redacting anything
// else so a database URL cannot leak.
func controlErrorCode(messageType string, err error) string {
	var storeError *credentials.RelayStoreError
	if errors.As(err, &storeError) {
		return storeError.Code
	}
	if slug, ok := observability.RelayErrorSlug(err); ok {
		return slug
	}
	log.Printf("[orca-relay] control %s failed: %s", messageType, observability.DescribeRelayFailure(err))
	if database.IsRelayDatabaseTransientError(err) {
		return string(observability.PhoneDatabaseCauseTransient)
	}
	return "control_operation_failed"
}

func ptrString(value string) *string { return &value }

func postProofCauseValue(cause *observability.PostProofCloseCause) observability.PostProofCloseCause {
	if cause == nil {
		return ""
	}
	return *cause
}

func itoa(value int) string { return itoa64(int64(value)) }

func itoa64(value int64) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		index--
		digits[index] = '-'
	}
	return string(digits[index:])
}
