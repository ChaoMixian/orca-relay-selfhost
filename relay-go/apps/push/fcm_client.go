package main

// Port of cloud/apps/push/src/providers/fcm/fcm-client.ts.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// FCMScope is the Firebase messaging OAuth scope.
const FCMScope = "https://www.googleapis.com/auth/firebase.messaging"

// FcmRequest is one FCM HTTP request.
type FcmRequest struct {
	URL         string
	AccessToken string
	Body        string
}

// FcmResponse is one FCM reply.
type FcmResponse struct {
	Status       int
	Body         string
	RetryAfterMs *int64
}

// FcmTransport performs one FCM request.
type FcmTransport func(request FcmRequest) (*FcmResponse, error)

// FcmClientOptions configures an FCM client.
type FcmClientOptions struct {
	ProjectID   string
	AccessToken func(ctx context.Context) (string, error)
	Transport   FcmTransport
	ChannelID   string
	Now         func() int64
}

// FcmMessageBody mirrors fcmMessageBody.
func FcmMessageBody(input struct {
	Delivery  PushDelivery
	Token     string
	ChannelID string
	Now       int64
}) string {
	delivery := input.Delivery
	remainingMs := delivery.ExpiresAt - input.Now
	if remainingMs < 0 {
		remainingMs = 0
	}
	ttlSeconds := (remainingMs + 999) / 1000
	var data bytes.Buffer
	data.WriteByte('{')
	wrote := false
	add := func(key string, value []byte) { writeJSONField(&data, &wrote, key, value) }
	for _, entry := range OrcaStrings(delivery.Orca) {
		add(entry[0], marshalJSONNoEscape(entry[1]))
	}
	if delivery.Orca.Kind == nil || *delivery.Orca.Kind != contract.PushKindDismiss {
		add("title", marshalJSONNoEscape(delivery.Title))
		add("message", marshalJSONNoEscape(delivery.Body))
		add("tag", marshalJSONNoEscape(delivery.CollapseID))
		channelID := input.ChannelID
		if delivery.Sound != nil && !*delivery.Sound {
			channelID += "-silent"
		}
		add("channelId", marshalJSONNoEscape(channelID))
		if delivery.Sound != nil && !*delivery.Sound {
			add("sound", marshalJSONNoEscape(""))
		}
	}
	data.WriteByte('}')

	var buffer bytes.Buffer
	buffer.WriteString(`{"message":{"token":`)
	buffer.Write(marshalJSONNoEscape(input.Token))
	buffer.WriteString(`,"android":{"priority":"HIGH","ttl":`)
	buffer.Write(marshalJSONNoEscape(strconv.FormatInt(ttlSeconds, 10) + "s"))
	buffer.WriteString(`},"data":`)
	buffer.Write(data.Bytes())
	buffer.WriteString(`}}`)
	return buffer.String()
}

type fcmErrorBody struct {
	Status  string
	Message string
	Codes   []string
}

func readFCMError(body string) fcmErrorBody {
	var parsed any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return fcmErrorBody{Status: "unparseable"}
	}
	object, ok := parsed.(map[string]any)
	if !ok {
		return fcmErrorBody{Status: "unknown"}
	}
	result := fcmErrorBody{Status: "unknown"}
	errorValue, ok := object["error"].(map[string]any)
	if !ok {
		return result
	}
	if status, ok := errorValue["status"].(string); ok {
		result.Status = status
	}
	if message, ok := errorValue["message"].(string); ok {
		result.Message = message
	}
	details, _ := errorValue["details"].([]any)
	for _, detail := range details {
		detailObject, ok := detail.(map[string]any)
		if !ok {
			continue
		}
		if code, ok := detailObject["errorCode"].(string); ok {
			result.Codes = append(result.Codes, code)
		}
	}
	return result
}

// FcmClient sends one delivery over FCM.
type FcmClient struct {
	options   FcmClientOptions
	channelID string
}

// NewFcmClient builds an FCM client.
func NewFcmClient(options FcmClientOptions) *FcmClient {
	if options.Now == nil {
		options.Now = func() int64 { return time.Now().UnixMilli() }
	}
	channelID := options.ChannelID
	if channelID == "" {
		channelID = contract.PUSH_DEFAULTS.AndroidChannelID
	}
	return &FcmClient{options: options, channelID: channelID}
}

// FcmDevice is the FCM send target.
type FcmDevice struct {
	Token string
}

// FCMSender is the dispatcher's FCM seam.
type FCMSender interface {
	Send(ctx context.Context, delivery PushDelivery, device FcmDevice) PushProviderOutcome
}

// Send mirrors FcmClient.send.
func (c *FcmClient) Send(ctx context.Context, delivery PushDelivery, device FcmDevice) PushProviderOutcome {
	now := c.options.Now
	if delivery.ExpiresAt <= now() {
		return errorOutcome("expired")
	}
	accessToken, err := c.options.AccessToken(ctx)
	if err != nil {
		return PushProviderOutcome{Status: "error", Reason: errName(err), Retryable: true}
	}
	sendNow := now()
	if delivery.ExpiresAt <= sendNow {
		return errorOutcome("expired")
	}
	request := FcmRequest{
		URL:         fmt.Sprintf("https://fcm.googleapis.com/v1/projects/%s/messages:send", c.options.ProjectID),
		AccessToken: accessToken,
		Body: FcmMessageBody(struct {
			Delivery  PushDelivery
			Token     string
			ChannelID string
			Now       int64
		}{delivery, device.Token, c.channelID, sendNow}),
	}
	response, err := c.options.Transport(request)
	if err != nil {
		return PushProviderOutcome{Status: "error", Reason: errName(err), Retryable: true}
	}
	if response.Status >= 200 && response.Status < 300 {
		return sentOutcome()
	}
	failure := readFCMError(response.Body)
	if failure.Status == "UNREGISTERED" || containsString(failure.Codes, "UNREGISTERED") {
		return deadOutcome("UNREGISTERED")
	}
	// A revoked token also surfaces as INVALID_ARGUMENT naming the token field.
	if failure.Status == "INVALID_ARGUMENT" && containsTokenWord(failure.Message) {
		return deadOutcome("INVALID_ARGUMENT")
	}
	minimum := int64(10_000)
	if response.Status == 429 {
		minimum = 60_000
	}
	retryAfterMs := minimum
	if response.RetryAfterMs != nil && *response.RetryAfterMs > retryAfterMs {
		retryAfterMs = *response.RetryAfterMs
	}
	return PushProviderOutcome{
		Status:       "error",
		Reason:       failure.Status,
		Retryable:    response.Status == 429 || response.Status >= 500,
		RetryAfterMs: &retryAfterMs,
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func containsTokenWord(message string) bool {
	for index := range len(message) - 4 {
		if !bytes.EqualFold([]byte(message[index:index+5]), []byte("token")) {
			continue
		}
		beforeOK := index == 0 || !isWordByte(message[index-1])
		afterOK := index+5 == len(message) || !isWordByte(message[index+5])
		if beforeOK && afterOK {
			return true
		}
	}
	return false
}

func isWordByte(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || value >= '0' && value <= '9' || value == '_'
}

// CreateFcmFetchTransport uses net/http with a 10s timeout and rejects redirects.
func CreateFcmFetchTransport() FcmTransport {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return errors.New("redirect_not_allowed")
		},
	}
	return func(request FcmRequest) (*FcmResponse, error) {
		httpRequest, err := http.NewRequest(http.MethodPost, request.URL, bytes.NewReader([]byte(request.Body)))
		if err != nil {
			return nil, err
		}
		httpRequest.Header.Set("authorization", "Bearer "+request.AccessToken)
		httpRequest.Header.Set("content-type", "application/json")
		response, err := client.Do(httpRequest)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return nil, err
		}
		return &FcmResponse{
			Status:       response.StatusCode,
			Body:         string(body),
			RetryAfterMs: ProviderRetryAfter(response.Header.Get("retry-after"), time.Now().UnixMilli()),
		}, nil
	}
}
