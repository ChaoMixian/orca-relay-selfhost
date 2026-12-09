package main

// Port of cloud/apps/push/src/providers/apns/apns-client.ts.

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

var apnsHosts = map[contract.ApnsEnvironment]string{
	contract.ApnsEnvironmentProduction: "api.push.apple.com",
	contract.ApnsEnvironmentSandbox:    "api.sandbox.push.apple.com",
}

var deadTokenReasons = map[string]struct{}{
	"BadDeviceToken": {},
	"Unregistered":   {},
}

// ApnsClientOptions configures an APNs client.
type ApnsClientOptions struct {
	Topic       string
	Credentials *ApnsCredentials
	Transport   ApnsTransport
	Now         func() int64
}

func readAPNSReason(body string) string {
	var parsed any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return "unparseable"
	}
	object, ok := parsed.(map[string]any)
	if !ok {
		return "unknown"
	}
	if reason, ok := object["reason"].(string); ok {
		return reason
	}
	return "unknown"
}

type apnsAlert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type apnsAPS struct {
	Alert            *apnsAlert `json:"alert,omitempty"`
	ContentAvailable int        `json:"content-available,omitempty"`
	Badge            *int64     `json:"badge,omitempty"`
	Sound            string     `json:"sound,omitempty"`
	ThreadID         string     `json:"thread-id,omitempty"`
}

// ApnsBody mirrors apnsBody.
func ApnsBody(delivery PushDelivery) string {
	if delivery.Orca.Kind != nil && *delivery.Orca.Kind == contract.PushKindBadge {
		// No orca data: an app that predates badges has nothing to present in
		// the foreground.
		badge := int64(0)
		if delivery.Badge != nil {
			badge = *delivery.Badge
		}
		encoded := marshalJSONNoEscape(struct {
			APS struct {
				Badge int64 `json:"badge"`
			} `json:"aps"`
		}{APS: struct {
			Badge int64 `json:"badge"`
		}{badge}})
		return string(encoded)
	}
	aps := apnsAPS{}
	if delivery.Orca.Kind != nil && *delivery.Orca.Kind == contract.PushKindDismiss {
		aps.ContentAvailable = 1
	} else {
		aps.Alert = &apnsAlert{Title: delivery.Title, Body: delivery.Body}
		if delivery.Badge != nil {
			badge := *delivery.Badge
			aps.Badge = &badge
		}
		if delivery.Sound == nil || *delivery.Sound {
			aps.Sound = "default"
		}
		aps.ThreadID = delivery.HostFingerprint
	}
	orca := delivery.Orca
	encoded := marshalJSONNoEscape(struct {
		APS  apnsAPS       `json:"aps"`
		Orca *PushOrcaData `json:"orca,omitempty"`
	}{APS: aps, Orca: &orca})
	return string(encoded)
}

// ApnsClient sends one delivery over APNs.
type ApnsClient struct {
	options        ApnsClientOptions
	authentication *ApnsAuthenticationToken
	now            func() int64
}

// NewApnsClient builds an APNs client.
func NewApnsClient(options ApnsClientOptions) (*ApnsClient, error) {
	if options.Now == nil {
		options.Now = func() int64 { return time.Now().UnixMilli() }
	}
	authentication, err := NewApnsAuthenticationToken(options.Credentials, options.Now, 0)
	if err != nil {
		return nil, err
	}
	return &ApnsClient{options: options, authentication: authentication, now: options.Now}, nil
}

// ApnsDevice is the APNs send target.
type ApnsDevice struct {
	Token           string
	ApnsEnvironment contract.ApnsEnvironment
}

// APNSSender is the dispatcher's APNs seam.
type APNSSender interface {
	Send(delivery PushDelivery, device ApnsDevice) PushProviderOutcome
}

// Send mirrors ApnsClient.send.
func (c *ApnsClient) Send(delivery PushDelivery, device ApnsDevice) PushProviderOutcome {
	expiration := delivery.ExpiresAt / 1000
	if expiration*1000 <= c.now() {
		return errorOutcome("expired")
	}
	token, err := c.authentication.Value()
	if err != nil {
		return PushProviderOutcome{Status: "error", Reason: errName(err), Retryable: true}
	}
	host, ok := apnsHosts[device.ApnsEnvironment]
	if !ok {
		host = apnsHosts[contract.ApnsEnvironmentProduction]
	}
	kind := delivery.Orca.Kind
	headers := map[string]string{
		"authorization":  "bearer " + token,
		"apns-topic":     c.options.Topic,
		"apns-push-type": "alert",
		"apns-priority":  "10",
	}
	if kind != nil && *kind == contract.PushKindDismiss {
		headers["apns-push-type"] = "background"
		headers["apns-priority"] = "5"
	}
	// Never stored: APNs keeps one push per app for an offline phone, and a
	// badge must not displace an alert.
	if kind != nil && *kind == contract.PushKindBadge {
		headers["apns-expiration"] = "0"
	} else {
		headers["apns-expiration"] = strconv.FormatInt(expiration, 10)
	}
	if kind == nil || *kind == contract.PushKindAlert {
		headers["apns-collapse-id"] = delivery.CollapseID
	}
	response, err := c.options.Transport(ApnsRequest{
		Host:    host,
		Path:    "/3/device/" + device.Token,
		Headers: headers,
		Body:    ApnsBody(delivery),
	})
	if err != nil {
		return PushProviderOutcome{Status: "error", Reason: errName(err), Retryable: true}
	}
	if response.Status == 200 {
		return sentOutcome()
	}
	reason := readAPNSReason(response.Body)
	if response.Status == 410 {
		return deadOutcome(reason)
	}
	if response.Status == 400 {
		if _, dead := deadTokenReasons[reason]; dead {
			return deadOutcome(reason)
		}
	}
	return PushProviderOutcome{
		Status:       "error",
		Reason:       reason,
		Retryable:    response.Status == 429 || response.Status >= 500,
		RetryAfterMs: response.RetryAfterMs,
	}
}

func errName(err error) string {
	var named interface{ Name() string }
	if errors.As(err, &named) {
		return named.Name()
	}
	return "transport_failed"
}
