package pushcontract

// Port of cloud/packages/push-contract/src/send-messages.ts.

import (
	"errors"
)

// PushSendRequest mirrors PushSendRequestSchema after the registrationIds
// dedupe transform.
type PushSendRequest struct {
	V               int64
	RegistrationIDs []string
	Notification    *PushNotification
}

// PushSendStatus mirrors PushSendStatusSchema.
type PushSendStatus string

const (
	PushSendStatusQueued      PushSendStatus = "queued"
	PushSendStatusDead        PushSendStatus = "dead"
	PushSendStatusRateLimited PushSendStatus = "rate_limited"
	PushSendStatusError       PushSendStatus = "error"
)

// PushSendResult mirrors PushSendResultSchema.
type PushSendResult struct {
	RegistrationID string         `json:"registrationId"`
	Status         PushSendStatus `json:"status"`
}

// ParsePushSendRequest validates the strict send request object and dedupes
// registrationIds while preserving first-seen order.
func ParsePushSendRequest(raw []byte) (*PushSendRequest, error) {
	object, err := decodeJSONObject(raw)
	if err != nil {
		return nil, err
	}
	if err := object.rejectUnknown("v", "registrationIds", "notification"); err != nil {
		return nil, err
	}
	version, err := object.requiredInt("v", nil)
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, errors.New("v: expected 1")
	}
	rawIDs, err := object.requiredArray("registrationIds", 1, PUSH_LIMITS.MaxRegistrationIDsPerSend)
	if err != nil {
		return nil, err
	}
	registrationIDs := make([]string, 0, len(rawIDs))
	seen := make(map[string]struct{}, len(rawIDs))
	for _, rawID := range rawIDs {
		id, err := parseStringValue(rawID, func(value string) error {
			if !ValidOpaqueID(value) {
				return errors.New("invalid opaque id")
			}
			return nil
		})
		if err != nil {
			return nil, errors.New("registrationIds: " + err.Error())
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		registrationIDs = append(registrationIDs, id)
	}
	rawNotification, err := object.requiredRaw("notification")
	if err != nil {
		return nil, err
	}
	notification, err := ParsePushNotification(rawNotification)
	if err != nil {
		return nil, err
	}
	return &PushSendRequest{
		V:               version,
		RegistrationIDs: registrationIDs,
		Notification:    notification,
	}, nil
}
