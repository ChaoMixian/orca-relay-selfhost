package main

// Port of cloud/apps/push/src/delivery/push-delivery-payload.ts.

import (
	"bytes"
	"encoding/json"
	"errors"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// ParsePushDeliveryPayload parses a stored notification payload, rejecting a
// non-object exactly like the TS helper.
func ParsePushDeliveryPayload(payload string) (*contract.PushNotification, error) {
	trimmed := bytes.TrimSpace([]byte(payload))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("invalid_push_delivery_payload")
	}
	var raw json.RawMessage = trimmed
	notification, err := contract.ParsePushNotification(raw)
	if err != nil {
		return nil, errors.New("invalid_push_delivery_payload")
	}
	return notification, nil
}
