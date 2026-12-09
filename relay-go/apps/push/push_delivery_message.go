package main

// Port of cloud/apps/push/src/delivery/push-delivery-message.ts.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// PushOrcaData is the custom data copied into a provider payload.
type PushOrcaData struct {
	Kind              *contract.PushKind
	HostFingerprint   string
	WorktreeID        *string
	PaneKey           *string
	ExecutionHost     *string
	NotificationID    *string
	NotificationSeq   int64
	NotificationEpoch string
	Source            string
	AgentState        *string
}

// MarshalJSON preserves the TS object insertion order.
func (o PushOrcaData) MarshalJSON() ([]byte, error) {
	var buffer bytes.Buffer
	buffer.WriteByte('{')
	wrote := false
	add := func(key string, value []byte) { writeJSONField(&buffer, &wrote, key, value) }
	if o.Kind != nil {
		add("kind", marshalJSONNoEscape(string(*o.Kind)))
	}
	add("hostFingerprint", marshalJSONNoEscape(o.HostFingerprint))
	if o.PaneKey != nil {
		add("paneKey", marshalJSONNoEscape(*o.PaneKey))
	}
	if o.WorktreeID != nil {
		add("worktreeId", marshalJSONNoEscape(*o.WorktreeID))
	}
	if o.ExecutionHost != nil {
		add("executionHost", marshalJSONNoEscape(*o.ExecutionHost))
	}
	if o.NotificationID != nil {
		add("notificationId", marshalJSONNoEscape(*o.NotificationID))
	}
	add("notificationSeq", []byte(strconv.FormatInt(o.NotificationSeq, 10)))
	add("notificationEpoch", marshalJSONNoEscape(o.NotificationEpoch))
	add("source", marshalJSONNoEscape(o.Source))
	if o.AgentState == nil {
		add("agentState", []byte("null"))
	} else {
		add("agentState", marshalJSONNoEscape(*o.AgentState))
	}
	buffer.WriteByte('}')
	return buffer.Bytes(), nil
}

// PushDelivery is one provider-ready delivery.
type PushDelivery struct {
	ExpiresAt       int64
	Sound           *bool
	Badge           *int64
	RegistrationID  string
	HostFingerprint string
	Title           string
	Body            string
	CollapseID      string
	Orca            PushOrcaData
}

// CollapseIDFor mirrors collapseIdFor.
func CollapseIDFor(notification *contract.PushNotification, hostFingerprint string) string {
	var identity any
	if notification.NotificationID == nil {
		identity = []any{notification.NotificationEpoch, notification.NotificationSeq}
	} else {
		identity = *notification.NotificationID
	}
	sum := sha256.Sum256(marshalJSONNoEscape([]any{hostFingerprint, identity}))
	return hex.EncodeToString(sum[:])
}

// BuildPushDeliveryInput is the buildPushDelivery input object.
type BuildPushDeliveryInput struct {
	ExpiresAt       int64
	RegistrationID  string
	HostFingerprint string
	Notification    *contract.PushNotification
}

// BuildPushDelivery mirrors buildPushDelivery.
func BuildPushDelivery(input BuildPushDeliveryInput) PushDelivery {
	notification := input.Notification
	delivery := PushDelivery{
		ExpiresAt:       input.ExpiresAt,
		RegistrationID:  input.RegistrationID,
		HostFingerprint: input.HostFingerprint,
		Title:           notification.Title,
		Body:            notification.Body,
		CollapseID:      CollapseIDFor(notification, input.HostFingerprint),
	}
	if notification.Sound != nil && !*notification.Sound {
		silent := false
		delivery.Sound = &silent
	}
	orca := PushOrcaData{
		Kind:              notification.Kind,
		HostFingerprint:   input.HostFingerprint,
		WorktreeID:        notification.WorktreeID,
		PaneKey:           notification.PaneKey,
		ExecutionHost:     notification.ExecutionHost,
		NotificationID:    notification.NotificationID,
		NotificationSeq:   notification.NotificationSeq,
		NotificationEpoch: notification.NotificationEpoch,
		Source:            string(notification.Source),
	}
	if notification.AgentState == nil {
		orca.AgentState = nil
	} else {
		state := string(*notification.AgentState)
		orca.AgentState = &state
	}
	delivery.Orca = orca
	return delivery
}

// OrcaStrings returns ordered string entries for provider data payloads.
func OrcaStrings(orca PushOrcaData) [][2]string {
	entries := make([][2]string, 0, 10)
	add := func(key string, value *string) {
		if value != nil {
			entries = append(entries, [2]string{key, *value})
		}
	}
	if orca.Kind != nil {
		kind := string(*orca.Kind)
		add("kind", &kind)
	}
	host := orca.HostFingerprint
	add("hostFingerprint", &host)
	add("paneKey", orca.PaneKey)
	add("worktreeId", orca.WorktreeID)
	add("executionHost", orca.ExecutionHost)
	add("notificationId", orca.NotificationID)
	sequence := strconv.FormatInt(orca.NotificationSeq, 10)
	add("notificationSeq", &sequence)
	epoch := orca.NotificationEpoch
	add("notificationEpoch", &epoch)
	source := orca.Source
	add("source", &source)
	add("agentState", orca.AgentState)
	return entries
}

// notificationJSON is JSON.stringify(notification).
func notificationJSON(notification *contract.PushNotification) string {
	encoded, err := notification.MarshalJSON()
	if err != nil {
		return "{}"
	}
	return string(encoded)
}
