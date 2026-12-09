package pushcontract

// Port of the PushNotification schema in send-messages.ts, including the
// JavaScript JSON.stringify object-order behavior the durable fingerprint and
// payload storage rely on.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// PushNotificationSource is the allowed notification source.
type PushNotificationSource string

const (
	PushSourceAgentTaskComplete PushNotificationSource = "agent-task-complete"
	PushSourceTerminalBell      PushNotificationSource = "terminal-bell"
	PushSourcePlugin            PushNotificationSource = "plugin"
)

// PushAgentState is the nullable agent state.
type PushAgentState string

const (
	PushAgentStateNeedsInput PushAgentState = "needs-input"
	PushAgentStateFinished   PushAgentState = "finished"
)

// PushKind is the optional delivery kind.
type PushKind string

const (
	PushKindAlert   PushKind = "alert"
	PushKindDismiss PushKind = "dismiss"
	PushKindBadge   PushKind = "badge"
)

var executionHostSchema = regexp.MustCompile(`^runtime:[^|\s]+$`)

// PushNotification mirrors the strict PushNotificationSchema object.
type PushNotification struct {
	NotificationID    *string
	NotificationSeq   int64
	NotificationEpoch string
	Source            PushNotificationSource
	Sound             *bool
	Kind              *PushKind
	Badge             *int64
	ExpiresAt         *int64
	AgentState        *PushAgentState
	Title             string
	Body              string
	WorktreeID        *string
	PaneKey           *string
	ExecutionHost     *string

	// order records the source JSON key order. Programmatically built
	// notifications use canonicalNotificationFieldOrder.
	order []string
}

var canonicalNotificationFieldOrder = []string{
	"notificationId",
	"notificationSeq",
	"notificationEpoch",
	"source",
	"sound",
	"kind",
	"badge",
	"expiresAt",
	"agentState",
	"title",
	"body",
	"worktreeId",
	"paneKey",
	"executionHost",
}

// NewPushNotification returns a notification whose marshalled fields follow the
// canonical order. Callers set the pointer fields they need.
func NewPushNotification() *PushNotification {
	return &PushNotification{}
}

// FieldOrder returns the source/programmatic field order.
func (n *PushNotification) FieldOrder() []string {
	if n == nil {
		return nil
	}
	if n.order != nil {
		return n.order
	}
	return canonicalNotificationFieldOrder
}

func (n *PushNotification) effectiveKind() PushKind {
	if n.Kind == nil {
		return PushKindAlert
	}
	return *n.Kind
}

// EffectiveKind mirrors `notification.kind ?? 'alert'`.
func (n *PushNotification) EffectiveKind() PushKind { return n.effectiveKind() }

func jsonString(value string) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	out := buffer.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return append([]byte(nil), out...)
}

func (n *PushNotification) fieldJSON(key string) ([]byte, bool) {
	switch key {
	case "notificationId":
		if n.NotificationID == nil {
			return nil, false
		}
		return jsonString(*n.NotificationID), true
	case "notificationSeq":
		return []byte(fmt.Sprintf("%d", n.NotificationSeq)), true
	case "notificationEpoch":
		return jsonString(n.NotificationEpoch), true
	case "source":
		return jsonString(string(n.Source)), true
	case "sound":
		if n.Sound == nil {
			return nil, false
		}
		if *n.Sound {
			return []byte("true"), true
		}
		return []byte("false"), true
	case "kind":
		if n.Kind == nil {
			return nil, false
		}
		return jsonString(string(*n.Kind)), true
	case "badge":
		if n.Badge == nil {
			return nil, false
		}
		return []byte(fmt.Sprintf("%d", *n.Badge)), true
	case "expiresAt":
		if n.ExpiresAt == nil {
			return nil, false
		}
		return []byte(fmt.Sprintf("%d", *n.ExpiresAt)), true
	case "agentState":
		if n.AgentState == nil {
			return []byte("null"), true
		}
		return jsonString(string(*n.AgentState)), true
	case "title":
		return jsonString(n.Title), true
	case "body":
		return jsonString(n.Body), true
	case "worktreeId":
		if n.WorktreeID == nil {
			return nil, false
		}
		return jsonString(*n.WorktreeID), true
	case "paneKey":
		if n.PaneKey == nil {
			return nil, false
		}
		return jsonString(*n.PaneKey), true
	case "executionHost":
		if n.ExecutionHost == nil {
			return nil, false
		}
		return jsonString(*n.ExecutionHost), true
	default:
		return nil, false
	}
}

func (n *PushNotification) marshalWith(exclude map[string]struct{}, prefixKind *PushKind) []byte {
	var buffer bytes.Buffer
	buffer.WriteByte('{')
	wrote := false
	writeField := func(key string, value []byte) {
		if wrote {
			buffer.WriteByte(',')
		}
		wrote = true
		buffer.Write(jsonString(key))
		buffer.WriteByte(':')
		buffer.Write(value)
	}
	if prefixKind != nil {
		writeField("kind", jsonString(string(*prefixKind)))
	}
	for _, key := range n.FieldOrder() {
		if _, skip := exclude[key]; skip {
			continue
		}
		value, ok := n.fieldJSON(key)
		if !ok {
			continue
		}
		writeField(key, value)
	}
	buffer.WriteByte('}')
	return buffer.Bytes()
}

// MarshalJSON mirrors JSON.stringify(notification).
func (n *PushNotification) MarshalJSON() ([]byte, error) {
	return n.marshalWith(nil, nil), nil
}

// MarshalEventFingerprintInput mirrors JSON.stringify({ kind, ...content })
// where `content` is the notification without its sound and kind fields.
func (n *PushNotification) MarshalEventFingerprintInput(kind string) []byte {
	pushKind := PushKind(kind)
	return n.marshalWith(map[string]struct{}{"sound": {}, "kind": {}}, &pushKind)
}

// UnmarshalJSON parses a stored payload/authored notification object.
func (n *PushNotification) UnmarshalJSON(raw []byte) error {
	parsed, err := ParsePushNotification(raw)
	if err != nil {
		return err
	}
	*n = *parsed
	return nil
}

func validateLength(value string, min, max int, name string) error {
	n := utf16Length(value)
	if n < min {
		return fmt.Errorf("%s: expected at least %d character(s)", name, min)
	}
	if max >= 0 && n > max {
		return fmt.Errorf("%s: expected at most %d character(s)", name, max)
	}
	return nil
}

func isValidSource(value string) bool {
	switch PushNotificationSource(value) {
	case PushSourceAgentTaskComplete, PushSourceTerminalBell, PushSourcePlugin:
		return true
	default:
		return false
	}
}

func isValidKind(value string) bool {
	switch PushKind(value) {
	case PushKindAlert, PushKindDismiss, PushKindBadge:
		return true
	default:
		return false
	}
}

func isValidAgentState(value string) bool {
	switch PushAgentState(value) {
	case PushAgentStateNeedsInput, PushAgentStateFinished:
		return true
	default:
		return false
	}
}

func printableASCII(value string) bool {
	if value == "" {
		return false
	}
	for index := range len(value) {
		if value[index] < 0x20 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

// ParsePushNotification validates the strict PushNotificationSchema object.
func ParsePushNotification(raw []byte) (*PushNotification, error) {
	object, err := decodeOrderedJSONObject(raw)
	if err != nil {
		return nil, err
	}
	if err := object.rejectUnknown(
		"notificationId",
		"notificationSeq",
		"notificationEpoch",
		"source",
		"sound",
		"kind",
		"badge",
		"expiresAt",
		"agentState",
		"title",
		"body",
		"worktreeId",
		"paneKey",
		"executionHost",
	); err != nil {
		return nil, err
	}
	notification := &PushNotification{order: object.keys}
	if value, present, err := object.optionalString("notificationId", func(value string) error {
		if err := validateLength(value, 1, 2048, "notificationId"); err != nil {
			return err
		}
		if !printableASCII(value) {
			return errors.New("notificationId: must be printable ASCII")
		}
		return nil
	}); err != nil {
		return nil, err
	} else if present {
		notification.NotificationID = &value
	}
	seq, err := object.requiredInt("notificationSeq", func(value int64) error {
		if !ValidSequence(value) {
			return errors.New("invalid sequence")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	notification.NotificationSeq = seq
	epoch, err := object.requiredString("notificationEpoch", func(value string) error {
		if !ValidOpaqueID(value) {
			return errors.New("invalid opaque id")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	notification.NotificationEpoch = epoch
	source, err := object.requiredString("source", func(value string) error {
		if !isValidSource(value) {
			return errors.New("invalid source")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	notification.Source = PushNotificationSource(source)
	if value, present, err := object.optionalBool("sound"); err != nil {
		return nil, err
	} else if present {
		notification.Sound = &value
	}
	if value, present, err := object.optionalString("kind", func(value string) error {
		if !isValidKind(value) {
			return errors.New("invalid kind")
		}
		return nil
	}); err != nil {
		return nil, err
	} else if present {
		kind := PushKind(value)
		notification.Kind = &kind
	}
	if value, present, err := object.optionalInt("badge", func(value int64) error {
		if value < 0 || value > PUSH_LIMITS.MaxBadgeCount {
			return errors.New("invalid badge")
		}
		return nil
	}); err != nil {
		return nil, err
	} else if present {
		notification.Badge = &value
	}
	if value, present, err := object.optionalInt("expiresAt", func(value int64) error {
		if value <= 0 {
			return errors.New("invalid expiresAt")
		}
		return nil
	}); err != nil {
		return nil, err
	} else if present {
		notification.ExpiresAt = &value
	}
	agentStateRaw, err := object.requiredRaw("agentState")
	if err != nil {
		return nil, err
	}
	if !isJSONNull(agentStateRaw) {
		if value, err := parseStringValue(agentStateRaw, func(value string) error {
			if !isValidAgentState(value) {
				return errors.New("invalid agentState")
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("agentState: %w", err)
		} else {
			state := PushAgentState(value)
			notification.AgentState = &state
		}
	}
	title, err := object.requiredString("title", func(value string) error {
		return validateLength(value, 1, PUSH_LIMITS.TitleMaxChars, "title")
	})
	if err != nil {
		return nil, err
	}
	notification.Title = title
	body, err := object.requiredString("body", func(value string) error {
		return validateLength(value, 0, PUSH_LIMITS.BodyMaxChars, "body")
	})
	if err != nil {
		return nil, err
	}
	notification.Body = body
	if value, present, err := object.optionalString("worktreeId", func(value string) error {
		return validateLength(value, 1, 2048, "worktreeId")
	}); err != nil {
		return nil, err
	} else if present {
		notification.WorktreeID = &value
	}
	if value, present, err := object.optionalString("paneKey", func(value string) error {
		return validateLength(value, 1, 2048, "paneKey")
	}); err != nil {
		return nil, err
	} else if present {
		notification.PaneKey = &value
	}
	if value, present, err := object.optionalString("executionHost", func(value string) error {
		if err := validateLength(value, 0, 2048, "executionHost"); err != nil {
			return err
		}
		if !executionHostSchema.MatchString(value) {
			return errors.New("invalid executionHost")
		}
		return nil
	}); err != nil {
		return nil, err
	} else if present {
		notification.ExecutionHost = &value
	}
	if notification.effectiveKind() == PushKindDismiss && notification.NotificationID == nil {
		return nil, errors.New("dismiss requires notificationId")
	}
	if (notification.effectiveKind() == PushKindBadge) != (notification.Badge != nil) {
		return nil, errors.New("badge is sent with the badge kind only")
	}
	payload, _ := notification.MarshalJSON()
	if len(payload) > 3000 {
		return nil, errors.New("notification exceeds provider payload budget")
	}
	return notification, nil
}
