package pushcontract

// Port of cloud/packages/push-contract/src/device-registration-messages.ts.

import (
	"encoding/json"
	"errors"
	"regexp"
)

// PushPlatform is the allowed device platform.
type PushPlatform string

// ApnsEnvironment is the allowed APNs environment.
type ApnsEnvironment string

const (
	PushPlatformIOS     PushPlatform = "ios"
	PushPlatformAndroid PushPlatform = "android"

	ApnsEnvironmentSandbox    ApnsEnvironment = "sandbox"
	ApnsEnvironmentProduction ApnsEnvironment = "production"
)

// APNSTokenPattern matches variable-length hex-encoded APNs tokens, including
// longer simulator tokens.
var APNSTokenPattern = regexp.MustCompile(`^([0-9a-fA-F]{2})+$`)

// ValidFCMToken matches FCM registration strings: 32..4096 characters from
// [A-Za-z0-9_:.-]. Go's regexp rejects the >1000 repeat count, so the length is
// checked explicitly.
func ValidFCMToken(value string) bool {
	if len(value) < 32 || len(value) > 4096 {
		return false
	}
	for index := range len(value) {
		character := value[index]
		if character >= 'A' && character <= 'Z' ||
			character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' ||
			character == '_' || character == ':' || character == '.' || character == '-' {
			continue
		}
		return false
	}
	return true
}

// PushDeviceRegistrationRequest mirrors PushDeviceRegistrationRequestSchema.
type PushDeviceRegistrationRequest struct {
	V               int64
	DeviceID        string
	Platform        PushPlatform
	Token           string
	ApnsEnvironment *ApnsEnvironment
}

// PushDeviceSummary mirrors PushDeviceSummarySchema.
type PushDeviceSummary struct {
	RegistrationID string       `json:"registrationId"`
	DeviceID       string       `json:"deviceId"`
	Platform       PushPlatform `json:"platform"`
	Dead           bool         `json:"dead"`
}

// ParsePushDeviceRegistrationRequest validates the strict registration object.
func ParsePushDeviceRegistrationRequest(raw []byte) (*PushDeviceRegistrationRequest, error) {
	object, err := decodeJSONObject(raw)
	if err != nil {
		return nil, err
	}
	if err := object.rejectUnknown("v", "deviceId", "platform", "token", "apnsEnvironment"); err != nil {
		return nil, err
	}
	version, err := object.requiredInt("v", nil)
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, errors.New("v: expected 1")
	}
	deviceID, err := object.requiredString("deviceId", func(value string) error {
		if !ValidOpaqueID(value) {
			return errors.New("invalid opaque id")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	platform, err := object.requiredString("platform", func(value string) error {
		if value != string(PushPlatformIOS) && value != string(PushPlatformAndroid) {
			return errors.New("invalid platform")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	token, err := object.requiredString("token", func(value string) error {
		return validateLength(value, 1, 4096, "token")
	})
	if err != nil {
		return nil, err
	}
	environment, present, err := object.optionalString("apnsEnvironment", func(value string) error {
		if value != string(ApnsEnvironmentSandbox) && value != string(ApnsEnvironmentProduction) {
			return errors.New("invalid apnsEnvironment")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	request := &PushDeviceRegistrationRequest{
		V:        version,
		DeviceID: deviceID,
		Platform: PushPlatform(platform),
		Token:    token,
	}
	if present {
		parsed := ApnsEnvironment(environment)
		request.ApnsEnvironment = &parsed
	}
	if request.Platform == PushPlatformIOS {
		if request.ApnsEnvironment == nil {
			return nil, errors.New("apnsEnvironment is required for ios")
		}
		if !APNSTokenPattern.MatchString(request.Token) {
			return nil, errors.New("ios token must be hex-encoded bytes")
		}
		return request, nil
	}
	if request.ApnsEnvironment != nil {
		return nil, errors.New("apnsEnvironment is ios only")
	}
	if !ValidFCMToken(request.Token) {
		return nil, errors.New("android token must be an FCM registration string")
	}
	return request, nil
}

// MarshalJSON keeps the wire field order and omits apnsEnvironment when absent.
func (r PushDeviceRegistrationRequest) MarshalJSON() ([]byte, error) {
	if r.ApnsEnvironment == nil {
		return json.Marshal(struct {
			V        int64        `json:"v"`
			DeviceID string       `json:"deviceId"`
			Platform PushPlatform `json:"platform"`
			Token    string       `json:"token"`
		}{r.V, r.DeviceID, r.Platform, r.Token})
	}
	return json.Marshal(struct {
		V               int64            `json:"v"`
		DeviceID        string           `json:"deviceId"`
		Platform        PushPlatform     `json:"platform"`
		Token           string           `json:"token"`
		ApnsEnvironment *ApnsEnvironment `json:"apnsEnvironment"`
	}{r.V, r.DeviceID, r.Platform, r.Token, r.ApnsEnvironment})
}
