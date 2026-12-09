package relaycontract

// Port of cloud/packages/relay-contract/src/credential-messages.ts.

import (
	"errors"
	"fmt"
)

// RelayErrorCode is one of the close codes a relay hello may carry.
type RelayErrorCode int64

const (
	RelayErrorCodeBadOuterCredential RelayErrorCode = 4401
	RelayErrorCodeHostOffline        RelayErrorCode = 4404
	RelayErrorCodePeerDropped        RelayErrorCode = 4408
	RelayErrorCodeWrongCell          RelayErrorCode = 4409
	RelayErrorCodeLimitExceeded      RelayErrorCode = 4429
	RelayErrorCodeDraining           RelayErrorCode = 4503
)

// IsRelayErrorCode reports whether value is a relay error close code.
func IsRelayErrorCode(value int64) bool {
	switch RelayErrorCode(value) {
	case RelayErrorCodeBadOuterCredential, RelayErrorCodeHostOffline, RelayErrorCodePeerDropped,
		RelayErrorCodeWrongCell, RelayErrorCodeLimitExceeded, RelayErrorCodeDraining:
		return true
	}
	return false
}

// RelayAuth is the outer credential frame.
type RelayAuth struct {
	V          int64
	Mode       string
	Credential string
}

// ParseRelayAuth parses RelayAuthSchema.
func ParseRelayAuth(raw []byte) (RelayAuth, error) {
	var out RelayAuth
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "mode", "credential"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.Mode, err = obj.requiredString("mode", func(value string) error {
		if value != "connect" {
			return errors.New("expected connect")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.Credential, err = obj.requiredString("credential", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// RelayHello is the union of the relay's hello responses.
type RelayHello struct {
	Ok                        bool
	Code                      RelayErrorCode
	CredentialKind            string
	LeaseExpiresAt            int64
	AcceptedCredentialVersion int64
	AcceptedAs                string
	ResumeExpiresAt           int64
	GraceExpiresAt            *int64
}

func parseAcceptedAs(value string) error {
	if value != "current" && value != "grace" {
		return errors.New("expected current or grace")
	}
	return nil
}

// ParseRelayHello parses RelayHelloSchema (a union discriminated by ok).
func ParseRelayHello(raw []byte) (RelayHello, error) {
	var out RelayHello
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if out.Ok, err = obj.requiredBool("ok"); err != nil {
		return out, err
	}
	if !out.Ok {
		if err := obj.rejectUnknown("ok", "code"); err != nil {
			return out, err
		}
		code, err := obj.requiredInt("code", func(value int64) error {
			if !IsRelayErrorCode(value) {
				return errors.New("invalid relay error code")
			}
			return nil
		})
		if err != nil {
			return out, err
		}
		out.Code = RelayErrorCode(code)
		return out, nil
	}
	kind, err := obj.requiredString("credentialKind", func(value string) error {
		if value != connectionKindInvite && value != connectionKindResume {
			return errors.New("invalid credential kind")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.CredentialKind = kind
	if kind == connectionKindInvite {
		if err := obj.rejectUnknown("ok", "credentialKind", "leaseExpiresAt"); err != nil {
			return out, err
		}
		if out.LeaseExpiresAt, err = obj.requiredInt("leaseExpiresAt", validateEpochMs); err != nil {
			return out, err
		}
		return out, nil
	}
	if err := obj.rejectUnknown(
		"ok", "credentialKind", "leaseExpiresAt", "acceptedCredentialVersion",
		"acceptedAs", "resumeExpiresAt", "graceExpiresAt",
	); err != nil {
		return out, err
	}
	if out.LeaseExpiresAt, err = obj.requiredInt("leaseExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if out.AcceptedCredentialVersion, err = obj.requiredInt("acceptedCredentialVersion", validatePositiveInt); err != nil {
		return out, err
	}
	if out.AcceptedAs, err = obj.requiredString("acceptedAs", parseAcceptedAs); err != nil {
		return out, err
	}
	if out.ResumeExpiresAt, err = obj.requiredInt("resumeExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if grace, ok, err := obj.optionalInt("graceExpiresAt", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.GraceExpiresAt = &grace
	}
	return out, nil
}

// CredentialInstallAuthorization is the discriminated install authorization.
type CredentialInstallAuthorization struct {
	Mode         string
	BasisConnID  string
	DirectAuthID string
}

// DeviceCredentialInstall is the device credential install command.
type DeviceCredentialInstall struct {
	V                   int64
	ReqID               string
	RelayDeviceID       string
	NewResumeTokenHash  string
	ExpectedCurrentHash *string
	Authorization       CredentialInstallAuthorization
}

func parseCredentialInstallAuthorization(raw []byte) (CredentialInstallAuthorization, error) {
	var out CredentialInstallAuthorization
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	mode, err := obj.requiredString("mode", func(value string) error {
		if value != "relay-basis" && value != "authenticated-direct" {
			return errors.New("invalid authorization mode")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.Mode = mode
	if mode == "relay-basis" {
		if err := obj.rejectUnknown("mode", "basisConnId"); err != nil {
			return out, err
		}
		if out.BasisConnID, err = obj.requiredString("basisConnId", validateOpaqueID); err != nil {
			return out, err
		}
		return out, nil
	}
	if err := obj.rejectUnknown("mode", "directAuthId"); err != nil {
		return out, err
	}
	if out.DirectAuthID, err = obj.requiredString("directAuthId", validateOpaqueID); err != nil {
		return out, err
	}
	return out, nil
}

// ParseDeviceCredentialInstall parses DeviceCredentialInstallSchema.
func ParseDeviceCredentialInstall(raw []byte) (DeviceCredentialInstall, error) {
	var out DeviceCredentialInstall
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"v", "reqId", "relayDeviceId", "newResumeTokenHash", "expectedCurrentHash", "authorization",
	); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.NewResumeTokenHash, err = obj.requiredString("newResumeTokenHash", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if expected, ok, err := obj.optionalString("expectedCurrentHash", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	} else if ok {
		out.ExpectedCurrentHash = &expected
	}
	authorizationRaw, err := obj.requiredRaw("authorization")
	if err != nil {
		return out, err
	}
	authorization, err := parseCredentialInstallAuthorization(authorizationRaw)
	if err != nil {
		return out, fmt.Errorf("authorization: %w", err)
	}
	out.Authorization = authorization
	return out, nil
}

// DeviceCredentialInstallStatus is the credential-install status query.
type DeviceCredentialInstallStatus struct {
	V             int64
	ReqID         string
	RelayDeviceID string
}

// ParseDeviceCredentialInstallStatus parses DeviceCredentialInstallStatusSchema.
func ParseDeviceCredentialInstallStatus(raw []byte) (DeviceCredentialInstallStatus, error) {
	var out DeviceCredentialInstallStatus
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "reqId", "relayDeviceId"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	return out, nil
}

// DeviceResumeConfirm is the resume-confirm request.
type DeviceResumeConfirm struct {
	V           int64
	ReqID       string
	BasisConnID string
}

// ParseDeviceResumeConfirm parses DeviceResumeConfirmSchema.
func ParseDeviceResumeConfirm(raw []byte) (DeviceResumeConfirm, error) {
	var out DeviceResumeConfirm
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "reqId", "basisConnId"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.BasisConnID, err = obj.requiredString("basisConnId", validateOpaqueID); err != nil {
		return out, err
	}
	return out, nil
}

// DeviceCredentialInstalled is the installed-credential result.
type DeviceCredentialInstalled struct {
	V                 int64  `json:"v"`
	ReqID             string `json:"reqId"`
	AuthorizationMode string `json:"authorizationMode"`
	CurrentVersion    int64  `json:"currentVersion"`
	ResumeExpiresAt   int64  `json:"resumeExpiresAt"`
	GraceExpiresAt    *int64 `json:"graceExpiresAt,omitempty"`
}

func parseDeviceCredentialInstalledObject(obj jsonObject) (DeviceCredentialInstalled, error) {
	var out DeviceCredentialInstalled
	if err := obj.rejectUnknown(
		"v", "reqId", "authorizationMode", "currentVersion", "resumeExpiresAt", "graceExpiresAt",
	); err != nil {
		return out, err
	}
	var err error
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.AuthorizationMode, err = obj.requiredString("authorizationMode", func(value string) error {
		if value != "relay-basis" && value != "authenticated-direct" {
			return errors.New("invalid authorization mode")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.CurrentVersion, err = obj.requiredInt("currentVersion", validatePositiveInt); err != nil {
		return out, err
	}
	if out.ResumeExpiresAt, err = obj.requiredInt("resumeExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if grace, ok, err := obj.optionalInt("graceExpiresAt", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.GraceExpiresAt = &grace
	}
	return out, nil
}

// ParseDeviceCredentialInstalled parses DeviceCredentialInstalledSchema.
func ParseDeviceCredentialInstalled(raw []byte) (DeviceCredentialInstalled, error) {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return DeviceCredentialInstalled{}, err
	}
	return parseDeviceCredentialInstalledObject(obj)
}

// DeviceCredentialInstallStatusResult is the union status result.
type DeviceCredentialInstallStatusResult struct {
	V      int64                      `json:"v"`
	ReqID  string                     `json:"reqId"`
	State  string                     `json:"state"`
	Result *DeviceCredentialInstalled `json:"result,omitempty"`
}

// ParseDeviceCredentialInstallStatusResult parses
// DeviceCredentialInstallStatusResultSchema (a union discriminated by state).
func ParseDeviceCredentialInstallStatusResult(raw []byte) (DeviceCredentialInstallStatusResult, error) {
	var out DeviceCredentialInstallStatusResult
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	state, err := obj.requiredString("state", func(value string) error {
		if value != "not-found" && value != "committed" {
			return errors.New("invalid state")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.State = state
	if state == "not-found" {
		if err := obj.rejectUnknown("v", "reqId", "state"); err != nil {
			return out, err
		}
		if out.V, err = obj.requiredInt("v", literalOne); err != nil {
			return out, err
		}
		if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
			return out, err
		}
		return out, nil
	}
	if err := obj.rejectUnknown("v", "reqId", "state", "result"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	resultObj, err := obj.requiredObject("result")
	if err != nil {
		return out, err
	}
	result, err := parseDeviceCredentialInstalledObject(resultObj)
	if err != nil {
		return out, fmt.Errorf("result: %w", err)
	}
	out.Result = &result
	return out, nil
}

// DeviceResumeConfirmed is the resume-confirmed result.
type DeviceResumeConfirmed struct {
	V               int64  `json:"v"`
	ReqID           string `json:"reqId"`
	CurrentVersion  int64  `json:"currentVersion"`
	AcceptedAs      string `json:"acceptedAs"`
	Renewed         bool   `json:"renewed"`
	ResumeExpiresAt int64  `json:"resumeExpiresAt"`
	GraceExpiresAt  *int64 `json:"graceExpiresAt,omitempty"`
}

// ParseDeviceResumeConfirmed parses DeviceResumeConfirmedSchema.
func ParseDeviceResumeConfirmed(raw []byte) (DeviceResumeConfirmed, error) {
	var out DeviceResumeConfirmed
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"v", "reqId", "currentVersion", "acceptedAs", "renewed", "resumeExpiresAt", "graceExpiresAt",
	); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.CurrentVersion, err = obj.requiredInt("currentVersion", validatePositiveInt); err != nil {
		return out, err
	}
	if out.AcceptedAs, err = obj.requiredString("acceptedAs", parseAcceptedAs); err != nil {
		return out, err
	}
	if out.Renewed, err = obj.requiredBool("renewed"); err != nil {
		return out, err
	}
	if out.ResumeExpiresAt, err = obj.requiredInt("resumeExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if grace, ok, err := obj.optionalInt("graceExpiresAt", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.GraceExpiresAt = &grace
	}
	return out, nil
}
