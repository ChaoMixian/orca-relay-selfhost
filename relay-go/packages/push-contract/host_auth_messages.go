package pushcontract

// Port of cloud/packages/push-contract/src/host-auth-messages.ts.

import "errors"

// PushHostChallengeRequest mirrors PushHostChallengeRequestSchema.
type PushHostChallengeRequest struct {
	V                int64
	HostPublicKeyB64 string
}

// PushHostChallengeResponse mirrors PushHostChallengeResponseSchema.
type PushHostChallengeResponse struct {
	ChallengeID                  string `json:"challengeId"`
	GatewayEphemeralPublicKeyB64 string `json:"gatewayEphemeralPublicKeyB64"`
	NonceB64                     string `json:"nonceB64"`
	CiphertextB64                string `json:"ciphertextB64"`
	ExpiresAt                    int64  `json:"expiresAt"`
}

// PushHostSessionRequest mirrors PushHostSessionRequestSchema.
type PushHostSessionRequest struct {
	V           int64
	ChallengeID string
	ProofB64    string
}

// PushHostSessionResponse mirrors PushHostSessionResponseSchema.
type PushHostSessionResponse struct {
	SessionToken    string `json:"sessionToken"`
	ExpiresAt       int64  `json:"expiresAt"`
	HostFingerprint string `json:"hostFingerprint"`
}

// ParsePushHostChallengeRequest validates the strict challenge request object.
func ParsePushHostChallengeRequest(raw []byte) (*PushHostChallengeRequest, error) {
	object, err := decodeJSONObject(raw)
	if err != nil {
		return nil, err
	}
	if err := object.rejectUnknown("v", "hostPublicKeyB64"); err != nil {
		return nil, err
	}
	version, err := object.requiredInt("v", nil)
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, errors.New("v: expected 1")
	}
	publicKey, err := object.requiredString("hostPublicKeyB64", func(value string) error {
		if !ValidBase6432Byte(value) {
			return errors.New("invalid base64 32-byte string")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &PushHostChallengeRequest{V: version, HostPublicKeyB64: publicKey}, nil
}

// ParsePushHostSessionRequest validates the strict session request object.
func ParsePushHostSessionRequest(raw []byte) (*PushHostSessionRequest, error) {
	object, err := decodeJSONObject(raw)
	if err != nil {
		return nil, err
	}
	if err := object.rejectUnknown("v", "challengeId", "proofB64"); err != nil {
		return nil, err
	}
	version, err := object.requiredInt("v", nil)
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, errors.New("v: expected 1")
	}
	challengeID, err := object.requiredString("challengeId", func(value string) error {
		if !ValidOpaqueID(value) {
			return errors.New("invalid opaque id")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	proof, err := object.requiredString("proofB64", func(value string) error {
		if !ValidBase6432Byte(value) {
			return errors.New("invalid base64 32-byte string")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &PushHostSessionRequest{V: version, ChallengeID: challengeID, ProofB64: proof}, nil
}
