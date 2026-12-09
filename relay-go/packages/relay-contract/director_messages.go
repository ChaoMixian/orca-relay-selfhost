package relaycontract

// Port of cloud/packages/relay-contract/src/director-messages.ts.

import (
	"errors"
	"fmt"
)

const signedAssignmentLeaseMaxLength = 8 * 1024

// AssignmentRequest is the director assignment request.
type AssignmentRequest struct {
	V                int64
	RelayHostID      string
	Reconnect        *bool
	PreferredRegion  *RelayRegion
	RegionCorrection *RegionCorrectionRequest
}

// ParseAssignmentRequest parses AssignmentRequestSchema.
func ParseAssignmentRequest(raw []byte) (AssignmentRequest, error) {
	var out AssignmentRequest
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "relayHostId", "reconnect", "preferredRegion", "regionCorrection"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if reconnect, ok, err := obj.optionalBool("reconnect"); err != nil {
		return out, err
	} else if ok {
		out.Reconnect = &reconnect
	}
	if region, ok, err := obj.optionalString("preferredRegion", func(value string) error {
		if !ValidRelayRegion(value) {
			return errors.New("invalid relay region")
		}
		return nil
	}); err != nil {
		return out, err
	} else if ok {
		typed := RelayRegion(region)
		out.PreferredRegion = &typed
	}
	if correctionRaw, ok := obj.optionalRaw("regionCorrection"); ok {
		correction, err := ParseRegionCorrectionRequest(correctionRaw)
		if err != nil {
			return out, fmt.Errorf("regionCorrection: %w", err)
		}
		out.RegionCorrection = &correction
	}
	return out, nil
}

// AssignmentResponse is the director assignment response.
type AssignmentResponse struct {
	V                int64
	CellURL          string
	AssignmentEpoch  int64
	Lease            string
	RegionCorrection *RegionCorrectionResponse
}

// ParseAssignmentResponse parses AssignmentResponseSchema.
func ParseAssignmentResponse(raw []byte) (AssignmentResponse, error) {
	var out AssignmentResponse
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "cellUrl", "assignmentEpoch", "lease", "regionCorrection"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.CellURL, err = obj.requiredString("cellUrl", func(value string) error {
		if !ValidCanonicalHTTPSOrigin(value) {
			return errors.New("must be a canonical HTTPS origin")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.Lease, err = obj.requiredString("lease", validateStringLength(1, signedAssignmentLeaseMaxLength)); err != nil {
		return out, err
	}
	if correctionRaw, ok := obj.optionalRaw("regionCorrection"); ok {
		correction, err := ParseRegionCorrectionResponse(correctionRaw)
		if err != nil {
			return out, fmt.Errorf("regionCorrection: %w", err)
		}
		out.RegionCorrection = &correction
	}
	return out, nil
}

// ResolveRequest is the director resolve request.
type ResolveRequest struct {
	V           int64
	RelayHostID string
	ResumeToken string
}

// ParseResolveRequest parses ResolveRequestSchema.
func ParseResolveRequest(raw []byte) (ResolveRequest, error) {
	var out ResolveRequest
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "relayHostId", "resumeToken"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if out.ResumeToken, err = obj.requiredString("resumeToken", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// ResolveResponse is the director resolve response.
type ResolveResponse struct {
	V               int64
	CellURL         string
	AssignmentEpoch int64
	LeaseExpiresAt  int64
}

// ParseResolveResponse parses ResolveResponseSchema.
func ParseResolveResponse(raw []byte) (ResolveResponse, error) {
	var out ResolveResponse
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "cellUrl", "assignmentEpoch", "leaseExpiresAt"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.CellURL, err = obj.requiredString("cellUrl", func(value string) error {
		if !ValidCanonicalHTTPSOrigin(value) {
			return errors.New("must be a canonical HTTPS origin")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.LeaseExpiresAt, err = obj.requiredInt("leaseExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	return out, nil
}

// RelayMoved is the relay-moved notice.
type RelayMoved struct {
	V               int64
	CellURL         string
	AssignmentEpoch int64
}

// ParseRelayMoved parses RelayMovedSchema.
func ParseRelayMoved(raw []byte) (RelayMoved, error) {
	var out RelayMoved
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "cellUrl", "assignmentEpoch"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.CellURL, err = obj.requiredString("cellUrl", func(value string) error {
		if !ValidCanonicalHTTPSOrigin(value) {
			return errors.New("must be a canonical HTTPS origin")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	return out, nil
}

// IsTrustedNewerMoveInput is the isTrustedNewerMove input object.
type IsTrustedNewerMoveInput struct {
	SourceOrigin             string
	ConfiguredDirectorOrigin string
	CurrentAssignmentEpoch   int64
	Move                     RelayMoved
}

// IsTrustedNewerMove reports whether a move may redirect a credential-bearing
// client. Cells and stale director responses must never redirect one.
func IsTrustedNewerMove(input IsTrustedNewerMoveInput) bool {
	return input.SourceOrigin == input.ConfiguredDirectorOrigin &&
		input.Move.AssignmentEpoch > input.CurrentAssignmentEpoch
}
