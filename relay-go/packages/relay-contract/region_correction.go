package relaycontract

// Port of cloud/packages/relay-contract/src/region-correction.ts.

import (
	"errors"
	"fmt"
)

const regionRTTMax = 120_000

// RegionMeasurements holds the per-region round-trip measurements.
type RegionMeasurements struct {
	USCentral1 float64
	AsiaEast2  float64
}

// RegionMeasurementWindow is an issued measurement window.
type RegionMeasurementWindow struct {
	Generation      int64
	ExpiresAt       int64
	AssignmentEpoch int64
	IncumbentRegion RelayRegion
	PolicyVersion   int64
}

// RegionCorrectionRequest actions and outcomes.
const (
	RegionCorrectionActionIssueWindow = "issue-window"
	RegionCorrectionActionReport      = "report"

	RegionCorrectionOutcomeConclusive   = "conclusive"
	RegionCorrectionOutcomeInconclusive = "inconclusive"
)

// RegionCorrectionRequest is the union of issue-window and report requests.
type RegionCorrectionRequest struct {
	V               int64
	Action          string
	Generation      int64
	AssignmentEpoch int64
	PolicyVersion   int64
	Outcome         string
	Measurements    *RegionMeasurements
	Reason          string
}

// RegionReportStatus is the report status enum.
type RelayRegionReportStatus string

const (
	RegionReportStatusAccepted     RelayRegionReportStatus = "accepted"
	RegionReportStatusDuplicate    RelayRegionReportStatus = "duplicate"
	RegionReportStatusStale        RelayRegionReportStatus = "stale"
	RegionReportStatusExpired      RelayRegionReportStatus = "expired"
	RegionReportStatusBasisChanged RelayRegionReportStatus = "basis-changed"
)

func validRegionReportStatus(value string) bool {
	switch RelayRegionReportStatus(value) {
	case RegionReportStatusAccepted, RegionReportStatusDuplicate, RegionReportStatusStale,
		RegionReportStatusExpired, RegionReportStatusBasisChanged:
		return true
	}
	return false
}

// RegionCorrectionResponse is the director's answer.
type RegionCorrectionResponse struct {
	V            int64
	Window       *RegionMeasurementWindow
	ReportStatus *RelayRegionReportStatus
}

func parseRTT(raw []byte, key string) (float64, error) {
	if isJSONNull(raw) {
		return 0, fmt.Errorf("%s: expected number, received null", key)
	}
	value, err := parseNumberValue(raw, key)
	if err != nil {
		return 0, err
	}
	if value < 0 || value > regionRTTMax {
		return 0, fmt.Errorf("%s: round-trip time out of range", key)
	}
	return value, nil
}

// ParseRegionMeasurements parses RegionMeasurementsSchema (strict object with
// exactly the two region keys).
func ParseRegionMeasurements(raw []byte) (RegionMeasurements, error) {
	var out RegionMeasurements
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("us-central1", "asia-east2"); err != nil {
		return out, err
	}
	usRaw, err := obj.requiredRaw("us-central1")
	if err != nil {
		return out, err
	}
	if out.USCentral1, err = parseRTT(usRaw, "us-central1"); err != nil {
		return out, err
	}
	asiaRaw, err := obj.requiredRaw("asia-east2")
	if err != nil {
		return out, err
	}
	if out.AsiaEast2, err = parseRTT(asiaRaw, "asia-east2"); err != nil {
		return out, err
	}
	return out, nil
}

// ParseRegionMeasurementWindow parses RegionMeasurementWindowSchema.
func ParseRegionMeasurementWindow(raw []byte) (RegionMeasurementWindow, error) {
	var out RegionMeasurementWindow
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"generation", "expiresAt", "assignmentEpoch", "incumbentRegion", "policyVersion",
	); err != nil {
		return out, err
	}
	if out.Generation, err = obj.requiredInt("generation", validateGeneration); err != nil {
		return out, err
	}
	if out.ExpiresAt, err = obj.requiredInt("expiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	incumbent, err := obj.requiredString("incumbentRegion", func(value string) error {
		if !ValidRelayRegion(value) {
			return errors.New("invalid relay region")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.IncumbentRegion = RelayRegion(incumbent)
	if out.PolicyVersion, err = obj.requiredInt("policyVersion", func(value int64) error {
		if value != 1 {
			return errors.New("expected 1")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// ParseRegionCorrectionRequest parses RegionCorrectionRequestSchema (a union of
// three strict shapes).
func ParseRegionCorrectionRequest(raw []byte) (RegionCorrectionRequest, error) {
	var out RegionCorrectionRequest
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	action, err := obj.requiredString("action", func(value string) error {
		if value != RegionCorrectionActionIssueWindow && value != RegionCorrectionActionReport {
			return errors.New("invalid action")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.Action = action
	if action == RegionCorrectionActionIssueWindow {
		if err := obj.rejectUnknown("v", "action"); err != nil {
			return out, err
		}
		if out.V, err = obj.requiredInt("v", literalOne); err != nil {
			return out, err
		}
		return out, nil
	}
	if err := obj.rejectUnknown(
		"v", "action", "generation", "assignmentEpoch", "policyVersion", "outcome",
		"measurements", "reason",
	); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.Generation, err = obj.requiredInt("generation", validateGeneration); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.PolicyVersion, err = obj.requiredInt("policyVersion", literalOne); err != nil {
		return out, err
	}
	outcome, err := obj.requiredString("outcome", func(value string) error {
		if value != RegionCorrectionOutcomeConclusive && value != RegionCorrectionOutcomeInconclusive {
			return errors.New("invalid outcome")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.Outcome = outcome
	switch outcome {
	case RegionCorrectionOutcomeConclusive:
		if obj.has("reason") {
			return out, errors.New("unrecognized key(s): reason")
		}
		measurementsRaw, err := obj.requiredRaw("measurements")
		if err != nil {
			return out, err
		}
		measurements, err := ParseRegionMeasurements(measurementsRaw)
		if err != nil {
			return out, fmt.Errorf("measurements: %w", err)
		}
		out.Measurements = &measurements
	default:
		if obj.has("measurements") {
			return out, errors.New("unrecognized key(s): measurements")
		}
		reasonRaw, err := obj.requiredRaw("reason")
		if err != nil {
			return out, err
		}
		reason, err := parseStringValue(reasonRaw, func(value string) error {
			n := utf16Length(value)
			if n < 1 || n > 64 {
				return errors.New("reason must be 1..64 characters")
			}
			return nil
		})
		if err != nil {
			return out, fmt.Errorf("reason: %w", err)
		}
		out.Reason = reason
	}
	return out, nil
}

// ParseRegionCorrectionResponse parses RegionCorrectionResponseSchema.
func ParseRegionCorrectionResponse(raw []byte) (RegionCorrectionResponse, error) {
	var out RegionCorrectionResponse
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "window", "reportStatus"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if windowRaw, ok := obj.optionalRaw("window"); ok {
		window, err := ParseRegionMeasurementWindow(windowRaw)
		if err != nil {
			return out, fmt.Errorf("window: %w", err)
		}
		out.Window = &window
	}
	reportStatus, ok, err := obj.optionalString("reportStatus", func(value string) error {
		if !validRegionReportStatus(value) {
			return errors.New("invalid report status")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if ok {
		status := RelayRegionReportStatus(reportStatus)
		out.ReportStatus = &status
	}
	return out, nil
}

func literalOne(value int64) error {
	if value != 1 {
		return errors.New("expected 1")
	}
	return nil
}
