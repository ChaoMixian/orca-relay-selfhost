package assignment

// Port of cloud/apps/relay/src/assignment/regional-rehome/region-correction-state.ts
// and region-correction-outcomes.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	RegionDecisionTTLMS           int64 = 24 * 60 * 60_000
	RegionalRehomeConcurrentLimit int64 = 8
)

// ExchangeRegionCorrection handles issue-window/report inside one transaction.
func ExchangeRegionCorrection(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, request relaycontract.RegionCorrectionRequest, assignmentEpoch, now int64) (relaycontract.RegionCorrectionResponse, error) {
	var result relaycontract.RegionCorrectionResponse
	err := db.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignments, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
			[]any{identity.UserID, identity.RelayHostID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var assignment *database.SqlRow
		if len(assignments) > 0 {
			assignment = &assignments[0]
		}
		var region *database.SqlRow
		if assignment != nil {
			rows, err := transaction.Query(ctx,
				`SELECT region FROM relay_cell_regions WHERE cell_id = ?`,
				[]any{sqlText(*assignment, "cell_id")})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				region = &rows[0]
			}
		}
		if assignment == nil || region == nil || sqlInt(*assignment, "assignment_epoch") != assignmentEpoch {
			result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusBasisChanged)}
			return nil
		}
		priorRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_decisions WHERE user_id = ? AND relay_host_id = ?`,
			[]any{identity.UserID, identity.RelayHostID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var prior *database.SqlRow
		if len(priorRows) > 0 {
			prior = &priorRows[0]
		}
		regionValue := sqlText(*region, "region")
		if request.Action == relaycontract.RegionCorrectionActionIssueWindow {
			var generation int64 = 1
			if prior != nil {
				generation = sqlInt(*prior, "generation") + 1
			}
			if generation < 0 || generation > maxSafeInteger {
				return errors.New("region_generation_exhausted")
			}
			expiresAt := now + RegionDecisionTTLMS
			cohortBucket := HostCohortBucket(identity)
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_region_decisions
         (user_id, relay_host_id, generation, expires_at, assignment_epoch, incumbent_region,
          policy_version, outcome, preferred_region, observed_at, report_json, cohort_bucket)
         VALUES (?, ?, ?, ?, ?, ?, 1, 'pending', NULL, ?, NULL, ?)
         ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
           generation = excluded.generation, expires_at = excluded.expires_at,
           assignment_epoch = excluded.assignment_epoch, incumbent_region = excluded.incumbent_region,
           policy_version = 1, outcome = 'pending', preferred_region = NULL,
           observed_at = excluded.observed_at, report_json = NULL, cohort_bucket = excluded.cohort_bucket`,
				[]any{identity.UserID, identity.RelayHostID, generation, expiresAt, assignmentEpoch,
					regionValue, now, cohortBucket}); err != nil {
				return err
			}
			incumbent := relaycontract.RelayRegion(regionValue)
			result = relaycontract.RegionCorrectionResponse{
				V: 1,
				Window: &relaycontract.RegionMeasurementWindow{
					Generation:      generation,
					ExpiresAt:       expiresAt,
					AssignmentEpoch: assignmentEpoch,
					IncumbentRegion: incumbent,
					PolicyVersion:   1,
				},
			}
			return nil
		}
		if prior == nil || sqlInt(*prior, "generation") != request.Generation {
			result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusStale)}
			return nil
		}
		if sqlInt(*prior, "policy_version") != request.PolicyVersion {
			result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusStale)}
			return nil
		}
		if sqlInt(*prior, "expires_at") <= now {
			result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusExpired)}
			return nil
		}
		if request.AssignmentEpoch != assignmentEpoch ||
			sqlInt(*prior, "assignment_epoch") != assignmentEpoch ||
			sqlText(*prior, "incumbent_region") != regionValue {
			result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusBasisChanged)}
			return nil
		}
		if sqlText(*prior, "outcome") != "pending" {
			result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusDuplicate)}
			return nil
		}
		var preferredRegion *string
		if request.Outcome == relaycontract.RegionCorrectionOutcomeConclusive {
			if request.Measurements == nil {
				return errors.New("measurements_missing")
			}
			var incumbentRTT, targetRTT float64
			var target relaycontract.RelayRegion
			switch regionValue {
			case string(relaycontract.RelayRegionUSCentral1):
				incumbentRTT = request.Measurements.USCentral1
				target = relaycontract.RelayRegionAsiaEast2
				targetRTT = request.Measurements.AsiaEast2
			case string(relaycontract.RelayRegionAsiaEast2):
				incumbentRTT = request.Measurements.AsiaEast2
				target = relaycontract.RelayRegionUSCentral1
				targetRTT = request.Measurements.USCentral1
			default:
				incumbentRTT = math.Inf(1)
			}
			if target != "" && incumbentRTT-targetRTT >= 25 && targetRTT <= incumbentRTT*0.8 {
				value := string(target)
				preferredRegion = &value
			}
		}
		reportJSON := encodeRegionCorrectionRequest(request)
		var preferred any
		if preferredRegion != nil {
			preferred = *preferredRegion
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_region_decisions SET outcome = ?, preferred_region = ?, report_json = ?
       WHERE user_id = ? AND relay_host_id = ? AND generation = ?`,
			[]any{request.Outcome, preferred, reportJSON, identity.UserID, identity.RelayHostID, request.Generation}); err != nil {
			return err
		}
		result = relaycontract.RegionCorrectionResponse{V: 1, ReportStatus: statusPtr(relaycontract.RegionReportStatusAccepted)}
		return nil
	}, nil)
	if err != nil {
		return relaycontract.RegionCorrectionResponse{}, err
	}
	if request.Action == relaycontract.RegionCorrectionActionReport && result.ReportStatus != nil &&
		*result.ReportStatus == relaycontract.RegionReportStatusAccepted {
		digest := RelayHostLogDigest(identity.RelayHostID)
		prefix, err := strconv.ParseUint(digest[:8], 16, 64)
		if err == nil && prefix%10 == 0 {
			payload := map[string]any{
				"event":             "orca_relay_region_comparison",
				"relayHostIdDigest": digest,
				"assignmentEpoch":   assignmentEpoch,
				"generation":        request.Generation,
				"policyVersion":     request.PolicyVersion,
				"outcome":           request.Outcome,
			}
			if request.Outcome == relaycontract.RegionCorrectionOutcomeConclusive && request.Measurements != nil {
				payload["measurements"] = map[string]any{
					"us-central1": request.Measurements.USCentral1,
					"asia-east2":  request.Measurements.AsiaEast2,
				}
			}
			line, _ := json.Marshal(payload)
			warnLine(string(line))
		}
	}
	return result, nil
}

func statusPtr(status relaycontract.RelayRegionReportStatus) *relaycontract.RelayRegionReportStatus {
	return &status
}

func encodeRegionCorrectionRequest(request relaycontract.RegionCorrectionRequest) string {
	type measurements struct {
		USCentral1 float64 `json:"us-central1"`
		AsiaEast2  float64 `json:"asia-east2"`
	}
	type wire struct {
		V               int64         `json:"v"`
		Action          string        `json:"action"`
		Generation      int64         `json:"generation"`
		AssignmentEpoch int64         `json:"assignmentEpoch"`
		PolicyVersion   int64         `json:"policyVersion"`
		Outcome         string        `json:"outcome"`
		Measurements    *measurements `json:"measurements,omitempty"`
		Reason          string        `json:"reason,omitempty"`
	}
	value := wire{
		V: request.V, Action: request.Action, Generation: request.Generation,
		AssignmentEpoch: request.AssignmentEpoch, PolicyVersion: request.PolicyVersion,
		Outcome: request.Outcome, Reason: request.Reason,
	}
	if request.Measurements != nil {
		value.Measurements = &measurements{USCentral1: request.Measurements.USCentral1, AsiaEast2: request.Measurements.AsiaEast2}
	}
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

// PreviewRegionCorrection groups decisions by reason.
func PreviewRegionCorrection(ctx context.Context, db database.RelayDatabase, now int64) (map[string]int64, error) {
	rows, err := db.Query(ctx,
		`SELECT CASE WHEN decision.expires_at <= ? THEN 'expired'
       WHEN decision.assignment_epoch <> assignment.assignment_epoch THEN 'basis-changed'
       WHEN decision.outcome = 'pending' THEN 'pending'
       WHEN decision.preferred_region IS NULL THEN 'ineligible'
       ELSE decision.incumbent_region || '-to-' || decision.preferred_region END AS reason,
       COUNT(*) AS count
     FROM relay_region_decisions decision
     JOIN relay_assignments assignment ON assignment.user_id = decision.user_id
       AND assignment.relay_host_id = decision.relay_host_id
     GROUP BY reason`, []any{now})
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int64, len(rows))
	for _, row := range rows {
		counts[sqlText(row, "reason")] = sqlInt(row, "count")
	}
	return counts, nil
}

// RegionCorrectionOutcomeRow is one grouped outcome row.
type RegionCorrectionOutcomeRow struct {
	SourceCellID        string
	TargetCellID        string
	State               string
	Count               int64
	OldestOpenMs        int64
	TargetReservedUnits int64
}

// ReadRegionCorrectionOutcomes reads grouped regional rehome outcomes.
func ReadRegionCorrectionOutcomes(ctx context.Context, db database.RelayDatabase, now int64) ([]RegionCorrectionOutcomeRow, error) {
	rows, err := db.Query(ctx,
		`SELECT attempt.source_cell_id, attempt.target_cell_id,
    CASE WHEN attempt.aborted_at IS NOT NULL THEN 'aborted'
      WHEN attempt.completed_at IS NOT NULL THEN 'completed'
      WHEN migration.target_registered_at IS NOT NULL THEN 'registered' ELSE 'registering' END AS state,
    COUNT(*) AS count,
    COALESCE(MAX(CASE WHEN attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
      THEN ? - attempt.created_at ELSE 0 END), 0) AS oldest_open_ms,
    COALESCE(SUM(CASE WHEN attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
      THEN migration.target_reserved_units ELSE 0 END), 0) AS target_reserved_units
    FROM relay_region_rehome_attempts attempt
    JOIN relay_assignment_migrations migration ON migration.user_id = attempt.user_id
      AND migration.relay_host_id = attempt.relay_host_id AND migration.assignment_epoch = attempt.assignment_epoch
    GROUP BY attempt.source_cell_id, attempt.target_cell_id, state
    ORDER BY attempt.source_cell_id, attempt.target_cell_id, state`, []any{now})
	if err != nil {
		return nil, err
	}
	out := make([]RegionCorrectionOutcomeRow, 0, len(rows))
	for _, row := range rows {
		out = append(out, RegionCorrectionOutcomeRow{
			SourceCellID:        sqlText(row, "source_cell_id"),
			TargetCellID:        sqlText(row, "target_cell_id"),
			State:               sqlText(row, "state"),
			Count:               sqlInt(row, "count"),
			OldestOpenMs:        sqlInt(row, "oldest_open_ms"),
			TargetReservedUnits: sqlInt(row, "target_reserved_units"),
		})
	}
	return out, nil
}

// RelayHostLogDigest is the 12-hex-char host digest.
func RelayHostLogDigest(relayHostID string) string {
	sum := sha256.Sum256([]byte(relayHostID))
	return hex.EncodeToString(sum[:])[:12]
}

var _ = fmt.Sprintf
