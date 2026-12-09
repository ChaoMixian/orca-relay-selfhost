package relayapp

// Remaining admin/cell handlers and JSON encoders from app.ts.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/admission"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/connections"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func connectionsDrainInput(input regionalHostDrain) connections.DrainHostInput {
	incarnation := input.SourceCellIncarnation
	return connections.DrainHostInput{
		AttemptID: input.AttemptID, UserID: input.UserID, RelayHostID: input.RelayHostID,
		SourceAssignmentEpoch: input.SourceAssignmentEpoch, GraceMs: input.GraceMs,
		SourceCellIncarnation: &incarnation,
	}
}

// ---- admission selector ----

func parseAdmissionSelectorMembership(raw json.RawMessage) (assignment.CellAdmissionMembership, error) {
	var membership assignment.CellAdmissionMembership
	object, err := decodeJSONObject(raw)
	if err != nil {
		return membership, err
	}
	if err := object.rejectUnknown("existingOnly", "migrationOnly", "general"); err != nil {
		return membership, err
	}
	read := func(key string) ([]string, error) {
		rawList, err := object.requiredRaw(key)
		if err != nil {
			return nil, err
		}
		var list []json.RawMessage
		if err := json.Unmarshal(rawList, &list); err != nil {
			return nil, err
		}
		if len(list) > 256 {
			return nil, errors.New("too many cells")
		}
		values := make([]string, len(list))
		for index, item := range list {
			value, err := parseStringLength(item, 1, 128)
			if err != nil {
				return nil, err
			}
			values[index] = value
		}
		return values, nil
	}
	if membership.ExistingOnly, err = read("existingOnly"); err != nil {
		return membership, err
	}
	if membership.MigrationOnly, err = read("migrationOnly"); err != nil {
		return membership, err
	}
	if membership.General, err = read("general"); err != nil {
		return membership, err
	}
	return membership, nil
}

func (a *App) adminAdmissionSelectorApply(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := object.rejectUnknown("v", "attemptId", "expectedGeneration", "expectedMembershipSha256", "membership", "rollIsolatedCells"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	input, ok := parseSelectorApplyFields(writer, object)
	if !ok {
		return
	}
	changed, selector, err := a.ops.Assignments.ApplyCellAdmissionSelector(request.Context(), input)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "changed": changed, "selector": encodeSelector(selector)})
}

func parseSelectorApplyFields(writer http.ResponseWriter, object jsonObject) (assignment.CellAdmissionApplyInput, bool) {
	var input assignment.CellAdmissionApplyInput
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	}
	attemptID, err := object.requiredString("attemptId", func(value string) error {
		if !admissionAttemptIDPattern.MatchString(value) {
			return errors.New("invalid attemptId")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	}
	input.AttemptID = attemptID
	if input.ExpectedGeneration, err = object.requiredInt("expectedGeneration", 0, maxJSONSafeInteger); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	}
	if sha, ok, err := object.optionalString("expectedMembershipSha256", func(value string) error {
		if !sha256Pattern.MatchString(value) {
			return errors.New("invalid sha")
		}
		return nil
	}); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	} else if ok {
		input.ExpectedMembershipSHA256 = &sha
	}
	if input.ExpectedGeneration == 0 && input.ExpectedMembershipSHA256 == nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	}
	membershipRaw, err := object.requiredRaw("membership")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	}
	if input.Membership, err = parseAdmissionSelectorMembership(membershipRaw); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return input, false
	}
	if rawList, ok := object.optionalRaw("rollIsolatedCells"); ok {
		var list []json.RawMessage
		if err := json.Unmarshal(rawList, &list); err != nil || len(list) > 256 {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return input, false
		}
		for _, item := range list {
			value, err := parseStringLength(item, 1, 128)
			if err != nil {
				writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
				return input, false
			}
			input.RollIsolatedCells = append(input.RollIsolatedCells, value)
		}
	}
	return input, true
}

func (a *App) adminAdmissionSelectorStagingAsiaProof(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "attemptId", "expectedGeneration", "state") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attemptID, err := object.requiredString("attemptId", func(value string) error {
		if !admissionAttemptIDPattern.MatchString(value) {
			return errors.New("invalid attemptId")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	generation, err := object.requiredInt("expectedGeneration", 0, maxJSONSafeInteger)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	state, err := object.requiredString("state", func(value string) error {
		if value != "general" && value != "migration-only" {
			return errors.New("invalid state")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	current, err := a.ops.Assignments.InspectCellAdmissionSelector(request.Context(), nil)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	membership, err := admission.StagingAsiaProofMembership(
		toAdmissionMembership(current.Selector.Membership),
		admission.StagingAsiaProofAdmissionState(state),
	)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	changed, selector, err := a.ops.Assignments.ApplyCellAdmissionSelector(request.Context(), assignment.CellAdmissionApplyInput{
		AttemptID: attemptID, ExpectedGeneration: generation, Membership: fromAdmissionMembership(membership),
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "changed": changed, "selector": encodeSelector(selector)})
}

func (a *App) adminAdmissionSelectorStatus(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "attemptId") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var attemptID *string
	if value, ok, err := object.optionalString("attemptId", func(value string) error {
		if !admissionAttemptIDPattern.MatchString(value) {
			return errors.New("invalid attemptId")
		}
		return nil
	}); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	} else if ok {
		attemptID = &value
	}
	inspection, err := a.ops.Assignments.InspectCellAdmissionSelector(request.Context(), attemptID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	response := map[string]any{"v": 1, "selector": encodeSelector(inspection.Selector), "intent": nil}
	if inspection.Intent != nil {
		response["intent"] = encodeIntent(*inspection.Intent)
	}
	writeJSON(writer, http.StatusOK, response)
}

func (a *App) adminAdmissionSelectorAddMigrationCells(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "attemptId", "expectedGeneration", "cells") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attemptID, err := object.requiredString("attemptId", func(value string) error {
		if !admissionAttemptIDPattern.MatchString(value) {
			return errors.New("invalid attemptId")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	generation, err := object.requiredInt("expectedGeneration", 0, maxJSONSafeInteger)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	rawCells, err := object.requiredRaw("cells")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var list []json.RawMessage
	if err := json.Unmarshal(rawCells, &list); err != nil || len(list) < 1 || len(list) > 128 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cells := make([]assignment.MigrationCellRegistration, 0, len(list))
	seenIDs := map[string]struct{}{}
	seenURLs := map[string]struct{}{}
	for _, rawCell := range list {
		cellObject, err := decodeJSONObject(rawCell)
		if err != nil || cellObject.rejectUnknown("cellId", "cellUrl", "capacityRequests", "region", "connectionHardCap", "connectionUnobservedBound") != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		cellID, err := cellObject.requiredString("cellId", validCellID)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		rawURL, _ := cellObject.requiredRaw("cellUrl")
		cellURL, err := parseURLMax2048(rawURL)
		if err != nil || !isCanonicalRelayOrigin(cellURL) {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		capacity, err := cellObject.requiredInt("capacityRequests", 1, configRelayMaxCellCapacityRequests)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		region := relaycontract.RELAY_DEFAULT_REGION
		if rawRegion, ok := cellObject.optionalRaw("region"); ok {
			value, err := parseStringValue(rawRegion)
			if err != nil || !relaycontract.ValidRelayRegion(value) {
				writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
				return
			}
			region = relaycontract.RelayRegion(value)
		}
		hardCap, err := cellObject.requiredInt("connectionHardCap", 0, maxJSONSafeInteger)
		if err != nil || !relaycontract.IsRelayCellConnectionHardCap(hardCap) {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		bound, err := cellObject.requiredInt("connectionUnobservedBound", 0, relaycontract.RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		if bound > relaycontract.RelayCellAdmissionBounds(relaycontract.RelayCellConnectionHardCap(hardCap)).MaxUnobservedBound {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		if _, duplicate := seenIDs[cellID]; duplicate {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		if _, duplicate := seenURLs[cellURL]; duplicate {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		seenIDs[cellID] = struct{}{}
		seenURLs[cellURL] = struct{}{}
		cells = append(cells, assignment.MigrationCellRegistration{
			ID: cellID, URL: cellURL, CapacityRequests: capacity,
			ConnectionHardCap: hardCap, ConnectionUnobservedBound: bound, Region: &region,
		})
	}
	changed, selector, err := a.ops.Assignments.AddMigrationCells(request.Context(), assignment.AddMigrationCellsInput{
		AttemptID: attemptID, ExpectedGeneration: generation, Cells: cells,
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "changed": changed, "selector": encodeSelector(selector)})
}

const configRelayMaxCellCapacityRequests = 100_000

// ---- cell state / config ----

func (a *App) adminCellState(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var state assignment.CellAdmissionState
	if raw, ok := object.optionalRaw("enabled"); ok {
		if err := object.rejectUnknown("v", "cellId", "enabled"); err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		enabled, err := parseBoolValue(raw)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		if enabled {
			state = assignment.CellAdmissionGeneral
		} else {
			state = assignment.CellAdmissionExistingOnly
		}
	} else if _, ok := object.optionalRaw("state"); ok {
		if err := object.rejectUnknown("v", "cellId", "state"); err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		raw, _ := object.requiredRaw("state")
		value, err := parseStringValue(raw)
		if err != nil || !admission.IsCellAdmissionState(value) {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		state = assignment.CellAdmissionState(value)
	} else {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := a.ops.Assignments.SetCellAdmissionState(request.Context(), cellID, state); err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) adminCellAdmitMode(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "cellId", "admitMode") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	admitMode, hasAdmitMode, err := object.optionalString("admitMode", func(value string) error {
		if value != "db" && value != "reserve" {
			return errors.New("invalid admit mode")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if hasAdmitMode {
		before, _, err := a.ops.Assignments.CellAdmitMode(request.Context(), cellID)
		if err != nil {
			a.rejectAdminOperation(writer, err, http.StatusConflict)
			return
		}
		if err := a.ops.Assignments.SetCellAdmitMode(request.Context(), cellID, admitMode); err != nil {
			a.rejectAdminOperation(writer, err, http.StatusConflict)
			return
		}
		warnJSON(map[string]any{
			"event": "orca_relay_cell_admit_mode_recorded", "cellId": cellID,
			"from": before, "to": admitMode,
		})
	}
	mode, updatedAt, err := a.ops.Assignments.CellAdmitMode(request.Context(), cellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	fresh, err := a.ops.Assignments.CellHeartbeatFresh(request.Context(), cellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	response := map[string]any{"v": 1, "cellId": cellID, "admitMode": mode, "heartbeatFresh": fresh}
	if updatedAt != nil {
		response["updatedAt"] = *updatedAt
	}
	writeJSON(writer, http.StatusOK, response)
}

// ---- fences ----

func parseCellFenceEvidence(object jsonObject, withPlanGeneration bool) (assignment.CellFenceAttemptEvidence, error) {
	var out assignment.CellFenceAttemptEvidence
	requiredString := func(key string, validate func(string) error) (string, error) {
		return object.requiredString(key, validate)
	}
	var err error
	if out.AttemptID, err = object.requiredString("attemptId", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.Environment, err = object.requiredString("environment", func(value string) error {
		if value != "staging" && value != "production" {
			return errors.New("invalid environment")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.CellID, err = requiredString("cellId", validCellID); err != nil {
		return out, err
	}
	if out.CellIncarnation, err = object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.MigName, err = requiredString("migName", func(value string) error {
		if len(value) < 1 || len(value) > 128 {
			return errors.New("invalid mig name")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.InstanceGroup, err = requiredString("instanceGroup", func(value string) error {
		if len(value) > 2048 {
			return errors.New("too long")
		}
		return validURL(value)
	}); err != nil {
		return out, err
	}
	if out.GenerationIdentity, err = requiredString("generationIdentity", func(value string) error {
		if len(value) > 2048 {
			return errors.New("too long")
		}
		return validURL(value)
	}); err != nil {
		return out, err
	}
	if out.FenceCommit, err = requiredString("fenceCommit", func(value string) error {
		if !commitPattern.MatchString(value) {
			return errors.New("invalid commit")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.PlanSha256, err = requiredString("planSha256", func(value string) error {
		if !sha256Pattern.MatchString(value) {
			return errors.New("invalid sha")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.PlanObjectName, err = requiredString("planObjectName", func(value string) error {
		if !planObjectNamePattern.MatchString(value) {
			return errors.New("invalid plan object name")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if withPlanGeneration {
		value, err := requiredString("planObjectGeneration", func(value string) error {
			if !objectGenerationPattern.MatchString(value) {
				return errors.New("invalid generation")
			}
			return nil
		})
		if err != nil {
			return out, err
		}
		out.PlanObjectGeneration = &value
	}
	if out.VarFileSha256, err = requiredString("varFileSha256", func(value string) error {
		if !sha256Pattern.MatchString(value) {
			return errors.New("invalid sha")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.TerraformStateLineage, err = requiredString("terraformStateLineage", func(value string) error {
		if !terraformStateLineagePattern.MatchString(value) {
			return errors.New("invalid lineage")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.TerraformStateSerial, err = object.requiredInt("terraformStateSerial", 0, maxJSONSafeInteger); err != nil {
		return out, err
	}
	if out.TerraformStateObjectGeneration, err = requiredString("terraformStateObjectGeneration", func(value string) error {
		if !objectGenerationPattern.MatchString(value) {
			return errors.New("invalid generation")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.TerraformStateObjectSha256, err = requiredString("terraformStateObjectSha256", func(value string) error {
		if !sha256Pattern.MatchString(value) {
			return errors.New("invalid sha")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.RequestReason, err = requiredString("requestReason", func(value string) error {
		if !requestReasonPattern.MatchString(value) {
			return errors.New("invalid request reason")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

func parseFenceConfirmation(object jsonObject, expected string) error {
	confirmation, err := object.requiredString("confirmation", func(string) error { return nil })
	if err != nil || confirmation != expected {
		return errors.New("invalid confirmation")
	}
	return nil
}

func (a *App) beginFenceRoute(writer http.ResponseWriter, request *http.Request, body []byte) (jsonObject, bool) {
	if !a.requireDirector(writer) {
		return nil, false
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return nil, false
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return nil, false
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return nil, false
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return nil, false
	}
	return object, true
}

func (a *App) adminCellFenceAdoptLegacy(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	if err := object.rejectUnknown("v", "cellId", "cellIncarnation", "confirmation"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	incarnation, err := object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil || parseFenceConfirmation(object, "ADOPT_LEGACY_TERRAFORM_CELL_FENCE") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	expiresAt, err := a.ops.Assignments.AdoptLegacyCellFence(request.Context(), cellID, incarnation)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "cellId": cellID, "expiresAt": expiresAt})
}

func (a *App) adminCellFenceCommitLegacyAdoption(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	if err := object.rejectUnknown("v", "cellId", "cellIncarnation", "confirmation"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	incarnation, err := object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil || parseFenceConfirmation(object, "COMMIT_LEGACY_TERRAFORM_CELL_FENCE_ADOPTION") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := a.ops.Assignments.CommitLegacyCellFenceAdoption(request.Context(), cellID, incarnation); err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "cellId": cellID, "committed": true})
}

func (a *App) adminCellFenceAttest(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	if err := object.rejectUnknown("v", "attemptId", "environment", "cellId", "cellIncarnation",
		"migName", "instanceGroup", "generationIdentity", "fenceCommit", "planSha256",
		"planObjectName", "planObjectGeneration", "varFileSha256", "terraformStateLineage",
		"terraformStateSerial", "terraformStateObjectGeneration", "terraformStateObjectSha256",
		"requestReason", "gceOperation", "confirmation"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	evidence, err := parseCellFenceEvidence(object, true)
	if err != nil || parseFenceConfirmation(object, "ATTEST_TERRAFORM_FENCED_CELL") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	gceOperation, err := object.requiredString("gceOperation", func(value string) error {
		if len(value) < 1 || len(value) > 256 {
			return errors.New("invalid operation")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	expiresAt, attempt, err := a.ops.Assignments.AttestCellFenceAttempt(request.Context(), evidence, gceOperation)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"v": 1, "cellId": evidence.CellID, "expiresAt": expiresAt, "attempt": encodeFenceAttempt(attempt),
	})
}

func (a *App) adminCellFenceAttemptPrepare(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	allowed := []string{"v", "attemptId", "environment", "cellId", "cellIncarnation", "migName",
		"instanceGroup", "generationIdentity", "fenceCommit", "planSha256", "planObjectName",
		"varFileSha256", "terraformStateLineage", "terraformStateSerial",
		"terraformStateObjectGeneration", "terraformStateObjectSha256", "requestReason", "confirmation"}
	if err := object.rejectUnknown(allowed...); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	evidence, err := parseCellFenceEvidence(object, false)
	if err != nil || parseFenceConfirmation(object, "PREPARE_TERRAFORM_CELL_FENCE") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, err := a.ops.Assignments.PrepareCellFenceAttempt(request.Context(), evidence)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encodeFenceAttempt(attempt)})
}

func (a *App) adminCellFenceAttemptStart(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	allowed := []string{"v", "attemptId", "environment", "cellId", "cellIncarnation", "migName",
		"instanceGroup", "generationIdentity", "fenceCommit", "planSha256", "planObjectName",
		"planObjectGeneration", "varFileSha256", "terraformStateLineage", "terraformStateSerial",
		"terraformStateObjectGeneration", "terraformStateObjectSha256", "requestReason",
		"invocationId", "invocationRequestReason", "confirmation"}
	if err := object.rejectUnknown(allowed...); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	evidence, err := parseCellFenceEvidence(object, true)
	if err != nil || parseFenceConfirmation(object, "START_TERRAFORM_CELL_FENCE") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	invocationID, err := object.requiredString("invocationId", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	requestReason, err := object.requiredString("invocationRequestReason", func(value string) error {
		if len(value) < 1 || len(value) > 256 {
			return errors.New("invalid reason")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, invocation, err := a.ops.Assignments.StartCellFenceApply(request.Context(), evidence, invocationID, requestReason)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encodeFenceAttempt(attempt), "invocation": encodeFenceInvocation(invocation)})
}

func (a *App) adminCellFenceAttemptPlan(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	allowed := []string{"v", "attemptId", "environment", "cellId", "cellIncarnation", "migName",
		"instanceGroup", "generationIdentity", "fenceCommit", "planSha256", "planObjectName",
		"planObjectGeneration", "varFileSha256", "terraformStateLineage", "terraformStateSerial",
		"terraformStateObjectGeneration", "terraformStateObjectSha256", "requestReason", "confirmation"}
	if err := object.rejectUnknown(allowed...); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	evidence, err := parseCellFenceEvidence(object, true)
	if err != nil || parseFenceConfirmation(object, "BIND_TERRAFORM_CELL_FENCE_PLAN") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, err := a.ops.Assignments.BindCellFencePlanGeneration(request.Context(), evidence, *evidence.PlanObjectGeneration)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encodeFenceAttempt(attempt)})
}

func (a *App) adminCellFenceAttemptOperation(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	allowed := []string{"v", "attemptId", "environment", "cellId", "cellIncarnation", "migName",
		"instanceGroup", "generationIdentity", "fenceCommit", "planSha256", "planObjectName",
		"planObjectGeneration", "varFileSha256", "terraformStateLineage", "terraformStateSerial",
		"terraformStateObjectGeneration", "terraformStateObjectSha256", "requestReason",
		"invocationId", "invocationRequestReason", "gceOperation", "confirmation"}
	if err := object.rejectUnknown(allowed...); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	evidence, err := parseCellFenceEvidence(object, true)
	if err != nil || parseFenceConfirmation(object, "RECORD_TERRAFORM_CELL_FENCE_OPERATION") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	invocationID, err := object.requiredString("invocationId", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	requestReason, err := object.requiredString("invocationRequestReason", func(value string) error {
		if len(value) < 1 || len(value) > 256 {
			return errors.New("invalid reason")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	gceOperation, err := object.requiredString("gceOperation", func(value string) error {
		if len(value) < 1 || len(value) > 256 {
			return errors.New("invalid operation")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, invocation, err := a.ops.Assignments.RecordCellFenceOperation(request.Context(), evidence, invocationID, requestReason, gceOperation)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encodeFenceAttempt(attempt), "invocation": encodeFenceInvocation(invocation)})
}

func (a *App) adminCellFenceAttemptStatus(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	if err := object.rejectUnknown("v", "cellId"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, err := a.ops.Assignments.CellFenceAttempt(request.Context(), cellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	var encoded any
	if attempt != nil {
		encoded = encodeFenceAttempt(*attempt)
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encoded})
}

func (a *App) adminCellFenceAttemptAbort(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	allowed := []string{"v", "attemptId", "environment", "cellId", "cellIncarnation", "migName",
		"instanceGroup", "generationIdentity", "fenceCommit", "planSha256", "planObjectName",
		"varFileSha256", "terraformStateLineage", "terraformStateSerial",
		"terraformStateObjectGeneration", "terraformStateObjectSha256", "requestReason", "confirmation"}
	if err := object.rejectUnknown(allowed...); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	evidence, err := parseCellFenceEvidence(object, false)
	if err != nil || parseFenceConfirmation(object, "ABORT_UNSTARTED_TERRAFORM_CELL_FENCE") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, err := a.ops.Assignments.AbortCellFenceAttempt(request.Context(), evidence)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encodeFenceAttempt(attempt)})
}

// ---- drain attempts ----

func parseDrainMutation(object jsonObject, allowed ...string) (attemptID, cellID, incarnation string, err error) {
	if err = object.rejectUnknown(allowed...); err != nil {
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return "", "", "", errors.New("invalid v")
	}
	if attemptID, err = object.requiredString("attemptId", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return
	}
	if cellID, err = object.requiredString("cellId", validCellID); err != nil {
		return
	}
	if incarnation, err = object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return
	}
	return
}

func (a *App) adminDrainAttemptPrepare(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	if err := object.rejectUnknown("v", "attemptId", "cellId", "cellIncarnation", "traceValue", "graceMs", "confirmation"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attemptID, err := object.requiredString("attemptId", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	incarnation, err := object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	traceValue, err := object.requiredString("traceValue", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("graceMs", 120_000, 120_000); err != nil || value != 120_000 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if parseFenceConfirmation(object, "PREPARE_LEGACY_DRAIN") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, shouldSend, err := a.ops.Assignments.PrepareCellDrainAttempt(request.Context(), assignment.CellDrainPrepareInput{
		AttemptID: attemptID, CellID: cellID, CellIncarnation: incarnation,
		TraceValue: traceValue, PlannedGraceMs: 120_000,
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	response := encodeDrainAttempt(attempt)
	response["v"] = 1
	response["shouldSend"] = shouldSend
	writeJSON(writer, http.StatusOK, response)
}

func (a *App) adminDrainAttemptSend(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	attemptID, cellID, incarnation, err := parseDrainMutation(object, "v", "attemptId", "cellId", "cellIncarnation")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	attempt, shouldSend, err := a.ops.Assignments.BeginCellDrainSend(request.Context(), assignment.CellDrainSendInput{
		AttemptID: attemptID, CellID: cellID, CellIncarnation: incarnation,
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	nested := encodeDrainAttempt(attempt)
	nested["shouldSend"] = shouldSend
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": nested})
}

func (a *App) adminDrainAttemptReceipt(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	attemptID, cellID, incarnation, err := parseDrainMutation(object,
		"v", "attemptId", "cellId", "cellIncarnation", "traceValue", "backendStatus", "backendInstance")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	traceValue, err := object.requiredString("traceValue", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	backendStatus, err := object.requiredInt("backendStatus", 200, 299)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var backendInstance *string
	if value, ok, err := object.optionalString("backendInstance", func(value string) error {
		if len(value) < 1 || len(value) > 256 {
			return errors.New("invalid instance")
		}
		return nil
	}); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	} else if ok {
		backendInstance = &value
	}
	attempt, err := a.ops.Assignments.RecordCellDrainApplicationReceipt(request.Context(), assignment.CellDrainReceiptInput{
		AttemptID: attemptID, CellID: cellID, CellIncarnation: incarnation,
		TraceValue: traceValue, BackendStatus: backendStatus, BackendInstance: backendInstance,
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "attempt": encodeDrainAttempt(attempt)})
}

func (a *App) adminDrainAttemptRecover(writer http.ResponseWriter, request *http.Request, body []byte) {
	object, ok := a.beginFenceRoute(writer, request, body)
	if !ok {
		return
	}
	if err := object.rejectUnknown("v", "cellId", "cellIncarnation", "confirmation"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	incarnation, err := object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	})
	if err != nil || parseFenceConfirmation(object, "RECOVER_LEGACY_DRAIN") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	result, err := a.ops.Assignments.PrepareCellDrainRecovery(request.Context(), assignment.CellDrainRecoveryInput{
		CellID: cellID, CellIncarnation: incarnation,
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	response := map[string]any{"v": 1, "shouldSend": result.ShouldSend, "retryAfter": result.RetryAfter}
	if result.PreparedAttempt != nil {
		response["preparedAttempt"] = encodeDrainAttempt(*result.PreparedAttempt)
	}
	writeJSON(writer, http.StatusOK, response)
}

func (a *App) adminCellConfig(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	hasEnabled := object.has("enabled")
	hasState := object.has("state")
	if hasEnabled == hasState {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	allowed := []string{"v", "cellId", "cellUrl", "capacityRequests", "connectionHardCap", "connectionUnobservedBound"}
	if hasEnabled {
		allowed = append(allowed, "enabled")
	} else {
		allowed = append(allowed, "state")
	}
	if err := object.rejectUnknown(allowed...); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	rawURL, _ := object.requiredRaw("cellUrl")
	cellURL, err := parseURLMax2048(rawURL)
	if err != nil || !isCanonicalRelayOrigin(cellURL) {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	capacity, err := object.requiredInt("capacityRequests", 1, configRelayMaxCellCapacityRequests)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var hardCap *relaycontract.RelayCellConnectionHardCap
	var unobserved *int64
	if rawHardCap, ok := object.optionalRaw("connectionHardCap"); ok {
		value, err := parseIntRange(rawHardCap, 0, maxJSONSafeInteger)
		if err != nil || !relaycontract.IsRelayCellConnectionHardCap(value) {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		typed := relaycontract.RelayCellConnectionHardCap(value)
		hardCap = &typed
	}
	if rawBound, ok := object.optionalRaw("connectionUnobservedBound"); ok {
		value, err := parseIntRange(rawBound, 0, relaycontract.RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND)
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		unobserved = &value
	}
	if (hardCap == nil) != (unobserved == nil) {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if hardCap != nil && *unobserved > relaycontract.RelayCellAdmissionBounds(*hardCap).MaxUnobservedBound {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var state any
	if hasEnabled {
		enabled, err := object.requiredBool("enabled")
		if err != nil {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		state = enabled
	} else {
		rawState, _ := object.requiredRaw("state")
		value, err := parseStringValue(rawState)
		if err != nil || !admission.IsCellAdmissionState(value) {
			writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		state = assignment.CellAdmissionState(value)
	}
	cell := assignment.RelayCellConfig{ID: cellID, URL: cellURL, CapacityRequests: capacity}
	if hardCap != nil {
		hardCapValue := int64(*hardCap)
		cell.ConnectionHardCap = &hardCapValue
		cell.ConnectionUnobservedBound = unobserved
	}
	if err := a.ops.Assignments.ConfigureCell(request.Context(), cell, state); err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

// ---- evacuations ----

func parseCellPair(object jsonObject, allowed ...string) (string, string, error) {
	if err := object.rejectUnknown(allowed...); err != nil {
		return "", "", err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return "", "", errors.New("invalid v")
	}
	source, err := object.requiredString("sourceCellId", validCellID)
	if err != nil {
		return "", "", err
	}
	target, err := object.requiredString("targetCellId", validCellID)
	if err != nil {
		return "", "", err
	}
	if source == target {
		return "", "", errors.New("same cell")
	}
	return source, target, nil
}

func (a *App) adminEvacuateCell(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	source, target, err := parseCellPair(object, "v", "sourceCellId", "targetCellId", "limit")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	limit, err := object.requiredInt("limit", 1, 100)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	started, err := a.ops.Assignments.StartActiveCellEvacuations(request.Context(), source, target, limit)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "started": started})
}

func (a *App) adminEvacuationCapacity(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	source, target, err := parseCellPair(object, "v", "sourceCellId", "targetCellId")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	capacity, err := a.ops.Assignments.CellEvacuationCapacity(request.Context(), source, target)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"v": 1, "sourceAssignments": capacity.SourceAssignments,
		"requiredTargetUnits":  capacity.RequiredTargetUnits,
		"availableTargetUnits": capacity.AvailableTargetUnits,
	})
}

func (a *App) adminEvacuationStatus(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	bearer, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") })
	if !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	source, target, err := parseCellPair(object, "v", "sourceCellId", "targetCellId", "completeReady")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	completeReady := false
	if value, ok, err := object.optionalBool("completeReady"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	} else if ok {
		completeReady = value
	}
	if completeReady && a.verifyReadOnlyAdminToken(bearer) {
		writeJSON(writer, http.StatusForbidden, map[string]any{"error": "insufficient_permission"})
		return
	}
	status, err := a.ops.Assignments.CellEvacuationStatus(request.Context(), source, target, completeReady)
	if err != nil {
		if !database.IsRelayDatabaseTransientError(err) {
			panic(err)
		}
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "database_temporarily_unavailable"})
		return
	}
	response := encodeEvacuationStatus(status)
	response["v"] = 1
	writeJSON(writer, http.StatusOK, response)
}

// ---- whereabouts / cell status ----

func (a *App) adminHostWhereabouts(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerForRoute(writer, request, request.URL.Path); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "relayHostId", "userId") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	relayHostID, err := object.requiredString("relayHostId", func(value string) error {
		if !relayHostIDPattern.MatchString(value) {
			return errors.New("invalid relayHostId")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var requestedUserID *string
	if value, ok, err := object.optionalString("userId", func(value string) error {
		if len(value) < 1 || len(value) > 256 {
			return errors.New("invalid userId")
		}
		return nil
	}); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	} else if ok {
		requestedUserID = &value
	}
	shadow := a.ops.ShadowSeats
	now := time.Now().UnixMilli()
	var userIDs []string
	if requestedUserID != nil {
		userIDs = []string{*requestedUserID}
	} else if shadow != nil {
		userIDs = shadow.UserIDsOf(relayHostID)
	}
	cellIDs := map[string]struct{}{}
	users := make([]any, 0, len(userIDs))
	for _, userID := range userIDs {
		identity := assignment.AssignmentIdentity{UserID: userID, RelayHostID: relayHostID}
		row, err := a.ops.Assignments.HostWhereabouts(request.Context(), identity)
		if err != nil {
			if !database.IsRelayDatabaseTransientError(err) {
				panic(err)
			}
			writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "database_temporarily_unavailable"})
			return
		}
		seatList := make([]any, 0)
		leftList := make([]any, 0)
		if shadow != nil {
			for _, seat := range shadow.SeatsOf(userID, relayHostID) {
				cellIDs[seat.CellID] = struct{}{}
				seatList = append(seatList, map[string]any{
					"cellId": seat.CellID, "epoch": seat.Epoch, "generation": seat.Generation,
					"state": seat.State, "joinedAt": seat.JoinedAt, "observedAt": seat.ObservedAt,
				})
			}
			for _, left := range shadow.RecentlyLeftOf(userID, relayHostID, now) {
				cellIDs[left.CellID] = struct{}{}
				entry := map[string]any{
					"cellId": left.CellID, "epoch": left.Epoch, "generation": left.Generation,
					"at": left.At, "resync": left.Resync,
				}
				if left.CloseCode != nil {
					entry["closeCode"] = *left.CloseCode
				}
				leftList = append(leftList, entry)
			}
		}
		var databaseRow any
		if row != nil {
			cellIDs[row.CellID] = struct{}{}
			encoded := map[string]any{
				"cellId": row.CellID, "assignmentEpoch": row.AssignmentEpoch,
				"leaseExpiresAt": row.LeaseExpiresAt,
			}
			if row.OpenMigration != nil {
				cellIDs[row.OpenMigration.SourceCellID] = struct{}{}
				cellIDs[row.OpenMigration.TargetCellID] = struct{}{}
				encoded["openMigration"] = encodeOpenMigration(row.OpenMigration)
			}
			databaseRow = encoded
		}
		var verdict any
		if shadow != nil {
			answer := (*seats.ShadowCompareDatabaseAnswer)(nil)
			if row != nil && shadow.CellLiveness(row.CellID, now) != "unlive" {
				answer = &seats.ShadowCompareDatabaseAnswer{CellID: row.CellID, AssignmentEpoch: row.AssignmentEpoch}
			}
			value := seats.ClassifyShadowSeat(shadow, userID, relayHostID, answer, now, now)
			verdict = map[string]any{"class": value.Class, "explained": value.Explained}
		}
		users = append(users, map[string]any{
			"userId": userID, "database": databaseRow,
			"seats": seatList, "recentlyLeft": leftList, "verdict": verdict,
		})
	}
	sortedCells := make([]string, 0, len(cellIDs))
	for cellID := range cellIDs {
		sortedCells = append(sortedCells, cellID)
	}
	sort.Strings(sortedCells)
	cells := map[string]any{}
	for _, cellID := range sortedCells {
		var state any
		if shadow != nil {
			if cellState := shadow.CellState(cellID); cellState != nil {
				encoded := map[string]any{
					"status": cellState.Status,
				}
				if cellState.LastLiveAt != nil {
					encoded["pollAgeMs"] = now - *cellState.LastLiveAt
				} else {
					encoded["pollAgeMs"] = nil
				}
				encoded["lastFailure"] = nil
				if cellState.LastFailure != nil {
					encoded["lastFailure"] = *cellState.LastFailure
				}
				encoded["draining"] = nil
				if cellState.Draining != nil {
					encoded["draining"] = *cellState.Draining
				}
				encoded["flagsApplied"] = nil
				if cellState.FlagsApplied != nil {
					encoded["flagsApplied"] = cellState.FlagsApplied
				}
				state = encoded
			}
		}
		cells[cellID] = state
	}
	var shadowState any = map[string]any{"state": "off"}
	if shadow != nil {
		shadowState = map[string]any{"state": "on", "complete": shadow.IsComplete()}
	}
	incarnation := any(nil)
	if a.ops.CellIncarnation != "" {
		incarnation = a.ops.CellIncarnation
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"v": 1, "directorIncarnation": incarnation, "relayHostId": relayHostID,
		"shadow": shadowState, "users": users, "cells": cells,
	})
}

func (a *App) adminCellStatus(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "cellId", "view") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	cellID, err := object.requiredString("cellId", validCellID)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	view, _, err := object.optionalString("view", func(value string) error {
		if value != "reserve-aware" {
			return errors.New("invalid view")
		}
		return nil
	})
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if view != "reserve-aware" {
		status, err := a.ops.Assignments.CellDeploymentStatus(request.Context(), cellID)
		if err != nil {
			a.rejectAdminOperation(writer, err, http.StatusNotFound)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "status": encodeCellDeploymentStatus(status)})
		return
	}
	result, err := a.ops.Assignments.ReserveAwareCellDeploymentStatus(request.Context(), cellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusNotFound)
		return
	}
	if result.AdmitMode == "db" {
		status := encodeCellDeploymentStatus(result.Status)
		status["reserve"] = nil
		writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "status": status})
		return
	}
	if a.ops.ReservePlacement == nil {
		writer.Header().Set("Retry-After", fmt.Sprint(a.cfg.PublicAssignmentRetryAfterSeconds))
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "reserve_status_unavailable", "reason": "placement-off"})
		return
	}
	var incarnation *string
	if result.Status.Runtime != nil {
		incarnation = &result.Status.Runtime.CellIncarnation
	}
	reserveView, unavailable := a.ops.ReservePlacement.CellStatus(cellID, incarnation)
	if unavailable != nil {
		writer.Header().Set("Retry-After", fmt.Sprint(a.cfg.PublicAssignmentRetryAfterSeconds))
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{
			"error": "reserve_status_unavailable", "reason": string(*unavailable),
		})
		return
	}
	status := encodeCellDeploymentBaseStatus(result.Status.CellDeploymentBaseStatus)
	status["perHost"] = nil
	status["reserve"] = encodeReserveCellStatus(reserveView)
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "status": status})
}
