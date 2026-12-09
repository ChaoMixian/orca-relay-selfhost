package admission

// Port of cloud/apps/relay/src/cell/admission/staging-asia-proof-admission.ts.

import (
	"errors"
	"sort"
)

const STAGING_ASIA_PROOF_CELL_ID = "staging-gce-c4"

// StagingAsiaProofAdmissionState is general or migration-only.
type StagingAsiaProofAdmissionState string

// StagingAsiaProofMembership moves the proof cell between states.
func StagingAsiaProofMembership(current CellAdmissionMembership, state StagingAsiaProofAdmissionState) (CellAdmissionMembership, error) {
	currentStates := []bool{
		contains(current.ExistingOnly, STAGING_ASIA_PROOF_CELL_ID),
		contains(current.MigrationOnly, STAGING_ASIA_PROOF_CELL_ID),
		contains(current.General, STAGING_ASIA_PROOF_CELL_ID),
	}
	count := 0
	for _, present := range currentStates {
		if present {
			count++
		}
	}
	if count != 1 || currentStates[0] {
		return CellAdmissionMembership{}, errors.New("staging_asia_proof_cell_not_transitionable")
	}
	migrationOnly := remove(current.MigrationOnly, STAGING_ASIA_PROOF_CELL_ID)
	if state == "migration-only" {
		migrationOnly = append(migrationOnly, STAGING_ASIA_PROOF_CELL_ID)
	}
	general := remove(current.General, STAGING_ASIA_PROOF_CELL_ID)
	if state == "general" {
		general = append(general, STAGING_ASIA_PROOF_CELL_ID)
	}
	sort.Strings(migrationOnly)
	sort.Strings(general)
	return CellAdmissionMembership{
		ExistingOnly:  append([]string{}, current.ExistingOnly...),
		MigrationOnly: migrationOnly,
		General:       general,
	}, nil
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func remove(values []string, target string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value != target {
			result = append(result, value)
		}
	}
	return result
}
