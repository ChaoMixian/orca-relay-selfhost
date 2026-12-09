package admission

// Port of cloud/apps/relay/src/cell/admission/cell-admission-selector.ts and
// cell-admission-migration-registration.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// CellAdmissionState is one cell admission state.
type CellAdmissionState string

const (
	CellAdmissionExistingOnly  CellAdmissionState = "existing-only"
	CellAdmissionMigrationOnly CellAdmissionState = "migration-only"
	CellAdmissionGeneral       CellAdmissionState = "general"
)

var CellAdmissionStates = []CellAdmissionState{
	CellAdmissionExistingOnly,
	CellAdmissionMigrationOnly,
	CellAdmissionGeneral,
}

// CellAdmissionMembership is the selector membership shape.
type CellAdmissionMembership struct {
	ExistingOnly  []string `json:"existingOnly"`
	MigrationOnly []string `json:"migrationOnly"`
	General       []string `json:"general"`
}

// CellAdmissionSelector is the persisted selector.
type CellAdmissionSelector struct {
	Generation int64
	AttemptID  *string
	Membership CellAdmissionMembership
}

// CellAdmissionIntent is the inspect intent shape.
type CellAdmissionIntent struct {
	AttemptID          string
	ExpectedGeneration int64
	IntendedGeneration int64
	PreviousMembership CellAdmissionMembership
	Membership         CellAdmissionMembership
	State              string // unchanged | committed | diverged
}

// CellAdmissionSelectorInspection is the inspect result.
type CellAdmissionSelectorInspection struct {
	Selector CellAdmissionSelector
	Intent   *CellAdmissionIntent
}

// MigrationCellRegistration is one migration cell to add.
type MigrationCellRegistration struct {
	ID                        string
	URL                       string
	CapacityRequests          int64
	ConnectionHardCap         int64
	ConnectionUnobservedBound int64
	Region                    *relaycontract.RelayRegion
}

type addMigrationCellsInput struct {
	AttemptID          string
	ExpectedGeneration int64
	Cells              []MigrationCellRegistration
}

type applySelectorInput struct {
	AttemptID                string
	ExpectedGeneration       int64
	ExpectedMembershipSHA256 *string
	Membership               CellAdmissionMembership
	RollIsolatedCells        []string
}

const selectorID = "general"

func stateFromEnabled(enabled bool) CellAdmissionState {
	if enabled {
		return CellAdmissionGeneral
	}
	return CellAdmissionExistingOnly
}

func enabledForState(state CellAdmissionState) int64 {
	if state == CellAdmissionExistingOnly {
		return 0
	}
	return 1
}

func isCellAdmissionState(value any) bool {
	text, ok := value.(string)
	if !ok {
		return false
	}
	for _, state := range CellAdmissionStates {
		if string(state) == text {
			return true
		}
	}
	return false
}

func parseCellAdmissionState(value string) (CellAdmissionState, error) {
	for _, state := range CellAdmissionStates {
		if string(state) == value {
			return state, nil
		}
	}
	return "", errors.New("invalid_cell_admission_state")
}

func ensureCellAdmission(ctx context.Context, transaction database.RelayDatabase, cellID string, fallback CellAdmissionState, now int64) error {
	_, err := transaction.Query(ctx,
		`INSERT INTO relay_cell_admission (cell_id, admission_state, updated_at)
     VALUES (?, ?, ?) ON CONFLICT (cell_id) DO NOTHING`,
		[]any{cellID, string(fallback), now})
	return err
}

func cellAdmissionState(ctx context.Context, db database.RelayDatabase, cellID string) (CellAdmissionState, error) {
	rows, err := db.Query(ctx, `SELECT admission_state FROM relay_cell_admission WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", errors.New("cell_admission_missing")
	}
	return parseCellAdmissionState(sqlText(rows[0], "admission_state"))
}

func cellAdmissionStates(ctx context.Context, db database.RelayDatabase) (map[string]CellAdmissionState, error) {
	rows, err := db.Query(ctx,
		`SELECT cell.cell_id, admission.admission_state
     FROM relay_cells cell
     LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
     ORDER BY cell.cell_id ASC`, nil)
	if err != nil {
		return nil, err
	}
	states := make(map[string]CellAdmissionState, len(rows))
	for _, row := range rows {
		state, err := parseCellAdmissionState(sqlText(row, "admission_state"))
		if err != nil {
			return nil, err
		}
		states[sqlText(row, "cell_id")] = state
	}
	return states, nil
}

func setCellAdmissionBeforeBoundary(ctx context.Context, transaction database.RelayDatabase, cellID string, state CellAdmissionState, now int64) error {
	cells, err := transaction.QueryLocked(ctx, `SELECT cell_id FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	found := false
	for _, row := range cells {
		if sqlText(row, "cell_id") == cellID {
			found = true
			break
		}
	}
	if !found {
		return errors.New("cell_not_found")
	}
	selector, err := lockedSelector(ctx, transaction)
	if err != nil {
		return err
	}
	if selector.Generation > 0 {
		return errors.New("admission_selector_boundary_active")
	}
	updated, err := transaction.Query(ctx,
		`UPDATE relay_cells
     SET updated_at = CASE WHEN enabled <> ? THEN ? ELSE updated_at END, enabled = ?
     WHERE cell_id = ?`,
		[]any{enabledForState(state), now, enabledForState(state), cellID})
	if err != nil {
		return err
	}
	if len(updated) == 0 || sqlInt(updated[0], "changes") != 1 {
		return errors.New("cell_not_found")
	}
	if err := ensureCellAdmission(ctx, transaction, cellID, state, now); err != nil {
		return err
	}
	if _, err := transaction.Query(ctx,
		`UPDATE relay_cell_admission
     SET updated_at = CASE WHEN admission_state <> ? THEN ? ELSE updated_at END,
         admission_state = ?,
         roll_isolated_at = CASE WHEN ? = 'migration-only' THEN roll_isolated_at ELSE NULL END
     WHERE cell_id = ?`,
		[]any{string(state), now, string(state), string(state), cellID}); err != nil {
		return err
	}
	return synchronizeCellAdmissionBoundary(ctx, transaction, now)
}

func synchronizeCellAdmissionBoundary(ctx context.Context, transaction database.RelayDatabase, now int64) error {
	selector, err := lockedSelector(ctx, transaction)
	if err != nil {
		return err
	}
	if selector.Generation > 0 {
		return requireSelectorMatchesAdmission(ctx, transaction, selector)
	}
	membership, err := currentMembership(ctx, transaction)
	if err != nil {
		return err
	}
	_, err = transaction.Query(ctx,
		`UPDATE relay_admission_selectors SET membership_json = ?, updated_at = ?
     WHERE selector_id = ? AND generation = 0`,
		[]any{encodeMembership(membership), now, selectorID})
	return err
}

// RelayCellAdmissionSelector applies and inspects selector generations.
type RelayCellAdmissionSelector struct {
	database database.RelayDatabase
	now      func() int64
}

// NewRelayCellAdmissionSelector constructs a selector.
func NewRelayCellAdmissionSelector(db database.RelayDatabase, now func() int64) *RelayCellAdmissionSelector {
	return &RelayCellAdmissionSelector{database: db, now: now}
}

// Apply applies a selector membership.
func (s *RelayCellAdmissionSelector) Apply(ctx context.Context, input CellAdmissionApplyInput) (CellAdmissionApplyResult, error) {
	membership := normalizeMembership(input.Membership)
	if err := validateSelectorAttempt(input.AttemptID, input.ExpectedGeneration, input.ExpectedMembershipSHA256); err != nil {
		return CellAdmissionApplyResult{}, err
	}
	encoded := encodeMembership(membership)
	if err := s.persistIntent(ctx, input, membership, encoded); err != nil {
		return CellAdmissionApplyResult{}, err
	}
	var result CellAdmissionApplyResult
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		cells, err := transaction.QueryLocked(ctx, `SELECT cell_id FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if err := requireExactMembership(cells, membership); err != nil {
			return err
		}
		selector, err := lockedSelector(ctx, transaction)
		if err != nil {
			return err
		}
		if selector.Generation == input.ExpectedGeneration+1 &&
			selector.AttemptID != nil && *selector.AttemptID == input.AttemptID &&
			encodeMembership(selector.Membership) == encoded {
			result = CellAdmissionApplyResult{Changed: false, Selector: selector}
			return nil
		}
		if selector.Generation != input.ExpectedGeneration {
			return errors.New("admission_selector_generation_mismatch")
		}
		if err := requireExpectedMembership(selector, input.ExpectedMembershipSHA256); err != nil {
			return err
		}
		if err := requireSelectorMatchesAdmission(ctx, transaction, selector); err != nil {
			return err
		}
		if selector.Generation > 0 {
			nextNonExisting := make(map[string]bool)
			for _, cellID := range membership.MigrationOnly {
				nextNonExisting[cellID] = true
			}
			for _, cellID := range membership.General {
				nextNonExisting[cellID] = true
			}
			for _, cellID := range selector.Membership.ExistingOnly {
				if nextNonExisting[cellID] {
					return errors.New("admission_selector_legacy_reenable")
				}
			}
		}
		now := s.now()
		rollIsolated := make(map[string]bool)
		for _, cellID := range input.RollIsolatedCells {
			rollIsolated[cellID] = true
		}
		for _, entry := range membershipEntries(membership) {
			for _, cellID := range entry.cellIDs {
				marker := "clear"
				if entry.state == CellAdmissionMigrationOnly {
					if rollIsolated[cellID] {
						marker = "stamp"
					} else {
						marker = "keep"
					}
				}
				if _, err := transaction.Query(ctx,
					`UPDATE relay_cell_admission
             SET updated_at = CASE WHEN admission_state <> ? THEN ? ELSE updated_at END,
                 admission_state = ?,
                 roll_isolated_at = CASE
                   WHEN ? = 'clear' THEN NULL
                   WHEN ? = 'stamp' THEN COALESCE(roll_isolated_at, ?)
                   ELSE roll_isolated_at
                 END
             WHERE cell_id = ?`,
					[]any{string(entry.state), now, string(entry.state), marker, marker, now, cellID}); err != nil {
					return err
				}
				if _, err := transaction.Query(ctx,
					`UPDATE relay_cells
             SET updated_at = CASE WHEN enabled <> ? THEN ? ELSE updated_at END, enabled = ?
             WHERE cell_id = ?`,
					[]any{enabledForState(entry.state), now, enabledForState(entry.state), cellID}); err != nil {
					return err
				}
			}
		}
		intendedGeneration := input.ExpectedGeneration + 1
		updated, err := transaction.Query(ctx,
			`UPDATE relay_admission_selectors
         SET generation = ?, attempt_id = ?, membership_json = ?, updated_at = ?
         WHERE selector_id = ? AND generation = ?`,
			[]any{intendedGeneration, input.AttemptID, encoded, now, selectorID, input.ExpectedGeneration})
		if err != nil {
			return err
		}
		if len(updated) == 0 || sqlInt(updated[0], "changes") != 1 {
			return errors.New("admission_selector_generation_mismatch")
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_admission_selector_intents SET committed_at = ?
         WHERE attempt_id = ?`, []any{now, input.AttemptID}); err != nil {
			return err
		}
		result = CellAdmissionApplyResult{Changed: true, Selector: CellAdmissionSelector{
			Generation: intendedGeneration,
			AttemptID:  new(input.AttemptID),
			Membership: membership,
		}}
		return nil
	}, nil)
	return result, err
}

// CellAdmissionApplyInput is the selector apply input.
type CellAdmissionApplyInput struct {
	AttemptID                string
	ExpectedGeneration       int64
	ExpectedMembershipSHA256 *string
	Membership               CellAdmissionMembership
	RollIsolatedCells        []string
}

// CellAdmissionApplyResult is the selector apply result.
type CellAdmissionApplyResult struct {
	Changed  bool
	Selector CellAdmissionSelector
}

// Inspect inspects the selector and an optional attempt intent.
func (s *RelayCellAdmissionSelector) Inspect(ctx context.Context, attemptID *string) (CellAdmissionSelectorInspection, error) {
	var result CellAdmissionSelectorInspection
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if _, err := transaction.QueryLocked(ctx, `SELECT cell_id FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{}); err != nil {
			return err
		}
		selector, err := lockedSelector(ctx, transaction)
		if err != nil {
			return err
		}
		if err := requireSelectorMatchesAdmission(ctx, transaction, selector); err != nil {
			return err
		}
		result.Selector = selector
		if attemptID == nil {
			return nil
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_admission_selector_intents WHERE attempt_id = ?`,
			[]any{*attemptID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		row := rows[0]
		membership, err := decodeMembership(sqlText(row, "membership_json"))
		if err != nil {
			return err
		}
		previous, err := decodeMembership(sqlText(row, "previous_membership_json"))
		if err != nil {
			return err
		}
		intendedGeneration := sqlInt(row, "intended_generation")
		committed := selector.Generation == intendedGeneration &&
			selector.AttemptID != nil && *selector.AttemptID == *attemptID &&
			encodeMembership(selector.Membership) == encodeMembership(membership)
		unchanged := selector.Generation == sqlInt(row, "expected_generation") &&
			encodeMembership(selector.Membership) == sqlText(row, "previous_membership_json")
		state := "diverged"
		if committed {
			state = "committed"
		} else if unchanged {
			state = "unchanged"
		}
		result.Intent = &CellAdmissionIntent{
			AttemptID:          *attemptID,
			ExpectedGeneration: sqlInt(row, "expected_generation"),
			IntendedGeneration: intendedGeneration,
			PreviousMembership: previous,
			Membership:         membership,
			State:              state,
		}
		return nil
	}, nil)
	return result, err
}

func (s *RelayCellAdmissionSelector) persistIntent(ctx context.Context, input CellAdmissionApplyInput, membership CellAdmissionMembership, encoded string) error {
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		cells, err := transaction.QueryLocked(ctx, `SELECT cell_id FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if err := requireExactMembership(cells, membership); err != nil {
			return err
		}
		selector, err := lockedSelector(ctx, transaction)
		if err != nil {
			return err
		}
		existingRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_admission_selector_intents WHERE attempt_id = ?`,
			[]any{input.AttemptID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(existingRows) > 0 {
			addition, err := transaction.QueryLocked(ctx,
				`SELECT attempt_id FROM relay_admission_selector_cell_additions
             WHERE attempt_id = ?`, []any{input.AttemptID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			existing := existingRows[0]
			if len(addition) > 0 ||
				sqlInt(existing, "expected_generation") != input.ExpectedGeneration ||
				sqlInt(existing, "intended_generation") != input.ExpectedGeneration+1 ||
				sqlText(existing, "membership_json") != encoded ||
				(input.ExpectedMembershipSHA256 != nil &&
					membershipSHA256(sqlText(existing, "previous_membership_json")) != *input.ExpectedMembershipSHA256) {
				return errors.New("admission_selector_attempt_mismatch")
			}
			return nil
		}
		if err := requireExpectedMembership(selector, input.ExpectedMembershipSHA256); err != nil {
			return err
		}
		_, err = transaction.Query(ctx,
			`INSERT INTO relay_admission_selector_intents
         (attempt_id, expected_generation, intended_generation, previous_membership_json,
          membership_json, created_at, committed_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)`,
			[]any{input.AttemptID, input.ExpectedGeneration, input.ExpectedGeneration + 1,
				encodeMembership(selector.Membership), encoded, s.now()})
		return err
	}, nil)
}

// registerExistingOnlyCell mirrors registerExistingOnlyCell: a cell that is
// never admitted to joins the selector as existing-only in the transaction that
// inserted its relay_cells row. The caller holds the relay_cells lock.
func registerExistingOnlyCell(ctx context.Context, transaction database.RelayDatabase, cellID string, now int64) error {
	if err := ensureCellAdmission(ctx, transaction, cellID, CellAdmissionExistingOnly, now); err != nil {
		return err
	}
	selector, err := lockedSelector(ctx, transaction)
	if err != nil {
		return err
	}
	already := false
	for _, existing := range selector.Membership.ExistingOnly {
		if existing == cellID {
			already = true
			break
		}
	}
	if !already {
		membership := normalizeMembership(CellAdmissionMembership{
			ExistingOnly:  append(append([]string{}, selector.Membership.ExistingOnly...), cellID),
			MigrationOnly: selector.Membership.MigrationOnly,
			General:       selector.Membership.General,
		})
		if _, err := transaction.Query(ctx,
			`UPDATE relay_admission_selectors SET membership_json = ?, updated_at = ?
       WHERE selector_id = ?`,
			[]any{encodeMembership(membership), now, selectorID}); err != nil {
			return err
		}
		selector.Membership = membership
	}
	return requireSelectorMatchesAdmission(ctx, transaction, selector)
}

func requireExpectedMembership(selector CellAdmissionSelector, expectedSHA256 *string) error {
	if expectedSHA256 == nil {
		return nil
	}
	valid, _ := regexp.MatchString(`^[a-f0-9]{64}$`, *expectedSHA256)
	if !valid || membershipSHA256(encodeMembership(selector.Membership)) != *expectedSHA256 {
		return errors.New("admission_selector_membership_mismatch")
	}
	return nil
}

func membershipSHA256(encoded string) string {
	sum := sha256.Sum256([]byte(encoded))
	return hex.EncodeToString(sum[:])
}

func lockedSelector(ctx context.Context, transaction database.RelayDatabase) (CellAdmissionSelector, error) {
	rows, err := transaction.QueryLocked(ctx,
		`SELECT * FROM relay_admission_selectors WHERE selector_id = ?`,
		[]any{selectorID}, database.RelayLockOptions{})
	if err != nil {
		return CellAdmissionSelector{}, err
	}
	if len(rows) == 0 {
		membership, err := currentMembership(ctx, transaction)
		if err != nil {
			return CellAdmissionSelector{}, err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_admission_selectors
       (selector_id, generation, attempt_id, membership_json, updated_at)
       VALUES (?, 0, NULL, ?, 0) ON CONFLICT (selector_id) DO NOTHING`,
			[]any{selectorID, encodeMembership(membership)}); err != nil {
			return CellAdmissionSelector{}, err
		}
		rows, err = transaction.QueryLocked(ctx,
			`SELECT * FROM relay_admission_selectors WHERE selector_id = ?`,
			[]any{selectorID}, database.RelayLockOptions{})
		if err != nil {
			return CellAdmissionSelector{}, err
		}
	}
	if len(rows) == 0 {
		return CellAdmissionSelector{}, errors.New("admission_selector_missing")
	}
	row := rows[0]
	membership, err := decodeMembership(sqlText(row, "membership_json"))
	if err != nil {
		return CellAdmissionSelector{}, err
	}
	return CellAdmissionSelector{
		Generation: sqlInt(row, "generation"),
		AttemptID:  optionalSQLText(row, "attempt_id"),
		Membership: membership,
	}, nil
}

func currentMembership(ctx context.Context, db database.RelayDatabase) (CellAdmissionMembership, error) {
	rows, err := db.Query(ctx,
		`SELECT cell.cell_id, admission.admission_state
     FROM relay_cells cell
     LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
     ORDER BY cell.cell_id ASC`, nil)
	if err != nil {
		return CellAdmissionMembership{}, err
	}
	membership := CellAdmissionMembership{ExistingOnly: []string{}, MigrationOnly: []string{}, General: []string{}}
	for _, row := range rows {
		state, err := parseCellAdmissionState(sqlText(row, "admission_state"))
		if err != nil {
			return CellAdmissionMembership{}, err
		}
		cellID := sqlText(row, "cell_id")
		switch state {
		case CellAdmissionExistingOnly:
			membership.ExistingOnly = append(membership.ExistingOnly, cellID)
		case CellAdmissionMigrationOnly:
			membership.MigrationOnly = append(membership.MigrationOnly, cellID)
		case CellAdmissionGeneral:
			membership.General = append(membership.General, cellID)
		}
	}
	return membership, nil
}

func requireSelectorMatchesAdmission(ctx context.Context, db database.RelayDatabase, selector CellAdmissionSelector) error {
	current, err := currentMembership(ctx, db)
	if err != nil {
		return err
	}
	if encodeMembership(current) != encodeMembership(selector.Membership) {
		return errors.New("admission_selector_membership_drift")
	}
	return nil
}

func normalizeMembership(input CellAdmissionMembership) CellAdmissionMembership {
	normalized, err := normalizeMembershipChecked(input)
	if err != nil {
		panic(err)
	}
	return normalized
}

func requireExactMembership(rows []database.SqlRow, membership CellAdmissionMembership) error {
	expected := make([]string, 0, len(rows))
	for _, row := range rows {
		expected = append(expected, sqlText(row, "cell_id"))
	}
	sort.Strings(expected)
	actual := make([]string, 0, len(membership.ExistingOnly)+len(membership.MigrationOnly)+len(membership.General))
	actual = append(actual, membership.ExistingOnly...)
	actual = append(actual, membership.MigrationOnly...)
	actual = append(actual, membership.General...)
	sort.Strings(actual)
	if len(actual) != len(expected) {
		return errors.New("admission_selector_incomplete_membership")
	}
	for index := range expected {
		if expected[index] != actual[index] {
			return errors.New("admission_selector_incomplete_membership")
		}
	}
	return nil
}

type membershipEntry struct {
	state   CellAdmissionState
	cellIDs []string
}

func membershipEntries(membership CellAdmissionMembership) []membershipEntry {
	return []membershipEntry{
		{CellAdmissionExistingOnly, membership.ExistingOnly},
		{CellAdmissionMigrationOnly, membership.MigrationOnly},
		{CellAdmissionGeneral, membership.General},
	}
}

func encodeMembership(membership CellAdmissionMembership) string {
	value, _ := json.Marshal(normalizeMembership(membership))
	return string(value)
}

func decodeMembership(value string) (CellAdmissionMembership, error) {
	var parsed struct {
		ExistingOnly  *[]string `json:"existingOnly"`
		MigrationOnly *[]string `json:"migrationOnly"`
		General       *[]string `json:"general"`
	}
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		return CellAdmissionMembership{}, errors.New("admission_selector_invalid_membership")
	}
	if parsed.ExistingOnly == nil || parsed.MigrationOnly == nil || parsed.General == nil {
		return CellAdmissionMembership{}, errors.New("admission_selector_invalid_membership")
	}
	return normalizeMembership(CellAdmissionMembership{
		ExistingOnly:  *parsed.ExistingOnly,
		MigrationOnly: *parsed.MigrationOnly,
		General:       *parsed.General,
	}), nil
}

func validateSelectorAttempt(attemptID string, expectedGeneration int64, expectedMembershipSHA256 *string) error {
	if ok, _ := regexp.MatchString(`^[A-Za-z0-9_-]{8,128}$`, attemptID); !ok {
		return errors.New("invalid_admission_selector_attempt")
	}
	if expectedGeneration < 0 || expectedGeneration > maxSafeInteger {
		return errors.New("invalid_admission_selector_generation")
	}
	if expectedGeneration == 0 && expectedMembershipSHA256 == nil {
		return errors.New("admission_selector_membership_fingerprint_required")
	}
	return nil
}

// RelayMigrationCellRegistrar adds migration cells to the selector.
type RelayMigrationCellRegistrar struct {
	database database.RelayDatabase
	now      func() int64
}

// NewRelayMigrationCellRegistrar constructs a registrar.
func NewRelayMigrationCellRegistrar(db database.RelayDatabase, now func() int64) *RelayMigrationCellRegistrar {
	return &RelayMigrationCellRegistrar{database: db, now: now}
}

// AddMigrationCellsResult is the registrar result.
type AddMigrationCellsResult struct {
	Changed  bool
	Selector CellAdmissionSelector
}

// Add adds migration cells.
func (r *RelayMigrationCellRegistrar) Add(ctx context.Context, input AddMigrationCellsInput) (AddMigrationCellsResult, error) {
	if err := validateMigrationAttempt(input.AttemptID, input.ExpectedGeneration); err != nil {
		return AddMigrationCellsResult{}, err
	}
	cells, err := normalizeMigrationCells(input.Cells)
	if err != nil {
		return AddMigrationCellsResult{}, err
	}
	encodedCells := encodeCells(cells)
	var result AddMigrationCellsResult
	err = r.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		inventory, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		selector, err := lockedSelector(ctx, transaction)
		if err != nil {
			return err
		}
		if err := requireSelectorMatchesAdmission(ctx, transaction, selector); err != nil {
			return err
		}
		intentRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_admission_selector_intents WHERE attempt_id = ?`,
			[]any{input.AttemptID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		additionRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_admission_selector_cell_additions WHERE attempt_id = ?`,
			[]any{input.AttemptID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if (len(intentRows) > 0) != (len(additionRows) > 0) {
			return errors.New("admission_selector_attempt_mismatch")
		}
		if len(intentRows) > 0 && len(additionRows) > 0 {
			intent := intentRows[0]
			addition := additionRows[0]
			membership, err := decodeMembership(sqlText(intent, "membership_json"))
			if err != nil {
				return err
			}
			previous, err := decodeMembership(sqlText(intent, "previous_membership_json"))
			if err != nil {
				return err
			}
			if sqlInt(intent, "expected_generation") != input.ExpectedGeneration ||
				sqlInt(intent, "intended_generation") != input.ExpectedGeneration+1 ||
				sqlText(addition, "cells_json") != encodedCells ||
				encodeMembership(membership) != encodeMembership(membershipAfterAddition(previous, cells)) {
				return errors.New("admission_selector_attempt_mismatch")
			}
			if selector.Generation == input.ExpectedGeneration+1 &&
				selector.AttemptID != nil && *selector.AttemptID == input.AttemptID &&
				encodeMembership(selector.Membership) == encodeMembership(membership) {
				if err := requireExactAddedCells(ctx, transaction, inventory, cells); err != nil {
					return err
				}
				result = AddMigrationCellsResult{Changed: false, Selector: selector}
				return nil
			}
			return errors.New("admission_selector_generation_mismatch")
		}
		if selector.Generation < 1 {
			return errors.New("admission_selector_boundary_inactive")
		}
		if selector.Generation != input.ExpectedGeneration {
			return errors.New("admission_selector_generation_mismatch")
		}
		inventoryIDs := make(map[string]bool)
		inventoryURLs := make(map[string]bool)
		for _, row := range inventory {
			inventoryIDs[sqlText(row, "cell_id")] = true
			inventoryURLs[sqlText(row, "cell_url")] = true
		}
		for _, cell := range cells {
			if inventoryIDs[cell.ID] || inventoryURLs[cell.URL] {
				return errors.New("admission_selector_cell_already_exists")
			}
		}
		result, err = r.commit(ctx, transaction, input, cells, selector, encodedCells)
		return err
	}, nil)
	return result, err
}

// AddMigrationCellsInput is the registrar input.
type AddMigrationCellsInput struct {
	AttemptID          string
	ExpectedGeneration int64
	Cells              []MigrationCellRegistration
}

type normalizedMigrationCell struct {
	MigrationCellRegistration
	Region relaycontract.RelayRegion
}

func (r *RelayMigrationCellRegistrar) commit(ctx context.Context, transaction database.RelayDatabase, input AddMigrationCellsInput, cells []normalizedMigrationCell, selector CellAdmissionSelector, encodedCells string) (AddMigrationCellsResult, error) {
	membership := membershipAfterAddition(selector.Membership, cells)
	encodedMembership := encodeMembership(membership)
	now := r.now()
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_admission_selector_intents
       (attempt_id, expected_generation, intended_generation, previous_membership_json,
        membership_json, created_at, committed_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL)`,
		[]any{input.AttemptID, input.ExpectedGeneration, input.ExpectedGeneration + 1,
			encodeMembership(selector.Membership), encodedMembership, now}); err != nil {
		return AddMigrationCellsResult{}, err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_admission_selector_cell_additions (attempt_id, cells_json)
       VALUES (?, ?)`, []any{input.AttemptID, encodedCells}); err != nil {
		return AddMigrationCellsResult{}, err
	}
	for _, cell := range cells {
		if err := insertMigrationCell(ctx, transaction, cell, now); err != nil {
			return AddMigrationCellsResult{}, err
		}
	}
	intendedGeneration := input.ExpectedGeneration + 1
	updated, err := transaction.Query(ctx,
		`UPDATE relay_admission_selectors
       SET generation = ?, attempt_id = ?, membership_json = ?, updated_at = ?
       WHERE selector_id = ? AND generation = ?`,
		[]any{intendedGeneration, input.AttemptID, encodedMembership, now, selectorID, input.ExpectedGeneration})
	if err != nil {
		return AddMigrationCellsResult{}, err
	}
	if len(updated) == 0 || sqlInt(updated[0], "changes") != 1 {
		return AddMigrationCellsResult{}, errors.New("admission_selector_generation_mismatch")
	}
	if _, err := transaction.Query(ctx,
		`UPDATE relay_admission_selector_intents SET committed_at = ?
       WHERE attempt_id = ?`, []any{now, input.AttemptID}); err != nil {
		return AddMigrationCellsResult{}, err
	}
	return AddMigrationCellsResult{Changed: true, Selector: CellAdmissionSelector{
		Generation: intendedGeneration,
		AttemptID:  new(input.AttemptID),
		Membership: membership,
	}}, nil
}

func encodeCells(cells []normalizedMigrationCell) string {
	type wireCell struct {
		ID                        string  `json:"id"`
		URL                       string  `json:"url"`
		CapacityRequests          int64   `json:"capacityRequests"`
		ConnectionHardCap         int64   `json:"connectionHardCap"`
		ConnectionUnobservedBound int64   `json:"connectionUnobservedBound"`
		Region                    *string `json:"region,omitempty"`
	}
	encoded := make([]wireCell, 0, len(cells))
	for _, cell := range cells {
		wire := wireCell{
			ID:                        cell.ID,
			URL:                       cell.URL,
			CapacityRequests:          cell.CapacityRequests,
			ConnectionHardCap:         cell.ConnectionHardCap,
			ConnectionUnobservedBound: cell.ConnectionUnobservedBound,
		}
		if cell.Region != relaycontract.RELAY_DEFAULT_REGION {
			region := string(cell.Region)
			wire.Region = &region
		}
		encoded = append(encoded, wire)
	}
	value, _ := json.Marshal(encoded)
	return string(value)
}

func insertMigrationCell(ctx context.Context, transaction database.RelayDatabase, cell normalizedMigrationCell, now int64) error {
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_cells
     (cell_id, cell_url, enabled, capacity_requests, reserved_requests,
      observed_requests, last_heartbeat_at, updated_at)
     VALUES (?, ?, 1, ?, 0, 0, ?, ?)`,
		[]any{cell.ID, cell.URL, cell.CapacityRequests, now, now}); err != nil {
		return err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_cell_regions (cell_id, region) VALUES (?, ?)`,
		[]any{cell.ID, string(cell.Region)}); err != nil {
		return err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_cell_admission (cell_id, admission_state, updated_at)
     VALUES (?, 'migration-only', ?)`, []any{cell.ID, now}); err != nil {
		return err
	}
	_, err := transaction.Query(ctx,
		`INSERT INTO relay_cell_connection_limits
     (cell_id, hard_cap, unobserved_bound, updated_at)
     VALUES (?, ?, ?, ?)`, []any{cell.ID, cell.ConnectionHardCap, cell.ConnectionUnobservedBound, now})
	return err
}

func normalizeMigrationCells(input []MigrationCellRegistration) ([]normalizedMigrationCell, error) {
	if len(input) == 0 || len(input) > 128 {
		return nil, errors.New("invalid_admission_selector_cells")
	}
	cells := make([]normalizedMigrationCell, 0, len(input))
	for _, cell := range input {
		region := relaycontract.RELAY_DEFAULT_REGION
		if cell.Region != nil {
			region = *cell.Region
		}
		cells = append(cells, normalizedMigrationCell{MigrationCellRegistration: cell, Region: region})
	}
	sort.Slice(cells, func(left, right int) bool { return cells[left].ID < cells[right].ID })
	ids := make(map[string]bool)
	urls := make(map[string]bool)
	for _, cell := range cells {
		if ids[cell.ID] || urls[cell.URL] {
			return nil, errors.New("admission_selector_duplicate_cell")
		}
		ids[cell.ID] = true
		urls[cell.URL] = true
	}
	for _, cell := range cells {
		if err := validateMigrationCell(cell); err != nil {
			return nil, err
		}
	}
	return cells, nil
}

func validateMigrationCell(cell normalizedMigrationCell) error {
	hardCapOK := relaycontract.IsRelayCellConnectionHardCap(cell.ConnectionHardCap)
	maxUnobserved := relaycontract.RelayCellAdmissionBounds(relaycontract.RelayCellConnectionHardCap(cell.ConnectionHardCap)).MaxUnobservedBound
	regionOK := false
	for _, region := range relaycontract.RELAY_REGIONS {
		if region == cell.Region {
			regionOK = true
			break
		}
	}
	if len(cell.ID) == 0 || len(cell.ID) > 128 ||
		len(cell.URL) == 0 || len(cell.URL) > 2_048 ||
		cell.CapacityRequests <= 0 || cell.CapacityRequests > 100_000 ||
		!hardCapOK ||
		cell.ConnectionUnobservedBound < 0 ||
		cell.ConnectionUnobservedBound > maxUnobserved ||
		!regionOK {
		return errors.New("invalid_admission_selector_cell")
	}
	return nil
}

func membershipAfterAddition(membership CellAdmissionMembership, cells []normalizedMigrationCell) CellAdmissionMembership {
	migrationOnly := append([]string{}, membership.MigrationOnly...)
	for _, cell := range cells {
		migrationOnly = append(migrationOnly, cell.ID)
	}
	return normalizeMembership(CellAdmissionMembership{
		ExistingOnly:  membership.ExistingOnly,
		MigrationOnly: migrationOnly,
		General:       membership.General,
	})
}

func requireExactAddedCells(ctx context.Context, db database.RelayDatabase, inventory []database.SqlRow, cells []normalizedMigrationCell) error {
	byID := make(map[string]database.SqlRow)
	for _, row := range inventory {
		byID[sqlText(row, "cell_id")] = row
	}
	for _, cell := range cells {
		row, present := byID[cell.ID]
		admissionRows, err := db.Query(ctx, `SELECT admission_state FROM relay_cell_admission WHERE cell_id = ?`, []any{cell.ID})
		if err != nil {
			return err
		}
		regionRows, err := db.Query(ctx, `SELECT region FROM relay_cell_regions WHERE cell_id = ?`, []any{cell.ID})
		if err != nil {
			return err
		}
		limitRows, err := db.Query(ctx, `SELECT hard_cap, unobserved_bound FROM relay_cell_connection_limits WHERE cell_id = ?`, []any{cell.ID})
		if err != nil {
			return err
		}
		admission := any(nil)
		if len(admissionRows) > 0 {
			admission = admissionRows[0]["admission_state"]
		}
		region := any(nil)
		if len(regionRows) > 0 {
			region = regionRows[0]["region"]
		}
		var limit database.SqlRow
		if len(limitRows) > 0 {
			limit = limitRows[0]
		}
		if !present ||
			sqlText(row, "cell_url") != cell.URL ||
			sqlInt(row, "enabled") != 1 ||
			sqlInt(row, "capacity_requests") != cell.CapacityRequests ||
			region != string(cell.Region) ||
			admission != "migration-only" ||
			limit == nil ||
			sqlInt(limit, "hard_cap") != cell.ConnectionHardCap ||
			sqlInt(limit, "unobserved_bound") != cell.ConnectionUnobservedBound {
			return errors.New("admission_selector_attempt_mismatch")
		}
	}
	return nil
}

func validateMigrationAttempt(attemptID string, expectedGeneration int64) error {
	valid, _ := regexp.MatchString(`^[A-Za-z0-9_-]{8,128}$`, attemptID)
	if !valid {
		return errors.New("invalid_admission_selector_attempt")
	}
	if expectedGeneration < 0 {
		return errors.New("invalid_admission_selector_generation")
	}
	return nil
}

// normalizeMembershipChecked sorts each list and reports duplicates; it is the
// non-panicking form of normalizeMembership.
func normalizeMembershipChecked(input CellAdmissionMembership) (CellAdmissionMembership, error) {
	normalized := CellAdmissionMembership{
		ExistingOnly:  append([]string{}, input.ExistingOnly...),
		MigrationOnly: append([]string{}, input.MigrationOnly...),
		General:       append([]string{}, input.General...),
	}
	sort.Strings(normalized.ExistingOnly)
	sort.Strings(normalized.MigrationOnly)
	sort.Strings(normalized.General)
	all := make([]string, 0, len(normalized.ExistingOnly)+len(normalized.MigrationOnly)+len(normalized.General))
	all = append(all, normalized.ExistingOnly...)
	all = append(all, normalized.MigrationOnly...)
	all = append(all, normalized.General...)
	seen := make(map[string]bool, len(all))
	for _, cellID := range all {
		if seen[cellID] {
			return CellAdmissionMembership{}, errors.New("admission_selector_duplicate_cell")
		}
		seen[cellID] = true
	}
	return normalized, nil
}

// LockedSelector is the exported locked-selector read used by the edge path.
func LockedSelector(ctx context.Context, transaction database.RelayDatabase) (CellAdmissionSelector, error) {
	return lockedSelector(ctx, transaction)
}

// RegisterExistingOnlyCell registers a cell that is never admitted to (the edge
// placeholder) as existing-only in the selector.
func RegisterExistingOnlyCell(ctx context.Context, transaction database.RelayDatabase, cellID string, now int64) error {
	return registerExistingOnlyCell(ctx, transaction, cellID, now)
}

// RequireSelectorMatchesAdmission rejects a selector whose membership no longer
// matches relay_cell_admission.
func RequireSelectorMatchesAdmission(ctx context.Context, database database.RelayDatabase, selector CellAdmissionSelector) error {
	return requireSelectorMatchesAdmission(ctx, database, selector)
}
