package assignment

// Port of cloud/apps/relay/src/assignment/regional-rehome/idle-regional-rehome-selection.ts.

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	IdleRehomePageSize       int64 = 100
	IdleRehomeDecisionWindow int64 = 500
)

// IdleRehomeHostCursor is a keyset cursor.
type IdleRehomeHostCursor struct {
	UserID      string
	RelayHostID string
}

// IdleRegionalRehomeCandidate is a request plus its source cell URL.
type IdleRegionalRehomeCandidate struct {
	relaycontract.IdleRegionalRehomeRequest
	SourceCellURL string
}

// IdleRegionalRehomeSelection is the selection result.
type IdleRegionalRehomeSelection struct {
	Candidates                  []IdleRegionalRehomeCandidate
	Cursor                      *IdleRehomeHostCursor
	SkippedOffRegionSourceCells int64
}

// IdleRehomeSourceCell is one eligible source.
type IdleRehomeSourceCell struct {
	CellID          string
	Region          string
	CellIncarnation string
	StartedAt       int64
	CellURL         string
}

// IdleRehomeTargetCell is one target.
type IdleRehomeTargetCell struct {
	CellID           string
	CapacityRequests int64
	ReservedRequests int64
}

// IdleRehomeSelectionInput is the selection input.
type IdleRehomeSelectionInput struct {
	Database           database.RelayDatabase
	Now                int64
	HeartbeatTTLMs     int64
	CohortPercent      int64
	PreferenceMaxAgeMs int64
	HostCooldownMs     int64
	Cursor             *IdleRehomeHostCursor
	DirectorRegion     *relaycontract.RelayRegion
	ConnectionHeadroom map[string]bool
	CellIsClean        func(safety *database.SqlRow, runtime database.SqlRow, now int64) bool
}

// RehomeSourceRegionAllowed restricts source cells to the director's region.
func RehomeSourceRegionAllowed(sourceRegion string, directorRegion *relaycontract.RelayRegion) bool {
	return directorRegion == nil || sourceRegion == string(*directorRegion)
}

const cellInventoryQuery = `SELECT cell.cell_id, cell.cell_url, cell.enabled,
     cell.capacity_requests, cell.reserved_requests, region.region,
     admission.admission_state, capability.cell_incarnation AS capability_incarnation,
     capability.regional_rehome_protocol
   FROM relay_cells cell
   LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
   LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
   LEFT JOIN relay_cell_capabilities capability ON capability.cell_id = cell.cell_id`

// SelectIdleRegionalRehomes selects idle rehome candidates.
func SelectIdleRegionalRehomes(ctx context.Context, input IdleRehomeSelectionInput) (IdleRegionalRehomeSelection, error) {
	sources, targetsByRegion, skipped, err := readRehomeCellInventory(ctx, input)
	if err != nil {
		return IdleRegionalRehomeSelection{}, err
	}
	if len(sources) == 0 || len(targetsByRegion) == 0 {
		return IdleRegionalRehomeSelection{Candidates: []IdleRegionalRehomeCandidate{}, Cursor: nil, SkippedOffRegionSourceCells: skipped}, nil
	}
	sourceRegionsSet := make(map[string]bool)
	for _, cell := range sources {
		sourceRegionsSet[cell.Region] = true
	}
	sourceRegions := make([]string, 0, len(sourceRegionsSet))
	for region := range sourceRegionsSet {
		sourceRegions = append(sourceRegions, region)
	}
	sort.Strings(sourceRegions)
	targetRegions := make([]string, 0, len(targetsByRegion))
	for region := range targetsByRegion {
		targetRegions = append(targetRegions, region)
	}
	sort.Strings(targetRegions)
	decisionFilter := `outcome = 'conclusive' AND policy_version = 1
       AND preferred_region IN (` + placeholders(len(targetRegions)) + `)
       AND incumbent_region IN (` + placeholders(len(sourceRegions)) + `)
       AND preferred_region <> incumbent_region
       AND expires_at > ? AND observed_at >= ? AND cohort_bucket < ?`
	decisionParams := make([]any, 0, len(targetRegions)+len(sourceRegions)+3)
	for _, region := range targetRegions {
		decisionParams = append(decisionParams, region)
	}
	for _, region := range sourceRegions {
		decisionParams = append(decisionParams, region)
	}
	decisionParams = append(decisionParams, input.Now, input.Now-input.PreferenceMaxAgeMs, input.CohortPercent)
	afterFilter := ""
	afterParams := make([]any, 0, 2)
	if input.Cursor != nil {
		afterFilter = "AND (user_id, relay_host_id) > (?, ?)"
		afterParams = append(afterParams, input.Cursor.UserID, input.Cursor.RelayHostID)
	}
	windowParams := append(append([]any{}, decisionParams...), afterParams...)
	windowParams = append(windowParams, IdleRehomeDecisionWindow)
	window, err := input.Database.Query(ctx,
		`SELECT user_id, relay_host_id FROM relay_region_decisions
     WHERE `+decisionFilter+` `+afterFilter+`
     ORDER BY user_id, relay_host_id LIMIT ?`, windowParams)
	if err != nil {
		return IdleRegionalRehomeSelection{}, err
	}
	if len(window) == 0 {
		return IdleRegionalRehomeSelection{Candidates: []IdleRegionalRehomeCandidate{}, Cursor: nil, SkippedOffRegionSourceCells: skipped}, nil
	}
	windowEnd := window[len(window)-1]
	windowWasFull := int64(len(window)) == IdleRehomeDecisionWindow

	sourceList := make([]IdleRehomeSourceCell, 0, len(sources))
	for _, cell := range sources {
		sourceList = append(sourceList, cell)
	}
	sort.Slice(sourceList, func(left, right int) bool { return sourceList[left].CellID < sourceList[right].CellID })

	tuplePlaceholders := make([]string, len(window))
	for index := range tuplePlaceholders {
		tuplePlaceholders[index] = "(?,?)"
	}
	sourceColumns := [][2]string{{"cell_id", "TEXT"}, {"region", "TEXT"}, {"cell_incarnation", "TEXT"}, {"started_at", "BIGINT"}}
	params := make([]any, 0)
	params = append(params, decisionParams...)
	for _, row := range window {
		params = append(params, sqlText(row, "user_id"), sqlText(row, "relay_host_id"))
	}
	params = append(params, IdleRehomeDecisionWindow)
	for _, cell := range sourceList {
		params = append(params, cell.CellID, cell.Region, cell.CellIncarnation, cell.StartedAt)
	}
	params = append(params, input.Now, input.Now-input.HostCooldownMs, IdleRehomePageSize)
	rows, err := input.Database.Query(ctx,
		`SELECT d.user_id, d.relay_host_id, d.preferred_region, a.cell_id AS source_cell_id,
       a.assignment_epoch, host.generation
     FROM (SELECT user_id, relay_host_id, preferred_region, incumbent_region, assignment_epoch
       FROM relay_region_decisions
       WHERE `+decisionFilter+`
         AND (user_id, relay_host_id) IN (`+strings.Join(tuplePlaceholders, ",")+`)
       ORDER BY user_id, relay_host_id LIMIT ?) d
     JOIN relay_assignments a ON a.user_id = d.user_id AND a.relay_host_id = d.relay_host_id
       AND a.assignment_epoch = d.assignment_epoch
     JOIN (`+inlineRows(sourceColumns, len(sourceList))+`) source
       ON source.cell_id = a.cell_id AND source.region = d.incumbent_region
     JOIN relay_control_capabilities host ON host.user_id = d.user_id
       AND host.relay_host_id = d.relay_host_id AND host.cell_id = a.cell_id
       AND host.assignment_epoch = a.assignment_epoch
       AND host.cell_incarnation = source.cell_incarnation AND host.idle_regional_rehome = 1
     JOIN relay_assignment_activity_leases lease ON lease.user_id = d.user_id
       AND lease.relay_host_id = d.relay_host_id AND lease.activity_id = host.activity_id
       AND lease.cell_id = a.cell_id AND lease.activity_kind = 'control'
       AND lease.expires_at > ? AND lease.updated_at >= source.started_at
     WHERE NOT EXISTS (SELECT 1 FROM relay_assignment_migrations migration
         WHERE migration.user_id = d.user_id AND migration.relay_host_id = d.relay_host_id
           AND migration.completed_at IS NULL AND migration.aborted_at IS NULL)
       AND NOT EXISTS (SELECT 1 FROM relay_region_rehome_attempts attempt
         WHERE attempt.user_id = d.user_id AND attempt.relay_host_id = d.relay_host_id
           AND attempt.created_at > ?)
     ORDER BY d.user_id, d.relay_host_id, host.generation DESC
     LIMIT ?`, params)
	if err != nil {
		return IdleRegionalRehomeSelection{}, err
	}
	units := map[string]int64{}
	if len(rows) > 0 {
		units, err = sourceRequestUnits(ctx, input.Database, rows)
		if err != nil {
			return IdleRegionalRehomeSelection{}, err
		}
	}
	candidates := make([]IdleRegionalRehomeCandidate, 0)
	var stoppedAt *IdleRehomeHostCursor
	for _, row := range rows {
		if int64(len(candidates)) >= IdleRehomePageSize {
			return IdleRegionalRehomeSelection{Candidates: candidates, Cursor: stoppedAt, SkippedOffRegionSourceCells: skipped}, nil
		}
		sourceCellID := sqlText(row, "source_cell_id")
		sourceCell, present := sources[sourceCellID]
		if !present {
			continue
		}
		sourceUnits := units[hostKeyFromRow(row)]
		targets := targetsByRegion[sqlText(row, "preferred_region")]
		for _, target := range targets {
			if target.ReservedRequests+1+sourceUnits > target.CapacityRequests {
				continue
			}
			candidates = append(candidates, idleRehomeCandidate(row, sourceCell, target.CellID))
		}
		stoppedAt = &IdleRehomeHostCursor{UserID: sqlText(row, "user_id"), RelayHostID: sqlText(row, "relay_host_id")}
	}
	if int64(len(rows)) == IdleRehomePageSize {
		return IdleRegionalRehomeSelection{Candidates: candidates, Cursor: stoppedAt, SkippedOffRegionSourceCells: skipped}, nil
	}
	var cursor *IdleRehomeHostCursor
	if windowWasFull {
		cursor = &IdleRehomeHostCursor{UserID: sqlText(windowEnd, "user_id"), RelayHostID: sqlText(windowEnd, "relay_host_id")}
	}
	return IdleRegionalRehomeSelection{Candidates: candidates, Cursor: cursor, SkippedOffRegionSourceCells: skipped}, nil
}

func readRehomeCellInventory(ctx context.Context, input IdleRehomeSelectionInput) (map[string]IdleRehomeSourceCell, map[string][]IdleRehomeTargetCell, int64, error) {
	runtimeRows, err := input.Database.Query(ctx, `SELECT * FROM relay_cell_runtime`, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	safetyRows, err := input.Database.Query(ctx, `SELECT * FROM relay_cell_rehome_safety`, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	inventory, err := input.Database.Query(ctx, cellInventoryQuery, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	runtimes := make(map[string]database.SqlRow, len(runtimeRows))
	for _, row := range runtimeRows {
		runtimes[sqlText(row, "cell_id")] = row
	}
	safety := make(map[string]database.SqlRow, len(safetyRows))
	for _, row := range safetyRows {
		safety[sqlText(row, "cell_id")] = row
	}
	sources := make(map[string]IdleRehomeSourceCell)
	targetsByRegion := make(map[string][]IdleRehomeTargetCell)
	load := make(map[string]float64)
	var skipped int64
	for _, cell := range inventory {
		cellID := sqlText(cell, "cell_id")
		runtime, present := runtimes[cellID]
		if !present {
			continue
		}
		var safetyRow *database.SqlRow
		if value, present := safety[cellID]; present {
			safetyRow = &value
		}
		if input.CellIsClean == nil || !input.CellIsClean(safetyRow, runtime, input.Now) {
			continue
		}
		if sqlInt(cell, "enabled") != 1 ||
			sqlText(cell, "admission_state") != "general" ||
			cell["region"] == nil ||
			sqlInt(runtime, "ready") != 1 ||
			sqlInt(runtime, "last_heartbeat_at") <= input.Now-input.HeartbeatTTLMs ||
			cell["capability_incarnation"] == nil ||
			sqlText(cell, "capability_incarnation") != sqlText(runtime, "cell_incarnation") ||
			sqlInt(cell, "regional_rehome_protocol") < 3 {
			continue
		}
		region := sqlText(cell, "region")
		if RehomeSourceRegionAllowed(region, input.DirectorRegion) {
			sources[cellID] = IdleRehomeSourceCell{
				CellID:          cellID,
				Region:          region,
				CellIncarnation: sqlText(runtime, "cell_incarnation"),
				StartedAt:       sqlInt(runtime, "started_at"),
				CellURL:         sqlText(cell, "cell_url"),
			}
		} else {
			skipped++
		}
		if value, present := input.ConnectionHeadroom[cellID]; present && !value {
			continue
		}
		capacityRequests := sqlInt(cell, "capacity_requests")
		reservedRequests := sqlInt(cell, "reserved_requests")
		targetsByRegion[region] = append(targetsByRegion[region], IdleRehomeTargetCell{
			CellID:           cellID,
			CapacityRequests: capacityRequests,
			ReservedRequests: reservedRequests,
		})
		load[cellID] = float64(reservedRequests+sqlInt(runtime, "observed_requests")) / float64(capacityRequests)
	}
	for region := range targetsByRegion {
		targets := targetsByRegion[region]
		sort.SliceStable(targets, func(left, right int) bool {
			if load[targets[left].CellID] != load[targets[right].CellID] {
				return load[targets[left].CellID] < load[targets[right].CellID]
			}
			return targets[left].CellID < targets[right].CellID
		})
		targetsByRegion[region] = targets
	}
	return sources, targetsByRegion, skipped, nil
}

func sourceRequestUnits(ctx context.Context, db database.RelayDatabase, rows []database.SqlRow) (map[string]int64, error) {
	seen := make(map[string]bool)
	params := make([]any, 0)
	for _, row := range rows {
		key := hostKeyFromRow(row)
		if seen[key] {
			continue
		}
		seen[key] = true
		params = append(params, sqlText(row, "user_id"), sqlText(row, "relay_host_id"), sqlText(row, "source_cell_id"))
	}
	tuples := make([]string, len(seen))
	for index := range tuples {
		tuples[index] = "(?,?,?)"
	}
	sums, err := db.Query(ctx,
		`SELECT user_id, relay_host_id, COALESCE(SUM(request_units), 0) AS request_units
     FROM relay_assignment_activity_leases
     WHERE (user_id, relay_host_id, cell_id) IN (`+strings.Join(tuples, ",")+`)
     GROUP BY user_id, relay_host_id`, params)
	if err != nil {
		return nil, err
	}
	units := make(map[string]int64, len(sums))
	for _, row := range sums {
		units[hostKeyFromRow(row)] = sqlInt(row, "request_units")
	}
	return units, nil
}

func placeholders(count int) string {
	if count <= 0 {
		return ""
	}
	values := make([]string, count)
	for index := range values {
		values[index] = "?"
	}
	return strings.Join(values, ",")
}

func inlineRows(columns [][2]string, rows int) string {
	first := make([]string, len(columns))
	for index, column := range columns {
		first[index] = fmt.Sprintf("CAST(? AS %s) AS %s", column[1], column[0])
	}
	rest := make([]string, 0)
	for index := 1; index < rows; index++ {
		rest = append(rest, "UNION ALL SELECT "+placeholders(len(columns)))
	}
	return "SELECT " + strings.Join(first, ", ") + " " + strings.Join(rest, " ")
}

func hostKeyFromRow(row database.SqlRow) string {
	return sqlText(row, "user_id") + "\x00" + sqlText(row, "relay_host_id")
}

type idleRehomeRequestWire struct {
	V                     int64  `json:"v"`
	UserID                string `json:"userId"`
	RelayHostID           string `json:"relayHostId"`
	SourceCellID          string `json:"sourceCellId"`
	SourceCellIncarnation string `json:"sourceCellIncarnation"`
	SourceAssignmentEpoch int64  `json:"sourceAssignmentEpoch"`
	SourceGeneration      int64  `json:"sourceGeneration"`
	TargetCellID          string `json:"targetCellId"`
}

func idleRehomeCandidate(row database.SqlRow, source IdleRehomeSourceCell, targetCellID string) IdleRegionalRehomeCandidate {
	request := relaycontract.IdleRegionalRehomeRequest{
		V:                     1,
		UserID:                sqlText(row, "user_id"),
		RelayHostID:           sqlText(row, "relay_host_id"),
		SourceCellID:          source.CellID,
		SourceCellIncarnation: source.CellIncarnation,
		SourceAssignmentEpoch: sqlInt(row, "assignment_epoch"),
		SourceGeneration:      sqlInt(row, "generation"),
		TargetCellID:          targetCellID,
	}
	wire := idleRehomeRequestWire{
		V: request.V, UserID: request.UserID, RelayHostID: request.RelayHostID,
		SourceCellID: request.SourceCellID, SourceCellIncarnation: request.SourceCellIncarnation,
		SourceAssignmentEpoch: request.SourceAssignmentEpoch, SourceGeneration: request.SourceGeneration,
		TargetCellID: request.TargetCellID,
	}
	encoded, _ := json.Marshal(wire)
	prefix, _ := hex.DecodeString("0a1c5a9b197b4ea8b6f1f3bcaa3d712c")
	hasher := sha1.New()
	hasher.Write(prefix)
	hasher.Write(encoded)
	digest := hasher.Sum(nil)
	digest[6] = (digest[6] & 0x0f) | 0x50
	digest[8] = (digest[8] & 0x3f) | 0x80
	hexValue := hex.EncodeToString(digest[:16])
	attemptID := fmt.Sprintf("%s-%s-%s-%s-%s", hexValue[0:8], hexValue[8:12], hexValue[12:16], hexValue[16:20], hexValue[20:])
	request.AttemptID = attemptID
	return IdleRegionalRehomeCandidate{IdleRegionalRehomeRequest: request, SourceCellURL: source.CellURL}
}

var _ = bytes.Compare
