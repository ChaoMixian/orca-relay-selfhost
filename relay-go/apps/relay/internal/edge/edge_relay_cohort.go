// Port of cloud/apps/relay/src/edge-relay-cohort.ts: edge cohort membership,
// move errors, epoch floor and the relay_devices row mapping shared by the
// director's edge moves.

package edge

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"unicode/utf16"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// EdgeRelayConfig mirrors EdgeRelayConfig from the TypeScript.
type EdgeRelayConfig struct {
	CellURL string
	// Present: phase 2 (host data in the edge's objects); director -> edge
	// admin calls use it.
	AdminSigningKey []byte
	// Share of hosts (by hash of relayHostId) in the edge cohort, 0-100: the
	// boot default, which a runtime rolloutPermille replaces.
	RolloutPercent int64
	// Runtime control (director/edge.json), read on every call; absent means
	// the defaults.
	Control    func() EdgeControlFlags
	AllowHosts map[string]struct{}
	// Accounts (relay token `sub`) whose hosts all join, e.g. the team's own
	// accounts.
	AllowUsers map[string]struct{}
	DenyHosts  map[string]struct{}
	// Regions whose hosts may join the cohort, by the region the host asked
	// for.
	Regions map[relaycontract.RelayRegion]struct{}
	// How long the edge's export must keep failing (unavailable) before a
	// leaving host is placed without it; default EDGE_EXPORT_SKIP_AFTER_MS, 0
	// skips on the first failure.
	ExportSkipAfterMs *int64
}

const (
	// EDGE_EXPORT_SKIP_AFTER_MS: an edge outage must not strand every leaving
	// host on 503s. After this long of nothing but failed exports, a leaving
	// host keeps its Postgres devices and is placed anyway.
	EDGE_EXPORT_SKIP_AFTER_MS int64 = 120_000
	// EDGE_EXPORT_FAILURE_GAP_MS: export failures further apart than this are
	// not one outage (see EdgeAssignments.LeaveEdge).
	EDGE_EXPORT_FAILURE_GAP_MS int64 = 30_000
)

// edgeCohortHash hashes `edge-cohort:${relayHostId}` and reads the first
// uint32 big-endian, like createHash('sha256').digest().readUInt32BE(0).
func edgeCohortHash(relayHostID string) uint32 {
	digest := sha256.Sum256([]byte("edge-cohort:" + relayHostID))
	return binary.BigEndian.Uint32(digest[:4])
}

// EdgeCohortBucket mirrors edgeCohortBucket.
func EdgeCohortBucket(relayHostID string) int64 {
	return int64(edgeCohortHash(relayHostID) % 100)
}

// edgeCohortBucketPermille: the percent bucket times ten plus a digit from the
// hash's higher part, so for every percent P a host is under P x 10 permille
// exactly when it is under P percent.
func edgeCohortBucketPermille(relayHostID string) int64 {
	hash := edgeCohortHash(relayHostID)
	return int64(hash%100)*10 + int64((hash/100)%10)
}

// EdgeCohortRegion carries the TypeScript parameter `RelayRegion | undefined |
// 'any'`. Any skips the region scope.
type EdgeCohortRegion struct {
	Any    bool
	Region *relaycontract.RelayRegion
}

// EdgeAnyRegion is the `'any'` scope.
var EdgeAnyRegion = EdgeCohortRegion{Any: true}

// EdgeRequestedRegion is a concrete region, which may be absent.
func EdgeRequestedRegion(region *relaycontract.RelayRegion) EdgeCohortRegion {
	return EdgeCohortRegion{Region: region}
}

func controlFlags(config *EdgeRelayConfig) EdgeControlFlags {
	if config == nil || config.Control == nil {
		return EDGE_CONTROL_DEFAULTS
	}
	return config.Control()
}

// InEdgeCohort mirrors inEdgeCohort. Mode off or down empties the cohort.
// Otherwise deny wins, then host allow, then region scope; within the region,
// account allow or the rollout share.
func InEdgeCohort(config *EdgeRelayConfig, relayHostID string, region EdgeCohortRegion, userID *string) bool {
	if config == nil {
		return false
	}
	flags := controlFlags(config)
	if flags.Mode != EdgeControlModeOn {
		return false
	}
	if _, denied := config.DenyHosts[relayHostID]; denied {
		return false
	}
	if _, allowed := config.AllowHosts[relayHostID]; allowed {
		return true
	}
	if !region.Any {
		requested := relaycontract.RELAY_DEFAULT_REGION
		if region.Region != nil {
			requested = *region.Region
		}
		if _, inScope := config.Regions[requested]; !inScope {
			return false
		}
	}
	if userID != nil {
		if _, allowed := config.AllowUsers[*userID]; allowed {
			return true
		}
	}
	return edgeCohortBucketPermille(relayHostID) < edgeRolloutPermille(config.RolloutPercent, flags)
}

// MayBeOnEdge mirrors mayBeOnEdge: whether the host's assignment row may be on
// the edge, so an ask that is not moving it there must read the row (leave)
// first. Unset leaveCeilingPermille means every host may. Mode is ignored.
func MayBeOnEdge(config *EdgeRelayConfig, relayHostID string, userID *string) bool {
	if config == nil {
		return false
	}
	flags := controlFlags(config)
	if flags.LeaveCeilingPermille == nil {
		return true
	}
	if _, allowed := config.AllowHosts[relayHostID]; allowed {
		return true
	}
	if _, denied := config.DenyHosts[relayHostID]; denied {
		return true
	}
	if userID != nil {
		if _, allowed := config.AllowUsers[*userID]; allowed {
			return true
		}
	}
	ceiling := *flags.LeaveCeilingPermille
	if rollout := edgeRolloutPermille(config.RolloutPercent, flags); rollout > ceiling {
		ceiling = rollout
	}
	if env := config.RolloutPercent * 10; env > ceiling {
		ceiling = env
	}
	return edgeCohortBucketPermille(relayHostID) < ceiling
}

// EdgeMoveBusyError: another director holds the host's row, or the host is on
// the edge and cannot leave yet.
type EdgeMoveBusyError struct{}

func (e *EdgeMoveBusyError) Error() string { return "relay_edge_move_busy" }

// EDGE_MOVE_BUSY_RETRY_AFTER_SECONDS mirrors the constant.
const EDGE_MOVE_BUSY_RETRY_AFTER_SECONDS int64 = 2

// EDGE_LOCKED_CALLS_MAX: edge admin calls one director may have in flight
// while it holds assignment row locks (pushes of moves).
const EDGE_LOCKED_CALLS_MAX int64 = 8

// EdgeMoveDeferredError: the move cannot happen on this ask (old-cell units
// still held, the edge did not take the push, or this director already has
// EDGE_LOCKED_CALLS_MAX pushes in flight) and nothing changed.
type EdgeMoveDeferredError struct {
	Reason string
}

func (e *EdgeMoveDeferredError) Error() string {
	return "relay_edge_move_deferred:" + e.Reason
}

// Identity is assignment.AssignmentIdentity.
type Identity = assignment.AssignmentIdentity

// RelayAssignment is assignment.RelayAssignment.
type RelayAssignment = assignment.RelayAssignment

// EpochSource is the shadow-seat directory mapEpochFloor reads. The
// assignment package's concrete ShadowSeatDirectory satisfies it.
type EpochSource interface {
	SeatsOf(userID string, relayHostID string) []assignment.ShadowSeat
	RecentlyLeftOf(userID string, relayHostID string, now int64) []assignment.RecentlyLeftSeat
	BookingOf(userID string, relayHostID string) *assignment.BookedJoin
}

// MapEpochFloor: highest epoch the director's seat map knows for the host, so
// an edge epoch is minted above every epoch a reserve cell or a phone may
// already hold.
func MapEpochFloor(source EpochSource, identity Identity, now int64) int64 {
	if source == nil {
		return 0
	}
	floor := int64(0)
	for _, seat := range source.SeatsOf(identity.UserID, identity.RelayHostID) {
		if seat.Epoch > floor {
			floor = seat.Epoch
		}
	}
	for _, entry := range source.RecentlyLeftOf(identity.UserID, identity.RelayHostID, now) {
		if entry.Epoch > floor {
			floor = entry.Epoch
		}
	}
	if booking := source.BookingOf(identity.UserID, identity.RelayHostID); booking != nil && booking.Epoch > floor {
		floor = booking.Epoch
	}
	return floor
}

// DEVICE_COLUMNS mirrors the TS constant.
var DEVICE_COLUMNS = []string{
	"user_id",
	"relay_host_id",
	"relay_device_id",
	"current_hash",
	"current_version",
	"current_expires_at",
	"grace_hash",
	"grace_version",
	"grace_expires_at",
	"revoked_at",
	"updated_at",
}

var numericDeviceColumns = map[string]struct{}{
	"current_version":    {},
	"current_expires_at": {},
	"grace_version":      {},
	"grace_expires_at":   {},
	"revoked_at":         {},
	"updated_at":         {},
}

// ExportedDevice is the strict ExportedDeviceSchema shape.
type ExportedDevice struct {
	UserID           string
	RelayHostID      string
	RelayDeviceID    string
	CurrentHash      string
	CurrentVersion   int64
	CurrentExpiresAt int64
	GraceHash        *string
	GraceVersion     *int64
	GraceExpiresAt   *int64
	RevokedAt        *int64
	UpdatedAt        int64
}

// ErrInvalidExportedDevice mirrors the ZodError ExportedDeviceSchema.parse
// raises for an object that does not match.
var ErrInvalidExportedDevice = errors.New("invalid_exported_device")

// ParseExportedDevice validates one strict ExportedDeviceSchema object.
func ParseExportedDevice(raw json.RawMessage) (ExportedDevice, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ExportedDevice{}, ErrInvalidExportedDevice
	}
	known := map[string]struct{}{
		"user_id": {}, "relay_host_id": {}, "relay_device_id": {}, "current_hash": {},
		"current_version": {}, "current_expires_at": {}, "grace_hash": {}, "grace_version": {},
		"grace_expires_at": {}, "revoked_at": {}, "updated_at": {},
	}
	for key := range fields {
		if _, ok := known[key]; !ok {
			return ExportedDevice{}, ErrInvalidExportedDevice
		}
	}
	var device ExportedDevice
	var err error
	if device.UserID, err = schemaString(fields, "user_id", 1, 0); err != nil {
		return ExportedDevice{}, err
	}
	if device.RelayHostID, err = schemaString(fields, "relay_host_id", 0, 0); err != nil {
		return ExportedDevice{}, err
	}
	if device.RelayDeviceID, err = schemaString(fields, "relay_device_id", 1, 128); err != nil {
		return ExportedDevice{}, err
	}
	if device.CurrentHash, err = schemaString(fields, "current_hash", 1, 256); err != nil {
		return ExportedDevice{}, err
	}
	if device.CurrentVersion, err = schemaMillis(fields, "current_version", false); err != nil {
		return ExportedDevice{}, err
	}
	if device.CurrentExpiresAt, err = schemaMillis(fields, "current_expires_at", false); err != nil {
		return ExportedDevice{}, err
	}
	if device.GraceHash, err = schemaNullableString(fields, "grace_hash", 1, 256); err != nil {
		return ExportedDevice{}, err
	}
	graceVersion, err := schemaMillis(fields, "grace_version", true)
	if err != nil {
		return ExportedDevice{}, err
	}
	if value, present := fields["grace_version"]; !present || isJSONNull(value) {
		device.GraceVersion = nil
	} else {
		device.GraceVersion = &graceVersion
	}
	graceExpires, err := schemaMillis(fields, "grace_expires_at", true)
	if err != nil {
		return ExportedDevice{}, err
	}
	if value, present := fields["grace_expires_at"]; !present || isJSONNull(value) {
		device.GraceExpiresAt = nil
	} else {
		device.GraceExpiresAt = &graceExpires
	}
	revokedAt, err := schemaMillis(fields, "revoked_at", true)
	if err != nil {
		return ExportedDevice{}, err
	}
	if value, present := fields["revoked_at"]; !present || isJSONNull(value) {
		device.RevokedAt = nil
	} else {
		device.RevokedAt = &revokedAt
	}
	if device.UpdatedAt, err = schemaMillis(fields, "updated_at", false); err != nil {
		return ExportedDevice{}, err
	}
	return device, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return string(raw) == "null"
}

func schemaString(fields map[string]json.RawMessage, key string, minLength, maxLength int) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", ErrInvalidExportedDevice
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", ErrInvalidExportedDevice
	}
	length := utf16Length(value)
	if length < minLength || (maxLength > 0 && length > maxLength) {
		return "", ErrInvalidExportedDevice
	}
	return value, nil
}

func schemaNullableString(fields map[string]json.RawMessage, key string, minLength, maxLength int) (*string, error) {
	raw, ok := fields[key]
	if !ok {
		return nil, ErrInvalidExportedDevice
	}
	if isJSONNull(raw) {
		return nil, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, ErrInvalidExportedDevice
	}
	length := utf16Length(value)
	if length < minLength || (maxLength > 0 && length > maxLength) {
		return nil, ErrInvalidExportedDevice
	}
	return &value, nil
}

// schemaMillis validates z.number().int().nonnegative(), nullable when asked.
func schemaMillis(fields map[string]json.RawMessage, key string, nullable bool) (int64, error) {
	raw, ok := fields[key]
	if !ok {
		return 0, ErrInvalidExportedDevice
	}
	if isJSONNull(raw) {
		if nullable {
			return 0, nil
		}
		return 0, ErrInvalidExportedDevice
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return 0, ErrInvalidExportedDevice
	}
	value, err := number.Float64()
	if err != nil || math.IsInf(value, 0) || math.IsNaN(value) || value != math.Trunc(value) || value < 0 {
		return 0, ErrInvalidExportedDevice
	}
	return int64(value), nil
}

func utf16Length(value string) int {
	length := 0
	for _, r := range value {
		length += len(utf16.Encode([]rune{r}))
	}
	return length
}

// requestUnits mirrors requestUnits over an assignment row.
func requestUnits(row map[string]any) (int64, error) {
	total := int64(0)
	for _, column := range []struct {
		name   string
		factor int64
	}{
		{"reserved_controls", 1},
		{"reserved_splices", 2},
		{"reserved_invites", 1},
		{"pending_installs", 1},
		{"pending_confirmations", 1},
		{"migration_leases", 1},
	} {
		value, err := integer(row, column.name)
		if err != nil {
			return 0, err
		}
		total += column.factor * value
	}
	return total, nil
}

// EdgeDeviceRow is one relay_devices row, numbers as numbers.
type EdgeDeviceRow struct {
	UserID           string  `json:"user_id"`
	RelayHostID      string  `json:"relay_host_id"`
	RelayDeviceID    string  `json:"relay_device_id"`
	CurrentHash      string  `json:"current_hash"`
	CurrentVersion   int64   `json:"current_version"`
	CurrentExpiresAt int64   `json:"current_expires_at"`
	GraceHash        *string `json:"grace_hash"`
	GraceVersion     *int64  `json:"grace_version"`
	GraceExpiresAt   *int64  `json:"grace_expires_at"`
	RevokedAt        *int64  `json:"revoked_at"`
	UpdatedAt        int64   `json:"updated_at"`
}

// deviceRow mirrors deviceRow: every DEVICE_COLUMNS value, null as null and
// numeric columns as integers.
func deviceRow(row map[string]any) (EdgeDeviceRow, error) {
	var device EdgeDeviceRow
	for _, column := range DEVICE_COLUMNS {
		value, present := row[column]
		if !present || value == nil {
			continue
		}
		if _, numeric := numericDeviceColumns[column]; numeric {
			parsed, err := integer(row, column)
			if err != nil {
				return EdgeDeviceRow{}, err
			}
			switch column {
			case "current_version":
				device.CurrentVersion = parsed
			case "current_expires_at":
				device.CurrentExpiresAt = parsed
			case "grace_version":
				device.GraceVersion = &parsed
			case "grace_expires_at":
				device.GraceExpiresAt = &parsed
			case "revoked_at":
				device.RevokedAt = &parsed
			case "updated_at":
				device.UpdatedAt = parsed
			}
			continue
		}
		parsed, ok := value.(string)
		if !ok {
			return EdgeDeviceRow{}, fmt.Errorf("invalid_%s", column)
		}
		switch column {
		case "user_id":
			device.UserID = parsed
		case "relay_host_id":
			device.RelayHostID = parsed
		case "relay_device_id":
			device.RelayDeviceID = parsed
		case "current_hash":
			device.CurrentHash = parsed
		case "grace_hash":
			device.GraceHash = &parsed
		}
	}
	return device, nil
}

// integer mirrors integer(row, field): Number(value), safe integer or throw.
func integer(row map[string]any, field string) (int64, error) {
	value, ok := integerValue(row[field])
	if !ok {
		return 0, fmt.Errorf("invalid_%s", field)
	}
	return value, nil
}

// text mirrors text(row, field): a string or throw.
func text(row map[string]any, field string) (string, error) {
	value, ok := row[field].(string)
	if !ok {
		return "", fmt.Errorf("invalid_%s", field)
	}
	return value, nil
}

// integerValue mirrors Number(value) plus Number.isSafeInteger.
func integerValue(value any) (int64, bool) {
	const maxSafeInteger = int64(1<<53 - 1)
	switch typed := value.(type) {
	case nil:
		return 0, false
	case int:
		return int64(typed), true
	case int8:
		return int64(typed), true
	case int16:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	case uint:
		if uint64(typed) > uint64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case uint8:
		return int64(typed), true
	case uint16:
		return int64(typed), true
	case uint32:
		return int64(typed), true
	case uint64:
		if typed > uint64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case float64:
		if math.IsInf(typed, 0) || math.IsNaN(typed) || typed != math.Trunc(typed) || math.Abs(typed) > float64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case float32:
		value := float64(typed)
		if math.IsInf(value, 0) || math.IsNaN(value) || value != math.Trunc(value) || math.Abs(value) > float64(maxSafeInteger) {
			return 0, false
		}
		return int64(value), true
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

// deviceValues returns the DEVICE_COLUMNS values for an exported device, in
// order, mirroring DEVICE_COLUMNS.map((column) => device[column]).
func (device ExportedDevice) values() []any {
	values := make([]any, 0, len(DEVICE_COLUMNS))
	for _, column := range DEVICE_COLUMNS {
		switch column {
		case "user_id":
			values = append(values, device.UserID)
		case "relay_host_id":
			values = append(values, device.RelayHostID)
		case "relay_device_id":
			values = append(values, device.RelayDeviceID)
		case "current_hash":
			values = append(values, device.CurrentHash)
		case "current_version":
			values = append(values, device.CurrentVersion)
		case "current_expires_at":
			values = append(values, device.CurrentExpiresAt)
		case "grace_hash":
			values = append(values, derefString(device.GraceHash))
		case "grace_version":
			values = append(values, derefInt(device.GraceVersion))
		case "grace_expires_at":
			values = append(values, derefInt(device.GraceExpiresAt))
		case "revoked_at":
			values = append(values, derefInt(device.RevokedAt))
		case "updated_at":
			values = append(values, device.UpdatedAt)
		}
	}
	return values
}

func derefString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func derefInt(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}
