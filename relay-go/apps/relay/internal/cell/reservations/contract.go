package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-reserve-contract.ts.

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
)

// v1 director/cell booking wire: cell decides each seat before desktop
// assignment; ignore unknown fields for independent upgrades.

const (
	CELL_RESERVE_PATH = "/internal/reserve"
	CELL_DEMOTE_PATH  = "/internal/demote"

	CELL_RESERVE_MAX_ITEMS = 64
	CELL_RESERVE_TTL_MS    = 30_000
	CELL_INTAKE_BURST      = 20
)

var (
	relayHostIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)
	directorIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	errInvalidReserve  = errors.New("invalid_reserve_request")
	errInvalidDemote   = errors.New("invalid_demote_request")
)

// ReserveItem is one booking item.
type ReserveItem struct {
	UserID      string `json:"userId"`
	RelayHostID string `json:"relayHostId"`
	Epoch       int64  `json:"epoch"`
	TTLMs       int64  `json:"ttlMs"`
	// Sticky is the re-booking of a host seated here before this cell restarted:
	// no intake token.
	Sticky bool `json:"sticky,omitempty"`
}

// ReserveRequest is the v1 booking request.
type ReserveRequest struct {
	V          int64         `json:"v"`
	DirectorID string        `json:"directorId"`
	DryRun     bool          `json:"dryRun,omitempty"`
	Items      []ReserveItem `json:"items"`
}

// ReserveOutcomeKind is one cell booking answer.
type ReserveOutcomeKind string

const (
	ReserveOutcomeOK          ReserveOutcomeKind = "ok"
	ReserveOutcomeFull        ReserveOutcomeKind = "full"
	ReserveOutcomeIntake      ReserveOutcomeKind = "intake"
	ReserveOutcomeDraining    ReserveOutcomeKind = "draining"
	ReserveOutcomeOff         ReserveOutcomeKind = "off"
	ReserveOutcomeSeatedNewer ReserveOutcomeKind = "seated-newer"
)

// ReserveOutcome is one per-item answer.
type ReserveOutcome struct {
	Outcome ReserveOutcomeKind `json:"outcome"`
	Epoch   *int64             `json:"epoch,omitempty"`
}

// OKOutcome is the plain `{ outcome: 'ok' }` answer.
func OKOutcome() ReserveOutcome { return ReserveOutcome{Outcome: ReserveOutcomeOK} }

// FullOutcome is the plain `{ outcome: 'full' }` answer.
func FullOutcome() ReserveOutcome { return ReserveOutcome{Outcome: ReserveOutcomeFull} }

// IntakeOutcome is the plain `{ outcome: 'intake' }` answer.
func IntakeOutcome() ReserveOutcome { return ReserveOutcome{Outcome: ReserveOutcomeIntake} }

// DrainingOutcome is the plain `{ outcome: 'draining' }` answer.
func DrainingOutcome() ReserveOutcome { return ReserveOutcome{Outcome: ReserveOutcomeDraining} }

// OffOutcome is the plain `{ outcome: 'off' }` answer.
func OffOutcome() ReserveOutcome { return ReserveOutcome{Outcome: ReserveOutcomeOff} }

// SeatedNewerOutcome is the `{ outcome: 'seated-newer', epoch }` answer.
func SeatedNewerOutcome(epoch int64) ReserveOutcome {
	return ReserveOutcome{Outcome: ReserveOutcomeSeatedNewer, Epoch: &epoch}
}

// ReserveResult is one leniently parsed response result.
type ReserveResult struct {
	Outcome string
	Epoch   *int64
}

// ReserveResponse is the lenient response.
type ReserveResponse struct {
	Results []ReserveResult
}

// DemoteRequest names one seat exactly.
type DemoteRequest struct {
	V           int64  `json:"v"`
	UserID      string `json:"userId"`
	RelayHostID string `json:"relayHostId"`
	Epoch       int64  `json:"epoch"`
	JoinedAt    int64  `json:"joinedAt"`
}

// DemoteOutcome is one demote answer.
type DemoteOutcome string

const (
	DemoteOutcomeDemoted        DemoteOutcome = "demoted"
	DemoteOutcomeAlreadyDemoted DemoteOutcome = "already-demoted"
	DemoteOutcomeDraining       DemoteOutcome = "draining"
	DemoteOutcomeNotSeated      DemoteOutcome = "not-seated"
	DemoteOutcomeOff            DemoteOutcome = "off"
)

// ParseReserveRequest parses and validates a booking request.
func ParseReserveRequest(body []byte) (*ReserveRequest, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var request ReserveRequest
	if err := decoder.Decode(&request); err != nil {
		return nil, errInvalidReserve
	}
	if request.V != 1 || !directorIDPattern.MatchString(request.DirectorID) ||
		len(request.Items) < 1 || len(request.Items) > CELL_RESERVE_MAX_ITEMS {
		return nil, errInvalidReserve
	}
	for _, item := range request.Items {
		if !validReserveItem(item) {
			return nil, errInvalidReserve
		}
	}
	return &request, nil
}

func validReserveItem(item ReserveItem) bool {
	return item.UserID != "" && len(item.UserID) <= 256 &&
		relayHostIDPattern.MatchString(item.RelayHostID) &&
		item.Epoch > 0 &&
		item.TTLMs > 0 && item.TTLMs <= CELL_RESERVE_TTL_MS
}

// ParseReserveResponse parses the lenient booking answer.
func ParseReserveResponse(body []byte) (*ReserveResponse, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	if value, ok := numberValue(raw["v"]); !ok || value != 1 {
		return nil, errInvalidReserve
	}
	items, ok := raw["results"].([]any)
	if !ok {
		return nil, errInvalidReserve
	}
	results := make([]ReserveResult, 0, len(items))
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, errInvalidReserve
		}
		outcome, ok := object["outcome"].(string)
		if !ok {
			return nil, errInvalidReserve
		}
		result := ReserveResult{Outcome: outcome}
		if epochValue, present := object["epoch"]; present {
			epoch, ok := numberValue(epochValue)
			if !ok {
				return nil, errInvalidReserve
			}
			result.Epoch = &epoch
		}
		results = append(results, result)
	}
	return &ReserveResponse{Results: results}, nil
}

// ParseDemoteRequest parses and validates a demote request.
func ParseDemoteRequest(body []byte) (*DemoteRequest, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var request DemoteRequest
	if err := decoder.Decode(&request); err != nil {
		return nil, errInvalidDemote
	}
	if request.V != 1 || request.UserID == "" || len(request.UserID) > 256 ||
		!relayHostIDPattern.MatchString(request.RelayHostID) ||
		request.Epoch <= 0 || request.JoinedAt < 0 {
		return nil, errInvalidDemote
	}
	return &request, nil
}

// ParseDemoteResponse parses the lenient demote answer.
func ParseDemoteResponse(body []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return "", err
	}
	if value, ok := numberValue(raw["v"]); !ok || value != 1 {
		return "", errInvalidDemote
	}
	outcome, ok := raw["outcome"].(string)
	if !ok {
		return "", errInvalidDemote
	}
	return outcome, nil
}

func numberValue(value any) (int64, bool) {
	switch parsed := value.(type) {
	case json.Number:
		number, err := parsed.Int64()
		if err != nil {
			return 0, false
		}
		return number, true
	case float64:
		if parsed != float64(int64(parsed)) {
			return 0, false
		}
		return int64(parsed), true
	case int64:
		return parsed, true
	case int:
		return int64(parsed), true
	}
	return 0, false
}
