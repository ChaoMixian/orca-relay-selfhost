package seats

// Port of cloud/apps/relay/src/cell/seats/cell-seat-feed-route.ts.

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
)

// CellSeatFeedRouteConfig is the config subset the feed route reads.
type CellSeatFeedRouteConfig struct {
	Role                         string
	CellID                       string
	RehomeAudience               string
	RehomeDirectorServiceAccount string
}

// ReserveIntake is the reserve token bucket's feed shape.
type ReserveIntake struct {
	PerSec float64
	Burst  float64
	Tokens float64
}

// ReserveCounts is the reserve book's snapshot for the feed.
type ReserveCounts struct {
	Bookings int64
	Intake   ReserveIntake
}

// RuntimeCounts is the runtime slice the feed reads.
type RuntimeCounts struct {
	Controls                int64
	EnforcedConnectionUnits int64
}

// CellSeatFeedRouteInput supplies the feed data.
type CellSeatFeedRouteInput struct {
	VerifyRegionalRehomeToken func(ctx context.Context, token string) (bool, error)
	CellIncarnation           string
	SeatFeed                  func(sinceSeq *int64) CellSeatFeedPage
	IsDraining                func() bool
	RuntimeCounts             func() RuntimeCounts
	CellFlags                 func() controlflags.AppliedControlFlags[controlflags.CellFlags]
	OnReserverPoll            func()
	AdmitModeEffective        func() string
	AdmitModeRaw              func() string
	ReserveCounts             func() *ReserveCounts
	PlacementCeiling          *int64
	Now                       func() int64
}

// RegisterCellSeatFeedRoute registers GET /v1/admin/cell-seats.
func RegisterCellSeatFeedRoute(mux *http.ServeMux, config CellSeatFeedRouteConfig, input CellSeatFeedRouteInput) {
	mux.HandleFunc("/v1/admin/cell-seats", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeFeedNotFound(writer)
			return
		}
		if config.Role != "cell" || input.SeatFeed == nil || input.CellIncarnation == "" {
			writeJSONResponse(writer, http.StatusNotFound, map[string]any{"error": "cell_only"})
			return
		}
		if config.RehomeAudience == "" || config.RehomeDirectorServiceAccount == "" {
			writeJSONResponse(writer, http.StatusNotFound, map[string]any{"error": "seat_feed_unavailable"})
			return
		}
		bearer := readBearerToken(request.Header.Get("Authorization"))
		authorized := false
		if bearer != "" && input.VerifyRegionalRehomeToken != nil {
			ok, err := input.VerifyRegionalRehomeToken(request.Context(), bearer)
			if err == nil {
				authorized = ok
			}
		}
		if !authorized {
			writeJSONResponse(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
			return
		}
		query := request.URL.Query()
		if query.Get("reserver") == "1" && input.OnReserverPoll != nil {
			input.OnReserverPoll()
		}
		cursor, invalid := ParseCellSeatCursor(query.Get("since"))
		if invalid {
			writeJSONResponse(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		var sinceSeq *int64
		if cursor != nil && cursor.Incarnation == input.CellIncarnation {
			value := cursor.Seq
			sinceSeq = &value
		}
		page := input.SeatFeed(sinceSeq)
		var controls, units int64
		if input.RuntimeCounts != nil {
			runtime := input.RuntimeCounts()
			controls = runtime.Controls
			units = runtime.EnforcedConnectionUnits
		}
		var reserve *ReserveCounts
		if input.ReserveCounts != nil {
			reserve = input.ReserveCounts()
		}
		counts := map[string]any{
			"controls": controls,
			// The feed's own view: a reader that applied every change holds
			// exactly this many. `controls` drops when a socket starts closing,
			// `seats` when its close lands.
			"seats": page.Seats,
		}
		if reserve != nil && input.PlacementCeiling != nil {
			counts["bookings"] = reserve.Bookings
			// Every unit the ledger counts against the ceiling, bookings and
			// phones included.
			counts["units"] = units
			counts["ceiling"] = *input.PlacementCeiling
		}
		now := time.Now().UnixMilli()
		if input.Now != nil {
			now = input.Now()
		}
		draining := false
		if input.IsDraining != nil {
			draining = input.IsDraining()
		}
		response := map[string]any{
			"v":           1,
			"cellId":      config.CellID,
			"incarnation": input.CellIncarnation,
			"at":          now,
			"draining":    draining,
			"counts":      counts,
		}
		if reserve != nil {
			response["intake"] = map[string]any{
				"perSec": reserve.Intake.PerSec,
				"burst":  reserve.Intake.Burst,
				"tokens": reserve.Intake.Tokens,
			}
		}
		if input.CellFlags != nil {
			response["flagsApplied"] = input.CellFlags()
		}
		if input.AdmitModeEffective != nil {
			response["admitModeEffective"] = input.AdmitModeEffective()
		}
		if input.AdmitModeRaw != nil {
			response["admitModeRaw"] = input.AdmitModeRaw()
		}
		pageMap := map[string]any{"seq": page.Seq}
		if page.IsFull {
			full := page.Full
			if full == nil {
				full = []CellSeat{}
			}
			recentlyLeft := page.RecentlyLeft
			if recentlyLeft == nil {
				recentlyLeft = []RecentlyLeftCellSeat{}
			}
			pageMap["full"] = full
			pageMap["recentlyLeft"] = recentlyLeft
		} else {
			changes := page.Changes
			if changes == nil {
				changes = []CellSeatChange{}
			}
			pageMap["changes"] = changes
			pageMap["more"] = page.More
		}
		for key, value := range pageMap {
			response[key] = value
		}
		writeJSONResponse(writer, http.StatusOK, response)
	})
}

var feedBearerPattern = regexp.MustCompile(`^Bearer ([^\s]+)$`)

func readBearerToken(value string) string {
	match := feedBearerPattern.FindStringSubmatch(value)
	if match == nil {
		return ""
	}
	return match[1]
}

// writeFeedNotFound matches Hono's default not-found handler for a method mismatch.
func writeFeedNotFound(writer http.ResponseWriter) {
	writer.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	writer.WriteHeader(http.StatusNotFound)
	_, _ = writer.Write([]byte("404 Not Found"))
}

func writeJSONResponse(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
