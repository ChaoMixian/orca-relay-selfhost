package seats

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCellSeatLogPagesAndCursor(t *testing.T) {
	now := int64(1_000)
	log := NewCellSeatLog(2, func() int64 { return now })
	state := "active"
	log.Append(CellSeatChange{Kind: "join", UserID: "u", RelayHostID: "h1", Epoch: 1, Generation: 1, State: &state, At: 10})
	log.Append(CellSeatChange{Kind: "join", UserID: "u", RelayHostID: "h2", Epoch: 1, Generation: 1, State: &state, At: 11})
	log.Append(CellSeatChange{Kind: "leave", UserID: "u", RelayHostID: "h1", Epoch: 1, Generation: 1, At: 12})
	if log.SeatCount() != 1 {
		t.Fatalf("seat count = %d", log.SeatCount())
	}
	full := log.Read(nil)
	if !full.IsFull || len(full.Full) != 1 || full.Seq != 3 {
		t.Fatalf("full = %+v", full)
	}
	page := log.Read(new(int64(1)))
	if page.IsFull || len(page.Changes) != 2 || page.Seq != 3 || page.More {
		t.Fatalf("page = %+v", page)
	}
	if left := log.RecentlyLeftOf("u", "h1"); left == nil || left.At != 12 {
		t.Fatalf("recently left = %+v", left)
	}
	now += CELL_RECENT_SEAT_MS
	if left := log.RecentlyLeftOf("u", "h1"); left != nil {
		t.Fatalf("expired recently left = %+v", left)
	}
}

func TestParseCellSeatCursor(t *testing.T) {
	if cursor, invalid := ParseCellSeatCursor(""); cursor != nil || invalid {
		t.Fatal("empty cursor should be absent")
	}
	cursor, invalid := ParseCellSeatCursor("inc-1:42")
	if invalid || cursor == nil || cursor.Incarnation != "inc-1" || cursor.Seq != 42 {
		t.Fatalf("cursor = %+v invalid=%v", cursor, invalid)
	}
	for _, value := range []string{"inc:1:2", "inc:", ":1", "inc:1234567890123456", "inc with space:1"} {
		if _, invalid := ParseCellSeatCursor(value); !invalid {
			t.Fatalf("expected invalid for %q", value)
		}
	}
}

func feedResponse(cellID string, seq int64, incarnation string) *SeatFeedResponse {
	return &SeatFeedResponse{CellID: cellID, Incarnation: incarnation, Seq: seq}
}

func TestShadowSeatDirectoryAppliesFullThenDelta(t *testing.T) {
	directory := NewShadowSeatDirectory()
	directory.SetCells([]string{"cell-a"}, nil, nil)
	state := "active"
	directory.Apply("cell-a", SeatFeedResponse{
		CellID:      "cell-a",
		Incarnation: "inc-1",
		Seq:         2,
		Full: []SeatFeedSeat{
			{UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 1, State: state, JoinedAt: 1},
			{UserID: "u", RelayHostID: "h2", Epoch: 3, Generation: 1, State: state, JoinedAt: 1},
		},
	}, 10, 10)
	if len(directory.SeatsOf("u", "h1")) != 1 {
		t.Fatal("missing seat after full")
	}
	if since, ok := directory.Since("cell-a"); !ok || since != "inc-1:2" {
		t.Fatalf("since = %q %v", since, ok)
	}
	if !directory.IsComplete() {
		t.Fatal("directory should be complete")
	}
	directory.Apply("cell-a", SeatFeedResponse{
		CellID:      "cell-a",
		Incarnation: "inc-1",
		Seq:         5,
		Changes: []CellSeatChange{
			{Seq: 3, Kind: "leave", UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 1, At: 53},
			{Seq: 4, Kind: "join", UserID: "u", RelayHostID: "h3", Epoch: 3, Generation: 1, At: 54},
			{Seq: 5, Kind: "drain-only", UserID: "u", RelayHostID: "h2", Epoch: 3, Generation: 1, At: 55},
		},
	}, 11, 11)
	if seats := directory.SeatsOf("u", "h1"); len(seats) != 0 {
		t.Fatalf("leave did not remove: %+v", seats)
	}
	if seats := directory.SeatsOf("u", "h2"); len(seats) != 1 || seats[0].State != "drain-only" {
		t.Fatalf("drain-only = %+v", seats)
	}
	if seats := directory.SeatsOf("u", "h3"); len(seats) != 1 || seats[0].CellID != "cell-a" {
		t.Fatalf("join = %+v", seats)
	}
	if left := directory.RecentlyLeftOf("u", "h1", 11); len(left) != 1 || left[0].CellID != "cell-a" {
		t.Fatalf("recently left = %+v", left)
	}
}

func TestShadowSeatDirectoryResyncsOnIncarnationAndCursorGap(t *testing.T) {
	directory := NewShadowSeatDirectory()
	directory.SetCells([]string{"cell-a"}, nil, nil)
	directory.Apply("cell-a", SeatFeedResponse{
		CellID:      "cell-a",
		Incarnation: "inc-1",
		Seq:         2,
		Full:        []SeatFeedSeat{{UserID: "u", RelayHostID: "h1", Epoch: 1, Generation: 1, State: "active", JoinedAt: 1}},
	}, 10, 10)
	directory.Apply("cell-a", SeatFeedResponse{
		CellID:      "cell-a",
		Incarnation: "inc-2",
		Seq:         1,
		Full:        []SeatFeedSeat{{UserID: "u", RelayHostID: "h2", Epoch: 1, Generation: 1, State: "active", JoinedAt: 2}},
	}, 11, 11)
	if seats := directory.SeatsOf("u", "h1"); len(seats) != 0 {
		t.Fatalf("old incarnation seat = %+v", seats)
	}
	left := directory.RecentlyLeftOf("u", "h1", 11)
	if len(left) != 1 || !left[0].Resync {
		t.Fatalf("resync left = %+v", left)
	}
	if since, ok := directory.Since("cell-a"); !ok || since != "inc-2:1" {
		t.Fatalf("since = %q %v", since, ok)
	}
	directory.Apply("cell-a", SeatFeedResponse{
		CellID:      "cell-a",
		Incarnation: "inc-2",
		Seq:         9,
		Changes:     []CellSeatChange{{Seq: 9, Kind: "join", UserID: "u", RelayHostID: "h9", Epoch: 1, Generation: 1, At: 9}},
	}, 12, 12)
	if _, ok := directory.Since("cell-a"); ok {
		t.Fatal("cursor should reset after gap")
	}
	if state := directory.CellState("cell-a"); state == nil || state.LastFailure == nil || *state.LastFailure != "cursor_gap" {
		t.Fatalf("state = %+v", state)
	}
}

func TestShadowSeatDirectoryGenerationRules(t *testing.T) {
	directory := NewShadowSeatDirectory()
	directory.SetCells([]string{"cell-a"}, nil, nil)
	directory.Apply("cell-a", SeatFeedResponse{
		CellID: "cell-a", Incarnation: "inc", Seq: 1,
		Full: []SeatFeedSeat{{UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 2, State: "active", JoinedAt: 1}},
	}, 10, 10)
	directory.Apply("cell-a", SeatFeedResponse{
		CellID: "cell-a", Incarnation: "inc", Seq: 3,
		Changes: []CellSeatChange{
			{Seq: 2, Kind: "leave", UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 1, At: 2},
			{Seq: 3, Kind: "drain-only", UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 2, At: 3},
		},
	}, 11, 11)
	if seats := directory.SeatsOf("u", "h1"); len(seats) != 1 || seats[0].State != "drain-only" {
		t.Fatalf("seats = %+v", seats)
	}
	directory.Apply("cell-a", SeatFeedResponse{
		CellID: "cell-a", Incarnation: "inc", Seq: 4,
		Changes: []CellSeatChange{{Seq: 4, Kind: "active", UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 1, At: 4}},
	}, 12, 12)
	if seats := directory.SeatsOf("u", "h1"); len(seats) != 1 || seats[0].State != "drain-only" {
		t.Fatalf("older active changed seat: %+v", seats)
	}
}

func TestShadowSeatDirectoryReportsOutrankedOnce(t *testing.T) {
	directory := NewShadowSeatDirectory()
	directory.SetCells([]string{"cell-a", "cell-b"}, nil, nil)
	var outranked []OutrankedSeat
	directory.OnOutranked = func(seat OutrankedSeat) { outranked = append(outranked, seat) }
	reserve := &SeatFeedFlagsApplied{Generation: 3, Flags: map[string]any{"admitMode": "reserve"}}
	directory.Apply("cell-a", SeatFeedResponse{
		CellID: "cell-a", Incarnation: "inc-a", Seq: 1, FlagsApplied: reserve,
		Full: []SeatFeedSeat{{UserID: "u", RelayHostID: "h1", Epoch: 3, Generation: 1, State: "active", JoinedAt: 10}},
	}, 100, 100)
	directory.Apply("cell-b", SeatFeedResponse{
		CellID: "cell-b", Incarnation: "inc-b", Seq: 1, FlagsApplied: reserve,
		Full: []SeatFeedSeat{{UserID: "u", RelayHostID: "h1", Epoch: 4, Generation: 1, State: "active", JoinedAt: 2_000}},
	}, 101, 101)
	if len(outranked) != 1 {
		t.Fatalf("outranked = %+v", outranked)
	}
	if outranked[0].CellID != "cell-a" || outranked[0].ByCellID != "cell-b" || outranked[0].Epoch != 3 {
		t.Fatalf("outranked[0] = %+v", outranked[0])
	}
	directory.Apply("cell-b", SeatFeedResponse{
		CellID: "cell-b", Incarnation: "inc-b-2", Seq: 1, FlagsApplied: reserve,
		Full: []SeatFeedSeat{{UserID: "u", RelayHostID: "h1", Epoch: 4, Generation: 1, State: "active", JoinedAt: 2_000}},
	}, 102, 102)
	if len(outranked) != 1 {
		t.Fatalf("duplicate outranked = %+v", outranked)
	}
}

func TestShadowSeatDirectoryNoFeedKeepsReserveStamp(t *testing.T) {
	directory := NewShadowSeatDirectory()
	directory.SetCells([]string{"cell-b"}, nil, nil)
	reserve := &SeatFeedFlagsApplied{Generation: 4, Flags: map[string]any{"admitMode": "reserve"}}
	directory.Apply("cell-b", SeatFeedResponse{
		CellID: "cell-b", Incarnation: "inc", Seq: 1, FlagsApplied: reserve, Full: []SeatFeedSeat{},
	}, 10, 10)
	directory.MarkNoFeed("cell-b", 20, new("inc"))
	if state := directory.CellState("cell-b"); state == nil || state.FlagsApplied != reserve {
		t.Fatalf("reserve stamp dropped: %+v", state)
	}
	directory.MarkNoFeed("cell-b", 30, new("other"))
	if state := directory.CellState("cell-b"); state == nil || state.FlagsApplied != nil {
		t.Fatalf("replacement process kept stamp: %+v", state)
	}
}

func TestCellPollReachabilityVerdicts(t *testing.T) {
	reachability := NewCellPollReachability()
	now := int64(0)
	polled := make([]PolledCell, 0, 7)
	for index := range 7 {
		cellID := "cell-" + string(rune('a'+index))
		polled = append(polled, PolledCell{CellID: cellID, Region: "us-central1"})
	}
	for index := range 46 {
		now = int64(index * 1_000)
		reachability.Unanswered("cell-a", now)
	}
	now = 46_000
	verdict := reachability.Verdict("cell-a", polled, now)
	if verdict == nil {
		t.Fatal("expected dead verdict")
	}
	if verdict == nil || !verdict.Dead || verdict.FleetFailing != 1 {
		t.Fatalf("verdict = %+v", verdict)
	}
	for _, cell := range polled[1:] {
		reachability.Answered(cell.CellID)
	}
	if verdict := reachability.Verdict("cell-a", polled[:3], now); verdict == nil || verdict.Withheld != "sample" {
		t.Fatalf("sample verdict = %+v", verdict)
	}
}

func TestParseSeatFeedResponseLenient(t *testing.T) {
	body := []byte(`{"v":1,"cellId":"cell-a","incarnation":"inc","seq":2,"at":1,"future":true,"counts":{"seats":1,"controls":1,"bookings":0,"units":2,"ceiling":100},"intake":{"perSec":5,"burst":20,"tokens":19.5},"flagsApplied":{"generation":4,"flags":{"admitMode":"reserve","future":true}},"admitModeEffective":"reserve","changes":[{"seq":1,"kind":"future-kind","userId":"u","relayHostId":"h1","epoch":3,"generation":1,"state":"active","at":10,"futureChange":1}]}`)
	parsed, err := ParseSeatFeedResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Counts == nil || parsed.Counts.Seats == nil || *parsed.Counts.Seats != 1 {
		t.Fatalf("counts = %+v", parsed.Counts)
	}
	if parsed.Intake == nil || parsed.Intake.Tokens != 19.5 {
		t.Fatalf("intake = %+v", parsed.Intake)
	}
	if len(parsed.Changes) != 1 || parsed.Changes[0].State == nil || *parsed.Changes[0].State != "active" {
		t.Fatalf("changes = %+v", parsed.Changes)
	}
	if parsed.AdmitModeEffective != "reserve" {
		t.Fatalf("admit mode = %q", parsed.AdmitModeEffective)
	}
	empty, err := ParseSeatFeedResponse([]byte(`{"v":1,"cellId":"cell-a","incarnation":"inc","seq":0,"at":1,"full":[]}`))
	if err != nil || empty.Full == nil || len(empty.Full) != 0 {
		t.Fatalf("empty full = %+v err=%v", empty, err)
	}
	for _, invalid := range []string{
		`{"v":2,"cellId":"cell-a","incarnation":"inc","seq":0,"at":1}`,
		`{"v":1,"cellId":"cell-a","incarnation":"","seq":0,"at":1}`,
		`{"v":1,"cellId":"cell-a","incarnation":"inc","seq":-1,"at":1}`,
		`{"v":1,"cellId":"cell-a","incarnation":"inc","seq":0,"at":1,"counts":{"seats":null}}`,
		`{"v":1,"cellId":"cell-a","incarnation":"inc","seq":0,"at":1,"changes":null}`,
	} {
		if _, err := ParseSeatFeedResponse([]byte(invalid)); err == nil {
			t.Fatalf("expected parse error for %s", invalid)
		}
	}
}

func TestShadowSeatPollerFollowsCursorAndPages(t *testing.T) {
	calls := 0
	sinceQueries := make([]string, 0)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls++
		sinceQueries = append(sinceQueries, request.URL.Query().Get("since"))
		writer.Header().Set("Content-Type", "application/json")
		if calls == 1 {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"v": 1, "cellId": "cell-a", "incarnation": "inc", "seq": 1, "at": 1,
				"full": []map[string]any{{"userId": "u", "relayHostId": "h1", "epoch": 3, "generation": 1, "state": "active", "joinedAt": 1}},
			})
			return
		}
		if calls == 2 {
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"v": 1, "cellId": "cell-a", "incarnation": "inc", "seq": 2, "at": 1,
				"changes": []map[string]any{{"seq": 2, "kind": "join", "userId": "u", "relayHostId": "h2", "epoch": 3, "generation": 1, "at": 2}},
				"more":    true,
			})
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"v": 1, "cellId": "cell-a", "incarnation": "inc", "seq": 3, "at": 1,
			"changes": []map[string]any{{"seq": 3, "kind": "join", "userId": "u", "relayHostId": "h3", "epoch": 3, "generation": 1, "at": 3}},
		})
	}))
	defer server.Close()
	pollMs := int64(3_600_000)
	poller := StartShadowSeatPoller(ShadowSeatPollerConfig{
		Role:                "director",
		RehomeAudience:      "https://relay.example.test",
		ShadowSeatFeedCells: &ShadowSeatFeedSelection{All: true},
	}, ShadowSeatPollerOptions{
		ListCells: func(ctx context.Context) ([]SeatFeedCell, error) {
			return []SeatFeedCell{{
				CellID: "cell-a", CellURL: server.URL, Region: "us-central1",
				HeartbeatExpiresAt: new(int64(2_000_000_000_000)), RequiredForComplete: true,
			}}, nil
		},
		IdentityToken: func(ctx context.Context, audience string) (string, error) { return "token", nil },
		Now:           func() int64 { return 1_000 },
		PollMs:        pollMs,
		Log:           func(string) {},
	})
	if poller == nil {
		t.Fatal("poller did not start")
	}
	defer poller.Stop()
	if err := poller.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(poller.Directory.SeatsOf("u", "h1")) != 1 {
		t.Fatalf("missing full seat: calls=%d state=%+v ids=%v", calls, poller.Directory.CellState("cell-a"), poller.Directory.CellIDs())
	}
	if err := poller.Tick(); err != nil {
		t.Fatal(err)
	}
	if len(poller.Directory.SeatsOf("u", "h2")) != 1 {
		t.Fatal("more page was not followed")
	}
	if len(poller.Directory.SeatsOf("u", "h3")) != 1 {
		t.Fatal("second page was not applied")
	}
	if len(sinceQueries) != 3 || sinceQueries[0] != "" || sinceQueries[1] != "inc:1" || sinceQueries[2] != "inc:2" {
		t.Fatalf("since queries = %v", sinceQueries)
	}
}
