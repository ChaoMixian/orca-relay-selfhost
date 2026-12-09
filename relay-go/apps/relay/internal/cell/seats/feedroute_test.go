package seats

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCellSeatFeedRouteRejectsWrongMethodBeforeAuth(t *testing.T) {
	verifyCalls := 0
	mux := http.NewServeMux()
	RegisterCellSeatFeedRoute(mux, CellSeatFeedRouteConfig{
		Role: "cell", CellID: "cell-a", RehomeAudience: "audience",
		RehomeDirectorServiceAccount: "service-account",
	}, CellSeatFeedRouteInput{
		VerifyRegionalRehomeToken: func(context.Context, string) (bool, error) {
			verifyCalls++
			return false, nil
		},
		CellIncarnation: "inc",
		SeatFeed: func(*int64) CellSeatFeedPage {
			return CellSeatFeedPage{CellSeatPage: CellSeatPage{Seq: 0}, Seats: 0}
		},
	})
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		request := httptest.NewRequest(method, "/v1/admin/cell-seats", nil)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d", method, response.Code)
		}
	}
	if verifyCalls != 0 {
		t.Fatalf("wrong-method requests reached auth %d times", verifyCalls)
	}

	request := httptest.NewRequest(http.MethodGet, "/v1/admin/cell-seats", nil)
	request.Header.Set("Authorization", "Bearer token")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("GET status = %d", response.Code)
	}
	if verifyCalls != 1 {
		t.Fatalf("matching-method auth calls = %d", verifyCalls)
	}
}
