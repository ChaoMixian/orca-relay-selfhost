package reservations

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReserveRoutesRejectWrongMethodBeforeAuth(t *testing.T) {
	verifyCalls := 0
	mux := http.NewServeMux()
	RegisterCellReserveRoutes(mux, ReserveRouteConfig{
		Role: "cell", RehomeAudience: "audience", RehomeDirectorServiceAccount: "service-account",
	}, struct {
		VerifyRegionalRehomeToken func(ctx context.Context, token string) (bool, error)
		Reserve                   func(request ReserveRequest) []ReserveOutcome
		Demote                    func(request DemoteRequest) string
	}{
		VerifyRegionalRehomeToken: func(context.Context, string) (bool, error) {
			verifyCalls++
			return false, nil
		},
		Reserve: func(ReserveRequest) []ReserveOutcome { return nil },
		Demote:  func(DemoteRequest) string { return string(DemoteOutcomeOff) },
	})
	for _, path := range []string{CELL_RESERVE_PATH, CELL_DEMOTE_PATH} {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			request := httptest.NewRequest(method, path, nil)
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if response.Code != http.StatusNotFound {
				t.Fatalf("%s %s status = %d", method, path, response.Code)
			}
		}
	}
	if verifyCalls != 0 {
		t.Fatalf("wrong-method requests reached auth %d times", verifyCalls)
	}

	request := httptest.NewRequest(http.MethodPost, CELL_RESERVE_PATH, nil)
	request.Header.Set("Authorization", "Bearer token")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("POST status = %d", response.Code)
	}
	if verifyCalls != 1 {
		t.Fatalf("matching-method auth calls = %d", verifyCalls)
	}
}
