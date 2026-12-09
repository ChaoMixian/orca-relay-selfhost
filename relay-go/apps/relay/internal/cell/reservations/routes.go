package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-reserve-routes.ts.
// Hono's bodyLimit middleware is replaced with an equivalent net/http body
// cap; the authorization and error contract is unchanged.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
)

const maxReserveBodyBytes = 16 * 1024

// CELL_RESERVE_ROUTE_PATHS are the paths that skip the app-wide 4 KiB limit.
var CELL_RESERVE_ROUTE_PATHS = map[string]struct{}{
	CELL_RESERVE_PATH: {},
	CELL_DEMOTE_PATH:  {},
}

var bearerPattern = regexp.MustCompile(`^Bearer ([^\s]+)$`)

// ReadBearer mirrors readBearer.
func ReadBearer(value string) string {
	match := bearerPattern.FindStringSubmatch(value)
	if match == nil {
		return ""
	}
	return match[1]
}

// ReserveRouteConfig is the config subset the routes read.
type ReserveRouteConfig struct {
	Role                         string
	RehomeAudience               string
	RehomeDirectorServiceAccount string
}

// RegisterCellReserveRoutes registers both POST routes on mux. The token
// verifier receives a request context.
func RegisterCellReserveRoutes(mux *http.ServeMux, config ReserveRouteConfig, input struct {
	VerifyRegionalRehomeToken func(ctx context.Context, token string) (bool, error)
	Reserve                   func(request ReserveRequest) []ReserveOutcome
	Demote                    func(request DemoteRequest) string
}) {
	handler := &cellReserveRoutes{config: config, reserve: input.Reserve, demote: input.Demote, verify: input.VerifyRegionalRehomeToken}
	mux.HandleFunc(CELL_RESERVE_PATH, handler.serveReserve)
	mux.HandleFunc(CELL_DEMOTE_PATH, handler.serveDemote)
}

type cellReserveRoutes struct {
	config  ReserveRouteConfig
	verify  func(ctx context.Context, token string) (bool, error)
	reserve func(request ReserveRequest) []ReserveOutcome
	demote  func(request DemoteRequest) string
}

func (h *cellReserveRoutes) authorize(request *http.Request) (status int) {
	if h.config.Role != "cell" || h.reserve == nil || h.demote == nil {
		return http.StatusNotFound
	}
	if h.config.RehomeAudience == "" || h.config.RehomeDirectorServiceAccount == "" {
		return http.StatusNotFound
	}
	bearer := ReadBearer(request.Header.Get("Authorization"))
	ok := false
	if bearer != "" && h.verify != nil {
		var err error
		ok, err = h.verify(request.Context(), bearer)
		if err != nil {
			ok = false
		}
	}
	if !ok {
		return http.StatusUnauthorized
	}
	return http.StatusOK
}

func (h *cellReserveRoutes) serveReserve(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writeNotFound(writer)
		return
	}
	if status := h.authorize(request); status != http.StatusOK {
		writeError(writer, status, map[int]string{
			http.StatusNotFound:     "reserve_unavailable",
			http.StatusUnauthorized: "invalid_token",
		}[status])
		return
	}
	body, ok := readLimitedBody(writer, request)
	if !ok {
		return
	}
	parsed, err := ParseReserveRequest(body)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "results": h.reserve(*parsed)})
}

func (h *cellReserveRoutes) serveDemote(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writeNotFound(writer)
		return
	}
	if status := h.authorize(request); status != http.StatusOK {
		writeError(writer, status, map[int]string{
			http.StatusNotFound:     "reserve_unavailable",
			http.StatusUnauthorized: "invalid_token",
		}[status])
		return
	}
	body, ok := readLimitedBody(writer, request)
	if !ok {
		return
	}
	parsed, err := ParseDemoteRequest(body)
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "outcome": h.demote(*parsed)})
}

func readLimitedBody(writer http.ResponseWriter, request *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(request.Body, maxReserveBodyBytes+1))
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	if len(body) > maxReserveBodyBytes {
		writeError(writer, http.StatusRequestEntityTooLarge, "request_too_large")
		return nil, false
	}
	return body, true
}

// writeNotFound matches Hono's default not-found handler for a method mismatch.
func writeNotFound(writer http.ResponseWriter) {
	writer.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	writer.WriteHeader(http.StatusNotFound)
	_, _ = writer.Write([]byte("404 Not Found"))
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]any{"error": message})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
