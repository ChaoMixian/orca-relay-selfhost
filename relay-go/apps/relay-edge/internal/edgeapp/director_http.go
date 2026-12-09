package edgeapp

// Port of cloud/apps/relay-edge/src/director.ts (the edge-native director
// endpoints; dark unless DIRECTOR_HOSTNAME is set).

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// DirectorContext is one request's director view.
type DirectorContext struct {
	Env     *Env
	Config  *DirectorConfig
	Country string
	Ingress *Ingress
	Place   string
}

func directorFor(env *Env, path string, ingress *Ingress, request *http.Request) *DirectorContext {
	_ = path
	if env.DirectorHostname == "" {
		return nil
	}
	config := directorConfig(env)
	if config == nil {
		return nil
	}
	edgeConfig, err := env.EdgeConfig()
	if err != nil || edgeConfig.Backend != backendObject {
		return nil
	}
	origin := requestOrigin(request)
	if ingress != nil {
		origin = ingress.Origin
	}
	if dialledHostname(origin) != config.Hostname {
		return nil
	}
	country := ""
	if ingress != nil {
		country = ingress.Country
	}
	return &DirectorContext{Env: env, Config: config, Country: country, Ingress: ingress, Place: requestPlace(env, ingress)}
}

type directorAnswer struct {
	status     int
	payload    any
	retryAfter int
	skipWrite  bool
}

func handleDirector(writer http.ResponseWriter, request *http.Request, ctx *DirectorContext) {
	path := request.URL.EscapedPath()
	route := "other"
	switch path {
	case "/v1/assign":
		route = "assign"
	case "/v1/resolve":
		route = "resolve"
	case "/v1/regions":
		route = "regions"
	default:
		if strings.HasPrefix(path, "/v1/connect/") {
			route = "connect"
		}
	}
	answer := routeDirector(writer, request, path, ctx)
	metric(ctx.Env, metricDirector, 1, route+":"+strconvItoa(answer.status), nil, "", ctx.Place)
	if answer.skipWrite {
		return
	}
	if answer.retryAfter != 0 {
		writer.Header().Set("Retry-After", strconvItoa(answer.retryAfter))
	}
	if answer.payload != nil {
		writeJSON(writer, answer.status, answer.payload)
		return
	}
	writer.WriteHeader(answer.status)
}

func strconvItoa(value int) string { return strconv.Itoa(value) }

func routeDirector(writer http.ResponseWriter, request *http.Request, path string, ctx *DirectorContext) directorAnswer {
	if path == "/v1/regions" && request.Method == http.MethodGet {
		return directorAnswer{status: http.StatusOK, payload: directorRegionCatalog(ctx.Config.Hostname)}
	}
	if path == "/v1/assign" && request.Method == http.MethodPost {
		return directorAssign(request, ctx)
	}
	if path == "/v1/resolve" && request.Method == http.MethodPost {
		return directorResolve(request, ctx)
	}
	if match := connectPathPattern.FindStringSubmatch(path); match != nil {
		return directorInviteMove(writer, request, match[1], ctx)
	}
	return directorAnswer{status: http.StatusNotFound}
}

func directorError(status int, message string, retryAfter int) directorAnswer {
	return directorAnswer{status: status, payload: map[string]any{"error": message}, retryAfter: retryAfter}
}

const (
	directorAssignBodyMax  = 4 * 1024
	directorRetryAfter     = 5
	directorResolveRetry   = 10
	directorElsewhereRetry = 30
)

func readBounded(request *http.Request, max int64) (string, error) {
	if request.ContentLength > max {
		return "", errDirectorBodyTooLarge
	}
	if request.Body == nil {
		return "", nil
	}
	data, err := io.ReadAll(io.LimitReader(request.Body, max+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > max {
		return "", errDirectorBodyTooLarge
	}
	return string(data), nil
}

// parseAssignmentRequest accepts any regionCorrection shape, as the shipped
// desktops send reports the edge ignores.
func parseAssignmentRequest(raw []byte) (relaycontract.AssignmentRequest, error) {
	object, err := decodeObject(raw, "v", "relayHostId", "reconnect", "preferredRegion", "regionCorrection")
	if err != nil {
		return relaycontract.AssignmentRequest{}, err
	}
	var request relaycontract.AssignmentRequest
	if request.V, err = requireInt(object, "v", func(value int64) error {
		if value != 1 {
			return errSchema
		}
		return nil
	}); err != nil {
		return request, err
	}
	if request.RelayHostID, err = requireString(object, "relayHostId", pattern(HOST_ID)); err != nil {
		return request, err
	}
	if rawReconnect, ok := object["reconnect"]; ok {
		value, err := rawBool(rawReconnect)
		if err != nil {
			return request, err
		}
		request.Reconnect = &value
	}
	if region, err := optionalString(object, "preferredRegion", func(value string) error {
		if !relaycontract.ValidRelayRegion(value) {
			return errSchema
		}
		return nil
	}); err != nil {
		return request, err
	} else if region != nil {
		typed := relaycontract.RelayRegion(*region)
		request.PreferredRegion = &typed
	}
	return request, nil
}

func directorAssign(request *http.Request, ctx *DirectorContext) directorAnswer {
	token, hasToken := ReadBearer(request.Header.Get("authorization"))
	if !hasToken {
		return directorError(http.StatusUnauthorized, "invalid_token", 0)
	}
	verified := VerifyRelayJWT(ctx.Env, token)
	if !verified.OK {
		if verified.Reason == "keys_unavailable" {
			return directorError(http.StatusServiceUnavailable, "keys_unavailable", directorRetryAfter)
		}
		return directorError(http.StatusUnauthorized, "invalid_token", 0)
	}
	raw, err := readBounded(request, directorAssignBodyMax)
	if errors.Is(err, errDirectorBodyTooLarge) {
		return directorError(http.StatusRequestEntityTooLarge, "request_too_large", 0)
	}
	if err != nil {
		return directorError(http.StatusBadRequest, "invalid_request", 0)
	}
	body, parseErr := parseAssignmentRequest([]byte(raw))
	if parseErr != nil {
		return directorError(http.StatusBadRequest, "invalid_request", 0)
	}
	if body.RelayHostID != verified.Claims.RelayHostID {
		return directorError(http.StatusForbidden, "host_identity_mismatch", 0)
	}
	cellURL := directorCellURL(ctx.Config, ctx.Country)
	ask := DirectorAsk{UserID: verified.Claims.UserID, RelayHostID: verified.Claims.RelayHostID, CellURL: cellURL}
	_ = body.PreferredRegion // location hint only affects where a new object is created; in-process objects are local
	answer := ctx.Env.Objects.Host(verified.Claims.RelayHostID).DirectorAssign(ask)
	if answer.Outcome == "elsewhere" {
		return directorError(http.StatusServiceUnavailable, "assigned_elsewhere", directorElsewhereRetry)
	}
	if answer.Outcome != "assigned" {
		return directorError(http.StatusServiceUnavailable, "assignment_temporarily_unavailable", directorRetryAfter)
	}
	return directorAnswer{status: http.StatusOK, payload: map[string]any{
		"v": 1, "cellUrl": answer.CellURL, "assignmentEpoch": answer.AssignmentEpoch, "lease": opaqueLease(),
	}}
}

func directorResolve(request *http.Request, ctx *DirectorContext) directorAnswer {
	if !admitPreAuth(ctx.Env, request, headerMap(request), "resolve", ctx.Ingress) {
		return directorAnswer{status: http.StatusTooManyRequests, retryAfter: directorResolveRetry}
	}
	raw, err := readBounded(request, relaycontract.RELAY_PROTOCOL_LIMITS.MaxHTTPBodyBytes)
	if errors.Is(err, errDirectorBodyTooLarge) {
		return directorError(http.StatusRequestEntityTooLarge, "request_too_large", 0)
	}
	if err != nil {
		return directorError(http.StatusBadRequest, "invalid_request", 0)
	}
	resolve, parseErr := relaycontract.ParseResolveRequest([]byte(raw))
	if parseErr != nil {
		return directorError(http.StatusBadRequest, "invalid_request", 0)
	}
	answer, verifyErr := ctx.Env.Objects.Host(resolve.RelayHostID).DirectorVerify(VerifyBody{
		RelayHostID: resolve.RelayHostID, Kind: "resume", TokenHash: HashCredential(resolve.ResumeToken),
	}, ctx.Config.EdgeURL)
	if verifyErr != nil {
		return directorError(http.StatusServiceUnavailable, "assignment_temporarily_unavailable", directorRetryAfter)
	}
	if answer.Outcome != "verified" {
		return directorError(http.StatusUnauthorized, "invalid_credential", 0)
	}
	return directorAnswer{status: http.StatusOK, payload: map[string]any{
		"v": 1, "cellUrl": answer.CellURL, "assignmentEpoch": answer.AssignmentEpoch,
		"leaseExpiresAt": nowMs() + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs,
	}}
}

func opaqueLease() string {
	random := make([]byte, 24)
	_, _ = rand.Read(random)
	return "edl1." + b64url(random)
}

// InviteAnswer is the phone's first-frame answer.
type InviteAnswer struct {
	Frame  string
	Code   int
	Reason string
}

var inviteAuthType = regexp.MustCompile(`^relay-auth$`)

func answerInviteFrame(data string, relayHostID string, host *HostRelay, fallbackCellURL string) InviteAnswer {
	var parsed any
	if data != "" && len(data) <= 4096 {
		decoder := json.NewDecoder(strings.NewReader(data))
		decoder.UseNumber()
		if err := decoder.Decode(&parsed); err != nil {
			parsed = nil
		}
	}
	object, ok := parsed.(map[string]any)
	if !ok {
		return inviteRefusal(int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid relay auth")
	}
	rawType, ok := object["type"].(string)
	if !ok || !inviteAuthType.MatchString(rawType) {
		return inviteRefusal(int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid relay auth")
	}
	delete(object, "type")
	body, _ := json.Marshal(object)
	auth, err := relaycontract.ParseRelayAuth(body)
	if err != nil {
		return inviteRefusal(int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid relay auth")
	}
	answer, err := host.DirectorVerify(VerifyBody{RelayHostID: relayHostID, Kind: "invite", TokenHash: HashCredential(auth.Credential)}, fallbackCellURL)
	if err != nil {
		return inviteRefusal(int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
	}
	if answer.Outcome != "verified" {
		return inviteRefusal(int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid invite")
	}
	frame, _ := json.Marshal(map[string]any{"type": "relay-moved", "v": 1, "cellUrl": answer.CellURL, "assignmentEpoch": answer.AssignmentEpoch})
	return InviteAnswer{Frame: string(frame), Code: int(relaycontract.RelayCloseCodeDraining), Reason: "connect to assigned cell"}
}

func inviteRefusal(code int, reason string) InviteAnswer {
	frame, _ := json.Marshal(map[string]any{"type": "relay-hello", "ok": false, "code": code})
	return InviteAnswer{Frame: string(frame), Code: code, Reason: reason}
}

func directorInviteMove(writer http.ResponseWriter, request *http.Request, relayHostID string, ctx *DirectorContext) directorAnswer {
	if !admitPreAuth(ctx.Env, request, headerMap(request), "phone", ctx.Ingress) {
		return directorAnswer{status: http.StatusTooManyRequests}
	}
	if !strings.EqualFold(request.Header.Get("upgrade"), "websocket") {
		return directorAnswer{status: http.StatusUpgradeRequired}
	}
	if !HOST_ID.MatchString(relayHostID) {
		return directorAnswer{status: http.StatusTooManyRequests}
	}
	socket, ok := upgradeRequest(writer, request)
	if !ok {
		return directorAnswer{status: http.StatusBadRequest, skipWrite: true}
	}
	host := ctx.Env.Objects.Host(relayHostID)
	go func() {
		_ = socket.conn.SetReadDeadline(time.Now().Add(time.Duration(relaycontract.RELAY_PROTOCOL_LIMITS.FirstFrameDeadlineMs) * time.Millisecond))
		messageType, data, err := socket.conn.ReadMessage()
		if err != nil || messageType != 1 {
			socket.close(int(relaycontract.RelayCloseCodeBadOuterCredential), "first frame timeout")
			return
		}
		answer := answerInviteFrame(string(data), relayHostID, host, ctx.Config.EdgeURL)
		socket.writeText(answer.Frame)
		socket.close(answer.Code, answer.Reason)
	}()
	return directorAnswer{status: http.StatusSwitchingProtocols, skipWrite: true}
}
