package main

// Port of cloud/apps/push/src/push-server.ts (Hono routes on net/http).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// PushServerOptions mirrors the TS createPushServer options.
type PushServerOptions struct {
	Now            func() int64
	ApnsTransport  ApnsTransport
	FcmTransport   FcmTransport
	FcmAccessToken func(ctx context.Context) (string, error)
}

type contextKey string

const hostFingerprintKey contextKey = "hostFingerprint"

// PushServer bundles the gateway collaborators and HTTP handler.
type PushServer struct {
	App                http.Handler
	RequestDrain       *PushRequestDrain
	Challenges         *PushHostChallengeStore
	Sessions           *PushHostSessionStore
	Devices            *PushDeviceRegistryStore
	DeliveryStore      *DurablePushStore
	UnauthenticatedIPs *ClientIPRateLimiter
	Worker             *DurablePushWorker
	Observability      *PushObservability
	Ready              *PushReadiness
	closeTransports    func()
}

// CloseTransports closes cached APNs HTTP/2 connections.
func (s *PushServer) CloseTransports() {
	if s.closeTransports != nil {
		s.closeTransports()
	}
}

// ReadBearer mirrors readBearer.
func ReadBearer(header string) string {
	if header == "" {
		return ""
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return ""
	}
	token := strings.TrimSpace(parts[1])
	return token
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	encoded := marshalJSONNoEscape(value)
	if encoded == nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	writer.Header().Set("content-type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

func writeError(writer http.ResponseWriter, status int, code string) {
	writeJSON(writer, status, map[string]string{"error": code})
}

// readLimitedBody enforces Hono's bodyLimit (16 KiB) before JSON parsing.
func readLimitedBody(writer http.ResponseWriter, request *http.Request) ([]byte, bool) {
	if request.ContentLength > contract.PUSH_LIMITS.MaxHTTPBodyBytes {
		writeError(writer, http.StatusRequestEntityTooLarge, "request_too_large")
		return nil, false
	}
	reader := http.MaxBytesReader(writer, request.Body, contract.PUSH_LIMITS.MaxHTTPBodyBytes)
	body, err := io.ReadAll(reader)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(writer, http.StatusRequestEntityTooLarge, "request_too_large")
			return nil, false
		}
		writeError(writer, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	return body, true
}

type middleware func(http.Handler) http.Handler

func chain(handler http.Handler, middlewares ...middleware) http.Handler {
	for index := len(middlewares) - 1; index >= 0; index-- {
		handler = middlewares[index](handler)
	}
	return handler
}

// CreatePushServer builds the gateway.
func CreatePushServer(config PushConfig, database clouddatabase.CloudDatabase, options PushServerOptions) (*PushServer, error) {
	now := options.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	observability := NewPushObservability()
	challenges := NewPushHostChallengeStore(database, config.PublicURL, now)
	sessions := NewPushHostSessionStore(database, now)
	devices := NewPushDeviceRegistryStore(database, now)
	badges := NewPushBadgeCountStore(database, now)
	deliveryStore := NewDurablePushStore(database, now, ReserveRequestConnection(database, config.DatabasePoolMax))

	var apnsTransport ApnsTransport
	var transportCloser func()
	if config.Apns != nil {
		if options.ApnsTransport != nil {
			apnsTransport = options.ApnsTransport
		} else {
			http2Transport := CreateApnsHTTP2Transport()
			apnsTransport = http2Transport.Do
			transportCloser = http2Transport.Close
		}
	}
	var apns *ApnsClient
	if config.Apns != nil && apnsTransport != nil {
		client, err := NewApnsClient(ApnsClientOptions{
			Topic:       config.ApnsTopic,
			Credentials: config.Apns,
			Transport:   apnsTransport,
			Now:         now,
		})
		if err != nil {
			return nil, err
		}
		apns = client
	}
	accessToken := options.FcmAccessToken
	if accessToken == nil {
		accessToken = CreateFcmAccessTokenProvider()
	}
	fcmTransport := options.FcmTransport
	if fcmTransport == nil {
		fcmTransport = CreateFcmFetchTransport()
	}
	fcm := NewFcmClient(FcmClientOptions{
		ProjectID:   config.FcmProjectID,
		AccessToken: accessToken,
		Transport:   fcmTransport,
		Now:         now,
	})
	dispatcher := NewPushDispatcher(PushDispatcherOptions{
		Devices: devices,
		Badges:  badges,
		Apns:    apns,
		Fcm:     fcm,
		OnOutcome: func(status string) {
			switch status {
			case "sent":
				observability.Record("delivery_sent", 1)
			case "dead":
				observability.Record("delivery_dead", 1)
			default:
				observability.Record("delivery_error", 1)
			}
		},
	})
	badgeDeps := BadgeSendDeps{
		Devices:       devices,
		Badges:        badges,
		DeliveryStore: deliveryStore,
		Dispatcher:    dispatcher,
		Now:           now,
	}
	worker := NewDurablePushWorker(deliveryStore, dispatcher, now, func() {
		observability.Record("delivery_retry", 1)
	})
	ready := NewPushReadiness(database, now)
	unauthenticatedIPs := NewClientIPRateLimiter(ClientIPRateLimiterOptions{Now: now})
	limitUnauthenticatedIP := ClientIPRateLimit(unauthenticatedIPs, ClientIPRateLimitOptions{
		TrustedProxyHops: config.TrustedProxyHops,
		OnLimited:        func() { observability.Record("ip_rate_limited", 1) },
	})
	limitAuthenticatedIP := ClientIPRateLimit(
		NewClientIPRateLimiter(ClientIPRateLimiterOptions{
			Now:      now,
			Capacity: contract.PUSH_LIMITS.AuthenticatedRequestsPerMinutePerIP,
		}),
		ClientIPRateLimitOptions{
			TrustedProxyHops: config.TrustedProxyHops,
			OnLimited:        func() { observability.Record("ip_rate_limited", 1) },
		},
	)
	authAdmission := NewPushAuthAdmission()
	invalidBearerIPs := NewClientIPRateLimiter(ClientIPRateLimiterOptions{Now: now})
	authenticatedHosts := NewClientIPRateLimiter(ClientIPRateLimiterOptions{
		Now:      now,
		Capacity: contract.PUSH_LIMITS.AuthenticatedRequestsPerMinutePerHost,
	})

	bearerSession := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			ip := ReadClientIP(request, config.TrustedProxyHops)
			if !invalidBearerIPs.Available(ip) {
				writeError(writer, http.StatusTooManyRequests, "rate_limited")
				return
			}
			bearer := ReadBearer(request.Header.Get("authorization"))
			if bearer == "" {
				invalidBearerIPs.Allow(ip)
				writeError(writer, http.StatusUnauthorized, "invalid_token")
				return
			}
			var lookup *PushSessionLookup
			admitted := true
			result, wasAdmitted, err := authAdmission.Run(func() (*PushSessionLookup, error) {
				if !invalidBearerIPs.Available(ip) {
					return nil, nil
				}
				resolved, resolveErr := sessions.Resolve(request.Context(), bearer)
				if resolveErr != nil {
					return nil, resolveErr
				}
				if !resolved.OK {
					invalidBearerIPs.Allow(ip)
				}
				return &resolved, nil
			})
			admitted = wasAdmitted
			if err != nil {
				handleRequestError(writer, observability, err)
				return
			}
			if !admitted || result == nil {
				writer.Header().Set("Retry-After", "1")
				writeError(writer, http.StatusServiceUnavailable, "busy")
				return
			}
			lookup = result
			if !lookup.OK {
				code := "invalid_token"
				if lookup.Reason == "session_expired" {
					code = "session_expired"
				}
				writeError(writer, http.StatusUnauthorized, code)
				return
			}
			if !authenticatedHosts.Allow(lookup.HostFingerprint) {
				writeError(writer, http.StatusTooManyRequests, "rate_limited")
				return
			}
			contextWithHost := context.WithValue(request.Context(), hostFingerprintKey, lookup.HostFingerprint)
			next.ServeHTTP(writer, request.WithContext(contextWithHost))
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(writer, http.StatusOK, struct {
			OK               bool   `json:"ok"`
			PushProtocol     int    `json:"pushProtocol"`
			DeliveryProtocol int    `json:"deliveryProtocol"`
			Mode             string `json:"mode"`
		}{true, 1, 2, config.Mode})
	})
	mux.Handle("GET /ready", limitUnauthenticatedIP(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if ready.Ready(request.Context()) {
			writeJSON(writer, http.StatusOK, map[string]bool{"ok": true})
			return
		}
		writeError(writer, http.StatusServiceUnavailable, "dependency_unavailable")
	})))

	mux.Handle("POST /v1/host/challenge", limitUnauthenticatedIP(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, ok := readLimitedBody(writer, request)
		if !ok {
			return
		}
		parsed, err := contract.ParsePushHostChallengeRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		issued, err := challenges.Issue(request.Context(), parsed.HostPublicKeyB64)
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		if issued == nil {
			observability.Record("challenge_rejected", 1)
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		observability.Record("challenge_issued", 1)
		writeJSON(writer, http.StatusOK, contract.PushHostChallengeResponse{
			ChallengeID:                  issued.ChallengeID,
			GatewayEphemeralPublicKeyB64: issued.GatewayEphemeralPublicKeyB64,
			NonceB64:                     issued.NonceB64,
			CiphertextB64:                issued.CiphertextB64,
			ExpiresAt:                    issued.ExpiresAt,
		})
	})))

	mux.Handle("POST /v1/host/session", limitUnauthenticatedIP(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, ok := readLimitedBody(writer, request)
		if !ok {
			return
		}
		parsed, err := contract.ParsePushHostSessionRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		verification, err := challenges.Verify(request.Context(), parsed.ChallengeID, parsed.ProofB64)
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		if !verification.OK {
			observability.Record("session_rejected", 1)
			code := "invalid_proof"
			if verification.Reason == "unknown_challenge" {
				code = "invalid_challenge"
			}
			writeError(writer, http.StatusUnauthorized, code)
			return
		}
		session, err := sessions.Create(request.Context(), verification.HostFingerprint)
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		observability.Record("session_issued", 1)
		writeJSON(writer, http.StatusOK, contract.PushHostSessionResponse{
			SessionToken:    session.SessionToken,
			ExpiresAt:       session.ExpiresAt,
			HostFingerprint: session.HostFingerprint,
		})
	})))

	mux.Handle("POST /v1/devices", limitAuthenticatedIP(bearerSession(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, ok := readLimitedBody(writer, request)
		if !ok {
			return
		}
		parsed, err := contract.ParsePushDeviceRegistrationRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		registered, err := devices.Upsert(request.Context(), PushDeviceUpsert{
			HostFingerprint: hostFingerprint(request),
			DeviceID:        parsed.DeviceID,
			Platform:        parsed.Platform,
			Token:           parsed.Token,
			ApnsEnvironment: parsed.ApnsEnvironment,
		})
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		if !registered.OK {
			observability.Record("device_rejected", 1)
			writeError(writer, http.StatusConflict, "too_many_devices")
			return
		}
		observability.Record("device_registered", 1)
		writeJSON(writer, http.StatusOK, struct {
			RegistrationID string `json:"registrationId"`
		}{registered.RegistrationID})
	}))))

	mux.Handle("DELETE /v1/devices/{registrationId}", limitAuthenticatedIP(bearerSession(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fingerprint := hostFingerprint(request)
		registrationID := request.PathValue("registrationId")
		var device *PushDeviceRegistration
		share := int64(0)
		owned, err := devices.FindOwned(request.Context(), fingerprint, []string{registrationID})
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		if found, present := owned[registrationID]; present {
			copy := found
			device = &copy
			share, err = badges.ShareOf(request.Context(), registrationID)
			if err != nil {
				handleRequestError(writer, observability, err)
				return
			}
		}
		deleted, err := devices.DeleteOwned(request.Context(), fingerprint, registrationID)
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		if !deleted {
			writeError(writer, http.StatusNotFound, "not_found")
			return
		}
		observability.Record("device_deleted", 1)
		if device != nil {
			// After the response: the desktop's unregister need not wait on the
			// phone's new total.
			go func() {
				_ = SendRemovalBadge(context.Background(), badgeDeps, struct {
					RegistrationID string
					Token          string
				}{device.RegistrationID, device.Token}, share)
			}()
		}
		writer.WriteHeader(http.StatusNoContent)
	}))))

	mux.Handle("GET /v1/devices", limitAuthenticatedIP(bearerSession(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		devicesList, err := devices.List(request.Context(), hostFingerprint(request))
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		writeJSON(writer, http.StatusOK, struct {
			Devices []contract.PushDeviceSummary `json:"devices"`
		}{devicesList})
	}))))

	mux.Handle("POST /v1/send", limitAuthenticatedIP(bearerSession(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, ok := readLimitedBody(writer, request)
		if !ok {
			return
		}
		parsed, err := contract.ParsePushSendRequest(body)
		if err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_request")
			return
		}
		fingerprint := hostFingerprint(request)
		notification := parsed.Notification
		if notification.Badge != nil {
			results, err := SendHostBadge(request.Context(), badgeDeps, fingerprint, parsed.RegistrationIDs, notification, *notification.Badge)
			if err != nil {
				handleRequestError(writer, observability, err)
				return
			}
			writeJSON(writer, http.StatusOK, struct {
				Results []contract.PushSendResult `json:"results"`
			}{results})
			return
		}
		owned, err := devices.FindOwned(request.Context(), fingerprint, parsed.RegistrationIDs)
		if err != nil {
			handleRequestError(writer, observability, err)
			return
		}
		results := make([]contract.PushSendResult, 0, len(parsed.RegistrationIDs))
		for _, registrationID := range parsed.RegistrationIDs {
			device, present := owned[registrationID]
			if !present {
				observability.Record("send_error", 1)
				results = append(results, contract.PushSendResult{
					RegistrationID: registrationID, Status: contract.PushSendStatusError,
				})
				continue
			}
			if device.Dead {
				observability.Record("send_dead", 1)
				results = append(results, contract.PushSendResult{
					RegistrationID: registrationID, Status: contract.PushSendStatusDead,
				})
				continue
			}
			reservation, err := deliveryStore.Accept(request.Context(), fingerprint, registrationID, notification)
			if err != nil {
				handleRequestError(writer, observability, err)
				return
			}
			if reservation != "queued" {
				if reservation == "rate_limited" {
					observability.Record("send_rate_limited", 1)
				} else {
					observability.Record("send_error", 1)
				}
				results = append(results, contract.PushSendResult{
					RegistrationID: registrationID, Status: contract.PushSendStatus(reservation),
				})
				continue
			}
			observability.Record("send_queued", 1)
			results = append(results, contract.PushSendResult{
				RegistrationID: registrationID, Status: contract.PushSendStatusQueued,
			})
		}
		queued := false
		for _, result := range results {
			if result.Status == contract.PushSendStatusQueued {
				queued = true
				break
			}
		}
		if queued {
			worker.Wake()
		}
		writeJSON(writer, http.StatusOK, struct {
			Results []contract.PushSendResult `json:"results"`
		}{results})
	}))))

	requestDrain := NewPushRequestDrain()
	recovered := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			if recoveredValue := recover(); recoveredValue != nil {
				observability.Record("request_error", 1)
				name := fmt.Sprintf("%T", recoveredValue)
				warnEvent(map[string]any{"event": "orca_push_request_failed", "error": name})
				writeError(writer, http.StatusInternalServerError, "internal")
			}
		}()
		if config.Mode == "validation" && request.URL.Path != "/health" && request.URL.Path != "/ready" {
			writeError(writer, http.StatusServiceUnavailable, "validation_only")
			return
		}
		mux.ServeHTTP(writer, request)
	})
	closeTransports := func() {
		if transportCloser != nil {
			transportCloser()
		}
	}
	return &PushServer{
		App:                requestDrain.Middleware(recovered),
		RequestDrain:       requestDrain,
		Challenges:         challenges,
		Sessions:           sessions,
		Devices:            devices,
		DeliveryStore:      deliveryStore,
		UnauthenticatedIPs: unauthenticatedIPs,
		Worker:             worker,
		Observability:      observability,
		Ready:              ready,
		closeTransports:    closeTransports,
	}, nil
}

func hostFingerprint(request *http.Request) string {
	value, _ := request.Context().Value(hostFingerprintKey).(string)
	return value
}

func handleRequestError(writer http.ResponseWriter, observability *PushObservability, err error) {
	observability.Record("request_error", 1)
	warnEvent(map[string]any{"event": "orca_push_request_failed", "error": fmt.Sprintf("%T", err)})
	writeError(writer, http.StatusInternalServerError, "internal")
}
