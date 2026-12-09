package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newTestService(t *testing.T, cfg Config) *Service {
	t.Helper()
	service, err := CreateService(cfg)
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	t.Cleanup(func() { service.Close() })
	return service
}

func serve(service *Service, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	service.Handler().ServeHTTP(recorder, request)
	return recorder
}

func jsonRequest(t *testing.T, service *Service, path string, data any, access string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://auth.example"+path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if access != "" {
		request.Header.Set("Authorization", "Bearer "+access)
	}
	return serve(service, request)
}

func formRequest(t *testing.T, service *Service, path string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "https://auth.example"+path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return serve(service, request)
}

func decodeJSON(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &value); err != nil {
		t.Fatalf("decode %q: %v", recorder.Body.String(), err)
	}
	return value
}

func jsonString(t *testing.T, value map[string]any, key string) string {
	t.Helper()
	text, ok := value[key].(string)
	if !ok {
		t.Fatalf("%s is not a string in %#v", key, value)
	}
	return text
}

func authQuery(clientID, verifier string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"response_type":         {"code"},
		"redirect_uri":          {"http://127.0.0.1:1234/auth/callback"},
		"nonce":                 {"nonce"},
		"state":                 {"state"},
		"code_challenge":        {hash(verifier)},
		"code_challenge_method": {"S256"},
		"local_profile_id":      {"local"},
	}
}

func setRemote(request *http.Request, address string) *http.Request {
	request.RemoteAddr = address + ":1234"
	return request
}
