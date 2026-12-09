package edge

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func TestCreateEdgeAdminSignsEveryCall(t *testing.T) {
	signingKey := []byte("0123456789abcdef0123456789abcdef")
	issuer := "https://director.example"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		raw, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		if request.URL.Path != "/__admin/assign" {
			t.Errorf("path = %q", request.URL.Path)
		}
		if request.Header.Get("content-type") != "application/json" {
			t.Errorf("content type = %q", request.Header.Get("content-type"))
		}
		authorization := request.Header.Get("authorization")
		if !strings.HasPrefix(authorization, "Bearer ") {
			t.Errorf("authorization = %q", authorization)
		}
		tokenString := strings.TrimPrefix(authorization, "Bearer ")
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
			if token.Method.Alg() != "HS256" {
				t.Errorf("alg = %q", token.Method.Alg())
			}
			return signingKey, nil
		})
		if err != nil || !token.Valid {
			t.Errorf("token invalid: %v", err)
		}
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			t.Errorf("claims type %T", token.Claims)
			return
		}
		if claims["iss"] != issuer {
			t.Errorf("iss = %v", claims["iss"])
		}
		audience, err := claims.GetAudience()
		if err != nil || len(audience) != 1 || audience[0] != EDGE_ADMIN_AUDIENCE {
			t.Errorf("aud = %v %v", audience, err)
		}
		if claims["purpose"] != "edge-admin" || claims["op"] != "assign" {
			t.Errorf("claims = %v", claims)
		}
		digest := sha256.Sum256(raw)
		if claims["bodySha256"] != base64.RawURLEncoding.EncodeToString(digest[:]) {
			t.Errorf("bodySha256 = %v", claims["bodySha256"])
		}
		issuedAt, _ := claims["iat"].(float64)
		expiresAt, _ := claims["exp"].(float64)
		if int64(expiresAt-issuedAt) != 60 {
			t.Errorf("exp-iat = %v", expiresAt-issuedAt)
		}
		if issuedAt < float64(time.Now().Add(-2*time.Minute).Unix()) {
			t.Errorf("iat too old: %v", issuedAt)
		}
		jti, _ := claims["jti"].(string)
		decoded, err := base64.RawURLEncoding.DecodeString(jti)
		if err != nil || len(decoded) != 16 {
			t.Errorf("jti = %q (%v)", jti, err)
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("body json: %v", err)
		}
		if body["userId"] != "user-1" || body["relayHostId"] != "abcdefghijklmnop" ||
			body["cellId"] != "edge" || body["assignmentEpoch"] != float64(12) {
			t.Errorf("body = %v", body)
		}
		devices, ok := body["devices"].([]any)
		if !ok || len(devices) != 1 {
			t.Errorf("devices = %v", body["devices"])
		}
		if body["locationHint"] != "apac" {
			t.Errorf("locationHint = %v", body["locationHint"])
		}
		writer.Header().Set("content-type", "application/json")
		_, _ = writer.Write([]byte(`{"outcome":"unchanged","assignmentEpoch":12}`))
	}))
	defer server.Close()
	admin := CreateEdgeAdmin(CreateEdgeAdminOptions{
		CellURL:    server.URL,
		SigningKey: signingKey,
		Issuer:     issuer,
	})
	locationHint := EdgeLocationHintApac
	devices := []EdgeDeviceRow{{
		UserID:         "user-1",
		RelayHostID:    "abcdefghijklmnop",
		RelayDeviceID:  "device-1",
		CurrentHash:    "hash",
		CurrentVersion: 1,
	}}
	result, err := admin.Assign(context.Background(), EdgeAssignBody{
		UserID:          "user-1",
		RelayHostID:     "abcdefghijklmnop",
		CellID:          EDGE_CELL_ID,
		AssignmentEpoch: 12,
		Devices:         &devices,
		LocationHint:    &locationHint,
	}, nil)
	if err != nil {
		t.Fatalf("assign: %v", err)
	}
	if result.Outcome != EdgeAssignUnchanged || result.AssignmentEpoch != 12 {
		t.Fatalf("result = %+v", result)
	}
}

func TestEdgeAdminOmitsAbsentPushFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		raw, _ := io.ReadAll(request.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		for _, key := range []string{"devices", "locationHint"} {
			if _, present := body[key]; present {
				t.Errorf("body carries %q: %s", key, raw)
			}
		}
		_, _ = writer.Write([]byte(`{"outcome":"applied","assignmentEpoch":1}`))
	}))
	defer server.Close()
	admin := CreateEdgeAdmin(CreateEdgeAdminOptions{
		CellURL:    server.URL,
		SigningKey: []byte("key"),
		Issuer:     "issuer",
	})
	if _, err := admin.Assign(context.Background(), EdgeAssignBody{
		UserID:          "user-1",
		RelayHostID:     "host-1",
		CellID:          "cell-1",
		AssignmentEpoch: 1,
	}, nil); err != nil {
		t.Fatalf("assign: %v", err)
	}
}

func TestEdgeAdminUnavailableAnswers(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		call   func(admin EdgeAdmin) error
		reason string
	}{
		{"server_error", http.StatusInternalServerError, `{}`, func(admin EdgeAdmin) error {
			_, err := admin.Assign(context.Background(), EdgeAssignBody{UserID: "u", RelayHostID: "h", CellID: "c", AssignmentEpoch: 1}, nil)
			return err
		}, "status_500"},
		{"bad_assign_answer", http.StatusOK, `{"outcome":"weird","assignmentEpoch":1}`, func(admin EdgeAdmin) error {
			_, err := admin.Assign(context.Background(), EdgeAssignBody{UserID: "u", RelayHostID: "h", CellID: "c", AssignmentEpoch: 1}, nil)
			return err
		}, "assign_answer"},
		{"fractional_epoch", http.StatusOK, `{"outcome":"applied","assignmentEpoch":1.5}`, func(admin EdgeAdmin) error {
			_, err := admin.Assign(context.Background(), EdgeAssignBody{UserID: "u", RelayHostID: "h", CellID: "c", AssignmentEpoch: 1}, nil)
			return err
		}, "assign_answer"},
		{"bad_body", http.StatusOK, `not json`, func(admin EdgeAdmin) error {
			_, err := admin.Assign(context.Background(), EdgeAssignBody{UserID: "u", RelayHostID: "h", CellID: "c", AssignmentEpoch: 1}, nil)
			return err
		}, "body"},
		{"export_answer", http.StatusOK, `{"outcome":"exported"}`, func(admin EdgeAdmin) error {
			_, err := admin.ExportHost(context.Background(), "h")
			return err
		}, "export_answer"},
		{"drain_answer", http.StatusOK, `{"outcome":"drained","controls":"many"}`, func(admin EdgeAdmin) error {
			_, err := admin.Drain(context.Background(), "h")
			return err
		}, "drain_answer"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(testCase.status)
				_, _ = writer.Write([]byte(testCase.body))
			}))
			defer server.Close()
			admin := CreateEdgeAdmin(CreateEdgeAdminOptions{
				CellURL:    server.URL,
				SigningKey: []byte("key"),
				Issuer:     "issuer",
			})
			err := testCase.call(admin)
			var unavailable *EdgeAdminUnavailableError
			if err == nil || !asUnavailable(err, &unavailable) {
				t.Fatalf("error = %v", err)
			}
			if unavailable.Reason != testCase.reason {
				t.Fatalf("reason = %q, want %q", unavailable.Reason, testCase.reason)
			}
		})
	}
}

func TestEdgeAdminDecisions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/__admin/export":
			writer.WriteHeader(http.StatusConflict)
			_, _ = writer.Write([]byte(`{"outcome":"busy"}`))
		case "/__admin/drain":
			_, _ = writer.Write([]byte(`{"outcome":"idle"}`))
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	admin := CreateEdgeAdmin(CreateEdgeAdminOptions{
		CellURL:    server.URL,
		SigningKey: []byte("key"),
		Issuer:     "issuer",
	})
	exported, err := admin.ExportHost(context.Background(), "host-1")
	if err != nil || exported.Outcome != "busy" {
		t.Fatalf("export = %+v %v", exported, err)
	}
	drained, err := admin.Drain(context.Background(), "host-1")
	if err != nil || drained.Outcome != "idle" {
		t.Fatalf("drain = %+v %v", drained, err)
	}
}

func TestEdgeAdminExportParsesDevices(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"outcome":"exported","assignment":{"userId":"u","cellId":"cell-2","assignmentEpoch":9},"devices":[{"user_id":"u"}]}`))
	}))
	defer server.Close()
	admin := CreateEdgeAdmin(CreateEdgeAdminOptions{
		CellURL:    server.URL,
		SigningKey: []byte("key"),
		Issuer:     "issuer",
	})
	exported, err := admin.ExportHost(context.Background(), "host-1")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exported.Assignment == nil || exported.Assignment.CellID != "cell-2" || exported.Assignment.AssignmentEpoch != 9 {
		t.Fatalf("assignment = %+v", exported.Assignment)
	}
	if len(exported.Devices) != 1 {
		t.Fatalf("devices = %d", len(exported.Devices))
	}
}

func TestEdgeLocationHint(t *testing.T) {
	asia := relayRegionPtr("asia-east2")
	us := relayRegionPtr("us-central1")
	if got := EdgeLocationHintOf(asia); got != EdgeLocationHintApac {
		t.Fatalf("asia hint = %q", got)
	}
	if got := EdgeLocationHintOf(us); got != EdgeLocationHintEnam {
		t.Fatalf("us hint = %q", got)
	}
	if got := EdgeLocationHintOf(nil); got != EdgeLocationHintEnam {
		t.Fatalf("nil hint = %q", got)
	}
}

func TestParseExportedDeviceStrict(t *testing.T) {
	valid := json.RawMessage(`{"user_id":"u","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":1,"current_expires_at":2,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3}`)
	device, err := ParseExportedDevice(valid)
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	if device.UserID != "u" || device.CurrentVersion != 1 || device.GraceHash != nil {
		t.Fatalf("device = %+v", device)
	}
	invalid := []string{
		`{"user_id":"","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":1,"current_expires_at":2,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3}`,
		`{"user_id":"u","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":1,"current_expires_at":2,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3,"extra":true}`,
		`{"user_id":"u","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":1.5,"current_expires_at":2,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3}`,
		`{"user_id":"u","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":-1,"current_expires_at":2,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3}`,
		`{"user_id":"u","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":1,"current_expires_at":2,"grace_hash":"","grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3}`,
		`{"user_id":"u","relay_host_id":"h","relay_device_id":"d","current_hash":"hash","current_version":1,"current_expires_at":null,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":3}`,
	}
	for _, raw := range invalid {
		if _, err := ParseExportedDevice(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func asUnavailable(err error, target **EdgeAdminUnavailableError) bool {
	for err != nil {
		if typed, ok := err.(*EdgeAdminUnavailableError); ok {
			*target = typed
			return true
		}
		type unwrapper interface{ Unwrap() error }
		next, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = next.Unwrap()
	}
	return false
}

func relayRegionPtr(value string) *relaycontract.RelayRegion {
	region := relaycontract.RelayRegion(value)
	return &region
}
