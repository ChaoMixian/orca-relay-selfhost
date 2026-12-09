package config

import (
	"strings"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/edge"
)

func baseEnvironment() map[string]string {
	return map[string]string{
		"ORCA_RELAY_PUBLIC_URL":             "https://relay.example",
		"ORCA_RELAY_CELL_URL":               "https://cell.example",
		"ORCA_RELAY_AUTH_ISSUER":            "https://auth.example",
		"ORCA_RELAY_JWKS_URL":               "https://auth.example/jwks.json",
		"ORCA_RELAY_ASSIGNMENT_SIGNING_KEY": strings.Repeat("k", 32),
		"ORCA_RELAY_ADMIN_AUDIENCE":         "https://relay.example/admin",
		"ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT": "deploy@example.iam.gserviceaccount.com",
	}
}

func with(environment map[string]string, key, value string) map[string]string {
	copied := make(map[string]string, len(environment)+1)
	for existingKey, existingValue := range environment {
		copied[existingKey] = existingValue
	}
	copied[key] = value
	return copied
}

func without(environment map[string]string, key string) map[string]string {
	copied := make(map[string]string, len(environment))
	for existingKey, existingValue := range environment {
		if existingKey != key {
			copied[existingKey] = existingValue
		}
	}
	return copied
}

func TestLoadRelayConfigDefaultsAndDerivedFields(t *testing.T) {
	loaded, err := LoadRelayConfig(baseEnvironment())
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if loaded.Port != 8080 || loaded.Role != RelayRoleCombined || loaded.CellID != "combined" {
		t.Fatalf("defaults: port=%d role=%q cellId=%q", loaded.Port, loaded.Role, loaded.CellID)
	}
	if loaded.Region != "us-central1" {
		t.Fatalf("region = %q", loaded.Region)
	}
	if loaded.AuthAudience != "orca-relay" || loaded.AdminJwksURL != "https://www.googleapis.com/oauth2/v3/certs" {
		t.Fatalf("auth defaults: audience=%q adminJwks=%q", loaded.AuthAudience, loaded.AdminJwksURL)
	}
	if len(loaded.Cells) != 1 {
		t.Fatalf("cells = %d, want own cell", len(loaded.Cells))
	}
	own := loaded.Cells[0]
	if own.ID != "combined" || own.URL != "https://cell.example" || own.CapacityRequests != 900 ||
		own.Region != "us-central1" || own.InitiallyEnabled == nil || !*own.InitiallyEnabled {
		t.Fatalf("own cell = %+v", own)
	}
	if loaded.DatabasePoolMax != RelayDatabasePoolMax {
		t.Fatalf("database pool = %d", loaded.DatabasePoolMax)
	}
	if loaded.ReadinessJwksGraceMs != 900_000 || loaded.ReadinessSqlGraceMs != 180_000 {
		t.Fatalf("readiness grace = %d/%d", loaded.ReadinessJwksGraceMs, loaded.ReadinessSqlGraceMs)
	}
	if !loaded.PublicAssignmentsEnabled || !loaded.RegionalPlacementEnabled {
		t.Fatal("boolean defaults must be true")
	}
	if loaded.ReservePlacement != ReservePlacementOff || loaded.ReserveRehomePercent != 0 {
		t.Fatalf("reserve placement = %q/%d", loaded.ReservePlacement, loaded.ReserveRehomePercent)
	}
	if loaded.PublicAssignmentConcurrency != 2 || loaded.PublicStickyConcurrency != 1 ||
		loaded.PublicAssignmentQueueMax != 128 || loaded.PublicAssignmentWaitMs != 4_000 ||
		loaded.PublicAssignmentRetryAfterSeconds != 5 {
		t.Fatalf("placement defaults = %+v", loaded)
	}
	if loaded.PublicResolveConcurrency != 1 || loaded.PublicResolveWaitMs != 5_000 {
		t.Fatalf("resolve defaults = %d/%d", loaded.PublicResolveConcurrency, loaded.PublicResolveWaitMs)
	}
	if loaded.DrainReturnConcurrency != 1 || loaded.DrainReturnQueueMax != 4 ||
		loaded.DrainReturnWaitMs != 3_000 || loaded.DrainReturnMaxRetryAfterSeconds != 300 {
		t.Fatalf("drain return defaults = %+v", loaded)
	}
	if loaded.RuntimeServiceAccount != loaded.DeployServiceAccount {
		t.Fatal("runtime identity must fall back to the deploy account")
	}
	if loaded.HeartbeatAudience != "" || loaded.DataDir != "./data/relay" {
		t.Fatalf("heartbeat=%q dataDir=%q", loaded.HeartbeatAudience, loaded.DataDir)
	}
	if loaded.ShadowSeatFeedCells.All || len(loaded.ShadowSeatFeedCells.Cells) != 0 {
		t.Fatalf("shadow feed = %+v", loaded.ShadowSeatFeedCells)
	}
	if loaded.Edge != nil {
		t.Fatal("edge must be absent without ORCA_RELAY_EDGE_CELL_URL")
	}
}

func TestLoadRelayConfigDirectorCellAndHeartbeat(t *testing.T) {
	environment := with(baseEnvironment(), "ORCA_RELAY_ROLE", "director")
	environment["ORCA_RELAY_CELLS_JSON"] = `[{"id":"cell-1","url":"https://cell-1.example","capacityRequests":10,"region":"asia-east2"}]`
	loaded, err := LoadRelayConfig(environment)
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if loaded.DatabasePoolMax != RelayDirectorDatabasePoolMax {
		t.Fatalf("pool = %d", loaded.DatabasePoolMax)
	}
	if len(loaded.Cells) != 1 || loaded.Cells[0].ID != "cell-1" ||
		loaded.Cells[0].Region != "asia-east2" || loaded.Cells[0].InitiallyEnabled != nil {
		t.Fatalf("cells = %+v", loaded.Cells)
	}
	if loaded.HeartbeatAudience != "https://relay.example/v1/admin/cell-heartbeat" {
		t.Fatalf("heartbeat = %q", loaded.HeartbeatAudience)
	}

	explicit := with(environment, "ORCA_RELAY_HEARTBEAT_AUDIENCE", "https://heartbeat.example/")
	loaded, err = LoadRelayConfig(explicit)
	if err != nil {
		t.Fatalf("explicit heartbeat: %v", err)
	}
	if loaded.HeartbeatAudience != "https://heartbeat.example/" {
		t.Fatalf("explicit heartbeat = %q", loaded.HeartbeatAudience)
	}

	director := with(environment, "ORCA_RELAY_DIRECTOR_URL", "https://director.example")
	loaded, err = LoadRelayConfig(director)
	if err != nil {
		t.Fatalf("director URL: %v", err)
	}
	if loaded.HeartbeatAudience != "https://director.example/v1/admin/cell-heartbeat" {
		t.Fatalf("director heartbeat = %q", loaded.HeartbeatAudience)
	}
}

func TestLoadRelayConfigRejectsBoundaries(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{"port zero", "PORT", "0", "PORT must be at least 1"},
		{"port negative", "PORT", "-1", "PORT must be at least 1"},
		{"port fractional", "PORT", "1.5", "PORT must be an integer"},
		{"capacity zero", "ORCA_RELAY_CELL_CAPACITY", "0", "ORCA_RELAY_CELL_CAPACITY must be between 1 and 100000"},
		{"capacity high", "ORCA_RELAY_CELL_CAPACITY", "100001", "ORCA_RELAY_CELL_CAPACITY must be between 1 and 100000"},
		{"pool zero", "ORCA_RELAY_DATABASE_POOL_MAX", "0", "ORCA_RELAY_DATABASE_POOL_MAX must be between 1 and 100"},
		{"pool high", "ORCA_RELAY_DATABASE_POOL_MAX", "101", "ORCA_RELAY_DATABASE_POOL_MAX must be between 1 and 100"},
		{"grace high", "ORCA_RELAY_READINESS_JWKS_GRACE_MS", "3600001", "ORCA_RELAY_READINESS_JWKS_GRACE_MS must be between 0 and 3600000"},
		{"grace negative", "ORCA_RELAY_READINESS_SQL_GRACE_MS", "-1", "ORCA_RELAY_READINESS_SQL_GRACE_MS must be between 0 and 3600000"},
		{"boolean uppercase", "ORCA_RELAY_PUBLIC_ASSIGNMENTS_ENABLED", "TRUE", "must be \"true\" or \"false\""},
		{"boolean empty", "ORCA_RELAY_PUBLIC_ASSIGNMENTS_ENABLED", "", "must be \"true\" or \"false\""},
		{"auth audience", "ORCA_RELAY_AUTH_AUDIENCE", "other", "must be orca-relay"},
		{"role", "ORCA_RELAY_ROLE", "unknown", "must be combined, director, or cell"},
		{"region", "ORCA_RELAY_REGION", "moon-1", "ORCA_RELAY_REGION is invalid"},
		{"short signing key", "ORCA_RELAY_ASSIGNMENT_SIGNING_KEY", strings.Repeat("k", 31), "must be at least 32 characters"},
		{"sticky wait high", "ORCA_RELAY_PUBLIC_STICKY_WAIT_MS", "30001", "must be between 1 and 30000"},
		{"drain retry low", "ORCA_RELAY_DRAIN_RETURN_MAX_RETRY_AFTER_SECONDS", "1", "must be between 2 and 300"},
		{"shadow bad enum", "ORCA_RELAY_RESERVE_PLACEMENT", "maybe", "must be off, dry-run, or on"},
		{"image digest", "ORCA_RELAY_IMAGE_DIGEST", "sha256:abc", "must be a sha256 image digest"},
		{"bad email", "ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT", "not-an-email", "must be an email address"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := LoadRelayConfig(with(baseEnvironment(), test.key, test.value))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestLoadRelayConfigAcceptsInclusiveBoundaries(t *testing.T) {
	cases := []struct {
		key   string
		value string
	}{
		{"PORT", "1"},
		{"ORCA_RELAY_CELL_CAPACITY", "100000"},
		{"ORCA_RELAY_DATABASE_POOL_MAX", "100"},
		{"ORCA_RELAY_READINESS_JWKS_GRACE_MS", "3600000"},
		{"ORCA_RELAY_READINESS_SQL_GRACE_MS", "0"},
		{"ORCA_RELAY_DRAIN_RETURN_MAX_RETRY_AFTER_SECONDS", "2"},
		{"ORCA_RELAY_PUBLIC_STICKY_RETRY_AFTER_SECONDS", "60"},
	}
	for _, test := range cases {
		t.Run(test.key+"="+test.value, func(t *testing.T) {
			if _, err := LoadRelayConfig(with(baseEnvironment(), test.key, test.value)); err != nil {
				t.Fatalf("LoadRelayConfig: %v", err)
			}
		})
	}
}

func TestLoadRelayConfigReadinessEmptyUsesDefault(t *testing.T) {
	loaded, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_READINESS_JWKS_GRACE_MS", ""))
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if loaded.ReadinessJwksGraceMs != 900_000 {
		t.Fatalf("grace = %d", loaded.ReadinessJwksGraceMs)
	}
}

func TestLoadRelayConfigCanonicalOrigins(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{"path", "ORCA_RELAY_PUBLIC_URL", "https://relay.example/path", "ORCA_RELAY_PUBLIC_URL must be an origin"},
		{"trailing slash", "ORCA_RELAY_PUBLIC_URL", "https://relay.example/", "ORCA_RELAY_PUBLIC_URL must be an origin"},
		{"default port", "ORCA_RELAY_PUBLIC_URL", "https://relay.example:443", "ORCA_RELAY_PUBLIC_URL must be an origin"},
		{"userinfo", "ORCA_RELAY_PUBLIC_URL", "https://user@relay.example", "ORCA_RELAY_PUBLIC_URL must be an origin"},
		{"uppercase host", "ORCA_RELAY_CELL_URL", "https://Cell.Example", "ORCA_RELAY_CELL_URL must be an origin"},
		{"http remote", "ORCA_RELAY_PUBLIC_URL", "http://relay.example", "ORCA_RELAY_PUBLIC_URL must use HTTPS outside loopback development"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := LoadRelayConfig(with(baseEnvironment(), test.key, test.value))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want containing %q", err, test.want)
			}
		})
	}
	for _, loopback := range []string{"http://localhost", "http://127.0.0.1", "http://[::1]"} {
		t.Run("loopback "+loopback, func(t *testing.T) {
			if _, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_PUBLIC_URL", loopback)); err != nil {
				t.Fatalf("LoadRelayConfig: %v", err)
			}
		})
	}
}

func TestLoadRelayConfigConnectionBounds(t *testing.T) {
	hardCap := with(baseEnvironment(), "ORCA_RELAY_CELL_CONNECTION_HARD_CAP", "600")
	if _, err := LoadRelayConfig(hardCap); err == nil ||
		!strings.Contains(err.Error(), "connection hard cap and unobserved bound must be configured together") {
		t.Fatalf("err = %v", err)
	}
	boundAlone := with(baseEnvironment(), "ORCA_RELAY_CELL_CONNECTION_UNOBSERVED_BOUND", "10")
	if _, err := LoadRelayConfig(boundAlone); err == nil ||
		!strings.Contains(err.Error(), "configured together") {
		t.Fatalf("err = %v", err)
	}
	tooHigh := with(hardCap, "ORCA_RELAY_CELL_CONNECTION_UNOBSERVED_BOUND", "500")
	if _, err := LoadRelayConfig(tooHigh); err == nil ||
		!strings.Contains(err.Error(), "must leave ordinary admission capacity") {
		t.Fatalf("err = %v", err)
	}
	loaded, err := LoadRelayConfig(with(hardCap, "ORCA_RELAY_CELL_CONNECTION_UNOBSERVED_BOUND", "499"))
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if loaded.ConnectionHardCap == nil || *loaded.ConnectionHardCap != 600 ||
		loaded.ConnectionUnobservedBound == nil || *loaded.ConnectionUnobservedBound != 499 {
		t.Fatalf("bounds = %+v/%v", loaded.ConnectionHardCap, loaded.ConnectionUnobservedBound)
	}
	if _, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_CELL_CONNECTION_HARD_CAP", "601")); err == nil {
		t.Fatal("601 must not be a hard cap")
	}
	if _, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_CELL_CONNECTION_UNOBSERVED_BOUND", "2900")); err == nil {
		t.Fatal("2900 must exceed the maximum unobserved bound")
	}
}

func TestLoadRelayConfigDatabasePoolHeadroom(t *testing.T) {
	if _, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_PUBLIC_ASSIGNMENT_CONCURRENCY", "10")); err == nil ||
		!strings.Contains(err.Error(), "public relay admission must leave database pool headroom") {
		t.Fatalf("err = %v", err)
	}
	environment := with(baseEnvironment(), "ORCA_RELAY_PUBLIC_ASSIGNMENT_CONCURRENCY", "9")
	environment = with(environment, "ORCA_RELAY_PUBLIC_STICKY_CONCURRENCY", "2")
	if _, err := LoadRelayConfig(environment); err == nil ||
		!strings.Contains(err.Error(), "sticky and placement admission together must fit the database pool") {
		t.Fatalf("err = %v", err)
	}
	if _, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_PUBLIC_ASSIGNMENT_CONCURRENCY", "9")); err != nil {
		t.Fatalf("9+1 must fit the default pool: %v", err)
	}
	cell := with(baseEnvironment(), "ORCA_RELAY_ROLE", "cell")
	cell = with(cell, "ORCA_RELAY_PUBLIC_ASSIGNMENT_CONCURRENCY", "10")
	if _, err := LoadRelayConfig(cell); err != nil {
		t.Fatalf("cell role skips pool validation: %v", err)
	}
}

func TestLoadRelayConfigCellJSONValidation(t *testing.T) {
	director := func(cells string) map[string]string {
		return with(with(baseEnvironment(), "ORCA_RELAY_ROLE", "director"), "ORCA_RELAY_CELLS_JSON", cells)
	}
	cases := []struct {
		name  string
		cells string
		want  string
	}{
		{"not array", `{}`, "ORCA_RELAY_CELLS_JSON must be an array"},
		{"not json", `[`, "is not valid JSON"},
		{"unknown key", `[{"id":"a","url":"https://a.example","capacityRequests":1,"extra":true}]`, "unrecognized key"},
		{"float capacity", `[{"id":"a","url":"https://a.example","capacityRequests":1.5}]`, "capacityRequests must be a positive integer"},
		{"zero capacity", `[{"id":"a","url":"https://a.example","capacityRequests":0}]`, "capacityRequests must be a positive integer"},
		{"bad region", `[{"id":"a","url":"https://a.example","capacityRequests":1,"region":"moon-1"}]`, "region is invalid"},
		{"bad bool", `[{"id":"a","url":"https://a.example","capacityRequests":1,"initiallyEnabled":"yes"}]`, "initiallyEnabled must be a boolean"},
		{"bad url", `[{"id":"a","url":"nope","capacityRequests":1}]`, "url must be a URL"},
		{"empty director", `[]`, "director requires at least one configured cell"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := LoadRelayConfig(director(test.cells))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want containing %q", err, test.want)
			}
		})
	}
	duplicate := director(`[{"id":"a","url":"https://a.example","capacityRequests":1},{"id":"a","url":"https://b.example","capacityRequests":1}]`)
	if _, err := LoadRelayConfig(duplicate); err == nil ||
		!strings.Contains(err.Error(), "relay cell ids must be unique") {
		t.Fatalf("duplicate err = %v", err)
	}
	boundPair := director(`[{"id":"a","url":"https://a.example","capacityRequests":1,"connectionHardCap":600}]`)
	if _, err := LoadRelayConfig(boundPair); err == nil ||
		!strings.Contains(err.Error(), "configured together") {
		t.Fatalf("bound pair err = %v", err)
	}
	valid := director(`[{"id":"a","url":"https://a.example","capacityRequests":100000,"initiallyEnabled":false,"connectionHardCap":600,"connectionUnobservedBound":499}]`)
	loaded, err := LoadRelayConfig(valid)
	if err != nil {
		t.Fatalf("valid cells: %v", err)
	}
	if loaded.Cells[0].InitiallyEnabled == nil || *loaded.Cells[0].InitiallyEnabled {
		t.Fatalf("initiallyEnabled = %v", loaded.Cells[0].InitiallyEnabled)
	}
}

func TestLoadRelayConfigEdge(t *testing.T) {
	edgeBase := with(baseEnvironment(), "ORCA_RELAY_ROLE", "director")
	edgeBase["ORCA_RELAY_CELLS_JSON"] = `[{"id":"cell-1","url":"https://cell-1.example","capacityRequests":10}]`
	edgeBase["ORCA_RELAY_EDGE_CELL_URL"] = "https://edge.example"
	edgeBase["ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY"] = strings.Repeat("e", 32)

	loaded, err := LoadRelayConfig(edgeBase)
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if loaded.Edge == nil || loaded.Edge.CellURL != "https://edge.example" ||
		loaded.Edge.RolloutPercent != 0 || len(loaded.Edge.Regions) != 1 ||
		loaded.Edge.ExportSkipAfterMs != nil {
		t.Fatalf("edge = %+v", loaded.Edge)
	}
	if _, ok := loaded.Edge.Regions["us-central1"]; !ok {
		t.Fatal("default edge region must be us-central1")
	}

	missingKey := without(edgeBase, "ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY")
	if _, err := LoadRelayConfig(missingKey); err == nil ||
		!strings.Contains(err.Error(), "needs ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY") {
		t.Fatalf("missing key err = %v", err)
	}
	sameKey := with(edgeBase, "ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY", strings.Repeat("k", 32))
	if _, err := LoadRelayConfig(sameKey); err == nil ||
		!strings.Contains(err.Error(), "must differ from the assignment signing key") {
		t.Fatalf("same key err = %v", err)
	}
	sameURL := with(edgeBase, "ORCA_RELAY_EDGE_CELL_URL", "https://relay.example")
	if _, err := LoadRelayConfig(sameURL); err == nil ||
		!strings.Contains(err.Error(), "must differ from the director") {
		t.Fatalf("same url err = %v", err)
	}
	badHost := with(edgeBase, "ORCA_RELAY_EDGE_ALLOW_HOSTS", "short")
	if _, err := LoadRelayConfig(badHost); err == nil ||
		!strings.Contains(err.Error(), "ORCA_RELAY_EDGE_ALLOW_HOSTS has an invalid relay host id") {
		t.Fatalf("bad host err = %v", err)
	}
	badUser := with(edgeBase, "ORCA_RELAY_EDGE_ALLOW_USERS", "bad user")
	if _, err := LoadRelayConfig(badUser); err == nil ||
		!strings.Contains(err.Error(), "ORCA_RELAY_EDGE_ALLOW_USERS has an invalid account id") {
		t.Fatalf("bad user err = %v", err)
	}
	badRegion := with(edgeBase, "ORCA_RELAY_EDGE_REGIONS", "moon-1")
	if _, err := LoadRelayConfig(badRegion); err == nil ||
		!strings.Contains(err.Error(), "ORCA_RELAY_EDGE_REGIONS has an invalid relay region") {
		t.Fatalf("bad region err = %v", err)
	}
	collision := with(edgeBase, "ORCA_RELAY_EDGE_CELL_URL", "https://cell-1.example")
	if _, err := LoadRelayConfig(collision); err == nil ||
		!strings.Contains(err.Error(), "must not be a configured cell") {
		t.Fatalf("collision err = %v", err)
	}
	skip := with(edgeBase, "ORCA_RELAY_EDGE_EXPORT_SKIP_AFTER_MS", "0")
	loaded, err = LoadRelayConfig(skip)
	if err != nil {
		t.Fatalf("export skip: %v", err)
	}
	if loaded.Edge.ExportSkipAfterMs == nil || *loaded.Edge.ExportSkipAfterMs != 0 {
		t.Fatalf("export skip = %v", loaded.Edge.ExportSkipAfterMs)
	}
	loaded, err = LoadRelayConfig(with(edgeBase, "ORCA_RELAY_EDGE_EXPORT_SKIP_AFTER_MS", ""))
	if err != nil {
		t.Fatalf("empty export skip: %v", err)
	}
	if loaded.Edge.ExportSkipAfterMs != nil {
		t.Fatalf("empty export skip = %v", loaded.Edge.ExportSkipAfterMs)
	}
	allowUsers := with(edgeBase, "ORCA_RELAY_EDGE_ALLOW_USERS", "user-1, team:ops")
	if _, err := LoadRelayConfig(allowUsers); err != nil {
		t.Fatalf("valid allow users: %v", err)
	}
}

func TestLoadRelayConfigRehomeIdentity(t *testing.T) {
	base := baseEnvironment()
	audience := with(base, "ORCA_RELAY_REHOME_AUDIENCE", "https://relay.example/v1/admin/host-drain")
	if _, err := LoadRelayConfig(audience); err == nil ||
		!strings.Contains(err.Error(), "rehome identity and audience must be configured together") {
		t.Fatalf("pair err = %v", err)
	}
	both := with(audience, "ORCA_RELAY_REHOME_DIRECTOR_SERVICE_ACCOUNT", "rehome@example.iam.gserviceaccount.com")
	if _, err := LoadRelayConfig(both); err != nil {
		t.Fatalf("valid rehome: %v", err)
	}
	badPath := with(both, "ORCA_RELAY_REHOME_AUDIENCE", "https://relay.example/v1/admin/other")
	if _, err := LoadRelayConfig(badPath); err == nil ||
		!strings.Contains(err.Error(), "must target the host drain route") {
		t.Fatalf("path err = %v", err)
	}
	sameRuntime := with(both, "ORCA_RELAY_RUNTIME_SERVICE_ACCOUNT", "rehome@example.iam.gserviceaccount.com")
	if _, err := LoadRelayConfig(sameRuntime); err == nil ||
		!strings.Contains(err.Error(), "must differ from the cell runtime identity") {
		t.Fatalf("runtime identity err = %v", err)
	}
	sameAsDeploy := with(both, "ORCA_RELAY_REHOME_DIRECTOR_SERVICE_ACCOUNT", "deploy@example.iam.gserviceaccount.com")
	if _, err := LoadRelayConfig(sameAsDeploy); err == nil ||
		!strings.Contains(err.Error(), "relay admin service accounts must be distinct") {
		t.Fatalf("admin identity err = %v", err)
	}
	duplicate := with(base, "ORCA_RELAY_CAPACITY_SERVICE_ACCOUNT", "deploy@example.iam.gserviceaccount.com")
	if _, err := LoadRelayConfig(duplicate); err == nil ||
		!strings.Contains(err.Error(), "relay admin service accounts must be distinct") {
		t.Fatalf("distinct err = %v", err)
	}
}

func TestLoadRelayConfigBindsEdgeControl(t *testing.T) {
	base := with(baseEnvironment(), "ORCA_RELAY_ROLE", "director")
	base["ORCA_RELAY_CELLS_JSON"] = `[{"id":"cell-1","url":"https://cell-1.example","capacityRequests":10}]`
	base["ORCA_RELAY_EDGE_CELL_URL"] = "https://edge.example"
	base["ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY"] = strings.Repeat("e", 32)
	loaded, err := LoadRelayConfig(base)
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if loaded.Edge == nil || loaded.Edge.Control != nil {
		t.Fatalf("edge control must be absent without an injected channel: %+v", loaded.Edge)
	}
	control := edge.StartEdgeControl(edge.StartEdgeControlInput{AutoStart: new(false)})
	loaded, err = LoadRelayConfigWithEdgeControl(base, control)
	if err != nil {
		t.Fatalf("LoadRelayConfigWithEdgeControl: %v", err)
	}
	if loaded.EdgeControl != control || loaded.Edge == nil || loaded.Edge.Control == nil {
		t.Fatalf("edge control not bound: %+v", loaded)
	}
	if flags := loaded.Edge.Control(); flags.Mode != edge.EdgeControlModeOn {
		t.Fatalf("flags = %+v", flags)
	}
}

func TestLoadRelayConfigShadowSeatCells(t *testing.T) {
	loaded, err := LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_SHADOW_SEAT_FEED_CELLS", " all "))
	if err != nil || !loaded.ShadowSeatFeedCells.All {
		t.Fatalf("all = %+v err=%v", loaded.ShadowSeatFeedCells, err)
	}
	loaded, err = LoadRelayConfig(with(baseEnvironment(), "ORCA_RELAY_SHADOW_SEAT_FEED_CELLS", "cell-1, cell-2,,"))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if loaded.ShadowSeatFeedCells.All || len(loaded.ShadowSeatFeedCells.Cells) != 2 ||
		loaded.ShadowSeatFeedCells.Cells[0] != "cell-1" || loaded.ShadowSeatFeedCells.Cells[1] != "cell-2" {
		t.Fatalf("list = %+v", loaded.ShadowSeatFeedCells)
	}
}

func TestLoadRelayConfigRoleCellIgnoresConfiguredCells(t *testing.T) {
	environment := with(baseEnvironment(), "ORCA_RELAY_ROLE", "cell")
	environment["ORCA_RELAY_CELLS_JSON"] = `[{"id":"other","url":"https://other.example","capacityRequests":1}]`
	loaded, err := LoadRelayConfig(environment)
	if err != nil {
		t.Fatalf("LoadRelayConfig: %v", err)
	}
	if len(loaded.Cells) != 1 || loaded.Cells[0].ID != "combined" {
		t.Fatalf("cells = %+v", loaded.Cells)
	}
}
