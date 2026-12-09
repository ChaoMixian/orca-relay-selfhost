package edgeapp

// Port of cloud/apps/relay-edge/src/env.ts.
//
// The Worker's `Env` bindings become fields on Env. Durable Object namespaces
// (HOST_RELAY, SPLICE_RELAY, USER_HOSTS) are replaced by the in-process
// Registry, which keeps one serialized actor per name and opens the actor's
// SQLite storage on demand. Analytics Engine is a MetricsSink; the Workers
// Rate Limiting binding is a RateLimiter.

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// MetricsSink mirrors AnalyticsEngineDataset.writeDataPoint.
type MetricsSink interface {
	WriteDataPoint(indexes []string, blobs []string, doubles []float64)
}

// RateLimiter mirrors the Workers Rate Limiting binding's limit().
type RateLimiter interface {
	// Limit reports whether the key is within its budget.
	Limit(key string) bool
}

// Env is the edge Worker's bindings and vars, plus the in-process object
// registry.
type Env struct {
	// Objects is HOST_RELAY / SPLICE_RELAY / USER_HOSTS in one process.
	Objects *Registry
	// HYPERDRIVE: the relay Postgres connection string (postgres backend).
	Hyperdrive string
	// EDGE_BACKEND: 'object' (default here when unset? the Worker defaults to
	// postgres), 'postgres' or 'spike'.
	Backend string
	// EDGE_CELL_ID.
	CellID string
	// RELAY_JWKS_URL / RELAY_JWKS / RELAY_AUTH_ISSUER / RELAY_JWT_AUDIENCE.
	JwksURL      string
	Jwks         string
	AuthIssuer   string
	JWTAudience  string
	PingInterval int64
	Silence      int64
	OrphanGrace  int64
	// CLIENT_KEEPALIVE ('0' disables).
	ClientKeepalive  string
	SweepInterval    int64
	SweepIntervalSet bool
	LeftRetention    int64
	LeftRetentionSet bool
	// SPLICE_SILENT_BYTES_MAX / SPLICE_SILENT_WINDOW_MS.
	SpliceSilentBytesMax int64
	SpliceSilentWindowMS int64
	// Spike backend accepted resume token hashes: <kind>:<relayDeviceId>:<sha256 b64url>.
	SpikeResumeTokenHashes string
	SpikeAdmin             string
	SpikeDebug             string
	EdgeVersion            string
	Metrics                MetricsSink
	Limiter                RateLimiter
	// ADMIN_*
	AdminSigningKey     string
	AdminIssuer         string
	AdminSigningKeyNext string
	AdminRequireJTI     string
	EraseSigningKey     string
	EraseSigningKeyNext string
	EraseIssuer         string
	// INGRESS_*
	IngressSecrets     string
	IngressTokens      string
	IngressOrigins     string
	IngressSourceCIDRs string
	// DIRECTOR_*
	DirectorHostname           string
	DirectorEdgeURL            string
	DirectorFrontDoorURL       string
	DirectorFrontDoorCountries string
	// EDGE_OBJECTS_DIR stores each object's SQLite file. Empty keeps objects in
	// memory (tests and local dry runs), like a Worker isolate's lifetime.
	ObjectsDir string
	// EDGE_HTTP_ADDR: listen address for the runnable main (not part of the
	// Worker Env).
	HTTPAddr string
	// DisableUserHosts simulates a deploy without the USER_HOSTS binding.
	DisableUserHosts bool
	// Logf is the diagnostic logger (default log.Printf).
	Logf func(format string, args ...any)

	configOnce sync.Once
	config     *EdgeConfig
	configErr  error
	dirOnce    sync.Once
	dirConfig  *DirectorConfig
}

// EdgeClaims is the verified relay JWT payload.
type EdgeClaims struct {
	UserID         string
	ProfileID      string
	OrganizationID string
	RelayHostID    string
	Exp            int64
}

// IngressTokenConfig is the token-mode front door configuration.
type IngressTokenConfig struct {
	Tokens      []string
	Origins     []string
	SourceCIDRs []Cidr
}

// EdgeConfig mirrors EdgeConfig.
type EdgeConfig struct {
	Backend         string
	CellID          string
	PingIntervalMs  int64
	SilenceTimeout  int64
	OrphanGraceMs   int64
	SweepInterval   int64
	LeftRetention   int64
	ClientKeepalive bool
	IngressSecrets  []string
	IngressToken    IngressTokenConfig
	IngressProblems []string
}

const (
	backendObject   = "object"
	backendPostgres = "postgres"
	backendSpike    = "spike"
)

func (env *Env) logf(format string, args ...any) {
	if env.Logf != nil {
		env.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func positiveIntValue(name string, value int64) (int64, error) {
	if value <= 0 {
		return 0, fmt.Errorf("relay_edge_config_%s", name)
	}
	return value, nil
}

// EdgeConfig validates once per Env, matching edgeConfig.
func (env *Env) EdgeConfig() (*EdgeConfig, error) {
	env.configOnce.Do(func() {
		env.config, env.configErr = buildEdgeConfig(env)
		if env.configErr == nil && len(env.config.IngressProblems) > 0 {
			// Never thrown: this runs on every request. A secret landing before
			// its vars switches that mode off, loudly, and nothing else.
			env.logf("%s", `{"event":"relay_edge_ingress_config_invalid","problems":`+jsonStringArray(env.config.IngressProblems)+`}`)
			for _, problem := range env.config.IngressProblems {
				metric(env, "ingress_config_invalid", 1, problem, nil, "", "")
			}
		}
	})
	return env.config, env.configErr
}

func buildEdgeConfig(env *Env) (*EdgeConfig, error) {
	backend := env.Backend
	if backend == "" {
		backend = backendPostgres
	}
	if backend != backendObject && backend != backendPostgres && backend != backendSpike {
		return nil, errors.New("relay_edge_config_backend")
	}
	if backend == backendObject && (env.AdminSigningKey == "" || len(env.AdminSigningKey) < 32 || env.AdminIssuer == "") {
		return nil, errors.New("relay_edge_config_admin")
	}
	if env.AdminSigningKeyNext != "" && len(env.AdminSigningKeyNext) < 32 {
		return nil, errors.New("relay_edge_config_admin_next")
	}
	if env.EraseSigningKeyNext != "" && len(env.EraseSigningKeyNext) < 32 {
		return nil, errors.New("relay_edge_config_erase_next")
	}
	if backend == backendPostgres && env.Hyperdrive == "" {
		return nil, errors.New("relay_edge_config_hyperdrive")
	}
	if backend == backendSpike && env.SpikeDebug != "1" && env.SpikeAdmin != "1" {
		return nil, errors.New("relay_edge_config_spike_backend_outside_spike")
	}
	if env.SpikeAdmin == "1" && backend != backendSpike {
		return nil, errors.New("relay_edge_config_spike_admin_outside_spike")
	}
	if env.JwksURL == "" && env.Jwks == "" {
		return nil, errors.New("relay_edge_config_jwks")
	}
	if env.JwksURL != "" && env.AuthIssuer == "" {
		return nil, errors.New("relay_edge_config_issuer")
	}
	if env.JWTAudience == "" {
		return nil, errors.New("relay_edge_config_audience")
	}
	ping, err := positiveIntValue("ping_interval", env.PingInterval)
	if err != nil {
		return nil, err
	}
	silence, err := positiveIntValue("silence_timeout", env.Silence)
	if err != nil {
		return nil, err
	}
	orphan, err := positiveIntValue("orphan_grace", env.OrphanGrace)
	if err != nil {
		return nil, err
	}
	sweep, err := positiveIntDefault("sweep_interval", env.SweepInterval, env.SweepIntervalSet, 24*60*60*1000)
	if err != nil {
		return nil, err
	}
	left, err := positiveIntDefault("left_retention", env.LeftRetention, env.LeftRetentionSet, 30*24*60*60*1000)
	if err != nil {
		return nil, err
	}
	keepalive := env.ClientKeepalive != "0"
	secrets, token, problems := ingressConfig(env)
	config := &EdgeConfig{
		Backend:         backend,
		CellID:          env.CellID,
		PingIntervalMs:  ping,
		SilenceTimeout:  silence,
		OrphanGraceMs:   orphan,
		SweepInterval:   sweep,
		LeftRetention:   left,
		ClientKeepalive: keepalive,
		IngressSecrets:  secrets,
		IngressToken:    token,
		IngressProblems: problems,
	}
	if config.CellID == "" {
		config.CellID = "edge"
	}
	config.ClientKeepalive = config.ClientKeepalive && ping >= 1000 && ping <= 60000
	if config.PingIntervalMs >= config.SilenceTimeout {
		return nil, errors.New("relay_edge_config_ping_interval")
	}
	return config, nil
}

func positiveIntDefault(name string, value int64, set bool, fallback int64) (int64, error) {
	if !set && value == 0 {
		value = fallback
	}
	if value <= 0 {
		return 0, fmt.Errorf("relay_edge_config_%s", name)
	}
	return value, nil
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

var minPrefixV4 = 8
var minPrefixV6 = 16

func ingressConfig(env *Env) ([]string, IngressTokenConfig, []string) {
	problems := []string{}
	secrets := splitList(env.IngressSecrets)
	for _, secret := range secrets {
		if len(secret) < relaycontract.INGRESS_SECRET_MIN_LENGTH {
			problems = append(problems, "secret_too_short")
			secrets = nil
			break
		}
	}
	tokens := splitList(env.IngressTokens)
	origins := splitList(env.IngressOrigins)
	cidrs := splitList(env.IngressSourceCIDRs)
	if len(tokens)+len(origins)+len(cidrs) == 0 {
		return secrets, IngressTokenConfig{}, problems
	}
	sourceCIDRs := make([]Cidr, 0, len(cidrs))
	originOK := func(origin string) bool {
		_, ok := canonicalHTTPSOrigin(origin)
		return ok
	}
	allOriginsOK := true
	for _, origin := range origins {
		if !originOK(origin) {
			allOriginsOK = false
		}
	}
	tokenProblems := []string{}
	if len(tokens) == 0 || len(origins) == 0 || len(cidrs) == 0 {
		tokenProblems = append(tokenProblems, "token_mode_partial")
	}
	badToken := false
	for _, token := range tokens {
		if len(token) < relaycontract.INGRESS_SECRET_MIN_LENGTH || strings.ContainsFunc(token, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' }) {
			badToken = true
		}
	}
	if badToken {
		tokenProblems = append(tokenProblems, "token_too_short")
	}
	if !allOriginsOK {
		tokenProblems = append(tokenProblems, "origin_invalid")
	}
	cidrInvalid := false
	cidrBroad := false
	for _, raw := range cidrs {
		parsed, ok := parseCidr(raw)
		if !ok {
			cidrInvalid = true
			continue
		}
		sourceCIDRs = append(sourceCIDRs, parsed)
		minPrefix := minPrefixV4
		if parsed.V6 {
			minPrefix = minPrefixV6
		}
		if parsed.Bits < minPrefix {
			cidrBroad = true
		}
	}
	if cidrInvalid {
		tokenProblems = append(tokenProblems, "cidr_invalid")
	}
	if cidrBroad {
		tokenProblems = append(tokenProblems, "cidr_too_broad")
	}
	if len(tokenProblems) > 0 {
		return secrets, IngressTokenConfig{}, append(problems, tokenProblems...)
	}
	return secrets, IngressTokenConfig{Tokens: tokens, Origins: origins, SourceCIDRs: sourceCIDRs}, problems
}

// Cidr is a parsed network prefix.
type Cidr struct {
	V6   bool
	Base [16]byte
	Bits int
}

// parseIP parses IPv4 or IPv6 text exactly like ingress.ts parseIp: dotted
// quads only, and IPv6 without an embedded IPv4 suffix or zone.
func parseIP(text string) (v6 bool, value [16]byte, ok bool) {
	if text == "" {
		return false, value, false
	}
	if isDottedQuad(text) {
		parts := strings.Split(text, ".")
		for index, part := range parts {
			octet, err := strconv.Atoi(part)
			if err != nil || octet > 255 {
				return false, value, false
			}
			value[index] = byte(octet)
		}
		return false, value, true
	}
	if len(text) < 2 || len(text) > 39 {
		return false, value, false
	}
	for _, r := range text {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == ':') {
			return false, value, false
		}
	}
	halves := strings.Split(text, "::")
	if len(halves) > 2 {
		return false, value, false
	}
	left := []string{}
	if halves[0] != "" {
		left = strings.Split(halves[0], ":")
	}
	var right []string
	hasDouble := len(halves) == 2
	if hasDouble && halves[1] != "" {
		right = strings.Split(halves[1], ":")
	}
	fill := 0
	if hasDouble {
		fill = 8 - len(left) - len(right)
		if fill < 1 {
			return false, value, false
		}
	}
	groups := make([]string, 0, 8)
	groups = append(groups, left...)
	for i := 0; i < fill; i++ {
		groups = append(groups, "0")
	}
	groups = append(groups, right...)
	if len(groups) != 8 {
		return false, value, false
	}
	for index, group := range groups {
		if len(group) < 1 || len(group) > 4 {
			return false, value, false
		}
		for _, r := range group {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return false, value, false
			}
		}
		parsed, err := strconv.ParseUint(group, 16, 16)
		if err != nil {
			return false, value, false
		}
		value[index*2] = byte(parsed >> 8)
		value[index*2+1] = byte(parsed)
	}
	return true, value, true
}

func isDottedQuad(text string) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if len(part) < 1 || len(part) > 3 {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func parseCidr(text string) (Cidr, bool) {
	text = strings.TrimSpace(text)
	address, bitsText, found := strings.Cut(text, "/")
	if !found {
		return Cidr{}, false
	}
	v6, value, ok := parseIP(address)
	if !ok {
		return Cidr{}, false
	}
	width := 32
	if v6 {
		width = 128
	}
	if len(bitsText) == 0 || len(bitsText) > 3 {
		return Cidr{}, false
	}
	for _, r := range bitsText {
		if r < '0' || r > '9' {
			return Cidr{}, false
		}
	}
	bits, err := strconv.Atoi(bitsText)
	if err != nil || bits > width {
		return Cidr{}, false
	}
	return Cidr{V6: v6, Base: maskBytes(value, v6, bits), Bits: bits}, true
}

func maskBytes(value [16]byte, v6 bool, bits int) [16]byte {
	out := value
	width := 32
	if v6 {
		width = 128
	}
	for index := 0; index < 16; index++ {
		bitStart := index * 8
		if bitStart >= width {
			out[index] = 0
			continue
		}
		remaining := bits - bitStart
		switch {
		case remaining >= 8:
		case remaining <= 0:
			out[index] = 0
		default:
			out[index] &= byte(0xff << (8 - remaining))
		}
	}
	// IPv4 occupies the first four bytes; clear the rest.
	if !v6 {
		for index := 4; index < 16; index++ {
			out[index] = 0
		}
	}
	return out
}

func inCidrs(text string, cidrs []Cidr) bool {
	v6, value, ok := parseIP(strings.TrimSpace(text))
	if !ok {
		return false
	}
	for _, cidr := range cidrs {
		if cidr.V6 != v6 {
			continue
		}
		width := 32
		if v6 {
			width = 128
		}
		matched := true
		for bit := 0; bit < cidr.Bits; bit++ {
			byteIndex := bit / 8
			mask := byte(0x80 >> (bit % 8))
			if value[byteIndex]&mask != cidr.Base[byteIndex]&mask {
				matched = false
				break
			}
		}
		_ = width
		if matched {
			return true
		}
	}
	return false
}

// fromTokenSource: the hop that reached Cloudflare is inside the token-mode
// front door's egress ranges.
func fromTokenSource(config *EdgeConfig, headers map[string]string) bool {
	if len(config.IngressToken.SourceCIDRs) == 0 {
		return false
	}
	return inCidrs(headers["cf-connecting-ip"], config.IngressToken.SourceCIDRs)
}

// sourceKey mirrors preauth.ts sourceKey. IPv6 callers are keyed by /64.
func sourceKey(header map[string]string, ingress *Ingress) string {
	ip := ""
	if ingress != nil {
		ip = ingress.ClientIP
	} else {
		ip = header["cf-connecting-ip"]
	}
	ip = strings.TrimSpace(ip)
	if !strings.Contains(ip, ":") {
		if ip == "" {
			return "unknown"
		}
		return ip
	}
	head, tail, hasDouble := strings.Cut(ip, "::")
	left := []string{}
	if head != "" {
		left = strings.Split(head, ":")
	}
	right := []string{}
	if hasDouble && tail != "" {
		right = strings.Split(tail, ":")
	}
	groups := []string{}
	if hasDouble {
		groups = append(groups, left...)
		for i := 0; i < maxInt(0, 8-len(left)-len(right)); i++ {
			groups = append(groups, "0")
		}
		groups = append(groups, right...)
	} else {
		groups = left
	}
	if len(groups) > 4 {
		groups = groups[:4]
	}
	normalized := make([]string, 0, len(groups))
	for _, group := range groups {
		group = strings.ToLower(group)
		trimmed := strings.TrimLeft(group, "0")
		if trimmed == "" && group != "" {
			trimmed = "0"
		}
		normalized = append(normalized, trimmed)
	}
	return strings.Join(normalized, ":") + "::/64"
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// localRequestPlace mirrors requestPlace with no request.cf: 'local', or
// 'local/<ingress name>' behind a trusted ingress.
func localRequestPlace(ingress *Ingress) string {
	if ingress != nil {
		return "local/" + ingress.Name
	}
	return "local"
}

// SimpleRateLimiter is the in-process stand-in for the PREAUTH_LIMITER binding:
// a fixed window per key.
type SimpleRateLimiter struct {
	mu      sync.Mutex
	limit   int
	period  time.Duration
	now     func() time.Time
	windows map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	count int
}

// NewSimpleRateLimiter builds a limiter; limit <= 0 disables it (everything
// passes).
func NewSimpleRateLimiter(limit int, period time.Duration) *SimpleRateLimiter {
	return &SimpleRateLimiter{limit: limit, period: period, now: time.Now, windows: map[string]*rateWindow{}}
}

// Limit implements RateLimiter.
func (l *SimpleRateLimiter) Limit(key string) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	window := l.windows[key]
	if window == nil || now.Sub(window.start) >= l.period {
		window = &rateWindow{start: now}
		l.windows[key] = window
	}
	window.count++
	return window.count <= l.limit
}

func jsonStringArray(values []string) string {
	var builder strings.Builder
	builder.WriteByte('[')
	for index, value := range values {
		if index > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(strconv.Quote(value))
	}
	builder.WriteByte(']')
	return builder.String()
}
