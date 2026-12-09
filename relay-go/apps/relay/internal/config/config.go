package config

// Port of cloud/apps/relay/src/config.ts.

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/edge"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/processlifecycle"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	RelayMaxCellCapacityRequests  = 100_000
	RelayDatabasePoolMax          = 10
	RelayDirectorDatabasePoolMax  = 3
	RelayPublicResolveConcurrency = 1
	RelayPublicResolveWaitMs      = 5_000
)

const (
	RelayRoleCombined = "combined"
	RelayRoleDirector = "director"
	RelayRoleCell     = "cell"
)

const (
	ReservePlacementOff    = "off"
	ReservePlacementDryRun = "dry-run"
	ReservePlacementOn     = "on"
)

// EdgeRelayConfig is edge.EdgeRelayConfig, the shape EdgePort consumes.
type EdgeRelayConfig = edge.EdgeRelayConfig

// ShadowSeatFeedCells is the parsed ORCA_RELAY_SHADOW_SEAT_FEED_CELLS value:
// `all` or a comma list of cell ids.
type ShadowSeatFeedCells struct {
	All   bool
	Cells []string
}

// RelayCellConfig is one configured cell (or the process's own cell).
type RelayCellConfig struct {
	ID                        string
	URL                       string
	CapacityRequests          int
	Region                    relaycontract.RelayRegion
	InitiallyEnabled          *bool
	ConnectionHardCap         *relaycontract.RelayCellConnectionHardCap
	ConnectionUnobservedBound *int
}

// RelayConfig is the loaded process configuration.
type RelayConfig struct {
	Port int
	// BindHost optionally restricts the listener (deployment hardening). Empty
	// keeps the upstream behaviour of listening on every interface.
	BindHost             string
	PublicURL            string
	CellURL              string
	AuthIssuer           string
	AuthAudience         string
	JwksURL              string
	AssignmentSigningKey []byte
	Role                 string
	CellID               string
	Region               relaycontract.RelayRegion
	Cells                []RelayCellConfig

	AdminAudience                 string
	DeployServiceAccount          string
	CapacityServiceAccount        string
	AsiaProofServiceAccount       string
	MonitorServiceAccount         string
	FenceServiceAccount           string
	FenceBrokerServiceAccount     string
	RehomeDirectorServiceAccount  string
	RehomeAudience                string
	ShadowSeatFeedCells           ShadowSeatFeedCells
	ReservePlacement              string
	ReserveRehomePercent          int
	RuntimeServiceAccount         string
	DirectorURL                   string
	HeartbeatAudience             string
	ImageDigest                   string
	ConnectionHardCap             *relaycontract.RelayCellConnectionHardCap
	ConnectionUnobservedBound     *int
	AdminJwksURL                  string
	DatabasePoolMax               int
	ReadinessJwksGraceMs          int
	ReadinessSqlGraceMs           int
	PublicAssignmentsEnabled      bool
	RegionalPlacementEnabled      bool
	RegionCorrectionCohortPercent int

	PublicAssignmentConcurrency       int
	PublicAssignmentQueueMax          int
	PublicAssignmentWaitMs            int
	PublicResolveConcurrency          int
	PublicResolveWaitMs               int
	PublicAssignmentRetryAfterSeconds int

	PublicStickyConcurrency       int
	PublicStickyQueueMax          int
	PublicStickyWaitMs            int
	PublicStickyRetryAfterSeconds int

	DrainReturnConcurrency          int
	DrainReturnQueueMax             int
	DrainReturnWaitMs               int
	DrainReturnMaxRetryAfterSeconds int

	DatabaseURL string
	DataDir     string
	Edge        *edge.EdgeRelayConfig
	// EdgeControl is the injected flag channel, when one was supplied. The
	// caller owns its Stop (like index.ts does at shutdown).
	EdgeControl *edge.EdgeControl
}

// LoadOptions injects the runtime edge flag channel. Without it, Edge.Control
// is nil and the edge package uses EDGE_CONTROL_DEFAULTS, like an absent
// director/edge.json.
type LoadOptions struct {
	EdgeControl *edge.EdgeControl
}

// LoadRelayConfig parses the process environment. A nil env reads os.Environ,
// mirroring loadRelayConfig(env = process.env).
func LoadRelayConfig(env map[string]string) (RelayConfig, error) {
	return LoadRelayConfigWithOptions(env, LoadOptions{})
}

// LoadRelayConfigWithEdgeControl binds edge.StartEdgeControl(...).Flags() into
// the parsed edge config, as relay-server does with its edgeControl option.
func LoadRelayConfigWithEdgeControl(
	env map[string]string,
	control *edge.EdgeControl,
) (RelayConfig, error) {
	return LoadRelayConfigWithOptions(env, LoadOptions{EdgeControl: control})
}

// LoadRelayConfigWithOptions is LoadRelayConfig plus injected runtime handles.
func LoadRelayConfigWithOptions(env map[string]string, options LoadOptions) (RelayConfig, error) {
	if env == nil {
		env = osEnvironment()
	}
	parsed, err := parseEnvironment(env)
	if err != nil {
		return RelayConfig{}, err
	}

	adminServiceAccounts := []string{}
	for _, account := range []string{
		parsed.deployServiceAccount,
		parsed.capacityServiceAccount,
		parsed.asiaProofServiceAccount,
		parsed.monitorServiceAccount,
		parsed.fenceServiceAccount,
		parsed.fenceBrokerServiceAccount,
		parsed.rehomeDirectorServiceAccount,
	} {
		if account != "" {
			adminServiceAccounts = append(adminServiceAccounts, account)
		}
	}
	if !distinct(adminServiceAccounts) {
		return RelayConfig{}, errors.New("relay admin service accounts must be distinct")
	}
	if (parsed.rehomeDirectorServiceAccount == "") != (parsed.rehomeAudience == "") {
		return RelayConfig{}, errors.New("relay rehome identity and audience must be configured together")
	}
	if parsed.rehomeDirectorServiceAccount != "" &&
		parsed.rehomeDirectorServiceAccount == parsed.runtimeServiceAccountOrDefault() {
		return RelayConfig{}, errors.New("relay rehome director identity must differ from the cell runtime identity")
	}
	if parsed.rehomeAudience != "" {
		audience, err := url.Parse(parsed.rehomeAudience)
		if err != nil || audience.Path != "/v1/admin/host-drain" {
			return RelayConfig{}, errors.New("relay rehome audience must target the host drain route")
		}
	}

	var directorURL string
	if parsed.directorURL != "" {
		directorURL, err = canonicalOrigin(parsed.directorURL, "ORCA_RELAY_DIRECTOR_URL")
		if err != nil {
			return RelayConfig{}, err
		}
	}
	publicURL, err := canonicalOrigin(parsed.publicURL, "ORCA_RELAY_PUBLIC_URL")
	if err != nil {
		return RelayConfig{}, err
	}
	authIssuer, err := canonicalOrigin(parsed.authIssuer, "ORCA_RELAY_AUTH_ISSUER")
	if err != nil {
		return RelayConfig{}, err
	}

	configuredCells, err := parseCellsJSON(parsed.cellsJSON)
	if err != nil {
		return RelayConfig{}, err
	}
	for index := range configuredCells {
		cellURL, err := canonicalOrigin(configuredCells[index].URL, fmt.Sprintf("cell %s", configuredCells[index].ID))
		if err != nil {
			return RelayConfig{}, err
		}
		configuredCells[index].URL = cellURL
	}

	ownCellURL, err := canonicalOrigin(parsed.cellURL, "ORCA_RELAY_CELL_URL")
	if err != nil {
		return RelayConfig{}, err
	}
	initiallyEnabled := true
	ownCell := RelayCellConfig{
		ID:                        parsed.cellID,
		Region:                    parsed.region,
		URL:                       ownCellURL,
		CapacityRequests:          parsed.cellCapacity,
		ConnectionHardCap:         parsed.cellConnectionHardCap,
		ConnectionUnobservedBound: parsed.cellConnectionUnobservedBound,
		InitiallyEnabled:          &initiallyEnabled,
	}
	if err := validateConnectionBounds(
		ownCell.ConnectionHardCap,
		ownCell.ConnectionUnobservedBound,
	); err != nil {
		return RelayConfig{}, err
	}

	cells := configuredCells
	if parsed.role != RelayRoleDirector {
		cells = []RelayCellConfig{ownCell}
	}
	if len(cells) == 0 {
		return RelayConfig{}, errors.New("director requires at least one configured cell")
	}
	cellIDs := make(map[string]struct{}, len(cells))
	for _, cell := range cells {
		if _, duplicate := cellIDs[cell.ID]; duplicate {
			return RelayConfig{}, errors.New("relay cell ids must be unique")
		}
		cellIDs[cell.ID] = struct{}{}
	}

	databasePoolMax := parsed.databasePoolMax
	if !parsed.hasDatabasePoolMax {
		if parsed.role == RelayRoleDirector {
			databasePoolMax = RelayDirectorDatabasePoolMax
		} else {
			databasePoolMax = RelayDatabasePoolMax
		}
	}
	if parsed.role != RelayRoleCell &&
		parsed.publicAssignmentConcurrency >= databasePoolMax {
		return RelayConfig{}, errors.New("public relay admission must leave database pool headroom")
	}
	if parsed.role != RelayRoleCell &&
		parsed.publicAssignmentConcurrency+parsed.publicStickyConcurrency > databasePoolMax {
		return RelayConfig{}, errors.New("sticky and placement admission together must fit the database pool")
	}

	edge, err := parseEdgeConfig(parsed, publicURL)
	if err != nil {
		return RelayConfig{}, err
	}
	if edge != nil {
		for _, cell := range cells {
			if cell.ID == "edge" || cell.URL == edge.CellURL {
				return RelayConfig{}, errors.New("the relay edge cell id and URL must not be a configured cell")
			}
		}
	}
	heartbeatAudience := parsed.heartbeatAudience
	if heartbeatAudience == "" && (directorURL != "" || parsed.role == RelayRoleDirector) {
		base := directorURL
		if base == "" {
			base = publicURL
		}
		heartbeatAudience, err = resolveURL(base, "/v1/admin/cell-heartbeat")
		if err != nil {
			return RelayConfig{}, err
		}
	}

	bindHost := strings.TrimSpace(env["ORCA_RELAY_BIND"])
	if strings.ContainsAny(bindHost, " /\t") {
		return RelayConfig{}, errors.New("ORCA_RELAY_BIND must be a host without spaces")
	}
	runtimeServiceAccount := parsed.runtimeServiceAccount
	if runtimeServiceAccount == "" {
		runtimeServiceAccount = parsed.deployServiceAccount
	}
	return RelayConfig{
		Port:                              parsed.port,
		BindHost:                          bindHost,
		PublicURL:                         publicURL,
		CellURL:                           ownCell.URL,
		AuthIssuer:                        authIssuer,
		AuthAudience:                      parsed.authAudience,
		JwksURL:                           parsed.jwksURL,
		AssignmentSigningKey:              []byte(parsed.assignmentSigningKey),
		Role:                              parsed.role,
		CellID:                            ownCell.ID,
		Region:                            ownCell.Region,
		Cells:                             cells,
		AdminAudience:                     parsed.adminAudience,
		DeployServiceAccount:              parsed.deployServiceAccount,
		CapacityServiceAccount:            parsed.capacityServiceAccount,
		AsiaProofServiceAccount:           parsed.asiaProofServiceAccount,
		MonitorServiceAccount:             parsed.monitorServiceAccount,
		FenceServiceAccount:               parsed.fenceServiceAccount,
		FenceBrokerServiceAccount:         parsed.fenceBrokerServiceAccount,
		RehomeDirectorServiceAccount:      parsed.rehomeDirectorServiceAccount,
		RehomeAudience:                    parsed.rehomeAudience,
		ShadowSeatFeedCells:               parsed.shadowSeatFeedCells,
		ReservePlacement:                  parsed.reservePlacement,
		ReserveRehomePercent:              parsed.reserveRehomePercent,
		RuntimeServiceAccount:             runtimeServiceAccount,
		DirectorURL:                       directorURL,
		HeartbeatAudience:                 heartbeatAudience,
		ImageDigest:                       parsed.imageDigest,
		ConnectionHardCap:                 ownCell.ConnectionHardCap,
		ConnectionUnobservedBound:         ownCell.ConnectionUnobservedBound,
		AdminJwksURL:                      parsed.adminJwksURL,
		DatabasePoolMax:                   databasePoolMax,
		ReadinessJwksGraceMs:              parsed.readinessJwksGraceMs,
		ReadinessSqlGraceMs:               parsed.readinessSqlGraceMs,
		PublicAssignmentsEnabled:          parsed.publicAssignmentsEnabled,
		RegionalPlacementEnabled:          parsed.regionalPlacementEnabled,
		RegionCorrectionCohortPercent:     parsed.regionCorrectionCohortPercent,
		PublicAssignmentConcurrency:       parsed.publicAssignmentConcurrency,
		PublicAssignmentQueueMax:          parsed.publicAssignmentQueueMax,
		PublicAssignmentWaitMs:            parsed.publicAssignmentWaitMs,
		PublicResolveConcurrency:          RelayPublicResolveConcurrency,
		PublicResolveWaitMs:               RelayPublicResolveWaitMs,
		PublicAssignmentRetryAfterSeconds: parsed.publicAssignmentRetryAfterSeconds,
		PublicStickyConcurrency:           parsed.publicStickyConcurrency,
		PublicStickyQueueMax:              parsed.publicStickyQueueMax,
		PublicStickyWaitMs:                parsed.publicStickyWaitMs,
		PublicStickyRetryAfterSeconds:     parsed.publicStickyRetryAfterSeconds,
		DrainReturnConcurrency:            parsed.drainReturnConcurrency,
		DrainReturnQueueMax:               parsed.drainReturnQueueMax,
		DrainReturnWaitMs:                 parsed.drainReturnWaitMs,
		DrainReturnMaxRetryAfterSeconds:   parsed.drainReturnMaxRetryAfterSeconds,
		DatabaseURL:                       parsed.databaseURL,
		DataDir:                           parsed.dataDir,
		Edge:                              edge,
		EdgeControl:                       options.EdgeControl,
	}.withEdgeControl(options.EdgeControl), nil
}

// WithEdgeControl binds a runtime edge flag channel into Edge.Control. The
// caller keeps ownership of the channel and must Stop it at shutdown.
func (c RelayConfig) WithEdgeControl(control *edge.EdgeControl) RelayConfig {
	return c.withEdgeControl(control)
}

func (c RelayConfig) withEdgeControl(control *edge.EdgeControl) RelayConfig {
	if control == nil {
		return c
	}
	c.EdgeControl = control
	if c.Edge != nil {
		copied := *c.Edge
		copied.Control = control.Flags
		c.Edge = &copied
	}
	return c
}

func (p parsedEnvironment) runtimeServiceAccountOrDefault() string {
	if p.runtimeServiceAccount != "" {
		return p.runtimeServiceAccount
	}
	return p.deployServiceAccount
}

func distinct(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func resolveURL(base, reference string) (string, error) {
	parsedBase, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	parsedReference, err := url.Parse(reference)
	if err != nil {
		return "", err
	}
	return parsedBase.ResolveReference(parsedReference).String(), nil
}

func validateConnectionBounds(
	hardCap *relaycontract.RelayCellConnectionHardCap,
	unobservedBound *int,
) error {
	if (hardCap == nil) != (unobservedBound == nil) {
		return errors.New("connection hard cap and unobserved bound must be configured together")
	}
	if hardCap != nil && *unobservedBound > int(relaycontract.RelayCellAdmissionBounds(*hardCap).MaxUnobservedBound) {
		return errors.New("connection unobserved bound must leave ordinary admission capacity")
	}
	return nil
}

var relayHostIDPattern = regexpMustCompileHostID()
var relayUserIDPattern = regexpMustCompileUserID()

const relayHostIDChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"

// The expression below is written with the standard library to keep the host
// list parser adjacent to its validation.
func regexpMustCompileHostID() *stringPattern {
	return newStringPattern(relayHostIDChars, 16)
}

func regexpMustCompileUserID() *stringPattern {
	return newStringPattern("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:|-", -1)
}

// stringPattern is a tiny character-class matcher: exactly length (>=0) or up
// to length (-1) characters from chars.
type stringPattern struct {
	chars  string
	length int
}

func newStringPattern(chars string, length int) *stringPattern {
	return &stringPattern{chars: chars, length: length}
}

func (p *stringPattern) matches(value string) bool {
	if p.length >= 0 && utf16Length(value) != p.length {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune(p.chars, character) {
			return false
		}
	}
	return true
}

func hostIDList(value, name string) (map[string]struct{}, error) {
	ids := commaList(value)
	for _, id := range ids {
		if !relayHostIDPattern.matches(id) {
			return nil, fmt.Errorf("%s has an invalid relay host id", name)
		}
	}
	return setOf(ids), nil
}

func userIDList(value string) (map[string]struct{}, error) {
	ids := commaList(value)
	for _, id := range ids {
		if utf16Length(id) > 128 || !relayUserIDPattern.matches(id) {
			return nil, errors.New("ORCA_RELAY_EDGE_ALLOW_USERS has an invalid account id")
		}
	}
	return setOf(ids), nil
}

func commaList(value string) []string {
	parts := strings.Split(value, ",")
	ids := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			ids = append(ids, trimmed)
		}
	}
	return ids
}

func setOf(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}

func parseEdgeConfig(parsed parsedEnvironment, publicURL string) (*edge.EdgeRelayConfig, error) {
	if parsed.role != RelayRoleDirector || parsed.edgeCellURL == "" {
		return nil, nil
	}
	cellURL, err := canonicalOrigin(parsed.edgeCellURL, "ORCA_RELAY_EDGE_CELL_URL")
	if err != nil {
		return nil, err
	}
	if cellURL == publicURL {
		return nil, errors.New("ORCA_RELAY_EDGE_CELL_URL must differ from the director")
	}
	regions := make(map[relaycontract.RelayRegion]struct{})
	for _, region := range commaList(parsed.edgeRegions) {
		if !relaycontract.ValidRelayRegion(region) {
			return nil, fmt.Errorf("ORCA_RELAY_EDGE_REGIONS has an invalid relay region: %s", region)
		}
		regions[relaycontract.RelayRegion(region)] = struct{}{}
	}
	adminKey := parsed.edgeAdminSigningKey
	if adminKey == "" {
		return nil, errors.New("ORCA_RELAY_EDGE_CELL_URL needs ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY")
	}
	if adminKey == parsed.assignmentSigningKey {
		return nil, errors.New("ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY must differ from the assignment signing key")
	}
	allowHosts, err := hostIDList(parsed.edgeAllowHosts, "ORCA_RELAY_EDGE_ALLOW_HOSTS")
	if err != nil {
		return nil, err
	}
	denyHosts, err := hostIDList(parsed.edgeDenyHosts, "ORCA_RELAY_EDGE_DENY_HOSTS")
	if err != nil {
		return nil, err
	}
	allowUsers, err := userIDList(parsed.edgeAllowUsers)
	if err != nil {
		return nil, err
	}
	return &edge.EdgeRelayConfig{
		CellURL:           cellURL,
		AdminSigningKey:   []byte(adminKey),
		RolloutPercent:    int64(parsed.edgeRolloutPercent),
		AllowHosts:        allowHosts,
		AllowUsers:        allowUsers,
		DenyHosts:         denyHosts,
		Regions:           regions,
		ExportSkipAfterMs: parsed.edgeExportSkipAfterMs,
	}, nil
}

func parseShadowSeatFeedCells(value string) ShadowSeatFeedCells {
	if strings.TrimSpace(value) == "all" {
		return ShadowSeatFeedCells{All: true}
	}
	return ShadowSeatFeedCells{Cells: commaList(value)}
}

func parseCellsJSON(raw string) ([]RelayCellConfig, error) {
	decoded, err := decodeJSONValue(raw)
	if err != nil {
		return nil, fmt.Errorf("ORCA_RELAY_CELLS_JSON is not valid JSON: %w", err)
	}
	items, ok := decoded.([]any)
	if !ok {
		return nil, errors.New("ORCA_RELAY_CELLS_JSON must be an array")
	}
	if len(items) > 128 {
		return nil, errors.New("ORCA_RELAY_CELLS_JSON must have at most 128 cells")
	}
	cells := make([]RelayCellConfig, 0, len(items))
	for index, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("relay cell %d must be an object", index)
		}
		for key := range object {
			switch key {
			case "id", "url", "capacityRequests", "region", "initiallyEnabled",
				"connectionHardCap", "connectionUnobservedBound":
			default:
				return nil, fmt.Errorf("relay cell config has an unrecognized key %q", key)
			}
		}
		var cell RelayCellConfig
		id, ok := object["id"].(string)
		if !ok {
			return nil, fmt.Errorf("relay cell %d id must be a string", index)
		}
		if utf16Length(id) < 1 || utf16Length(id) > 128 {
			return nil, fmt.Errorf("relay cell %d id must be between 1 and 128 characters", index)
		}
		cell.ID = id
		rawURL, ok := object["url"].(string)
		if !ok || !isZodURL(rawURL) {
			return nil, fmt.Errorf("relay cell %s url must be a URL", id)
		}
		cell.URL = rawURL
		capacity, ok := jsonInteger(object["capacityRequests"])
		if !ok || capacity < 1 || capacity > RelayMaxCellCapacityRequests {
			return nil, fmt.Errorf("relay cell %s capacityRequests must be a positive integer at most %d", id, RelayMaxCellCapacityRequests)
		}
		cell.CapacityRequests = capacity
		cell.Region = relaycontract.RELAY_DEFAULT_REGION
		if rawRegion, present := object["region"]; present {
			region, ok := rawRegion.(string)
			if !ok || !relaycontract.ValidRelayRegion(region) {
				return nil, fmt.Errorf("relay cell %s region is invalid", id)
			}
			cell.Region = relaycontract.RelayRegion(region)
		}
		if rawInitiallyEnabled, present := object["initiallyEnabled"]; present {
			enabled, ok := rawInitiallyEnabled.(bool)
			if !ok {
				return nil, fmt.Errorf("relay cell %s initiallyEnabled must be a boolean", id)
			}
			cell.InitiallyEnabled = &enabled
		}
		if rawHardCap, present := object["connectionHardCap"]; present {
			hardCap, ok := jsonInteger(rawHardCap)
			if !ok || !relaycontract.IsRelayCellConnectionHardCap(int64(hardCap)) {
				return nil, fmt.Errorf("relay cell %s connectionHardCap is invalid", id)
			}
			typed := relaycontract.RelayCellConnectionHardCap(hardCap)
			cell.ConnectionHardCap = &typed
		}
		if rawBound, present := object["connectionUnobservedBound"]; present {
			bound, ok := jsonInteger(rawBound)
			if !ok || bound < 0 || bound > maxUnobservedBound() {
				return nil, fmt.Errorf("relay cell %s connectionUnobservedBound is invalid", id)
			}
			cell.ConnectionUnobservedBound = &bound
		}
		if err := validateConnectionBounds(cell.ConnectionHardCap, cell.ConnectionUnobservedBound); err != nil {
			return nil, err
		}
		cells = append(cells, cell)
	}
	return cells, nil
}

func osEnvironment() map[string]string {
	environment := make(map[string]string, len(os.Environ()))
	for _, entry := range os.Environ() {
		key, value, found := strings.Cut(entry, "=")
		if found {
			environment[key] = value
		}
	}
	return environment
}

// parsedEnvironment is the result of EnvSchema.parse.
type parsedEnvironment struct {
	port                              int
	publicURL                         string
	cellURL                           string
	authIssuer                        string
	authAudience                      string
	jwksURL                           string
	assignmentSigningKey              string
	role                              string
	cellID                            string
	region                            relaycontract.RelayRegion
	cellCapacity                      int
	cellConnectionHardCap             *relaycontract.RelayCellConnectionHardCap
	cellConnectionUnobservedBound     *int
	cellsJSON                         string
	adminAudience                     string
	deployServiceAccount              string
	capacityServiceAccount            string
	asiaProofServiceAccount           string
	monitorServiceAccount             string
	fenceServiceAccount               string
	fenceBrokerServiceAccount         string
	rehomeDirectorServiceAccount      string
	rehomeAudience                    string
	runtimeServiceAccount             string
	directorURL                       string
	heartbeatAudience                 string
	imageDigest                       string
	adminJwksURL                      string
	databasePoolMax                   int
	hasDatabasePoolMax                bool
	readinessJwksGraceMs              int
	readinessSqlGraceMs               int
	publicAssignmentsEnabled          bool
	regionalPlacementEnabled          bool
	regionCorrectionCohortPercent     int
	reservePlacement                  string
	reserveRehomePercent              int
	shadowSeatFeedCells               ShadowSeatFeedCells
	publicAssignmentConcurrency       int
	publicStickyConcurrency           int
	publicStickyQueueMax              int
	publicStickyWaitMs                int
	publicStickyRetryAfterSeconds     int
	drainReturnConcurrency            int
	drainReturnQueueMax               int
	drainReturnWaitMs                 int
	drainReturnMaxRetryAfterSeconds   int
	publicAssignmentQueueMax          int
	publicAssignmentWaitMs            int
	publicAssignmentRetryAfterSeconds int
	edgeCellURL                       string
	edgeRolloutPercent                int
	edgeAllowHosts                    string
	edgeDenyHosts                     string
	edgeAllowUsers                    string
	edgeRegions                       string
	edgeAdminSigningKey               string
	edgeExportSkipAfterMs             *int64
	databaseURL                       string
	dataDir                           string
}

func parseEnvironment(env map[string]string) (parsedEnvironment, error) {
	p := &envParser{env: env}
	var parsed parsedEnvironment

	parsed.port = p.numberWithDefault("PORT", 8080, atLeast(1))
	parsed.publicURL = p.requiredURL("ORCA_RELAY_PUBLIC_URL")
	parsed.cellURL = p.requiredURL("ORCA_RELAY_CELL_URL")
	parsed.authIssuer = p.requiredURL("ORCA_RELAY_AUTH_ISSUER")
	parsed.authAudience = p.withDefault("ORCA_RELAY_AUTH_AUDIENCE", "orca-relay")
	if parsed.authAudience != "orca-relay" {
		p.fail("ORCA_RELAY_AUTH_AUDIENCE must be orca-relay")
	}
	parsed.jwksURL = p.requiredURL("ORCA_RELAY_JWKS_URL")
	parsed.assignmentSigningKey = p.stringLength("ORCA_RELAY_ASSIGNMENT_SIGNING_KEY", p.required("ORCA_RELAY_ASSIGNMENT_SIGNING_KEY"), 32, -1)
	parsed.role = p.withDefault("ORCA_RELAY_ROLE", RelayRoleCombined)
	switch parsed.role {
	case RelayRoleCombined, RelayRoleDirector, RelayRoleCell:
	default:
		p.fail("ORCA_RELAY_ROLE must be combined, director, or cell")
	}
	parsed.cellID = p.stringLength("ORCA_RELAY_CELL_ID", p.withDefault("ORCA_RELAY_CELL_ID", "combined"), 1, 128)
	parsed.region = relaycontract.RELAY_DEFAULT_REGION
	if rawRegion, present := env["ORCA_RELAY_REGION"]; present {
		if !relaycontract.ValidRelayRegion(rawRegion) {
			p.fail("ORCA_RELAY_REGION is invalid")
		} else {
			parsed.region = relaycontract.RelayRegion(rawRegion)
		}
	}
	parsed.cellCapacity = p.numberWithDefault("ORCA_RELAY_CELL_CAPACITY", 900, between(1, RelayMaxCellCapacityRequests))
	if rawHardCap, present := env["ORCA_RELAY_CELL_CONNECTION_HARD_CAP"]; present {
		hardCap := p.integer("ORCA_RELAY_CELL_CONNECTION_HARD_CAP", rawHardCap, intConstraint{})
		if !relaycontract.IsRelayCellConnectionHardCap(int64(hardCap)) {
			p.fail("ORCA_RELAY_CELL_CONNECTION_HARD_CAP is invalid")
		} else {
			typed := relaycontract.RelayCellConnectionHardCap(hardCap)
			parsed.cellConnectionHardCap = &typed
		}
	}
	if bound, present := p.optionalNumber("ORCA_RELAY_CELL_CONNECTION_UNOBSERVED_BOUND", between(0, maxUnobservedBound()), false); present {
		parsed.cellConnectionUnobservedBound = &bound
	}
	parsed.cellsJSON = p.withDefault("ORCA_RELAY_CELLS_JSON", "[]")
	parsed.adminAudience = p.requiredURL("ORCA_RELAY_ADMIN_AUDIENCE")
	parsed.deployServiceAccount = p.requiredEmail("ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT")
	parsed.capacityServiceAccount, _ = p.optionalNonEmptyEmail("ORCA_RELAY_CAPACITY_SERVICE_ACCOUNT")
	parsed.asiaProofServiceAccount, _ = p.optionalNonEmptyEmail("ORCA_RELAY_ASIA_PROOF_SERVICE_ACCOUNT")
	parsed.monitorServiceAccount, _ = p.optionalNonEmptyEmail("ORCA_RELAY_MONITOR_SERVICE_ACCOUNT")
	parsed.fenceServiceAccount, _ = p.optionalNonEmptyEmail("ORCA_RELAY_FENCE_SERVICE_ACCOUNT")
	parsed.fenceBrokerServiceAccount, _ = p.optionalNonEmptyEmail("ORCA_RELAY_FENCE_BROKER_SERVICE_ACCOUNT")
	parsed.rehomeDirectorServiceAccount, _ = p.optionalNonEmptyEmail("ORCA_RELAY_REHOME_DIRECTOR_SERVICE_ACCOUNT")
	parsed.rehomeAudience, _ = p.optionalNonEmptyURL("ORCA_RELAY_REHOME_AUDIENCE")
	parsed.runtimeServiceAccount, _ = p.optionalEmail("ORCA_RELAY_RUNTIME_SERVICE_ACCOUNT")
	parsed.directorURL, _ = p.optionalURL("ORCA_RELAY_DIRECTOR_URL")
	parsed.heartbeatAudience, _ = p.optionalURL("ORCA_RELAY_HEARTBEAT_AUDIENCE")
	if rawDigest, present := env["ORCA_RELAY_IMAGE_DIGEST"]; present {
		if !imageDigestPattern.MatchString(rawDigest) {
			p.fail("ORCA_RELAY_IMAGE_DIGEST must be a sha256 image digest")
		}
		parsed.imageDigest = rawDigest
	}
	parsed.adminJwksURL = p.withDefault("ORCA_RELAY_ADMIN_JWKS_URL", "https://www.googleapis.com/oauth2/v3/certs")
	p.url("ORCA_RELAY_ADMIN_JWKS_URL", parsed.adminJwksURL)
	if poolMax, present := p.optionalNumber("ORCA_RELAY_DATABASE_POOL_MAX", between(1, 100), false); present {
		parsed.databasePoolMax = poolMax
		parsed.hasDatabasePoolMax = true
	}
	parsed.readinessJwksGraceMs = p.numberWithDefault(
		"ORCA_RELAY_READINESS_JWKS_GRACE_MS",
		int(processlifecycle.RelayReadinessJwksGraceMs),
		between(0, int(processlifecycle.RelayMaxReadinessGraceMs)),
	)
	parsed.readinessSqlGraceMs = p.numberWithDefault(
		"ORCA_RELAY_READINESS_SQL_GRACE_MS",
		int(processlifecycle.RelayReadinessSqlGraceMs),
		between(0, int(processlifecycle.RelayMaxReadinessGraceMs)),
	)
	// Empty values are coerced to zero by the schema before the range check.
	if rawGrace, present := env["ORCA_RELAY_READINESS_JWKS_GRACE_MS"]; present && rawGrace == "" {
		parsed.readinessJwksGraceMs = int(processlifecycle.RelayReadinessJwksGraceMs)
	}
	if rawGrace, present := env["ORCA_RELAY_READINESS_SQL_GRACE_MS"]; present && rawGrace == "" {
		parsed.readinessSqlGraceMs = int(processlifecycle.RelayReadinessSqlGraceMs)
	}
	parsed.publicAssignmentsEnabled = p.booleanWithDefault("ORCA_RELAY_PUBLIC_ASSIGNMENTS_ENABLED", true)
	parsed.regionalPlacementEnabled = p.booleanWithDefault("ORCA_RELAY_REGIONAL_PLACEMENT_ENABLED", true)
	parsed.regionCorrectionCohortPercent = p.numberWithDefault("ORCA_RELAY_REGION_CORRECTION_COHORT_PERCENT", 0, between(0, 100))
	parsed.reservePlacement = p.withDefault("ORCA_RELAY_RESERVE_PLACEMENT", ReservePlacementOff)
	switch parsed.reservePlacement {
	case ReservePlacementOff, ReservePlacementDryRun, ReservePlacementOn:
	default:
		p.fail("ORCA_RELAY_RESERVE_PLACEMENT must be off, dry-run, or on")
	}
	parsed.reserveRehomePercent = p.numberWithDefault("ORCA_RELAY_RESERVE_REHOME_PERCENT", 0, between(0, 100))
	parsed.shadowSeatFeedCells = parseShadowSeatFeedCells(p.withDefault("ORCA_RELAY_SHADOW_SEAT_FEED_CELLS", ""))
	parsed.publicAssignmentConcurrency = p.numberWithDefault("ORCA_RELAY_PUBLIC_ASSIGNMENT_CONCURRENCY", 2, between(1, 100))
	parsed.publicStickyConcurrency = p.numberWithDefault("ORCA_RELAY_PUBLIC_STICKY_CONCURRENCY", 1, between(1, 100))
	parsed.publicStickyQueueMax = p.numberWithDefault("ORCA_RELAY_PUBLIC_STICKY_QUEUE_MAX", 64, between(1, 4_096))
	parsed.publicStickyWaitMs = p.numberWithDefault("ORCA_RELAY_PUBLIC_STICKY_WAIT_MS", 2_000, between(1, 30_000))
	parsed.publicStickyRetryAfterSeconds = p.numberWithDefault("ORCA_RELAY_PUBLIC_STICKY_RETRY_AFTER_SECONDS", 2, between(1, 60))
	parsed.drainReturnConcurrency = p.numberWithDefault("ORCA_RELAY_DRAIN_RETURN_CONCURRENCY", 1, between(1, 4))
	parsed.drainReturnQueueMax = p.numberWithDefault("ORCA_RELAY_DRAIN_RETURN_QUEUE_MAX", 4, between(1, 64))
	parsed.drainReturnWaitMs = p.numberWithDefault("ORCA_RELAY_DRAIN_RETURN_WAIT_MS", 3_000, between(1, 10_000))
	parsed.drainReturnMaxRetryAfterSeconds = p.numberWithDefault("ORCA_RELAY_DRAIN_RETURN_MAX_RETRY_AFTER_SECONDS", 300, between(2, 300))
	parsed.publicAssignmentQueueMax = p.numberWithDefault("ORCA_RELAY_PUBLIC_ASSIGNMENT_QUEUE_MAX", 128, between(1, 4_096))
	parsed.publicAssignmentWaitMs = p.numberWithDefault("ORCA_RELAY_PUBLIC_ASSIGNMENT_WAIT_MS", 4_000, between(1, 30_000))
	parsed.publicAssignmentRetryAfterSeconds = p.numberWithDefault("ORCA_RELAY_PUBLIC_ASSIGNMENT_RETRY_AFTER_SECONDS", 5, between(1, 300))
	parsed.edgeCellURL, _ = p.optionalNonEmptyURL("ORCA_RELAY_EDGE_CELL_URL")
	parsed.edgeRolloutPercent = p.numberWithDefault("ORCA_RELAY_EDGE_ROLLOUT_PERCENT", 0, between(0, 100))
	parsed.edgeAllowHosts = p.withDefault("ORCA_RELAY_EDGE_ALLOW_HOSTS", "")
	parsed.edgeDenyHosts = p.withDefault("ORCA_RELAY_EDGE_DENY_HOSTS", "")
	parsed.edgeAllowUsers = p.withDefault("ORCA_RELAY_EDGE_ALLOW_USERS", "")
	parsed.edgeRegions = p.withDefault("ORCA_RELAY_EDGE_REGIONS", string(relaycontract.RELAY_DEFAULT_REGION))
	if key, present := p.optionalNonEmpty("ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY"); present {
		if utf16Length(key) < 32 {
			p.fail("ORCA_RELAY_EDGE_ADMIN_SIGNING_KEY must be at least 32 characters")
		}
		parsed.edgeAdminSigningKey = key
	}
	if skip, present := p.optionalNumber("ORCA_RELAY_EDGE_EXPORT_SKIP_AFTER_MS", atLeast(0), true); present {
		typed := int64(skip)
		parsed.edgeExportSkipAfterMs = &typed
	}
	parsed.databaseURL, _ = p.optional("DATABASE_URL")
	parsed.dataDir = p.withDefault("ORCA_RELAY_DATA_DIR", "./data/relay")

	if p.err != nil {
		return parsedEnvironment{}, p.err
	}
	return parsed, nil
}

var imageDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
