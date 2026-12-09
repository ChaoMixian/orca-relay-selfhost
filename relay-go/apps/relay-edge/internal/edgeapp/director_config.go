package edgeapp

// Port of cloud/apps/relay-edge/src/director-config.ts and director-assign.ts.

import (
	"net/url"
	"regexp"
	"strings"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// DirectorConfig is the edge-native director endpoint setup.
type DirectorConfig struct {
	Hostname           string
	EdgeURL            string
	FrontDoorURL       string
	FrontDoorCountries []string
}

var (
	directorHostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	directorCountryPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
)

func canonicalHTTPSOrigin(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	origin := "https://" + host
	if port := parsed.Port(); port != "" && port != "443" {
		origin += ":" + port
	}
	return origin, origin == value
}

func parseDirectorConfig(env *Env) (*DirectorConfig, []string) {
	hostname := strings.ToLower(strings.TrimSpace(env.DirectorHostname))
	if hostname == "" {
		return nil, nil
	}
	edgeURL, edgeOK := canonicalHTTPSOrigin(strings.TrimSpace(env.DirectorEdgeURL))
	frontDoorRaw := strings.TrimSpace(env.DirectorFrontDoorURL)
	frontDoorURL := ""
	if frontDoorRaw != "" {
		frontDoorURL, _ = canonicalHTTPSOrigin(frontDoorRaw)
	}
	countriesRaw := env.DirectorFrontDoorCountries
	if countriesRaw == "" {
		countriesRaw = "CN"
	}
	countries := []string{}
	for _, country := range strings.Split(countriesRaw, ",") {
		country = strings.ToUpper(strings.TrimSpace(country))
		if country != "" {
			countries = append(countries, country)
		}
	}
	problems := []string{}
	if len(hostname) > 253 || !directorHostnamePattern.MatchString(hostname) {
		problems = append(problems, "hostname_invalid")
	}
	if !edgeOK {
		problems = append(problems, "edge_url_invalid")
	}
	if frontDoorRaw != "" && frontDoorURL == "" {
		problems = append(problems, "front_door_url_invalid")
	}
	allCountries := true
	for _, country := range countries {
		if !directorCountryPattern.MatchString(country) {
			allCountries = false
		}
	}
	if !allCountries {
		problems = append(problems, "countries_invalid")
	}
	for _, candidate := range []string{edgeURL, frontDoorURL} {
		if candidate == "" {
			continue
		}
		parsed, _ := url.Parse(candidate)
		if parsed != nil && parsed.Hostname() == hostname {
			problems = append(problems, "cell_url_is_director")
			break
		}
	}
	if len(problems) > 0 || !edgeOK {
		return nil, problems
	}
	return &DirectorConfig{Hostname: hostname, EdgeURL: edgeURL, FrontDoorURL: frontDoorURL, FrontDoorCountries: countries}, nil
}

// directorConfig validates once per isolate, like edgeConfig.
func directorConfig(env *Env) *DirectorConfig {
	if env.DirectorHostname == "" {
		return nil
	}
	env.dirOnce.Do(func() {
		config, problems := parseDirectorConfig(env)
		env.dirConfig = config
		if len(problems) > 0 {
			env.logf("%s", `{"event":"relay_edge_director_config_invalid","problems":`+jsonStringArray(problems)+`}`)
			for _, problem := range problems {
				metric(env, metricDirector, 1, "config:"+problem, nil, "", "")
			}
		}
	})
	return env.dirConfig
}

// dialledHostname is the hostname the client dialled: a trusted ingress origin,
// else the request's own URL host.
func dialledHostname(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// directorCellURL routes a country to the front door or the edge.
func directorCellURL(config *DirectorConfig, country string) string {
	if config.FrontDoorURL != "" && country != "" {
		for _, configured := range config.FrontDoorCountries {
			if configured == strings.ToUpper(country) {
				return config.FrontDoorURL
			}
		}
	}
	return config.EdgeURL
}

// DIRECTOR_PROBE_PREFIXES mirrors the catalog's probe subdomains.
var DIRECTOR_PROBE_PREFIXES = map[relaycontract.RelayRegion]string{
	relaycontract.RelayRegionUSCentral1: "us.probe",
	relaycontract.RelayRegionAsiaEast2:  "asia.probe",
}

// directorRegionCatalog is the static GET /v1/regions answer.
func directorRegionCatalog(hostname string) map[string]any {
	regions := make([]map[string]any, 0, len(relaycontract.RELAY_REGIONS))
	for _, region := range relaycontract.RELAY_REGIONS {
		regions = append(regions, map[string]any{
			"region":       string(region),
			"probeOrigins": []string{"https://" + DIRECTOR_PROBE_PREFIXES[region] + "." + hostname},
		})
	}
	return map[string]any{"v": 1, "regions": regions}
}

// REGION_LOCATION_HINT maps a preferred region to the object's location hint.
var REGION_LOCATION_HINT = map[relaycontract.RelayRegion]string{
	relaycontract.RelayRegionUSCentral1: "enam",
	relaycontract.RelayRegionAsiaEast2:  "apac",
}

// DirectorAsk is one assign request.
type DirectorAsk struct {
	UserID      string
	RelayHostID string
	CellURL     string
}

// DirectorAssignPlan is the epoch decision.
type DirectorAssignPlan struct {
	Outcome         string
	AssignmentEpoch int64
	// Write is set when the assignment row must be stored; Wipe voids host data.
	Write *DirectorWrite
}

// DirectorWrite describes the assignment write.
type DirectorWrite struct {
	Wipe bool
}

// planDirectorAssign applies the epoch rules.
func planDirectorAssign(current *StoredAssignment, handedURL *string, frozen bool, cellID string, ask DirectorAsk) DirectorAssignPlan {
	if frozen {
		return DirectorAssignPlan{Outcome: "frozen"}
	}
	if current == nil {
		return DirectorAssignPlan{Outcome: "assign", AssignmentEpoch: 1, Write: &DirectorWrite{Wipe: true}}
	}
	if current.RelayHostID != ask.RelayHostID || current.CellID != cellID {
		return DirectorAssignPlan{Outcome: "elsewhere"}
	}
	if current.UserID != ask.UserID {
		return DirectorAssignPlan{Outcome: "assign", AssignmentEpoch: current.AssignmentEpoch + 1, Write: &DirectorWrite{Wipe: true}}
	}
	if handedURL != nil && *handedURL != ask.CellURL {
		return DirectorAssignPlan{Outcome: "assign", AssignmentEpoch: current.AssignmentEpoch + 1, Write: &DirectorWrite{Wipe: false}}
	}
	return DirectorAssignPlan{Outcome: "assign", AssignmentEpoch: current.AssignmentEpoch}
}
