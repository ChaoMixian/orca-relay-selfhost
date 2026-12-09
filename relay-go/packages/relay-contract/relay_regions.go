package relaycontract

// Port of cloud/packages/relay-contract/src/relay-regions.ts.

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// RelayRegion is a relay deployment region.
type RelayRegion string

const (
	RelayRegionUSCentral1 RelayRegion = "us-central1"
	RelayRegionAsiaEast2  RelayRegion = "asia-east2"
)

// RELAY_REGIONS mirrors the readonly region tuple.
var RELAY_REGIONS = []RelayRegion{RelayRegionUSCentral1, RelayRegionAsiaEast2}

// ValidRelayRegion mirrors RelayRegionSchema (z.enum(RELAY_REGIONS)).
func ValidRelayRegion(value string) bool {
	for _, region := range RELAY_REGIONS {
		if string(region) == value {
			return true
		}
	}
	return false
}

// ParseRelayRegion parses a JSON string against RelayRegionSchema.
func ParseRelayRegion(raw []byte) (RelayRegion, error) {
	value, err := parseStringValue(raw, func(value string) error {
		if !ValidRelayRegion(value) {
			return errors.New("invalid relay region")
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return RelayRegion(value), nil
}

// RELAY_DEFAULT_REGION mirrors the default region.
const RELAY_DEFAULT_REGION = RelayRegionUSCentral1

// RELAY_REGION_METRIC_SEGMENTS mirrors the TS constant object. Explicit
// segments must match Terraform; exhaustive coverage forces new regions to
// define metrics.
var RELAY_REGION_METRIC_SEGMENTS = map[RelayRegion]string{
	RelayRegionUSCentral1: "UsCentral1",
	RelayRegionAsiaEast2:  "AsiaEast2",
}

// RelayRegionCatalogEntry is one region in the catalog response.
type RelayRegionCatalogEntry struct {
	Region       RelayRegion
	ProbeOrigins []string
}

// RelayRegionCatalogResponse is the catalog response.
type RelayRegionCatalogResponse struct {
	V       int64
	Regions []RelayRegionCatalogEntry
}

// ParseRelayRegionCatalogResponse parses RelayRegionCatalogResponseSchema,
// including duplicate-region and duplicate-probe-origin checks.
// normalizeZodURL mirrors z.string().url(): the check trims ECMAScript
// whitespace and stores the value with the URL parser's ASCII tab/LF/CR
// deletion applied. Later checks and refinements see that transformed value.
func normalizeZodURL(value string) (string, error) {
	trimmed := jsTrim(value)
	stripped := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, trimmed)
	if stripped == "" {
		return "", errors.New("invalid URL")
	}
	return stripped, nil
}

func validateCanonicalProbeOrigin(value string) error {
	if utf16Length(value) > CanonicalOriginMaxLength || !isCanonicalOrigin(value, true) {
		return errors.New("must be a canonical HTTPS origin")
	}
	return nil
}

// jsTrim removes ECMAScript WhiteSpace and LineTerminator characters.
func jsTrim(value string) string {
	return strings.TrimFunc(value, func(r rune) bool {
		switch r {
		case '\t', '\n', '\v', '\f', '\r', ' ', 0x00A0, 0xFEFF, 0x2028, 0x2029:
			return true
		}
		return unicode.Is(unicode.Zs, r)
	})
}

func ParseRelayRegionCatalogResponse(raw []byte) (RelayRegionCatalogResponse, error) {
	var out RelayRegionCatalogResponse
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "regions"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", func(value int64) error {
		if value != 1 {
			return errors.New("expected 1")
		}
		return nil
	}); err != nil {
		return out, err
	}
	regionsRaw, err := obj.requiredArray("regions", 0, len(RELAY_REGIONS))
	if err != nil {
		return out, err
	}
	seenRegions := make(map[RelayRegion]struct{})
	seenOrigins := make(map[string]struct{})
	out.Regions = make([]RelayRegionCatalogEntry, 0, len(regionsRaw))
	for regionIndex, entryRaw := range regionsRaw {
		entryObj, err := decodeJSONObject(entryRaw)
		if err != nil {
			return out, fmt.Errorf("regions.%d: %w", regionIndex, err)
		}
		if err := entryObj.rejectUnknown("region", "probeOrigins"); err != nil {
			return out, fmt.Errorf("regions.%d: %w", regionIndex, err)
		}
		var entry RelayRegionCatalogEntry
		regionText, err := entryObj.requiredString("region", func(value string) error {
			if !ValidRelayRegion(value) {
				return errors.New("invalid relay region")
			}
			return nil
		})
		if err != nil {
			return out, fmt.Errorf("regions.%d: %w", regionIndex, err)
		}
		entry.Region = RelayRegion(regionText)
		originsRaw, err := entryObj.requiredArray("probeOrigins", 1, 2)
		if err != nil {
			return out, fmt.Errorf("regions.%d: %w", regionIndex, err)
		}
		entry.ProbeOrigins = make([]string, 0, len(originsRaw))
		for originIndex, originRaw := range originsRaw {
			origin, err := parseStringValue(originRaw, nil)
			if err == nil {
				origin, err = normalizeZodURL(origin)
			}
			if err == nil {
				err = validateCanonicalProbeOrigin(origin)
			}
			if err != nil {
				return out, fmt.Errorf("regions.%d.probeOrigins.%d: %w", regionIndex, originIndex, err)
			}
			entry.ProbeOrigins = append(entry.ProbeOrigins, origin)
		}
		out.Regions = append(out.Regions, entry)
	}
	for regionIndex, entry := range out.Regions {
		if _, duplicate := seenRegions[entry.Region]; duplicate {
			return out, fmt.Errorf("regions.%d.region: duplicate relay region", regionIndex)
		}
		seenRegions[entry.Region] = struct{}{}
		for originIndex, origin := range entry.ProbeOrigins {
			if _, duplicate := seenOrigins[origin]; duplicate {
				return out, fmt.Errorf("regions.%d.probeOrigins.%d: duplicate relay probe origin", regionIndex, originIndex)
			}
			seenOrigins[origin] = struct{}{}
		}
	}
	return out, nil
}
