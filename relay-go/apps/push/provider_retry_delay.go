package main

// Port of cloud/apps/push/src/providers/provider-retry-delay.ts.

import (
	"math"
	"net/http"
	"strconv"
	"strings"
)

// ProviderRetryAfter parses a Retry-After delta-seconds or HTTP date.
func ProviderRetryAfter(value string, now int64) *int64 {
	if value == "" {
		return nil
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		zero := int64(0)
		return &zero
	}
	seconds, err := strconv.ParseFloat(trimmed, 64)
	var delay float64
	if err == nil && !math.IsNaN(seconds) && !math.IsInf(seconds, 0) {
		delay = seconds * 1000
	} else {
		parsed, parseErr := http.ParseTime(value)
		if parseErr != nil {
			return nil
		}
		delay = float64(parsed.UnixMilli() - now)
	}
	if math.IsNaN(delay) || math.IsInf(delay, 0) {
		return nil
	}
	if delay < 0 {
		delay = 0
	}
	milliseconds := int64(delay)
	return &milliseconds
}
