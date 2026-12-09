//go:build windows

package processhost

import (
	"sort"
	"strings"
)

// flattenEnv sorts case-insensitively and keeps the first spelling of each name,
// matching libuv's Windows environment block behavior.
func flattenEnv(env map[string]string) []string {
	seen := make(map[string]bool, len(env))
	entries := make([]string, 0, len(env))
	for key, value := range env {
		upper := strings.ToUpper(key)
		if seen[upper] {
			continue
		}
		seen[upper] = true
		entries = append(entries, key+"="+value)
	}
	sort.Slice(entries, func(i, j int) bool {
		return strings.ToUpper(entries[i]) < strings.ToUpper(entries[j])
	})
	return entries
}
