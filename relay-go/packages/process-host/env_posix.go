//go:build !windows

package processhost

import "sort"

// flattenEnv converts a child environment for exec.Cmd.
func flattenEnv(env map[string]string) []string {
	entries := make([]string, 0, len(env))
	for key, value := range env {
		entries = append(entries, key+"="+value)
	}
	sort.Strings(entries)
	return entries
}
