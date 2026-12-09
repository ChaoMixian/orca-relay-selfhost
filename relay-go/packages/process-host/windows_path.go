package processhost

import (
	"sort"
	"strings"
)

// win32 helpers implement the Node path.win32 operations this package relies on,
// independent of the host platform so shim planning is testable on POSIX.

func isWindowsDriveAbsolute(path string) bool {
	if len(path) < 3 {
		return false
	}
	first := path[0]
	if !(first >= 'A' && first <= 'Z' || first >= 'a' && first <= 'z') || path[1] != ':' {
		return false
	}
	return path[2] == '\\' || path[2] == '/'
}

// Win32IsAbsolute reports an absolute Windows path (drive or UNC).
func Win32IsAbsolute(path string) bool {
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
		return true
	}
	return isWindowsDriveAbsolute(path)
}

func win32Clean(path string) string {
	if path == "" {
		return "."
	}
	path = strings.ReplaceAll(path, "/", `\`)
	if strings.HasPrefix(path, `\\`) {
		// UNC: preserve the leading double separator and server/share.
		raw := strings.TrimPrefix(path, `\\`)
		segments := splitWindowsSegments(raw)
		cleaned := cleanWindowsSegments(segments)
		if len(cleaned) == 0 {
			return `\\`
		}
		return `\\` + strings.Join(cleaned, `\`)
	}
	drive := ""
	if len(path) >= 2 && path[1] == ':' {
		drive = path[:2]
		path = path[2:]
	}
	absolute := strings.HasPrefix(path, `\`)
	segments := splitWindowsSegments(path)
	cleaned := cleanWindowsSegments(segments)
	joined := strings.Join(cleaned, `\`)
	if absolute {
		return drive + `\` + joined
	}
	if drive != "" {
		if joined == "" {
			return drive + `\`
		}
		return drive + joined
	}
	if joined == "" {
		return "."
	}
	return joined
}

func splitWindowsSegments(path string) []string {
	path = strings.Trim(path, `\`)
	if path == "" {
		return nil
	}
	return strings.Split(path, `\`)
}

func cleanWindowsSegments(segments []string) []string {
	cleaned := make([]string, 0, len(segments))
	for _, segment := range segments {
		switch segment {
		case "", ".":
			continue
		case "..":
			if len(cleaned) > 0 && cleaned[len(cleaned)-1] != ".." {
				cleaned = cleaned[:len(cleaned)-1]
			} else {
				cleaned = append(cleaned, segment)
			}
		default:
			cleaned = append(cleaned, segment)
		}
	}
	return cleaned
}

// Win32Join joins Windows path elements.
func Win32Join(elements ...string) string {
	nonEmpty := make([]string, 0, len(elements))
	for _, element := range elements {
		if element != "" {
			nonEmpty = append(nonEmpty, element)
		}
	}
	if len(nonEmpty) == 0 {
		return "."
	}
	return win32Clean(strings.Join(nonEmpty, `\`))
}

// Win32Dirname returns the directory portion of a Windows path.
func Win32Dirname(path string) string {
	cleaned := win32Clean(path)
	if strings.HasPrefix(cleaned, `\\`) {
		index := strings.LastIndex(cleaned, `\`)
		if index <= 1 {
			return cleaned
		}
		return cleaned[:index]
	}
	if len(cleaned) >= 2 && cleaned[1] == ':' && len(cleaned) <= 3 {
		return cleaned[:2] + `\`
	}
	index := strings.LastIndex(cleaned, `\`)
	if index < 0 {
		return "."
	}
	if index == 0 {
		return `\`
	}
	if len(cleaned) >= 2 && cleaned[1] == ':' && index == 2 {
		return cleaned[:3]
	}
	return cleaned[:index]
}

// Win32Resolve resolves target against base like Node path.win32.resolve.
func Win32Resolve(base, target string) string {
	if Win32IsAbsolute(target) {
		return win32Clean(target)
	}
	if base == "" {
		return win32Clean(target)
	}
	return win32Clean(base + `\` + target)
}

// win32Join is the unexported spelling used internally.
func win32Join(elements ...string) string { return Win32Join(elements...) }

// envLookup finds an environment name case-insensitively, preferring an exact key.
func envLookup(env map[string]string, name string) (string, bool) {
	if env == nil {
		return "", false
	}
	if value, ok := env[name]; ok {
		return value, true
	}
	lower := strings.ToLower(name)
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.ToLower(key) == lower {
			return env[key], true
		}
	}
	return "", false
}

func firstEnvKey(env map[string]string, name string) (string, bool) {
	if env == nil {
		return "", false
	}
	if _, ok := env[name]; ok {
		return name, true
	}
	lower := strings.ToLower(name)
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.ToLower(key) == lower {
			return key, true
		}
	}
	return "", false
}
