package processhost

import (
	"os"
	"regexp"
	"strings"
	"sync"
)

const (
	disableCmdShimFlag = "ORCA_DISABLE_CMD_SHIM_RESOLUTION"
	maxShimBytes       = 64 * 1024
)

const (
	dp0             = `(?:%~dp0|%dp0%)\\?`
	dp0NodeExe      = `"` + dp0 + `node\.exe"`
	echoOff         = `@echo off\n`
	findDp0         = `GOTO start\n:find_dp0\nSET dp0=%~dp0\nEXIT /b\n:start\nSETLOCAL\nCALL :find_dp0\n`
	pathExtStrip    = `SET PATHEXT=%PATHEXT:;\.JS;=;%`
	nodePathBlock   = `(?:@IF NOT DEFINED NODE_PATH \(\n@SET "NODE_PATH=(?P<nodePath>[^"\r\n]*)"\n\) ELSE \(\n@SET "NODE_PATH=(?P<nodePathElse>[^"\r\n]*)"\n\)\n)?`
	defaultPathExt  = `.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC`
	parseCacheLimit = 256
	nodeCacheLimit  = 256
)

func dp0Path(group string) string {
	return `"` + dp0 + `(?P<` + group + `>[^"\r\n]+)"`
}

var (
	npmProgNodeShimRe = regexp.MustCompile(`(?i)^` + echoOff + findDp0 +
		`IF EXIST ` + dp0NodeExe + ` \(\nSET "_prog=` + dp0 + `node\.exe"\n\) ELSE \(\nSET "_prog=node"\n` +
		pathExtStrip + `\n\)\nendLocal & goto #_undefined_# 2>NUL \|\| title %COMSPEC% & "%_prog%" +` +
		dp0Path("script") + ` +%\*$`)

	branchedNodeShimRe = regexp.MustCompile(`(?i)^(?:@SETLOCAL\n)?` + nodePathBlock +
		`@?IF EXIST ` + dp0NodeExe + ` \(\n` + dp0NodeExe + ` +` + dp0Path("script") +
		` +%\*\n\) ELSE \(\n(?:@?SETLOCAL\n)?@?` + pathExtStrip + `\nnode +` + dp0Path("scriptElse") + ` +%\*\n\)$`)

	npmDirectShimRe = regexp.MustCompile(`(?i)^` + echoOff + `(?:` + findDp0 + `)?` +
		dp0Path("target") + ` +%\*$`)

	pnpmDirectShimRe = regexp.MustCompile(`(?i)^(?:@SETLOCAL\n)?@?` + dp0Path("target") + ` +%\*$`)
)

var unsafeShimPath = regexp.MustCompile(`[%^&|<>":\r\n]`)

var directTargetExtensions = []string{".exe", ".com"}

// ParsedWindowsCmdShimKind identifies a shim target shape.
type ParsedWindowsCmdShimKind string

const (
	CmdShimNode   ParsedWindowsCmdShimKind = "node"
	CmdShimDirect ParsedWindowsCmdShimKind = "direct"
)

// ParsedWindowsCmdShim is a recognized cmd shim.
type ParsedWindowsCmdShim struct {
	Kind           ParsedWindowsCmdShimKind
	Script         string
	NodePathPrefix string
	Target         string
}

func isPlainRelativePath(spelled string) bool {
	return !unsafeShimPath.MatchString(spelled) && !Win32IsAbsolute(spelled)
}

func canonicalizeShim(contents string) string {
	contents = strings.TrimPrefix(contents, "\ufeff")
	lines := regexp.MustCompile(`\r?\n`).Split(contents, -1)
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// ParseWindowsCmdShim returns paths as spelled in the shim, relative to its directory.
func ParseWindowsCmdShim(contents string) *ParsedWindowsCmdShim {
	canonical := canonicalizeShim(contents)

	if match := npmProgNodeShimRe.FindStringSubmatch(canonical); match != nil {
		script := namedGroup(npmProgNodeShimRe, canonical, match, "script")
		if script != "" {
			if isPlainRelativePath(script) {
				return &ParsedWindowsCmdShim{Kind: CmdShimNode, Script: script}
			}
			return nil
		}
	}

	if match := branchedNodeShimRe.FindStringSubmatch(canonical); match != nil {
		script := namedGroup(branchedNodeShimRe, canonical, match, "script")
		scriptElse := namedGroup(branchedNodeShimRe, canonical, match, "scriptElse")
		if script != "" {
			// Divergent branches are not a shim we can safely replace.
			if script != scriptElse || !isPlainRelativePath(script) {
				return nil
			}
			// Only reproduce an exact NODE_PATH prepend, without variable expansion.
			if !strings.Contains(canonical, "@IF NOT DEFINED NODE_PATH (") {
				return &ParsedWindowsCmdShim{Kind: CmdShimNode, Script: script}
			}
			nodePath := namedGroup(branchedNodeShimRe, canonical, match, "nodePath")
			nodePathElse := namedGroup(branchedNodeShimRe, canonical, match, "nodePathElse")
			if strings.Contains(nodePath, "%") || nodePathElse != nodePath+`;%NODE_PATH%` {
				return nil
			}
			if nodePath == "" {
				return &ParsedWindowsCmdShim{Kind: CmdShimNode, Script: script}
			}
			return &ParsedWindowsCmdShim{Kind: CmdShimNode, Script: script, NodePathPrefix: nodePath}
		}
	}

	for _, pattern := range []*regexp.Regexp{npmDirectShimRe, pnpmDirectShimRe} {
		if match := pattern.FindStringSubmatch(canonical); match != nil {
			target := namedGroup(pattern, canonical, match, "target")
			if target != "" {
				if isPlainRelativePath(target) {
					return &ParsedWindowsCmdShim{Kind: CmdShimDirect, Target: target}
				}
				return nil
			}
		}
	}
	return nil
}

func namedGroup(re *regexp.Regexp, text string, match []string, name string) string {
	value, _ := namedGroupOK(re, text, match, name)
	return value
}

func namedGroupOK(re *regexp.Regexp, text string, match []string, name string) (string, bool) {
	for index, group := range re.SubexpNames() {
		if group == name && index < len(match) {
			return match[index], true
		}
	}
	return "", false
}

type parseCacheEntry struct {
	mtimeMs int64
	size    int64
	parsed  *ParsedWindowsCmdShim
}

var (
	shimCacheMu    sync.Mutex
	shimParseCache = make(map[string]parseCacheEntry)
	nodeCache      = make(map[string]string)
	nodeCacheKnown = make(map[string]bool)
)

func statFile(path string) os.FileInfo {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	return info
}

func readParsedShim(program string) *ParsedWindowsCmdShim {
	info := statFile(program)
	if info == nil || info.Size() > maxShimBytes {
		return nil
	}
	mtime := info.ModTime().UnixMilli()
	shimCacheMu.Lock()
	cached, ok := shimParseCache[program]
	shimCacheMu.Unlock()
	if ok && cached.mtimeMs == mtime && cached.size == info.Size() {
		return cached.parsed
	}
	contents, err := os.ReadFile(program)
	if err != nil {
		return nil
	}
	parsed := ParseWindowsCmdShim(string(contents))
	shimCacheMu.Lock()
	if len(shimParseCache) >= parseCacheLimit {
		shimParseCache = make(map[string]parseCacheEntry)
	}
	shimParseCache[program] = parseCacheEntry{mtimeMs: mtime, size: info.Size(), parsed: parsed}
	shimCacheMu.Unlock()
	return parsed
}

func resolveShimNode(directory string, env map[string]string) (string, bool) {
	pathKey, _ := firstEnvKey(env, "PATH")
	pathValue := ""
	if pathKey != "" {
		pathValue = env[pathKey]
	}
	pathExtKey, _ := firstEnvKey(env, "PATHEXT")
	pathExtValue := ""
	if pathExtKey != "" {
		pathExtValue = env[pathExtKey]
	}
	if pathExtValue == "" {
		pathExtValue = defaultPathExt
	}
	key := directory + "\n" + pathValue + "\n" + pathExtValue
	shimCacheMu.Lock()
	cached, known := nodeCache[key], nodeCacheKnown[key]
	if known && (cached == "" || statFile(cached) != nil) {
		shimCacheMu.Unlock()
		if cached == "" {
			return "", false
		}
		return cached, true
	}
	shimCacheMu.Unlock()

	resolved, found := probeShimNode(directory, pathValue, pathExtValue)
	shimCacheMu.Lock()
	if len(nodeCache) >= nodeCacheLimit {
		nodeCache = make(map[string]string)
		nodeCacheKnown = make(map[string]bool)
	}
	nodeCache[key] = resolved
	nodeCacheKnown[key] = found
	shimCacheMu.Unlock()
	return resolved, found
}

func probeShimNode(directory, pathValue, pathExtValue string) (string, bool) {
	sibling := Win32Join(directory, "node.exe")
	if statFile(sibling) != nil {
		return sibling, true
	}
	extensions := make([]string, 0)
	for _, extension := range strings.Split(pathExtValue, ";") {
		extension = strings.ToLower(strings.TrimSpace(extension))
		if strings.HasPrefix(extension, ".") {
			extensions = append(extensions, extension)
		}
	}
	for _, entry := range strings.Split(pathValue, ";") {
		trimmed := strings.TrimSpace(entry)
		if len(trimmed) >= 2 && strings.HasPrefix(trimmed, `"`) && strings.HasSuffix(trimmed, `"`) {
			trimmed = trimmed[1 : len(trimmed)-1]
		}
		// Relative PATH entries depend on the child cwd, which is unknown here.
		if trimmed == "" || !Win32IsAbsolute(trimmed) {
			continue
		}
		// Stop at any PATHEXT winner; skipping node.com for a later node.exe would run the wrong binary.
		for _, extension := range extensions {
			candidate := Win32Join(trimmed, "node"+extension)
			if statFile(candidate) == nil {
				continue
			}
			if extension == ".exe" {
				return candidate, true
			}
			return "", false
		}
	}
	return "", false
}

func withNodePath(env map[string]string, prefix string) map[string]string {
	key, ok := firstEnvKey(env, "NODE_PATH")
	if !ok {
		key = "NODE_PATH"
	}
	existing := env[key]
	// `IF NOT DEFINED` is false for an empty value too — cmd has no empty variables.
	next := make(map[string]string, len(env)+1)
	for name, value := range env {
		next[name] = value
	}
	if existing != "" {
		next[key] = prefix + ";" + existing
	} else {
		next[key] = prefix
	}
	return next
}

// WindowsCmdShimResolution is a resolved shim invocation.
type WindowsCmdShimResolution struct {
	Program    string
	PrefixArgs []string
	// Env is set only when the shim itself mutates the environment (pnpm's NODE_PATH).
	Env map[string]string
}

// ResolveWindowsCmdShim passes the actual child environment for PATH lookup and
// NODE_PATH prepending; nil keeps the cmd.exe fallback.
func ResolveWindowsCmdShim(program string, env map[string]string) *WindowsCmdShimResolution {
	if key, ok := firstEnvKey(env, disableCmdShimFlag); ok && env[key] != "" {
		return nil
	}
	// Relative programs depend on the child cwd, which is unknown here.
	if !Win32IsAbsolute(program) {
		return nil
	}
	parsed := readParsedShim(program)
	if parsed == nil {
		return nil
	}
	directory := Win32Dirname(program)

	if parsed.Kind == CmdShimDirect {
		target := Win32Resolve(directory, parsed.Target)
		lower := strings.ToLower(target)
		allowed := false
		for _, extension := range directTargetExtensions {
			if strings.HasSuffix(lower, extension) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil
		}
		if statFile(target) == nil {
			return nil
		}
		return &WindowsCmdShimResolution{Program: target, PrefixArgs: []string{}}
	}

	script := Win32Resolve(directory, parsed.Script)
	if statFile(script) == nil {
		return nil
	}
	node, found := resolveShimNode(directory, env)
	if !found {
		return nil
	}
	resolution := &WindowsCmdShimResolution{Program: node, PrefixArgs: []string{script}}
	if parsed.NodePathPrefix != "" {
		resolution.Env = withNodePath(env, parsed.NodePathPrefix)
	}
	return resolution
}
