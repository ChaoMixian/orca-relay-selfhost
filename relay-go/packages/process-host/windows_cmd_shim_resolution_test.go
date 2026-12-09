package processhost

import (
	"strings"
	"testing"
)

func TestParseWindowsCmdShimRecognizesNpmNodeShim(t *testing.T) {
	parsed := ParseWindowsCmdShim(realCodexCmd)
	if parsed == nil || parsed.Kind != CmdShimNode {
		t.Fatalf("parsed = %+v", parsed)
	}
	if parsed.Script != `node_modules\@openai\codex\bin\codex.js` {
		t.Fatalf("script = %q", parsed.Script)
	}
}

func TestParseWindowsCmdShimRecognizesNpmProgShim(t *testing.T) {
	parsed := ParseWindowsCmdShim(npmProgNodeShim(`node_modules\pkg\bin\cli.js`))
	if parsed == nil || parsed.Kind != CmdShimNode || parsed.Script != `node_modules\pkg\bin\cli.js` {
		t.Fatalf("parsed = %+v", parsed)
	}
}

func TestParseWindowsCmdShimRecognizesDirectTarget(t *testing.T) {
	parsed := ParseWindowsCmdShim(realAgentBrowserCmd)
	if parsed == nil || parsed.Kind != CmdShimDirect {
		t.Fatalf("parsed = %+v", parsed)
	}
	if parsed.Target != `node_modules\agent-browser\bin\agent-browser-win32-x64.exe` {
		t.Fatalf("target = %q", parsed.Target)
	}
}

func TestParseWindowsCmdShimRecognizesPnpmDirectTarget(t *testing.T) {
	parsed := ParseWindowsCmdShim(realPnPmCmd)
	if parsed == nil || parsed.Kind != CmdShimDirect {
		t.Fatalf("parsed = %+v", parsed)
	}
	if parsed.Target != `..\global\v11\27d0-19f7df4c136-1fab7163f1a52461\node_modules\@pnpm\exe\pnpm.exe` {
		t.Fatalf("target = %q", parsed.Target)
	}
	// The parser reports extensionless targets; resolution later rejects them.
	extensionless := ParseWindowsCmdShim(realPnxCmd)
	if extensionless == nil || extensionless.Kind != CmdShimDirect {
		t.Fatalf("pnx parsed = %+v", extensionless)
	}
}

func TestParseWindowsCmdShimRecognizesBranchedNodeShimAndNodePath(t *testing.T) {
	parsed := ParseWindowsCmdShim(realVitestCmd)
	if parsed == nil || parsed.Kind != CmdShimNode {
		t.Fatalf("parsed = %+v", parsed)
	}
	if parsed.Script != `..\vitest\vitest.mjs` {
		t.Fatalf("script = %q", parsed.Script)
	}
	if parsed.NodePathPrefix != vitestNodePath {
		t.Fatalf("nodePathPrefix = %q", parsed.NodePathPrefix)
	}
	withoutPath := ParseWindowsCmdShim(pnpmBranchedNodeShim(`..\vitest\vitest.mjs`, ""))
	if withoutPath == nil || withoutPath.Kind != CmdShimNode || withoutPath.NodePathPrefix != "" {
		t.Fatalf("without path = %+v", withoutPath)
	}
}

func TestParseWindowsCmdShimRejectsUnknownAndDivergentBodies(t *testing.T) {
	if parsed := ParseWindowsCmdShim(realPnCmd); parsed != nil {
		t.Fatalf("bare alias parsed = %+v", parsed)
	}
	if parsed := ParseWindowsCmdShim("@echo off\necho hi\n"); parsed != nil {
		t.Fatalf("unknown parsed = %+v", parsed)
	}
	divergent := strings.Replace(
		pnpmBranchedNodeShim(`..\a.mjs`, ""),
		`"%~dp0\..\a.mjs" %*`,
		`"%~dp0\..\b.mjs" %*`,
		1,
	)
	if parsed := ParseWindowsCmdShim(divergent); parsed != nil {
		t.Fatalf("divergent parsed = %+v", parsed)
	}
}

func TestParseWindowsCmdShimRejectsUnsafeRelativePaths(t *testing.T) {
	unsafe := []string{
		npmDirectShim(`C:\evil.exe`),
		npmDirectShim(`D:evil.exe`),
		npmDirectShim(`a.exe:zone`),
	}
	for _, contents := range unsafe {
		if parsed := ParseWindowsCmdShim(contents); parsed != nil {
			t.Fatalf("unsafe parsed = %+v", parsed)
		}
	}
}

func TestParseWindowsCmdShimNormalizesLineEndingsAndBOM(t *testing.T) {
	contents := "\ufeff" + realCodexCmd
	parsed := ParseWindowsCmdShim(contents)
	if parsed == nil || parsed.Kind != CmdShimNode {
		t.Fatalf("parsed = %+v", parsed)
	}
}
