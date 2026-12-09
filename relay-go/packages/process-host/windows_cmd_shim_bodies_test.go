package processhost

import "strings"

// Verbatim Windows 11 shims from:
// npm: %APPDATA%\npm\{codex,agent-browser,pnx}.cmd
// pnpm: <repo>\node_modules\.bin\vitest.cmd; %LOCALAPPDATA%\pnpm\bin\{pnpm,pn}.CMD

func crlf(lines ...string) string {
	return strings.Join(lines, "\r\n") + "\r\n"
}

// npm node-script shim.
var realCodexCmd = crlf(
	"@ECHO off",
	"GOTO start",
	":find_dp0",
	"SET dp0=%~dp0",
	"EXIT /b",
	":start",
	"SETLOCAL",
	"CALL :find_dp0",
	"",
	`IF EXIST "%dp0%\node.exe" (`,
	`  SET "_prog=%dp0%\node.exe"`,
	") ELSE (",
	`  SET "_prog=node"`,
	"  SET PATHEXT=%PATHEXT:;.JS;=;%",
	")",
	"",
	`endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\node_modules\@openai\codex\bin\codex.js" %*`,
)

var realAgentBrowserCmd = crlf(
	"@ECHO off",
	`"%~dp0node_modules\agent-browser\bin\agent-browser-win32-x64.exe" %*`,
)

// Extensionless targets need cmd PATHEXT resolution and must not resolve directly.
var realPnxCmd = crlf(
	"@ECHO off",
	"GOTO start",
	":find_dp0",
	"SET dp0=%~dp0",
	"EXIT /b",
	":start",
	"SETLOCAL",
	"CALL :find_dp0",
	`"%dp0%\node_modules\pnpm\pnx"   %*`,
)

var vitestNodePath = strings.Join([]string{
	`C:\Users\neil\orca\orca\node_modules\.pnpm\vitest@4.1.11\node_modules\vitest\node_modules`,
	`C:\Users\neil\orca\orca\node_modules\.pnpm\vitest@4.1.11\node_modules`,
	`C:\Users\neil\orca\orca\node_modules\.pnpm\node_modules`,
}, ";")

var realVitestCmd = crlf(
	"@SETLOCAL",
	"@IF NOT DEFINED NODE_PATH (",
	`  @SET "NODE_PATH=`+vitestNodePath+`"`,
	") ELSE (",
	`  @SET "NODE_PATH=`+vitestNodePath+`;%NODE_PATH%"`,
	")",
	`@IF EXIST "%~dp0\node.exe" (`,
	`  "%~dp0\node.exe"  "%~dp0\..\vitest\vitest.mjs" %*`,
	") ELSE (",
	"  @SET PATHEXT=%PATHEXT:;.JS;=;%",
	`  node  "%~dp0\..\vitest\vitest.mjs" %*`,
	")",
)

var realPnPmCmd = crlf(
	"@SETLOCAL",
	`@"%~dp0\..\global\v11\27d0-19f7df4c136-1fab7163f1a52461\node_modules\@pnpm\exe\pnpm.exe"   %*`,
)

// A bare PATH alias has no shim-relative target to resolve.
var realPnCmd = crlf("@echo off", "pnpm %*")

func npmProgNodeShim(scriptRelative string) string {
	return strings.Replace(realCodexCmd, `node_modules\@openai\codex\bin\codex.js`, scriptRelative, 1)
}

func pnpmBranchedNodeShim(scriptRelative, nodePathPrefix string) string {
	lines := []string{"@SETLOCAL"}
	if nodePathPrefix != "" {
		lines = append(lines,
			"@IF NOT DEFINED NODE_PATH (",
			`  @SET "NODE_PATH=`+nodePathPrefix+`"`,
			") ELSE (",
			`  @SET "NODE_PATH=`+nodePathPrefix+`;%NODE_PATH%"`,
			")",
		)
	}
	lines = append(lines,
		`@IF EXIST "%~dp0\node.exe" (`,
		`  "%~dp0\node.exe"  "%~dp0\`+scriptRelative+`" %*`,
		") ELSE (",
		"  @SET PATHEXT=%PATHEXT:;.JS;=;%",
		`  node  "%~dp0\`+scriptRelative+`" %*`,
		")",
	)
	return crlf(lines...)
}

func npmDirectShim(targetRelative string) string {
	return crlf("@ECHO off", `"%~dp0`+targetRelative+`" %*`)
}
