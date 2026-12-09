package processhost

import (
	"os"
	"strings"
)

// windowsSystemRoot mirrors Node's env.SystemRoot ?? env.SYSTEMROOT ?? env.windir ?? 'C:\Windows'.
func windowsSystemRoot(env map[string]string) string {
	if env == nil {
		env = processEnvMap()
	}
	for _, name := range []string{"SystemRoot", "SYSTEMROOT", "windir"} {
		if value, ok := envLookup(env, name); ok {
			return value
		}
	}
	return `C:\Windows`
}

func processEnvMap() map[string]string {
	env := make(map[string]string)
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			env[key] = value
		}
	}
	return env
}

// WindowsPowerShellPath returns the absolute Windows PowerShell path.
func WindowsPowerShellPath(env map[string]string) string {
	return win32Join(windowsSystemRoot(env), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// WindowsSystem32Binary returns an absolute System32 binary path.
func WindowsSystem32Binary(fileName string, env map[string]string) string {
	return win32Join(windowsSystemRoot(env), "System32", fileName)
}
