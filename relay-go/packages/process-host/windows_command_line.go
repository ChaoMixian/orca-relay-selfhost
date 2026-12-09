package processhost

import (
	"regexp"
	"strings"
)

// windows cmd counts quotes naively and expands %VAR%; quoting must also survive
// MSVC 2008+ argv parsing.

func quoteWindows(value string, escapePercent bool) string {
	if escapePercent {
		if !strings.ContainsAny(value, "\\\"%") {
			return `"` + value + `"`
		}
	} else if !strings.ContainsAny(value, "\\\"") {
		return `"` + value + `"`
	}
	var quoted strings.Builder
	quoted.WriteByte('"')
	backslashes := 0
	for _, char := range value {
		switch {
		case char == '\\':
			backslashes++
		case char == '"':
			quoted.WriteString(strings.Repeat(`\`, backslashes*2))
			quoted.WriteString(`""`)
			backslashes = 0
		case escapePercent && char == '%':
			// Break %VAR% expansion outside quotes; double backslashes before the inserted closing quote.
			quoted.WriteString(strings.Repeat(`\`, backslashes*2))
			quoted.WriteString(`"^%"`)
			backslashes = 0
		default:
			quoted.WriteString(strings.Repeat(`\`, backslashes))
			quoted.WriteRune(char)
			backslashes = 0
		}
	}
	// Double trailing backslashes so the closing quote cannot become escaped.
	quoted.WriteString(strings.Repeat(`\`, backslashes*2))
	quoted.WriteByte('"')
	return quoted.String()
}

// QuoteWindowsArgument uses MSVC 2008+ argv quoting; CommandLineToArgvW
// misreads its doubled quotes.
func QuoteWindowsArgument(value string) string {
	return quoteWindows(value, false)
}

// QuoteWindowsArgumentLikeLibuv mirrors libuv quote_cmd_arg (Node's own spawn quoting).
func QuoteWindowsArgumentLikeLibuv(value string) string {
	if value == "" {
		return `""`
	}
	if !strings.ContainsAny(value, " \t\"") {
		return value
	}
	if !strings.ContainsAny(value, "\\\"") {
		return `"` + value + `"`
	}
	var quoted strings.Builder
	quoted.WriteByte('"')
	backslashes := 0
	for _, char := range value {
		if char == '\\' {
			backslashes++
			continue
		}
		if char == '"' {
			quoted.WriteString(strings.Repeat(`\`, backslashes*2+1))
			quoted.WriteByte('"')
		} else {
			quoted.WriteString(strings.Repeat(`\`, backslashes))
			quoted.WriteRune(char)
		}
		backslashes = 0
	}
	quoted.WriteString(strings.Repeat(`\`, backslashes*2))
	quoted.WriteByte('"')
	return quoted.String()
}

var cmdActiveOrNonASCII = regexp.MustCompile(`[^!-~]|[&|<>^%!(),;=]`)

// QuoteWindowsCmdArgument quotes one argument for a cmd.exe command line.
func QuoteWindowsCmdArgument(value string) string {
	// Bun <= 1.3 (CommandLineToArgvW) ends a quoted run at "", so JSON swallowed the next flag.
	quotes := strings.Count(value, `"`)
	if quotes > 0 && quotes%2 == 0 && !cmdActiveOrNonASCII.MatchString(value) {
		return QuoteWindowsArgumentLikeLibuv(value)
	}
	return quoteWindows(value, true)
}

// ParseWindowsCommandLine parses MSVC 2008+ argv rules, where doubled quotes
// stay inside quoted runs.
func ParseWindowsCommandLine(line string) []string {
	var argv []string
	var current strings.Builder
	quoted := false
	started := false
	index := 0
	runes := []rune(line)
	for index < len(runes) {
		char := runes[index]
		if !started && (char == ' ' || char == '\t') {
			index++
			continue
		}
		started = true
		if char == '\\' {
			backslashes := 0
			for index < len(runes) && runes[index] == '\\' {
				backslashes++
				index++
			}
			if index < len(runes) && runes[index] == '"' {
				current.WriteString(strings.Repeat(`\`, backslashes/2))
				if backslashes%2 == 1 {
					current.WriteByte('"')
					index++
				}
			} else {
				current.WriteString(strings.Repeat(`\`, backslashes))
			}
			continue
		}
		if char == '"' {
			if quoted && index+1 < len(runes) && runes[index+1] == '"' {
				current.WriteByte('"')
				index += 2
				continue
			}
			quoted = !quoted
			index++
			continue
		}
		if !quoted && (char == ' ' || char == '\t') {
			argv = append(argv, current.String())
			current.Reset()
			started = false
			index++
			continue
		}
		current.WriteRune(char)
		index++
	}
	if started {
		argv = append(argv, current.String())
	}
	return argv
}

// WindowsCmdLineBreakError distinguishes cmd.exe line-break limits from agent failures.
type WindowsCmdLineBreakError struct{}

func (e *WindowsCmdLineBreakError) Error() string {
	return "cmd.exe cannot receive an argument containing a line break"
}

// ValidateWindowsCmdArguments rejects CR/LF, which cmd ends a command at
// regardless of quoting.
func ValidateWindowsCmdArguments(values []string) error {
	for _, value := range values {
		if strings.ContainsAny(value, "\r\n") {
			return &WindowsCmdLineBreakError{}
		}
	}
	return nil
}

// BuildWindowsCmdShimCommandLine requires windowsVerbatimArguments:true and
// shell:false to preserve quoting and windowsHide.
func BuildWindowsCmdShimCommandLine(program string, args []string) (string, error) {
	all := make([]string, 0, len(args)+1)
	all = append(all, program)
	all = append(all, args...)
	if err := ValidateWindowsCmdArguments(all); err != nil {
		return "", err
	}
	quoted := make([]string, len(all))
	for i, value := range all {
		quoted[i] = QuoteWindowsCmdArgument(value)
	}
	// Disable AutoRun and delayed expansion; /s strips only the outer quote pair.
	return `/d /v:off /s /c "` + strings.Join(quoted, " ") + `"`, nil
}

var cmdInterpretedExtensions = []string{".cmd", ".bat"}

// IsCmdInterpretedProgram reports whether program needs cmd.exe interpretation.
func IsCmdInterpretedProgram(program string) bool {
	lower := strings.ToLower(program)
	for _, extension := range cmdInterpretedExtensions {
		if strings.HasSuffix(lower, extension) {
			return true
		}
	}
	return false
}
