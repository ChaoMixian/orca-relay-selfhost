package processhost

import (
	"regexp"
	"strings"
	"testing"
)

func quoteParity(line string) int {
	return strings.Count(line, `"`) % 2
}

func TestQuoteWindowsArgumentDoublesEmbeddedQuote(t *testing.T) {
	if got := QuoteWindowsArgument(`c"d`); got != `"c""d"` {
		t.Fatalf("got %q", got)
	}
	if quoteParity(QuoteWindowsArgument(`c"d`)) != 0 {
		t.Fatal("quote parity changed")
	}
}

func TestQuoteWindowsArgumentDoublesTrailingBackslashRun(t *testing.T) {
	if got := QuoteWindowsArgument(`C:\dir\`); got != `"C:\dir\\"` {
		t.Fatalf("got %q", got)
	}
}

func TestQuoteWindowsArgumentLikeLibuv(t *testing.T) {
	cases := []struct{ value, expected string }{
		{"", `""`},
		{"hello", "hello"},
		{`hello\world`, `hello\world`},
		{"hello world", `"hello world"`},
		{`hello"world`, `"hello\"world"`},
		{`hello""world`, `"hello\"\"world"`},
		{`hello\"world`, `"hello\\\"world"`},
		{`hello\\"world`, `"hello\\\\\"world"`},
		{`hello world\`, `"hello world\\"`},
		{`C:\Program Files\x`, `"C:\Program Files\x"`},
	}
	for _, testCase := range cases {
		if got := QuoteWindowsArgumentLikeLibuv(testCase.value); got != testCase.expected {
			t.Fatalf("quote(%q) = %q want %q", testCase.value, got, testCase.expected)
		}
	}
}

func TestBuildWindowsCmdShimCommandLineKeepsCmdInert(t *testing.T) {
	probes := make([]windowsArgument, 0, 20)
	for _, char := range "&|<>^%!(),;= \t\u0085é" {
		probes = append(probes, windowsArgument{
			Name:  "probe " + string(char),
			Value: `{"k":"a` + string(char) + `b"}`,
		})
	}
	exposedCmdActive := regexp.MustCompile("^[\\w\\\\{}:.\\[\\]/@#$*?~'`+-]*$")
	for _, entry := range append(append([]windowsArgument{}, windowsArgumentCorpus...), probes...) {
		quoted := QuoteWindowsCmdArgument(entry.Value)
		if quoteParity(quoted) != 0 {
			t.Fatalf("%s leaves cmd mid-quote: %q", entry.Name, quoted)
		}
		parts := strings.Split(quoted, `"`)
		var exposed strings.Builder
		for index, part := range parts {
			if index%2 == 0 {
				exposed.WriteString(part)
			}
		}
		unquoted := strings.ReplaceAll(exposed.String(), "^%", "")
		if !exposedCmdActive.MatchString(unquoted) {
			t.Fatalf("%s exposes cmd-active characters: %q", entry.Name, unquoted)
		}
	}
}

func TestBuildWindowsCmdShimCommandLineSpellsInertQuotesLikeLibuv(t *testing.T) {
	line, err := BuildWindowsCmdShimCommandLine(`C:\bin\claude.cmd`, []string{
		"--settings", `{"disableAllHooks":true}`, "--setting-sources", "user",
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := `/d /v:off /s /c ""C:\bin\claude.cmd" "--settings" "{\"disableAllHooks\":true}" "--setting-sources" "user""`
	if line != expected {
		t.Fatalf("line = %q want %q", line, expected)
	}
}

func TestBuildWindowsCmdShimCommandLineBreaksPercent(t *testing.T) {
	line, err := BuildWindowsCmdShimCommandLine(`C:\bin\agent.cmd`, []string{"e%F%g"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, `"^%"`) {
		t.Fatalf("line = %q", line)
	}
	if regexp.MustCompile(`%F%`).MatchString(line) {
		t.Fatalf("line kept percent variable: %q", line)
	}
}

func TestBuildWindowsCmdShimCommandLinePinsFlags(t *testing.T) {
	line, err := BuildWindowsCmdShimCommandLine(`C:\bin\agent.cmd`, []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, `/d /v:off /s /c "`) || !strings.HasSuffix(line, `"`) {
		t.Fatalf("line = %q", line)
	}
}

func TestBuildWindowsCmdShimCommandLineQuotesProgramSpaces(t *testing.T) {
	line, err := BuildWindowsCmdShimCommandLine(`C:\Program Files\a\agent.cmd`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, `"C:\Program Files\a\agent.cmd"`) {
		t.Fatalf("line = %q", line)
	}
}

func TestBuildWindowsCmdShimCommandLineRejectsLineBreaks(t *testing.T) {
	cases := []struct {
		program string
		args    []string
	}{
		{"agent", []string{"fix\nthis"}},
		{"agent", []string{"fix\rthis"}},
		{"C:\\a\nb.cmd", nil},
	}
	for _, testCase := range cases {
		_, err := BuildWindowsCmdShimCommandLine(testCase.program, testCase.args)
		if err == nil {
			t.Fatalf("expected line-break rejection for %q %v", testCase.program, testCase.args)
		}
		if !strings.Contains(err.Error(), "line break") {
			t.Fatalf("error = %v", err)
		}
	}
}
