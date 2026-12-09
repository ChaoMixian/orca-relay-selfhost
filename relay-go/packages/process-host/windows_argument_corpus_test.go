package processhost

// Shared with real Windows .cmd round-trip tests so both parsers must preserve
// every argument.

type windowsArgument struct {
	Name  string
	Value string
}

var windowsArgumentCorpus = []windowsArgument{
	{"plain", "hello"},
	{"empty", ""},
	{"space", "hello world"},
	{"double-quote", `say "hi" ok`},
	{"quote-only", `"`},
	{"two-quotes", `""`},
	{"caret", "a^b"},
	{"ampersand", "a&b"},
	{"pipe", "a|b"},
	{"redirect", "a<b>c"},
	{"percent-pair", "e%F%g"},
	// Inserted quotes after backslashes must not become CommandLineToArgvW escapes.
	{"percent-after-backslash", `C:\Users\%F%\x`},
	{"percent-after-two-backslashes", `C:\\%F%`},
	{"percent-lone", "100% done"},
	{"bang", "q!VAR!r"},
	{"parens", "a(b)c"},
	{"trailing-backslash", `C:\dir\`},
	{"backslash-quote", `a\"b`},
	{"double-backslash-quote", `a\\"b`},
	{"only-backslashes", `\\\`},
	{"semicolon-comma", "a;b,c"},
	{"unicode", "日本語 café"},
	{"combined", `x"y&z%F%`},
	{"json", `{"disableAllHooks":true}`},
	{"json-backslash-before-quote", `{"p":"C:\\x\\"}`},
	{"escaped-quotes-trailing-backslash", `\"x\"\`},
	{"agent-prompt", `Fix "src/a b.ts" & run tests 100% !now! ^ (v2)`},
}

// Defined variables expose accidental percent expansion instead of letting it
// pass silently.
var windowsArgumentCorpusEnv = map[string]string{
	"F":   "EXPANDED_F",
	"VAR": "EXPANDED_VAR",
}
