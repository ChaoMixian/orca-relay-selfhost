// Package postgresschema applies the relay's PostgreSQL schema, skipping objects
// a catalog pre-check proves already present so boot DDL never queues behind
// writers for work that is already done.
package postgresschema

import (
	"fmt"
	"regexp"
	"strings"
)

// SchemaLockKind identifies the catalog object a statement creates or drops.
type SchemaLockKind string

const (
	SchemaLockIndex      SchemaLockKind = "index"
	SchemaLockColumn     SchemaLockKind = "column"
	SchemaLockConstraint SchemaLockKind = "constraint"
	SchemaLockReloption  SchemaLockKind = "reloption"
	SchemaLockIndexName  SchemaLockKind = "index-by-name"
)

// SchemaSkipWhen says which catalog state makes the statement unnecessary.
type SchemaSkipWhen string

const (
	SchemaSkipWhenPresent SchemaSkipWhen = "present"
	SchemaSkipWhenAbsent  SchemaSkipWhen = "absent"
)

// SchemaLockTarget describes what a schema statement locks. A table keeps the
// schema and quoting exactly as written for to_regclass; Name is the bare
// catalog identifier.
type SchemaLockTarget struct {
	Kind     SchemaLockKind
	Table    string
	Name     string
	SkipWhen SchemaSkipWhen
}

// NOT_KEYWORD rejects keywords masquerading as absent identifiers
// (CONCURRENTLY, IF); genuine keyword names must be quoted to fail safely.
// Go's regexp (RE2) has no negative lookahead, so the check runs on the
// captured identifier instead; see validQualified.
var identifierKeywords = map[string]struct{}{
	"concurrently": {},
	"if":           {},
	"not":          {},
	"exists":       {},
	"on":           {},
	"only":         {},
}

const identifierPattern = `"(?:[^"]|"")*"|[A-Za-z_][A-Za-z0-9_$]*`
const qualifiedPattern = `((?:` + identifierPattern + `)(?:\.(?:` + identifierPattern + `))?)`

var (
	createIndexPattern = regexp.MustCompile(
		`(?i)^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?` +
			qualifiedPattern + `\s+ON\s+(?:ONLY\s+)?` + qualifiedPattern)
	addColumnPattern = regexp.MustCompile(
		`(?i)^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?` + qualifiedPattern +
			`\s+ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?` + qualifiedPattern)
	addConstraintPattern = regexp.MustCompile(
		`(?i)^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?` + qualifiedPattern +
			`\s+ADD\s+CONSTRAINT\s+` + qualifiedPattern)
	// Require IF EXISTS, as for constraints: a precheck skip would otherwise
	// swallow the missing-column error.
	dropColumnPattern = regexp.MustCompile(
		`(?i)^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?` + qualifiedPattern +
			`\s+DROP\s+COLUMN\s+IF\s+EXISTS\s+` + qualifiedPattern + `\s*$`)
	// Require IF EXISTS or a precheck skip would swallow the
	// missing-constraint error; bare DROP fails boot.
	dropConstraintPattern = regexp.MustCompile(
		`(?i)^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?` + qualifiedPattern +
			`\s+DROP\s+CONSTRAINT\s+IF\s+EXISTS\s+` + qualifiedPattern)
	// Require IF EXISTS to preserve missing-index errors; bare DROP fails boot
	// instead of being prechecked away.
	dropIndexPattern = regexp.MustCompile(
		`(?i)^DROP\s+INDEX\s+(?:CONCURRENTLY\s+)?IF\s+EXISTS\s+` + qualifiedPattern + `\s*$`)
	// Compare one literal reloption as catalog name=value; multi-option
	// statements cannot be safely skipped together.
	setReloptionPattern = regexp.MustCompile(
		`(?i)^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?` + qualifiedPattern +
			`\s+SET\s+\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z0-9_.]+)\s*\)\s*$`)
	alterTablePattern = regexp.MustCompile(`(?i)^ALTER\s+TABLE\b`)
)

// CREATE TABLE takes no lock on existing tables; ALTER/CREATE INDEX/DROP INDEX
// can. Include DROP while its index exists; the catalog precheck supplies the
// no-lock steady state once absent.
var takesRelationLockPattern = regexp.MustCompile(
	`(?i)^(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|ALTER\s+TABLE)\b`)

// Broader than target parsers so malformed lock-taking shapes fail rather
// than bypass precheck.
var mustParse = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^CREATE\s+(?:UNIQUE\s+)?INDEX\b`),
	regexp.MustCompile(`(?i)^ALTER\s+TABLE\b[\s\S]*\bADD\s+COLUMN\b`),
	regexp.MustCompile(`(?i)^ALTER\s+TABLE\b[\s\S]*\bDROP\s+COLUMN\b`),
	regexp.MustCompile(`(?i)^ALTER\s+TABLE\b[\s\S]*\bADD\s+CONSTRAINT\b`),
	regexp.MustCompile(`(?i)^ALTER\s+TABLE\b[\s\S]*\bDROP\s+CONSTRAINT\b`),
	regexp.MustCompile(`(?i)^ALTER\s+TABLE\b[\s\S]*\bSET\s+\(`),
	regexp.MustCompile(`(?i)^DROP\s+INDEX\b`),
}

// TakesRelationLock reports whether the statement can take a relation lock.
func TakesRelationLock(statement string) bool {
	return takesRelationLockPattern.MatchString(SQLWithoutComments(statement))
}

// SQLWithoutComments replaces all comments with whitespace for
// classification/must-parse checks, including comments between keywords.
// Otherwise DDL can silently bypass prechecks; the original text is what is
// sent to the server.
func SQLWithoutComments(statement string) string {
	var stripped strings.Builder
	stripped.Grow(len(statement))
	var quote byte
	for index := 0; index < len(statement); index++ {
		character := statement[index]
		if quote != 0 {
			stripped.WriteByte(character)
			if character != quote {
				continue
			}
			if index+1 < len(statement) && statement[index+1] == quote {
				stripped.WriteByte(quote)
				index++
			} else {
				quote = 0
			}
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			stripped.WriteByte(character)
			continue
		}
		if character == '$' {
			if end, ok := dollarQuoteEnd(statement, index); ok {
				stripped.WriteString(statement[index:end])
				index = end - 1
				continue
			}
		}
		if character == '-' && index+1 < len(statement) && statement[index+1] == '-' {
			newline := strings.IndexByte(statement[index:], '\n')
			if newline == -1 {
				index = len(statement)
			} else {
				index += newline
			}
			stripped.WriteByte(' ')
			continue
		}
		if character == '/' && index+1 < len(statement) && statement[index+1] == '*' {
			// Postgres nests block comments, so a depth counter is what
			// closes the right one.
			depth := 1
			index += 2
			for index < len(statement) && depth > 0 {
				if statement[index] == '/' && index+1 < len(statement) && statement[index+1] == '*' {
					depth++
					index += 2
				} else if statement[index] == '*' && index+1 < len(statement) && statement[index+1] == '/' {
					depth--
					index += 2
				} else {
					index++
				}
			}
			index--
			stripped.WriteByte(' ')
			continue
		}
		stripped.WriteByte(character)
	}
	return strings.TrimSpace(stripped.String())
}

// Dollar-quoted bodies are opaque; exact matching tags keep inner $$ as text,
// and nonnumeric starts exclude $1 placeholders.
func dollarQuoteEnd(sql string, index int) (int, bool) {
	if index >= len(sql) || sql[index] != '$' {
		return 0, false
	}
	if index+1 < len(sql) && sql[index+1] == '$' {
		opener := "$$"
		close := strings.Index(sql[index+2:], opener)
		if close == -1 {
			return len(sql), true
		}
		return index + 2 + close + len(opener), true
	}
	next := index + 1
	if next >= len(sql) || !isTagStart(sql[next]) {
		return 0, false
	}
	next++
	for next < len(sql) && isTagPart(sql[next]) {
		next++
	}
	if next >= len(sql) || sql[next] != '$' {
		return 0, false
	}
	opener := sql[index : next+1]
	close := strings.Index(sql[next+1:], opener)
	if close == -1 {
		return len(sql), true
	}
	return next + 1 + close + len(opener), true
}

func isTagStart(character byte) bool {
	return character == '_' ||
		(character >= 'A' && character <= 'Z') ||
		(character >= 'a' && character <= 'z')
}

func isTagPart(character byte) bool {
	return isTagStart(character) || (character >= '0' && character <= '9')
}

type qualifiedPart struct {
	text   string
	quoted bool
}

// Parse quoted dotted names whole; doubled quotes escape literal quotes.
func qualifiedParts(written string) []qualifiedPart {
	parts := make([]qualifiedPart, 0, 2)
	var text strings.Builder
	quoted := false
	wasQuoted := false
	for index := 0; index < len(written); index++ {
		character := written[index]
		if quoted {
			if character != '"' {
				text.WriteByte(character)
				continue
			}
			if index+1 < len(written) && written[index+1] == '"' {
				text.WriteByte('"')
				index++
			} else {
				quoted = false
			}
			continue
		}
		if character == '"' {
			quoted = true
			wasQuoted = true
		} else if character == '.' {
			parts = append(parts, qualifiedPart{text: text.String(), quoted: wasQuoted})
			text.Reset()
			wasQuoted = false
		} else {
			text.WriteByte(character)
		}
	}
	parts = append(parts, qualifiedPart{text: text.String(), quoted: wasQuoted})
	return parts
}

// validQualified rejects the keywords the TypeScript negative lookahead
// excludes from unquoted identifiers. The lookahead is `keyword\b`, so a
// keyword followed by a non-word character is rejected too.
func validQualified(written string) bool {
	for _, part := range qualifiedParts(written) {
		if part.quoted {
			continue
		}
		lowered := strings.ToLower(part.text)
		for keyword := range identifierKeywords {
			if !strings.HasPrefix(lowered, keyword) {
				continue
			}
			rest := lowered[len(keyword):]
			if rest == "" || !isIdentifierWord(rest[0]) {
				return false
			}
		}
	}
	return true
}

func isIdentifierWord(character byte) bool {
	return character == '_' ||
		(character >= '0' && character <= '9') ||
		(character >= 'A' && character <= 'Z') ||
		(character >= 'a' && character <= 'z')
}

// Fold unquoted names like PostgreSQL, or a written case miss misses catalog
// rows and rebuilds every boot.
func catalogName(written string) string {
	parts := qualifiedParts(written)
	if len(parts) == 0 {
		return written
	}
	last := parts[len(parts)-1]
	if last.quoted {
		return last.text
	}
	return strings.ToLower(last.text)
}

// SchemaLockTarget derives the target from the statement itself so a renamed
// index cannot drift away from its pre-check.
func SchemaLockTargetOf(statement string) *SchemaLockTarget {
	sql := SQLWithoutComments(statement)
	if match := createIndexPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) && validQualified(match[2]) {
			return &SchemaLockTarget{
				Kind:     SchemaLockIndex,
				Table:    match[2],
				Name:     catalogName(match[1]),
				SkipWhen: SchemaSkipWhenPresent,
			}
		}
	}
	if match := addColumnPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) && validQualified(match[2]) {
			return &SchemaLockTarget{
				Kind:     SchemaLockColumn,
				Table:    match[1],
				Name:     catalogName(match[2]),
				SkipWhen: SchemaSkipWhenPresent,
			}
		}
	}
	if match := dropColumnPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) && validQualified(match[2]) {
			return &SchemaLockTarget{
				Kind:     SchemaLockColumn,
				Table:    match[1],
				Name:     catalogName(match[2]),
				SkipWhen: SchemaSkipWhenAbsent,
			}
		}
	}
	if match := addConstraintPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) && validQualified(match[2]) {
			return &SchemaLockTarget{
				Kind:     SchemaLockConstraint,
				Table:    match[1],
				Name:     catalogName(match[2]),
				SkipWhen: SchemaSkipWhenPresent,
			}
		}
	}
	if match := dropConstraintPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) && validQualified(match[2]) {
			return &SchemaLockTarget{
				Kind:     SchemaLockConstraint,
				Table:    match[1],
				Name:     catalogName(match[2]),
				SkipWhen: SchemaSkipWhenAbsent,
			}
		}
	}
	if match := dropIndexPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) {
			return &SchemaLockTarget{
				Kind:     SchemaLockIndexName,
				Name:     catalogName(match[1]),
				SkipWhen: SchemaSkipWhenAbsent,
			}
		}
	}
	if match := setReloptionPattern.FindStringSubmatch(sql); match != nil {
		if validQualified(match[1]) {
			// Fold option name but preserve value; changed name=value pairs
			// must reapply.
			return &SchemaLockTarget{
				Kind:     SchemaLockReloption,
				Table:    match[1],
				Name:     catalogName(match[2]) + "=" + match[3],
				SkipWhen: SchemaSkipWhenPresent,
			}
		}
	}
	return nil
}

// hasTopLevelComma detects only top-level commas in comment-free SQL;
// types/defaults/CHECK/dollar bodies and ARRAY brackets can contain nested
// commas.
func hasTopLevelComma(sql string) bool {
	depth := 0
	var quote byte
	for index := 0; index < len(sql); index++ {
		character := sql[index]
		if quote != 0 {
			if character != quote {
				continue
			}
			if index+1 < len(sql) && sql[index+1] == quote {
				index++
			} else {
				quote = 0
			}
			continue
		}
		if character == '$' {
			if end, ok := dollarQuoteEnd(sql, index); ok {
				index = end - 1
				continue
			}
		}
		if character == '\'' || character == '"' {
			quote = character
		} else if character == '(' || character == '[' {
			depth++
		} else if character == ')' || character == ']' {
			depth--
		} else if character == ',' && depth == 0 {
			return true
		}
	}
	return false
}

// RequireSchemaLockTarget rejects unparsed lock targets, including auto-named
// indexes, rather than locking unchecked every time.
func RequireSchemaLockTarget(statement string) (*SchemaLockTarget, error) {
	sql := SQLWithoutComments(statement)
	// One ALTER action per statement: skipping on the first target would
	// permanently lose later actions.
	if alterTablePattern.MatchString(sql) && hasTopLevelComma(sql) {
		return nil, fmt.Errorf("unparsed_schema_lock_target: %s", sql)
	}
	target := SchemaLockTargetOf(statement)
	if target != nil {
		return target, nil
	}
	for _, shape := range mustParse {
		if shape.MatchString(sql) {
			return nil, fmt.Errorf("unparsed_schema_lock_target: %s", sql)
		}
	}
	return nil, nil
}
