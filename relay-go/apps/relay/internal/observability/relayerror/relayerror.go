package relayerror

// Port of cloud/apps/relay/src/observability/relay-error-redaction.ts.
//
// This lives in its own package so processlifecycle can describe failures
// without importing observability (which imports processlifecycle for the
// readiness types).

import (
	"errors"
	"fmt"
	"regexp"
)

var (
	slugPattern     = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	sqlStatePattern = regexp.MustCompile(`^[0-9A-Z]{5}$`)
)

// Slug returns the invariant error message when it is a safe slug. The bool is
// false where the TypeScript returns null.
func Slug(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	message := err.Error()
	if slugPattern.MatchString(message) {
		return message, true
	}
	return "", false
}

// Describe renders the Go error type, invariant slug and SQLSTATE/errno when
// the driver attached one. Raw messages may contain secrets, so everything
// else is redacted.
func Describe(err error) string {
	name := fmt.Sprintf("%T", err)
	slug := "redacted"
	if value, ok := Slug(err); ok {
		slug = value
	}
	sqlState := ""
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		if code := coder.Code(); sqlStatePattern.MatchString(code) {
			sqlState = " code=" + code
		}
	}
	return name + ": " + slug + sqlState
}
