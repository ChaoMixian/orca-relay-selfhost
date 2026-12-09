package observability

// Port of cloud/apps/relay/src/observability/post-proof-close-log.ts.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// PostProofCloseLogWindowMs: a looping host hits a post-proof close about once
// a second; per reason and cause, one line opens the window and one closing
// line carries the rest.
const PostProofCloseLogWindowMs int64 = 60_000

// PostProofCloseCause explains why the assignment check failed; the close
// reason alone cannot tell a moved assignment from a database timeout.
type PostProofCloseCause string

const (
	PostProofCloseCauseWrongAssignment   PostProofCloseCause = "wrong_assignment"
	PostProofCloseCauseDatabaseTransient PostProofCloseCause = "database_transient"
	PostProofCloseCauseError             PostProofCloseCause = "error"
)

// PostProofClose is one control closed between host proof and wiring.
type PostProofClose struct {
	RelayHostID string
	Generation  int64
	AppVersion  string
	// Nil when the host hung up itself: the cell sent no close frame.
	Code   *int
	Reason string
	Cause  PostProofCloseCause
}

// PostProofCloseObserver only needs the close-reason counter.
type PostProofCloseObserver interface {
	RecordPostProofClose(reason string)
}

// PostProofCloseLog records closes that never reach the control-closed
// listener.
type PostProofCloseLog struct {
	observer PostProofCloseObserver
	warn     func(line string)
	window   *logWindow[PostProofClose]
}

// NewPostProofCloseLog builds the logger. A nil warn writes to stderr.
func NewPostProofCloseLog(
	observer PostProofCloseObserver,
	warn func(line string),
	schedule ScheduleFunc,
) *PostProofCloseLog {
	if warn == nil {
		warn = func(line string) { fmt.Fprintln(os.Stderr, line) }
	}
	log := &PostProofCloseLog{observer: observer, warn: warn}
	log.window = newLogWindow[PostProofClose](
		PostProofCloseLogWindowMs,
		func(_ string, suppressed int, sample PostProofClose) {
			log.warn(formatPostProofCloseLine(sample, suppressed))
		},
		schedule,
	)
	return log
}

// Record counts the close and opens or extends its log window.
func (l *PostProofCloseLog) Record(close PostProofClose) {
	if l.observer != nil {
		l.observer.RecordPostProofClose(close.Reason)
	}
	if !l.window.admit(close.Reason+":"+string(close.Cause), close) {
		return
	}
	l.warn(formatPostProofCloseLine(close, 0))
}

// ClassifyPostProofCloseCause mirrors postProofCloseCause.
func ClassifyPostProofCloseCause(
	err error,
	isTransient func(error) bool,
) PostProofCloseCause {
	if err != nil && err.Error() == "wrong_assignment" {
		return PostProofCloseCauseWrongAssignment
	}
	if isTransient != nil && isTransient(err) {
		return PostProofCloseCauseDatabaseTransient
	}
	return PostProofCloseCauseError
}

var nonPrintablePattern = regexp.MustCompile(`[^\x20-\x7e]`)

func printableCloseReason(reason string) string {
	printable := nonPrintablePattern.ReplaceAllString(reason, "")
	if len(printable) > 80 {
		printable = printable[:80]
	}
	return printable
}

func formatPostProofCloseLine(close PostProofClose, suppressed int) string {
	code := "none"
	if close.Code != nil {
		code = fmt.Sprintf("%d", *close.Code)
	}
	var builder strings.Builder
	builder.WriteString("[orca-relay] control refused after proof host=")
	builder.WriteString(RelayHostLogDigest(close.RelayHostID))
	builder.WriteString(" gen=")
	builder.WriteString(fmt.Sprintf("%d", close.Generation))
	builder.WriteString(" app=")
	builder.WriteString(jsonString(printableCloseReason(close.AppVersion)))
	builder.WriteString(" code=")
	builder.WriteString(code)
	builder.WriteString(" reason=")
	builder.WriteString(jsonString(close.Reason))
	if close.Cause != "" {
		builder.WriteString(" cause=")
		builder.WriteString(string(close.Cause))
	}
	if suppressed > 0 {
		builder.WriteString(" suppressed=")
		builder.WriteString(fmt.Sprintf("%d", suppressed))
	}
	return builder.String()
}

func jsonString(value string) string {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return `""`
	}
	return strings.TrimSuffix(buffer.String(), "\n")
}
