package observability

// Port of cloud/apps/relay/src/observability/phone-connection-log.ts.

import (
	"encoding/json"
	"fmt"
	"os"
)

// PhoneConnectionLogWindowMs is how long one kind's first line opens the
// window before a closing line carries the rest.
const PhoneConnectionLogWindowMs int64 = 60_000

// PhoneDatabaseCause distinguishes a transient outage from a generic failure.
type PhoneDatabaseCause string

const (
	PhoneDatabaseCauseTransient PhoneDatabaseCause = "database_transient"
	PhoneDatabaseCauseError     PhoneDatabaseCause = "error"
)

// AttachDeadlineEvidence is what the cell knew of the desktop's control when a
// phone's attach deadline passed.
type AttachDeadlineEvidence struct {
	CredentialKind  string `json:"credentialKind"`
	MsSinceLastPong int64  `json:"msSinceLastPong"`
	PingOutstanding bool   `json:"pingOutstanding"`
	ControlAgeMs    int64  `json:"controlAgeMs"`
	ControlRTTMs    *int64 `json:"controlRttMs"`
	Pong            string `json:"pong"`
}

// PhoneConnectionLog writes one opening line per anomaly kind and one closing
// line with the suppressed count.
type PhoneConnectionLog struct {
	cellID string
	warn   func(line string)
	window *logWindow[map[string]any]
}

// NewPhoneConnectionLog builds the logger. A nil warn writes to stderr.
func NewPhoneConnectionLog(
	cellID string,
	warn func(line string),
	schedule ScheduleFunc,
) *PhoneConnectionLog {
	if warn == nil {
		warn = func(line string) { fmt.Fprintln(os.Stderr, line) }
	}
	log := &PhoneConnectionLog{cellID: cellID, warn: warn}
	log.window = newLogWindow[map[string]any](
		PhoneConnectionLogWindowMs,
		func(_ string, suppressed int, sample map[string]any) {
			log.write(sample, suppressed)
		},
		schedule,
	)
	return log
}

// DatabaseError records the one device read that failed; the phone was closed
// 4503 and never took the invite path.
func (l *PhoneConnectionLog) DatabaseError(cause PhoneDatabaseCause) {
	l.record(string(cause), map[string]any{
		"event": "orca_relay_client_accept_db_error",
		"cause": cause,
	})
}

// MissRowNamesHere records no seat, yet the row names this cell: the 4404 may
// be stale (a lost reserve ledger write).
func (l *PhoneConnectionLog) MissRowNamesHere(relayHostID string) {
	l.record("", map[string]any{
		"event":             "orca_relay_client_miss_row_names_here",
		"relayHostIdDigest": RelayHostLogDigest(relayHostID),
	})
}

// MissReadError records the no-seat assignment read failing; the phone was
// closed 4409 to re-resolve.
func (l *PhoneConnectionLog) MissReadError(cause PhoneDatabaseCause) {
	l.record(string(cause), map[string]any{
		"event": "orca_relay_client_miss_read_error",
		"cause": cause,
	})
}

// RenewalFailed records a due renewal write failing; the confirm still answered
// the stored expiry.
func (l *PhoneConnectionLog) RenewalFailed(cause PhoneDatabaseCause) {
	l.record(string(cause), map[string]any{
		"event": "orca_relay_resume_renewal_failed",
		"cause": cause,
	})
}

// AttachDeadline records a phone attach deadline with control evidence.
func (l *PhoneConnectionLog) AttachDeadline(
	relayHostID string,
	evidence AttachDeadlineEvidence,
) {
	anomaly := map[string]any{
		"event":             "orca_relay_attach_deadline_offline",
		"relayHostIdDigest": RelayHostLogDigest(relayHostID),
		"credentialKind":    evidence.CredentialKind,
		"msSinceLastPong":   evidence.MsSinceLastPong,
		"pingOutstanding":   evidence.PingOutstanding,
		"controlAgeMs":      evidence.ControlAgeMs,
		"controlRttMs":      evidence.ControlRTTMs,
		"pong":              evidence.Pong,
	}
	l.record(evidence.CredentialKind+":"+evidence.Pong, anomaly)
}

// ConfirmFailed records a phone path's resume confirmation failure.
func (l *PhoneConnectionLog) ConfirmFailed(code, phonePath string) {
	l.record(code+":"+phonePath, map[string]any{
		"event":     "orca_relay_resume_confirm_failed",
		"code":      code,
		"phonePath": phonePath,
	})
}

func (l *PhoneConnectionLog) record(kind string, anomaly map[string]any) {
	event, _ := anomaly["event"].(string)
	if l.window.admit(event+":"+kind, anomaly) {
		l.write(anomaly, 0)
	}
}

func (l *PhoneConnectionLog) write(anomaly map[string]any, suppressed int) {
	entry := make(map[string]any, len(anomaly)+2)
	for key, value := range anomaly {
		entry[key] = value
	}
	entry["cellId"] = l.cellID
	if suppressed > 0 {
		entry["suppressed"] = suppressed
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return
	}
	l.warn(string(encoded))
}
