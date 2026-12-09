package database

import (
	"errors"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// Mark only database-layer errors with recognized outage/race types; one
// failover otherwise killed 18 cells/~16k hosts. Schema/data/programming errors
// and unmarked socket errors remain fatal.
type databaseLayerError struct {
	err error
}

func (e *databaseLayerError) Error() string { return e.err.Error() }
func (e *databaseLayerError) Unwrap() error { return e.err }

// PostgresReadTimeoutMessage is set by the per-query read timer.
const PostgresReadTimeoutMessage = "Query read timeout"

const connectionTerminatedPrefix = "Connection terminated"

var droppedSocketErrnos = map[string]struct{}{"ECONNRESET": {}, "EPIPE": {}}

var fencedSQLStateClasses = map[string]struct{}{
	"08": {}, "23": {}, "40": {}, "53": {}, "55": {}, "57": {}, "58": {},
}

// 25P03 ends idle transactions after 5s, including during 6–7s VM stalls;
// other class-25 errors are code faults.
var fencedSQLStates = map[string]struct{}{"25P03": {}}

// IsPostgresReadTimeout reports the read timer having fired.
func IsPostgresReadTimeout(err error) bool {
	return err != nil && err.Error() == PostgresReadTimeoutMessage
}

// IsRelayDatabaseLayerError reports that the database layer threw or rethrew
// this; an errno or message alone could be any socket's.
func IsRelayDatabaseLayerError(err error) bool {
	if err == nil {
		return false
	}
	var marked *databaseLayerError
	return errors.As(err, &marked) || IsPostgresPoolAcquireFailure(err)
}

// MarkRelayDatabaseError tags an error thrown by the database layer.
func MarkRelayDatabaseError(err error) error {
	if err == nil {
		return nil
	}
	var marked *databaseLayerError
	if errors.As(err, &marked) || IsPostgresPoolAcquireFailure(err) {
		return err
	}
	return &databaseLayerError{err: err}
}

// IsFencedRelayDatabaseRejection reports whether an unhandled rejection is a
// recognised database outage or race rather than a fatal fault.
func IsFencedRelayDatabaseRejection(reason error) bool {
	if reason == nil {
		return false
	}
	// Any acquire failure, including a 28P01 at connect: no statement ran, so
	// nothing is unknown.
	if IsPostgresPoolAcquireFailure(reason) {
		return true
	}
	var marked *databaseLayerError
	if !errors.As(reason, &marked) {
		return false
	}
	if IsPostgresPoolConnectFailure(reason) {
		return true
	}
	var pgError *pgconn.PgError
	if errors.As(reason, &pgError) {
		code := pgError.Code
		if len(code) >= 2 {
			if _, fenced := fencedSQLStateClasses[code[:2]]; fenced {
				return true
			}
		}
		_, fenced := fencedSQLStates[code]
		return fenced
	}
	if _, dropped := droppedSocketErrnos[errorCodeOf(reason)]; dropped {
		return true
	}
	if reason.Error() == PostgresReadTimeoutMessage {
		return true
	}
	return strings.HasPrefix(reason.Error(), connectionTerminatedPrefix)
}

var nonPrintable = regexp.MustCompile(`[^\x20-\x7e]`)

func rejectionFields(reason error) (string, string) {
	code := errorCodeOf(reason)
	message := ""
	if reason != nil {
		message = reason.Error()
	}
	message = nonPrintable.ReplaceAllString(message, "")
	if len(message) > 120 {
		message = message[:120]
	}
	return code, message
}

// HandleRelayUnhandledRejection logs a fenced database rejection and returns
// nil; anything else is a fatal fault, logged and returned for the caller to
// rethrow. Switching off restores fatal behavior for all rejections.
func HandleRelayUnhandledRejection(reason error, fenced bool) error {
	if fenced && IsFencedRelayDatabaseRejection(reason) {
		code, message := rejectionFields(reason)
		warnJSON(map[string]any{
			"event":   "orca_relay_database_rejection_fenced",
			"code":    code,
			"message": message,
		})
		return nil
	}
	code, message := rejectionFields(reason)
	errorJSON(map[string]any{
		"event":   "orca_relay_process_fatal",
		"kind":    "unhandled-rejection",
		"code":    code,
		"message": message,
	})
	if reason == nil {
		return errors.New("unhandled rejection")
	}
	return reason
}
