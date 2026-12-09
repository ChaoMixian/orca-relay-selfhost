package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-dead-man-trip-slot.ts.

import (
	"context"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// DEAD_MAN_SLOT_HOLD_MS outlives busy refresh gaps, but releases the slot of a
// cell that died while tripped.
const DEAD_MAN_SLOT_HOLD_MS int64 = 10 * 60_000

// ClaimDeadManTripSlot bounds database-pool growth during director outages;
// cell-owned db rows hold slots until restart, re-arm, or expiry.
func ClaimDeadManTripSlot(
	ctx context.Context,
	db database.RelayDatabase,
	input struct {
		CellID          string
		CellIncarnation string
		Slots           int64
		Now             int64
	},
) (bool, error) {
	claimed := false
	err := db.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		// PostgreSQL claims must serialize to see occupied slots; SQLite already
		// serializes transactions.
		if transaction.Dialect() == "postgres" {
			rows, err := transaction.Query(ctx,
				`SELECT pg_try_advisory_xact_lock(hashtext('orca-relay'), hashtext('dead-man-trip-slots')) AS locked`,
				nil)
			if err != nil {
				return err
			}
			if len(rows) == 0 || rows[0]["locked"] != true {
				claimed = false
				return nil
			}
		}
		wrote, err := database.CommitWithFinalWrite(ctx, transaction,
			`INSERT INTO relay_cell_admit_effective (cell_id, cell_incarnation, mode, updated_at)
       SELECT ?, ?, 'db', ?
       WHERE (
         SELECT count(*) FROM relay_cell_admit_effective e
         JOIN relay_cell_admit_modes m ON m.cell_id = e.cell_id AND m.admit_mode = 'reserve'
         WHERE e.mode = 'db' AND e.cell_id <> ? AND e.updated_at > ?
       ) < ?
       ON CONFLICT (cell_id) DO UPDATE SET
         cell_incarnation = excluded.cell_incarnation,
         mode = excluded.mode,
         updated_at = excluded.updated_at
       RETURNING cell_id`,
			[]any{
				input.CellID,
				input.CellIncarnation,
				input.Now,
				input.CellID,
				input.Now - DEAD_MAN_SLOT_HOLD_MS,
				input.Slots,
			})
		if err != nil {
			return err
		}
		claimed = wrote
		return nil
	}, nil)
	if err != nil {
		return false, err
	}
	return claimed, nil
}
