package postgresschema

import "context"

// SchemaCatalogRow is one catalog pre-check result.
type SchemaCatalogRow map[string]any

// SchemaCatalogQuery runs with $n placeholders bound to the lock target, on the
// same connection the DDL would use.
type SchemaCatalogQuery func(ctx context.Context, sql string, params []any) ([]SchemaCatalogRow, error)

// Resolve an index in the table's schema and bind indrelid, or a sibling's
// same-named index permanently suppresses creation.
// to_regclass returns NULL for absent cold-start tables.
const indexPresentSQL = `SELECT i.indisvalid FROM pg_catalog.pg_class t
JOIN pg_catalog.pg_class c ON c.relnamespace = t.relnamespace AND c.relname = $2
JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid AND i.indrelid = t.oid
WHERE t.oid = to_regclass($1)`

const columnPresentSQL = `SELECT 1 FROM pg_catalog.pg_attribute
WHERE attrelid = to_regclass($1) AND attname = $2 AND attnum > 0 AND NOT attisdropped`

// Compare constraint name only; region-derived CHECK changes must not trigger
// table scans on every region update.
const constraintPresentSQL = `SELECT 1 FROM pg_catalog.pg_constraint
WHERE conrelid = to_regclass($1) AND conname = $2`

// DROP INDEX resolves through search_path without a table; match relkind i to
// exclude tables/views and unsupported partitioned indexes (I).
const indexByNamePresentSQL = `SELECT 1 FROM pg_catalog.pg_class c
WHERE c.relname = $1 AND c.relkind = 'i' AND pg_catalog.pg_table_is_visible(c.oid)`

// Compare complete reloption name=value pair so changed values reapply;
// defaults have no reloptions entry.
const reloptionPresentSQL = `SELECT 1 FROM pg_catalog.pg_class
WHERE oid = to_regclass($1) AND reloptions @> ARRAY[$2]`

func presenceSQL(kind SchemaLockKind) (string, bool) {
	switch kind {
	case SchemaLockIndex:
		return indexPresentSQL, true
	case SchemaLockColumn:
		return columnPresentSQL, true
	case SchemaLockConstraint:
		return constraintPresentSQL, true
	case SchemaLockReloption:
		return reloptionPresentSQL, true
	case SchemaLockIndexName:
		return indexByNamePresentSQL, true
	default:
		return "", false
	}
}

// SchemaCatalogPresence is what a pre-check found, and for an index whether the
// build is valid.
type SchemaCatalogPresence struct {
	Present    bool
	IndisValid any
}

// CatalogObjectPresence checks whether the statement's target already exists.
// Existence alone matches IF NOT EXISTS, even for invalid cancelled builds;
// checking validity would take new locks.
func CatalogObjectPresence(
	ctx context.Context,
	query SchemaCatalogQuery,
	target *SchemaLockTarget,
) (SchemaCatalogPresence, error) {
	sql, ok := presenceSQL(target.Kind)
	if !ok {
		return SchemaCatalogPresence{}, nil
	}
	// Bind only referenced parameters; the table-less lookup has one, and
	// unused extras cause bind errors.
	var params []any
	if target.Kind == SchemaLockIndexName {
		params = []any{target.Name}
	} else {
		params = []any{target.Table, target.Name}
	}
	rows, err := query(ctx, sql, params)
	if err != nil {
		return SchemaCatalogPresence{}, err
	}
	if len(rows) == 0 {
		return SchemaCatalogPresence{}, nil
	}
	return SchemaCatalogPresence{Present: true, IndisValid: rows[0]["indisvalid"]}, nil
}
