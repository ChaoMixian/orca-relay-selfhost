package postgresschema

import (
	"strings"
	"testing"
)

func TestCatalogNameFolding(t *testing.T) {
	t.Run("unescapes a doubled quote and leaves the qualified table text as written", func(t *testing.T) {
		target := SchemaLockTargetOf(`ALTER TABLE App."My Table" ADD COLUMN "od""d" TEXT`)
		if target == nil {
			t.Fatal("expected a lock target")
		}
		want := SchemaLockTarget{
			Kind:     SchemaLockColumn,
			Table:    `App."My Table"`,
			Name:     `od"d`,
			SkipWhen: SchemaSkipWhenPresent,
		}
		if *target != want {
			t.Fatalf("got %+v, want %+v", *target, want)
		}
	})

	t.Run("reads a column drop as skipped once the column is gone, and refuses one without IF EXISTS", func(t *testing.T) {
		target := SchemaLockTargetOf(`ALTER TABLE t DROP COLUMN IF EXISTS Old_Col`)
		if target == nil {
			t.Fatal("expected a lock target")
		}
		want := SchemaLockTarget{
			Kind:     SchemaLockColumn,
			Table:    "t",
			Name:     "old_col",
			SkipWhen: SchemaSkipWhenAbsent,
		}
		if *target != want {
			t.Fatalf("got %+v, want %+v", *target, want)
		}
		if _, err := RequireSchemaLockTarget(`ALTER TABLE t DROP COLUMN old_col`); err == nil ||
			!strings.Contains(err.Error(), "unparsed_schema_lock_target") {
			t.Fatalf("expected unparsed_schema_lock_target, got %v", err)
		}
	})
}

func TestSquareBracketsInAlterTable(t *testing.T) {
	t.Run("does not read an array-default comma as a second subcommand", func(t *testing.T) {
		if _, err := RequireSchemaLockTarget(`ALTER TABLE t ADD COLUMN c bigint[] DEFAULT ARRAY[1, 2]`); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("still catches a second subcommand after an array default", func(t *testing.T) {
		_, err := RequireSchemaLockTarget(
			`ALTER TABLE t ADD COLUMN a bigint[] DEFAULT ARRAY[1, 2], ADD COLUMN b TEXT`)
		if err == nil || !strings.Contains(err.Error(), "unparsed_schema_lock_target") {
			t.Fatalf("expected unparsed_schema_lock_target, got %v", err)
		}
	})
}

func TestDollarQuotedBodies(t *testing.T) {
	t.Run("reads an inner $$ inside a tagged body as text, not as the close", func(t *testing.T) {
		// The closing delimiter has to match the opening tag, so the comma and
		// the comment marker between the inner $$ pair are still inside the body.
		statement := `ALTER TABLE t ADD COLUMN c TEXT DEFAULT $tag$ a $$ -- b, c $$ d $tag$`
		if _, err := RequireSchemaLockTarget(statement); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		target := SchemaLockTargetOf(statement)
		if target == nil {
			t.Fatal("expected a lock target")
		}
		want := SchemaLockTarget{
			Kind:     SchemaLockColumn,
			Table:    "t",
			Name:     "c",
			SkipWhen: SchemaSkipWhenPresent,
		}
		if *target != want {
			t.Fatalf("got %+v, want %+v", *target, want)
		}
	})

	t.Run("still catches a second subcommand after a dollar-quoted default", func(t *testing.T) {
		_, err := RequireSchemaLockTarget(
			`ALTER TABLE t ADD COLUMN a TEXT DEFAULT $$x, y$$, ADD COLUMN b TEXT`)
		if err == nil || !strings.Contains(err.Error(), "unparsed_schema_lock_target") {
			t.Fatalf("expected unparsed_schema_lock_target, got %v", err)
		}
	})
}
