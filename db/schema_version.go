package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"
)

// CurrentSchemaVersion is the schema version this binary writes and the
// newest it can run against. Bump it in the same change that makes a schema
// change an older binary must not silently run against (the additive
// schema.sql replay alone cannot express that). The recorded version lives
// in the single-row schema_version table (see schema.sql §Z); installs that
// predate the table are adopted at the current version on first start,
// because schema.sql has just been replayed over them additively.
//
// Downgrade rule: a database recorded NEWER than CurrentSchemaVersion
// refuses startup (and backup restore refuses such archives). Restore a
// backup taken before the upgrade instead of forcing the old binary onto a
// newer schema.
const CurrentSchemaVersion = 1

// ErrSchemaTooNew marks a database/archive whose recorded schema version is
// newer than this binary supports.
var ErrSchemaTooNew = errors.New("schema version is newer than this binary supports")

// schemaVersionAction is the startup decision for a recorded version.
type schemaVersionAction int

const (
	schemaAdopt   schemaVersionAction = iota // no record yet: write current
	schemaCurrent                            // recorded == current: nothing to do
	schemaUpgrade                            // recorded < current: schema.sql just applied, bump record
	schemaTooNew                             // recorded > current: refuse
)

// decideSchemaVersion is the pure startup decision, unit-tested without a DB.
// recorded is nil when no row exists yet (fresh or pre-versioning install).
func decideSchemaVersion(recorded *int, current int) schemaVersionAction {
	switch {
	case recorded == nil:
		return schemaAdopt
	case *recorded > current:
		return schemaTooNew
	case *recorded < current:
		return schemaUpgrade
	default:
		return schemaCurrent
	}
}

// SchemaVersion returns the version recorded at Open time (0 when unknown,
// e.g. ARTEX_DB_SKIP_MIGRATION against a pre-versioning database).
func (d *DB) SchemaVersion() int {
	if d == nil {
		return 0
	}
	return d.schemaVersion
}

// readSchemaVersion returns the recorded version, or nil when the table or
// row does not exist yet. A missing table is not an error: pre-versioning
// installs and skip-migration runtimes legitimately have none.
func readSchemaVersion(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (*int, error) {
	var v int
	err := q.QueryRowContext(ctx, `SELECT version FROM schema_version WHERE id = 1`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		// 42P01 undefined_table: schema.sql has not created it (skip-migration
		// runtime against an old database). Anything else is a real failure.
		if isUndefinedTable(err) {
			return nil, nil
		}
		return nil, err
	}
	return &v, nil
}

func isUndefinedTable(err error) bool {
	type sqlStater interface{ SQLState() string }
	var st sqlStater
	return errors.As(err, &st) && st.SQLState() == "42P01"
}

// checkSchemaNotTooNew refuses a database recorded newer than this binary.
// It runs BEFORE schema.sql replays: replaying an older binary's additive
// DDL over a newer schema could fail or, worse, half-apply. A missing
// table/row (pre-versioning install) passes.
func (d *DB) checkSchemaNotTooNew(ctx context.Context) error {
	recorded, err := readSchemaVersion(ctx, d)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if decideSchemaVersion(recorded, CurrentSchemaVersion) == schemaTooNew {
		return fmt.Errorf("%w: database is at schema version %d, this binary supports up to %d — upgrade the binary or restore a backup taken before the schema upgrade",
			ErrSchemaTooNew, *recorded, CurrentSchemaVersion)
	}
	return nil
}

// recordSchemaVersion runs inside the schema migration lock after
// schema.sql applied: it adopts/bumps the record and reports the outcome.
// It must not run when migration is skipped (the runtime role may lack
// write access); see checkSchemaVersionReadOnly for that path.
func (d *DB) recordSchemaVersion(ctx context.Context) error {
	recorded, err := readSchemaVersion(ctx, d)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	switch decideSchemaVersion(recorded, CurrentSchemaVersion) {
	case schemaTooNew:
		// Unreachable after checkSchemaNotTooNew under the same lock; keep
		// the guard so this function is safe on its own.
		return fmt.Errorf("%w: database is at schema version %d, this binary supports up to %d",
			ErrSchemaTooNew, *recorded, CurrentSchemaVersion)
	case schemaAdopt:
		if _, err := d.ExecContext(ctx,
			`INSERT INTO schema_version(id, version) VALUES (1, $1) ON CONFLICT (id) DO NOTHING`,
			CurrentSchemaVersion); err != nil {
			return fmt.Errorf("record schema version: %w", err)
		}
		log.Printf("[schema] version %d recorded (first versioned start; existing install adopted)", CurrentSchemaVersion)
	case schemaUpgrade:
		if _, err := d.ExecContext(ctx,
			`UPDATE schema_version SET version = $1, applied_at = now() WHERE id = 1`,
			CurrentSchemaVersion); err != nil {
			return fmt.Errorf("bump schema version: %w", err)
		}
		log.Printf("[schema] upgraded %d -> %d", *recorded, CurrentSchemaVersion)
	default:
		log.Printf("[schema] version %d (current)", CurrentSchemaVersion)
	}
	d.schemaVersion = CurrentSchemaVersion
	return nil
}

// checkSchemaVersionReadOnly for that path.
func (d *DB) checkAndRecordSchemaVersion(ctx context.Context) error {
	recorded, err := readSchemaVersion(ctx, d)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	switch decideSchemaVersion(recorded, CurrentSchemaVersion) {
	case schemaTooNew:
		return fmt.Errorf("%w: database is at schema version %d, this binary supports up to %d — upgrade the binary or restore a backup taken before the schema upgrade",
			ErrSchemaTooNew, *recorded, CurrentSchemaVersion)
	case schemaAdopt:
		if _, err := d.ExecContext(ctx,
			`INSERT INTO schema_version(id, version) VALUES (1, $1) ON CONFLICT (id) DO NOTHING`,
			CurrentSchemaVersion); err != nil {
			return fmt.Errorf("record schema version: %w", err)
		}
		log.Printf("[schema] version %d recorded (first versioned start; existing install adopted)", CurrentSchemaVersion)
	case schemaUpgrade:
		if _, err := d.ExecContext(ctx,
			`UPDATE schema_version SET version = $1, applied_at = now() WHERE id = 1`,
			CurrentSchemaVersion); err != nil {
			return fmt.Errorf("bump schema version: %w", err)
		}
		log.Printf("[schema] upgraded %d -> %d", *recorded, CurrentSchemaVersion)
	default:
		log.Printf("[schema] version %d (current)", CurrentSchemaVersion)
	}
	d.schemaVersion = CurrentSchemaVersion
	return nil
}

// checkSchemaVersionReadOnly is the ARTEX_DB_SKIP_MIGRATION path: never
// writes, still refuses a database newer than this binary, and reports an
// unversioned database as unknown rather than guessing.
func (d *DB) checkSchemaVersionReadOnly(ctx context.Context) error {
	recorded, err := readSchemaVersion(ctx, d)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	switch decideSchemaVersion(recorded, CurrentSchemaVersion) {
	case schemaTooNew:
		return fmt.Errorf("%w: database is at schema version %d, this binary supports up to %d — upgrade the binary or restore a backup taken before the schema upgrade",
			ErrSchemaTooNew, *recorded, CurrentSchemaVersion)
	case schemaAdopt:
		log.Printf("[schema] version unknown (no schema_version record; migration skipped, binary supports %d)", CurrentSchemaVersion)
	case schemaUpgrade:
		log.Printf("[schema] version %d recorded, binary supports %d (migration skipped; run the migration identity to upgrade)", *recorded, CurrentSchemaVersion)
		d.schemaVersion = *recorded
	default:
		log.Printf("[schema] version %d (current, migration skipped)", CurrentSchemaVersion)
		d.schemaVersion = CurrentSchemaVersion
	}
	return nil
}

// EnsureSchema applies schema.sql under the migration lock without seeding
// builtin rows. Backup restore uses it to prepare an empty target database:
// seeding would insert agents/settings rows and trip restore's non-empty
// guard, and the archive already carries the seeded rows. It does not write
// the schema_version record — the archive's own row is restored, and the
// next server start adopts/bumps it.
func EnsureSchema(ctx context.Context, sqlDB *sql.DB) error {
	return withSchemaMigrationLock(ctx, sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		return nil
	})
}
