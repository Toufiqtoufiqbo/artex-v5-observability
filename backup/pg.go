package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver for schema preparation
)

// PG is the PostgreSQL implementation of the backup exporter/importer. It
// uses COPY text format through pgx — the same logical format pg_dump
// --data-only produces — so no external pg_dump/pg_restore binary is needed
// and every column type round-trips through PostgreSQL itself.
type PG struct {
	DSN string
}

func (p *PG) connect(ctx context.Context) (*pgx.Conn, error) {
	conn, err := pgx.Connect(ctx, p.DSN)
	if err != nil {
		return nil, err
	}
	// Backup/restore are operator-invoked bulk operations; the runtime
	// statement/lock timeouts (db/timeouts.go) would abort a large COPY.
	for _, stmt := range []string{`SET statement_timeout = 0`, `SET lock_timeout = 0`} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			conn.Close(ctx)
			return nil, err
		}
	}
	return conn, nil
}

// Export streams every public table in one REPEATABLE READ read-only
// snapshot transaction, in foreign-key dependency order (parents first).
func (p *PG) Export(ctx context.Context, sink tableSink) (exportMeta, error) {
	conn, err := p.connect(ctx)
	if err != nil {
		return exportMeta{}, fmt.Errorf("backup: connect: %w", err)
	}
	defer conn.Close(ctx)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return exportMeta{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	tables, err := listTables(ctx, tx)
	if err != nil {
		return exportMeta{}, err
	}
	ordered, err := topoSortTables(ctx, tx, tables)
	if err != nil {
		return exportMeta{}, err
	}
	meta := exportMeta{}
	meta.schemaVersion, err = readSchemaVersionTx(ctx, tx)
	if err != nil {
		return exportMeta{}, err
	}
	meta.sequences, err = listSequences(ctx, tx)
	if err != nil {
		return exportMeta{}, err
	}
	for _, table := range ordered {
		columns, err := listColumns(ctx, tx, table)
		if err != nil {
			return exportMeta{}, err
		}
		if len(columns) == 0 {
			continue
		}
		quoted := make([]string, len(columns))
		for i, c := range columns {
			quoted[i] = pgx.Identifier{c}.Sanitize()
		}
		copySQL := fmt.Sprintf("COPY (SELECT %s FROM %s) TO STDOUT",
			strings.Join(quoted, ", "), pgx.Identifier{table}.Sanitize())
		err = sink(table, columns, func(w io.Writer) (int64, error) {
			tag, err := tx.Conn().PgConn().CopyTo(ctx, w, copySQL)
			if err != nil {
				return 0, err
			}
			return tag.RowsAffected(), nil
		})
		if err != nil {
			return exportMeta{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return exportMeta{}, err
	}
	return meta, nil
}

// Prepare creates the target database if needed and applies the current
// schema without seeding (see db.EnsureSchema).
func (p *PG) Prepare(ctx context.Context) error {
	if err := db.EnsureDatabaseExists(p.DSN); err != nil {
		return err
	}
	sqlDB, err := sql.Open("pgx", p.DSN)
	if err != nil {
		return err
	}
	defer sqlDB.Close()
	return db.EnsureSchema(ctx, sqlDB)
}

// NonEmptyTables lists public tables holding at least one row. EXISTS keeps
// the check O(1) per table regardless of table size.
func (p *PG) NonEmptyTables(ctx context.Context) ([]string, error) {
	conn, err := p.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("restore: connect: %w", err)
	}
	defer conn.Close(ctx)
	tables, err := listTables(ctx, conn)
	if err != nil {
		return nil, err
	}
	var nonEmpty []string
	for _, table := range tables {
		var exists bool
		q := fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s)", pgx.Identifier{table}.Sanitize())
		if err := conn.QueryRow(ctx, q).Scan(&exists); err != nil {
			return nil, fmt.Errorf("inspect table %s: %w", table, err)
		}
		if exists {
			nonEmpty = append(nonEmpty, table)
		}
	}
	return nonEmpty, nil
}

// Import loads archive tables and sequences in a single transaction: either
// the whole database restore lands or none of it does.
func (p *PG) Import(ctx context.Context, m *Manifest, openEntry func(string) (io.ReadCloser, error), force bool) ([]string, error) {
	conn, err := p.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("restore: connect: %w", err)
	}
	defer conn.Close(ctx)

	// Refuse before writing if the target lacks a table the archive carries
	// (archive from a schema this binary's schema.sql does not create).
	existing, err := listTables(ctx, conn)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, t := range existing {
		have[t] = true
	}
	var missing []string
	for _, t := range m.Tables {
		if !have[t.Name] {
			missing = append(missing, t.Name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("target database lacks tables present in archive (%s); restore with the binary version that created the backup",
			strings.Join(missing, ", "))
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	for _, stmt := range []string{`SET LOCAL statement_timeout = 0`, `SET LOCAL lock_timeout = 0`} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return nil, err
		}
	}
	var warnings []string
	// session_replication_role=replica disables FK triggers during load
	// (what pg_dump --disable-triggers does), making row order irrelevant.
	// It needs superuser; without it, the archive's FK-topological table
	// order carries the load, except self-referencing rows out of order.
	if _, err := tx.Exec(ctx, `SAVEPOINT artex_replica_role`); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		if _, rbErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT artex_replica_role`); rbErr != nil {
			return nil, rbErr
		}
		warnings = append(warnings, "could not set session_replication_role=replica (needs superuser); loading in foreign-key order instead")
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT artex_replica_role`); err != nil {
		return nil, err
	}

	if force && len(m.Tables) > 0 {
		names := make([]string, len(m.Tables))
		for i, t := range m.Tables {
			names[i] = pgx.Identifier{t.Name}.Sanitize()
		}
		if _, err := tx.Exec(ctx, "TRUNCATE "+strings.Join(names, ", ")+" CASCADE"); err != nil {
			return warnings, fmt.Errorf("truncate target tables: %w", err)
		}
	}
	for _, t := range m.Tables {
		quoted := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			quoted[i] = pgx.Identifier{c}.Sanitize()
		}
		copySQL := fmt.Sprintf("COPY %s (%s) FROM STDIN",
			pgx.Identifier{t.Name}.Sanitize(), strings.Join(quoted, ", "))
		rc, err := openEntry(t.Entry)
		if err != nil {
			return warnings, err
		}
		tag, err := tx.Conn().PgConn().CopyFrom(ctx, rc, copySQL)
		rc.Close()
		if err != nil {
			return warnings, fmt.Errorf("load table %s: %w", t.Name, err)
		}
		if tag.RowsAffected() != t.Rows {
			return warnings, fmt.Errorf("load table %s: archive manifest says %d rows, COPY loaded %d", t.Name, t.Rows, tag.RowsAffected())
		}
	}
	for _, s := range m.Sequences {
		value := s.StartValue
		if s.LastValue != nil {
			value = *s.LastValue
		}
		// setval with is_called=false makes the next nextval return value
		// itself, matching a never-called sequence.
		var ok bool
		err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_sequences WHERE schemaname='public' AND sequencename=$1)`,
			s.Name).Scan(&ok)
		if err != nil {
			return warnings, err
		}
		if !ok {
			warnings = append(warnings, "sequence "+s.Name+" not present in target, skipped")
			continue
		}
		if _, err := tx.Exec(ctx, `SELECT setval($1::regclass, $2, $3)`,
			pgx.Identifier{s.Name}.Sanitize(), value, s.IsCalled); err != nil {
			return warnings, fmt.Errorf("restore sequence %s: %w", s.Name, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return warnings, err
	}
	return warnings, nil
}

// querier is satisfied by both *pgx.Conn and pgx.Tx.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func listTables(ctx context.Context, q querier) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables = append(tables, name)
	}
	return tables, rows.Err()
}

func listColumns(ctx context.Context, q querier, table string) ([]string, error) {
	rows, err := q.Query(ctx, `
SELECT column_name FROM information_schema.columns
WHERE table_schema='public' AND table_name=$1
ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

// topoSortTables orders tables parents-before-children by foreign keys so a
// restore without session_replication_role still satisfies FK checks.
// Cycles (mutual FKs) fall back to alphabetical for the remaining tables.
func topoSortTables(ctx context.Context, q querier, tables []string) ([]string, error) {
	rows, err := q.Query(ctx, `
SELECT DISTINCT child.relname, parent.relname
FROM pg_constraint c
JOIN pg_class child ON child.oid = c.conrelid
JOIN pg_class parent ON parent.oid = c.confrelid
JOIN pg_namespace n ON n.oid = child.relnamespace
WHERE c.contype='f' AND n.nspname='public'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	inSet := map[string]bool{}
	for _, t := range tables {
		inSet[t] = true
	}
	deps := map[string]map[string]bool{} // child -> parents it needs first
	for rows.Next() {
		var child, parent string
		if err := rows.Scan(&child, &parent); err != nil {
			return nil, err
		}
		if child == parent || !inSet[child] || !inSet[parent] {
			continue
		}
		if deps[child] == nil {
			deps[child] = map[string]bool{}
		}
		deps[child][parent] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	remaining := map[string]bool{}
	for _, t := range tables {
		remaining[t] = true
	}
	var ordered []string
	for len(remaining) > 0 {
		var ready []string
		for t := range remaining {
			blocked := false
			for parent := range deps[t] {
				if remaining[parent] {
					blocked = true
					break
				}
			}
			if !blocked {
				ready = append(ready, t)
			}
		}
		if len(ready) == 0 {
			// FK cycle: alphabetical remainder (replica-role load handles it).
			for t := range remaining {
				ready = append(ready, t)
			}
		}
		sort.Strings(ready)
		for _, t := range ready {
			ordered = append(ordered, t)
			delete(remaining, t)
		}
	}
	return ordered, nil
}

func readSchemaVersionTx(ctx context.Context, q querier) (int, error) {
	var v int
	err := q.QueryRow(ctx, `SELECT version FROM schema_version WHERE id=1`).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "42P01" {
			return 0, nil // pre-versioning database
		}
		return 0, err
	}
	return v, nil
}

func listSequences(ctx context.Context, q querier) ([]SequenceEntry, error) {
	rows, err := q.Query(ctx, `
SELECT sequencename, start_value FROM pg_sequences
WHERE schemaname='public' ORDER BY sequencename`)
	if err != nil {
		return nil, err
	}
	var seqs []SequenceEntry
	for rows.Next() {
		var s SequenceEntry
		if err := rows.Scan(&s.Name, &s.StartValue); err != nil {
			rows.Close()
			return nil, err
		}
		seqs = append(seqs, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range seqs {
		// last_value/is_called live on the sequence relation itself;
		// pg_sequences.last_value is NULL until first nextval and carries
		// no is_called flag.
		var last int64
		var called bool
		stmt := fmt.Sprintf("SELECT last_value, is_called FROM %s", pgx.Identifier{seqs[i].Name}.Sanitize())
		if err := q.QueryRow(ctx, stmt).Scan(&last, &called); err != nil {
			return nil, fmt.Errorf("read sequence %s: %w", seqs[i].Name, err)
		}
		if called {
			seqs[i].LastValue = &last
			seqs[i].IsCalled = true
		}
	}
	return seqs, nil
}
