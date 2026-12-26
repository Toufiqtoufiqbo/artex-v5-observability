package db

import (
	"database/sql"
	"errors"
	"strings"
)

// Level 2: task ownership. Every task carries the username of the account that
// created it (tasks.owner_username, matched case-insensitively). Admins see and
// manage every task; operator/viewer accounts only their own. A legacy row with
// an empty owner is visible to admins only.

// TaskOwners maps every alive task id to its owner username. One query serves a
// filtered task list without a lookup per row.
func (d *DB) TaskOwners() (map[int64]string, error) {
	rows, err := d.Query(`SELECT id, COALESCE(owner_username,'') FROM tasks WHERE deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]string)
	for rows.Next() {
		var id int64
		var owner string
		if err := rows.Scan(&id, &owner); err != nil {
			return nil, err
		}
		out[id] = owner
	}
	return out, rows.Err()
}

// GetTaskOwner returns the owner of an alive task. found=false means the task
// does not exist or is deleted (the caller answers 404).
func (d *DB) GetTaskOwner(id int64) (owner string, found bool, err error) {
	err = d.QueryRow(`SELECT COALESCE(owner_username,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return owner, true, nil
}

// GetTaskArchiveOwner resolves the owner of the task behind a cold archive.
// found=false means the archive does not exist.
func (d *DB) GetTaskArchiveOwner(archiveID int64) (owner string, found bool, err error) {
	err = d.QueryRow(`
SELECT COALESCE(t.owner_username,'')
FROM task_archives a JOIN tasks t ON t.id=a.task_id
WHERE a.id=$1`, archiveID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return owner, true, nil
}

// TaskIDsOwnedBy lists the ids of the alive tasks owned by username
// (case-insensitive). It feeds owner-scoped read surfaces whose backing store
// (the traffic index) lives outside PostgreSQL and cannot join the task
// registry: the server resolves the id list here and filters by it.
func (d *DB) TaskIDsOwnedBy(username string) ([]int64, error) {
	rows, err := d.Query(`SELECT id FROM tasks WHERE deleted_at IS NULL AND lower(COALESCE(owner_username,''))=lower($1)`,
		strings.TrimSpace(username))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CountTasksOwnedBy counts the tasks owned by username, including soft-deleted
// (archived) rows: an archived task keeps its owner and can be restored, so
// deleting an account must not orphan it either.
func (d *DB) CountTasksOwnedBy(username string) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM tasks WHERE lower(COALESCE(owner_username,''))=lower($1)`,
		strings.TrimSpace(username)).Scan(&n)
	return n, err
}

// ReassignTaskOwnership moves every task owned by fromUsername to toUsername
// (admin task transfer). The account rows are the caller's responsibility; this
// only rewrites ownership and returns how many tasks changed hands.
func (d *DB) ReassignTaskOwnership(fromUsername, toUsername string) (int64, error) {
	from := strings.TrimSpace(fromUsername)
	to := strings.TrimSpace(toUsername)
	if from == "" || to == "" {
		return 0, errors.New("owner username is required")
	}
	if strings.EqualFold(from, to) {
		return 0, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Retest threads follow the retested finding's task: move them BEFORE the
	// task rows change owner (the subquery matches on the old owner), so the
	// previous account cannot keep reading the thread and the new owner
	// inherits the history with the task.
	if _, err := tx.Exec(`
UPDATE conversations SET owner_username=$2
WHERE id IN (
  SELECT r.conversation_id FROM finding_retests r
  JOIN findings f ON f.id=r.finding_id
  JOIN tasks t ON t.id=f.task_id
  WHERE lower(COALESCE(t.owner_username,''))=lower($1)
)`, from, to); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE tasks SET owner_username=$2 WHERE lower(COALESCE(owner_username,''))=lower($1)`, from, to)
	if err != nil {
		return 0, err
	}
	moved, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return moved, nil
}

// oldestActiveAdmin returns the username of the oldest enabled admin account,
// or "ARTEX" when no account exists yet. Shared by the Level-2 backfills
// (tasks and conversations): pre-existing unattributed rows belong to whoever
// administers the installation.
func oldestActiveAdmin(d *DB) (string, error) {
	var username string
	err := d.QueryRow(`SELECT username FROM users WHERE role='admin' AND NOT disabled ORDER BY id LIMIT 1`).Scan(&username)
	if err == nil {
		return username, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return "ARTEX", nil
}

// migrateTaskOwnership backfills pre-Level-2 tasks (empty owner) to the oldest
// active admin, falling back to "ARTEX" when no account exists yet. It is
// idempotent: rows that already have an owner are never touched.
func (d *DB) migrateTaskOwnership() error {
	admin, err := oldestActiveAdmin(d)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE tasks SET owner_username=$1 WHERE COALESCE(owner_username,'')=''`, admin)
	return err
}
