package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Level 2: named users with a role. Before this existed the platform had one
// implicit administrator ("ARTEX") whose password hash lived in
// settings['auth.password_hash']. migrateLegacyAdmin moves that hash into the
// first admin row so an upgrade keeps the operator's existing password.

const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// legacyAdminPassKey is the settings key used by the single-admin model. It is
// only read during migration; new logins read the users table.
const legacyAdminPassKey = "auth.password_hash"

var (
	ErrUserNotFound       = errors.New("user not found")
	ErrUserExists         = errors.New("username already exists")
	ErrAlreadyInitialized = errors.New("already initialized")
	ErrLastAdmin          = errors.New("at least one active admin is required")
	ErrInvalidRole        = errors.New("invalid role")
)

// IsValidRole reports whether role is one of the three supported values.
func IsValidRole(role string) bool {
	switch role {
	case RoleAdmin, RoleOperator, RoleViewer:
		return true
	}
	return false
}

// User is one named account. PasswordHash is never serialised to a client.
type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	Disabled     bool   `json:"disabled"`
	// TokenVersion is the JWT revocation counter: tokens carry it as the
	// "tv" claim and requireAuth refuses any token whose version is stale.
	// Never serialised — it is session state, not profile data.
	TokenVersion int64      `json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

const userCols = `id, username, display_name, password_hash, role, disabled, token_version, created_at, updated_at, last_login_at`

type rowScanner interface {
	Scan(...any) error
}

func scanUser(row rowScanner) (*User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role,
		&u.Disabled, &u.TokenVersion, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt); err != nil {
		return nil, err
	}
	return &u, nil
}

func userUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CountUsers returns the number of accounts. Zero means first-run setup has
// not happened yet.
func (d *DB) CountUsers() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// GetUserByUsername resolves an account case-insensitively. Returns (nil, nil)
// when no row matches.
func (d *DB) GetUserByUsername(username string) (*User, error) {
	u, err := scanUser(d.QueryRow(`SELECT `+userCols+` FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// GetUserByID returns the account with the given id, or (nil, nil) if absent.
func (d *DB) GetUserByID(id int64) (*User, error) {
	u, err := scanUser(d.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// ListUsers returns every account ordered by id.
func (d *DB) ListUsers() ([]*User, error) {
	rows, err := d.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountActiveAdmins counts enabled admin accounts — used to refuse edits that
// would leave nobody able to administer the platform.
func (d *DB) CountActiveAdmins() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&n)
	return n, err
}

// CreateUser inserts an account. username is stored as supplied; uniqueness is
// case-insensitive. Returns ErrUserExists when the name is taken.
func (d *DB) CreateUser(username, displayName, passwordHash, role string) (*User, error) {
	username = strings.TrimSpace(username)
	if !IsValidRole(role) {
		return nil, ErrInvalidRole
	}
	u, err := scanUser(d.QueryRow(`
INSERT INTO users(username, display_name, password_hash, role)
VALUES ($1, $2, $3, $4)
RETURNING `+userCols, username, strings.TrimSpace(displayName), passwordHash, role))
	if err != nil {
		if userUniqueViolation(err) {
			return nil, ErrUserExists
		}
		return nil, err
	}
	return u, nil
}

// CreateFirstAdmin inserts the first administrator. It is the atomic
// "only-if-no-account-exists" step used by first-run setup: the users table is
// locked for the check, so two concurrent inits cannot both create an admin.
func (d *DB) CreateFirstAdmin(username, displayName, passwordHash string) (*User, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`LOCK TABLE users IN EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, ErrAlreadyInitialized
	}
	u, err := scanUser(tx.QueryRow(`
INSERT INTO users(username, display_name, password_hash, role)
VALUES ($1, $2, $3, 'admin')
RETURNING `+userCols, strings.TrimSpace(username), strings.TrimSpace(displayName), passwordHash))
	if err != nil {
		if userUniqueViolation(err) {
			return nil, ErrUserExists
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// UserPatch is a partial update for an account. Nil fields are left alone.
type UserPatch struct {
	DisplayName *string
	Role        *string
	Disabled    *bool
}

// UpdateUser applies a patch. It refuses to demote or disable the last active
// admin so the platform can never be locked out. Returns ErrUserNotFound,
// ErrInvalidRole or ErrLastAdmin as appropriate.
func (d *DB) UpdateUser(id int64, patch UserPatch) (*User, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	cur, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	nextRole := cur.Role
	if patch.Role != nil {
		if !IsValidRole(*patch.Role) {
			return nil, ErrInvalidRole
		}
		nextRole = *patch.Role
	}
	nextDisabled := cur.Disabled
	if patch.Disabled != nil {
		nextDisabled = *patch.Disabled
	}
	nextDisplay := cur.DisplayName
	if patch.DisplayName != nil {
		nextDisplay = strings.TrimSpace(*patch.DisplayName)
	}

	// Would the change remove the last active admin?
	wasActiveAdmin := cur.Role == RoleAdmin && !cur.Disabled
	isActiveAdmin := nextRole == RoleAdmin && !nextDisabled
	if wasActiveAdmin && !isActiveAdmin {
		var others int
		if err := tx.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND NOT disabled AND id<>$1`, id).Scan(&others); err != nil {
			return nil, err
		}
		if others == 0 {
			return nil, ErrLastAdmin
		}
	}

	// A role or disabled change revokes outstanding tokens: the account's
	// existing sessions must not keep acting under the old grant. (Role is
	// also re-read per request, but a demotion/disable should end sessions,
	// not silently downgrade them.) Display-name edits do not revoke.
	revoke := nextRole != cur.Role || nextDisabled != cur.Disabled
	u, err := scanUser(tx.QueryRow(`
UPDATE users SET display_name=$2, role=$3, disabled=$4,
       token_version = token_version + CASE WHEN $5 THEN 1 ELSE 0 END
WHERE id=$1 RETURNING `+userCols,
		id, nextDisplay, nextRole, nextDisabled, revoke))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// SetUserPassword replaces an account's password hash (admin reset) and
// revokes every outstanding token for the account.
func (d *DB) SetUserPassword(id int64, passwordHash string) error {
	res, err := d.Exec(`UPDATE users SET password_hash=$2, token_version=token_version+1 WHERE id=$1`, id, passwordHash)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

// SetUserOwnPassword replaces the password only when the stored hash still
// matches oldHash — this makes "verify current password then change it" one
// atomic step instead of a read-then-write race. It also revokes every other
// outstanding token (token_version bump) and returns the new version so the
// caller can re-issue its own session instead of logging itself out.
func (d *DB) SetUserOwnPassword(id int64, oldHash, newHash string) (newVersion int64, swapped bool, err error) {
	err = d.QueryRow(`UPDATE users SET password_hash=$3, token_version=token_version+1
WHERE id=$1 AND password_hash=$2 RETURNING token_version`, id, oldHash, newHash).Scan(&newVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return newVersion, true, nil
}

// RevokeUserTokens bumps the account's token_version, invalidating every
// token issued so far (logout-all / admin session revocation). Returns the
// new version.
func (d *DB) RevokeUserTokens(id int64) (int64, error) {
	var v int64
	err := d.QueryRow(`UPDATE users SET token_version=token_version+1 WHERE id=$1 RETURNING token_version`, id).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUserNotFound
	}
	return v, err
}

// DeleteUser removes an account, refusing to remove the last active admin.
func (d *DB) DeleteUser(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var role string
	var disabled bool
	err = tx.QueryRow(`SELECT role, disabled FROM users WHERE id=$1 FOR UPDATE`, id).Scan(&role, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	if role == RoleAdmin && !disabled {
		var others int
		if err := tx.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND NOT disabled AND id<>$1`, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// TouchUserLogin records the last successful login time (best effort).
func (d *DB) TouchUserLogin(id int64) error {
	_, err := d.Exec(`UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// migrateLegacyAdmin moves the single-admin password out of settings into the
// first users row. It is idempotent: once any account exists it does nothing.
// A fresh install has neither, so the first-run /api/auth/init creates the
// admin row instead.
func (d *DB) migrateLegacyAdmin() error {
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	hash, ok, err := d.GetSetting(legacyAdminPassKey)
	if err != nil {
		return err
	}
	if !ok || strings.TrimSpace(hash) == "" {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`
INSERT INTO users(username, display_name, password_hash, role)
VALUES ('ARTEX', 'Administrator', $1, 'admin')
ON CONFLICT DO NOTHING`, hash); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM settings WHERE key=$1`, legacyAdminPassKey); err != nil {
		return err
	}
	return tx.Commit()
}
