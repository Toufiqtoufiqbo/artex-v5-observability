package db

import (
	"errors"
	"testing"
)

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }

// resetUsers empties the users table and the legacy auth key, and leaves the
// database in the same neutral state on cleanup.
func resetUsers(t *testing.T, d *DB) {
	t.Helper()
	clean := func() {
		_, _ = d.Exec(`DELETE FROM users`)
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, legacyAdminPassKey)
	}
	clean()
	t.Cleanup(clean)
}

func TestUsersLifecycleAndLastAdminGuard(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	resetUsers(t, d)

	// CreateFirstAdmin is the atomic first-run step and only works once.
	admin, err := d.CreateFirstAdmin("Admin", "Administrator", "hash-admin")
	if err != nil {
		t.Fatalf("CreateFirstAdmin: %v", err)
	}
	if admin.Role != RoleAdmin {
		t.Fatalf("first admin role = %q, want admin", admin.Role)
	}
	if _, err := d.CreateFirstAdmin("Other", "", "hash-x"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second CreateFirstAdmin err = %v, want ErrAlreadyInitialized", err)
	}

	// Usernames are unique case-insensitively.
	if _, err := d.CreateUser("admin", "", "h", RoleOperator); !errors.Is(err, ErrUserExists) {
		t.Fatalf("case-insensitive duplicate err = %v, want ErrUserExists", err)
	}
	if _, err := d.CreateUser("bad role", "", "h", "superuser"); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("invalid role err = %v, want ErrInvalidRole", err)
	}

	op, err := d.CreateUser("Alice", "Alice Ops", "hash-alice", RoleOperator)
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	viewer, err := d.CreateUser("bob", "Bob", "hash-bob", RoleViewer)
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}

	// Case-insensitive lookup.
	got, err := d.GetUserByUsername("ALICE")
	if err != nil || got == nil || got.ID != op.ID {
		t.Fatalf("case-insensitive lookup: got=%+v err=%v", got, err)
	}
	if n, err := d.CountUsers(); err != nil || n != 3 {
		t.Fatalf("CountUsers = %d, %v; want 3", n, err)
	}
	if n, err := d.CountActiveAdmins(); err != nil || n != 1 {
		t.Fatalf("CountActiveAdmins = %d, %v; want 1", n, err)
	}

	// Disable the operator, then re-enable via display-name-only patch.
	dis := true
	if _, err := d.UpdateUser(op.ID, UserPatch{Disabled: &dis}); err != nil {
		t.Fatalf("disable operator: %v", err)
	}
	if u, _ := d.GetUserByID(op.ID); u == nil || !u.Disabled {
		t.Fatal("operator was not disabled")
	}
	if n, _ := d.CountActiveAdmins(); n != 1 {
		t.Fatalf("disabled operator changed admin count: %d", n)
	}
	_, err = d.UpdateUser(op.ID, UserPatch{Disabled: boolPtr(false), DisplayName: strPtr("Alice Renamed")})
	if err != nil {
		t.Fatalf("re-enable operator: %v", err)
	}

	// The last active admin cannot be demoted, disabled, or deleted.
	if _, err := d.UpdateUser(admin.ID, UserPatch{Role: strPtr(RoleViewer)}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote last admin err = %v, want ErrLastAdmin", err)
	}
	if _, err := d.UpdateUser(admin.ID, UserPatch{Disabled: boolPtr(true)}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin err = %v, want ErrLastAdmin", err)
	}
	if err := d.DeleteUser(admin.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("delete last admin err = %v, want ErrLastAdmin", err)
	}

	// With a second admin, the first can be demoted.
	second, err := d.CreateUser("Admin2", "", "hash-admin2", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateUser(admin.ID, UserPatch{Role: strPtr(RoleOperator)}); err != nil {
		t.Fatalf("demote admin with a peer: %v", err)
	}
	if _, err := d.UpdateUser(second.ID, UserPatch{Role: strPtr(RoleAdmin)}); err != nil {
		t.Fatalf("promote: %v", err)
	}

	// Password set + CAS swap.
	if err := d.SetUserPassword(viewer.ID, "hash-bob-2"); err != nil {
		t.Fatalf("SetUserPassword: %v", err)
	}
	ver, ok, err := d.SetUserOwnPassword(viewer.ID, "hash-bob-2", "hash-bob-3")
	if err != nil || !ok {
		t.Fatalf("SetUserOwnPassword correct old hash: ok=%v err=%v", ok, err)
	}
	// Admin reset above already bumped once; own-password change bumps again.
	if ver != 2 {
		t.Fatalf("token_version after two password changes = %d, want 2", ver)
	}
	_, ok, err = d.SetUserOwnPassword(viewer.ID, "hash-bob-2", "hash-bob-4")
	if err != nil || ok {
		t.Fatalf("SetUserOwnPassword stale old hash must fail: ok=%v err=%v", ok, err)
	}

	// Deleting then reading back.
	if err := d.DeleteUser(viewer.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if u, err := d.GetUserByID(viewer.ID); err != nil || u != nil {
		t.Fatalf("deleted user still readable: %+v %v", u, err)
	}
	if err := d.DeleteUser(viewer.ID); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("delete missing err = %v, want ErrUserNotFound", err)
	}
	if err := d.SetUserPassword(99999999, "x"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("SetUserPassword missing err = %v, want ErrUserNotFound", err)
	}
}

func TestMigrateLegacyAdminMovesPasswordOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	resetUsers(t, d)

	// No legacy password and no users: nothing to migrate.
	if err := d.migrateLegacyAdmin(); err != nil {
		t.Fatalf("migrate on empty: %v", err)
	}
	if n, _ := d.CountUsers(); n != 0 {
		t.Fatalf("users created without a legacy password: %d", n)
	}

	// Legacy single-admin hash is moved into an admin row and the key removed.
	if err := d.SetSetting(legacyAdminPassKey, "legacy-hash"); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateLegacyAdmin(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	u, err := d.GetUserByUsername("ARTEX")
	if err != nil || u == nil {
		t.Fatalf("legacy admin not created: u=%+v err=%v", u, err)
	}
	if u.Role != RoleAdmin || u.PasswordHash != "legacy-hash" {
		t.Fatalf("legacy admin wrong: role=%q hash=%q", u.Role, u.PasswordHash)
	}
	if _, ok, err := d.GetSetting(legacyAdminPassKey); err != nil || ok {
		t.Fatalf("legacy settings key must be removed: ok=%v err=%v", ok, err)
	}

	// Re-running with a new legacy value must not overwrite the existing user.
	if err := d.SetSetting(legacyAdminPassKey, "other-hash"); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateLegacyAdmin(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if u2, _ := d.GetUserByUsername("ARTEX"); u2 == nil || u2.PasswordHash != "legacy-hash" {
		t.Fatalf("migration overwrote existing user: %+v", u2)
	}
	if n, _ := d.CountUsers(); n != 1 {
		t.Fatalf("migration created a second user: %d", n)
	}
}
