package db

import (
	"net/url"
	"strings"
	"testing"
)

func queryOf(t *testing.T, dsn string) url.Values {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse %q: %v", dsn, err)
	}
	return u.Query()
}

func TestWithDBTimeoutsDefaults(t *testing.T) {
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "")
	t.Setenv("ARTEX_DB_LOCK_TIMEOUT", "")
	got, err := withDBTimeouts("postgres://u:p@127.0.0.1:5432/artex?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	q := queryOf(t, got)
	if q.Get("statement_timeout") != "60000" || q.Get("lock_timeout") != "30000" {
		t.Fatalf("defaults not applied: %s", got)
	}
	if q.Get("sslmode") != "disable" {
		t.Fatalf("existing params lost: %s", got)
	}
}

func TestWithDBTimeoutsDSNWinsOverDefault(t *testing.T) {
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "")
	t.Setenv("ARTEX_DB_LOCK_TIMEOUT", "")
	got, err := withDBTimeouts("postgres://u:p@127.0.0.1/artex?statement_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	q := queryOf(t, got)
	if q.Get("statement_timeout") != "5000" {
		t.Fatalf("DSN statement_timeout overridden: %s", got)
	}
	if q.Get("lock_timeout") != "30000" {
		t.Fatalf("lock default missing: %s", got)
	}
}

func TestWithDBTimeoutsEnvWinsAndZeroDisables(t *testing.T) {
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "0")
	t.Setenv("ARTEX_DB_LOCK_TIMEOUT", "45")
	got, err := withDBTimeouts("postgres://u:p@127.0.0.1/artex?statement_timeout=5000&lock_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	q := queryOf(t, got)
	if q.Get("statement_timeout") != "0" {
		t.Fatalf("env 0 must disable statement timeout: %s", got)
	}
	if q.Get("lock_timeout") != "45000" {
		t.Fatalf("plain-seconds env not applied: %s", got)
	}
}

func TestWithDBTimeoutsDurationEnv(t *testing.T) {
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "90s")
	t.Setenv("ARTEX_DB_LOCK_TIMEOUT", "1500ms")
	got, err := withDBTimeouts("postgresql://u:p@127.0.0.1/artex")
	if err != nil {
		t.Fatal(err)
	}
	q := queryOf(t, got)
	if q.Get("statement_timeout") != "90000" || q.Get("lock_timeout") != "1500" {
		t.Fatalf("duration env not applied: %s", got)
	}
}

func TestWithDBTimeoutsInvalidEnvFails(t *testing.T) {
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "soon")
	if _, err := withDBTimeouts("postgres://u:p@127.0.0.1/artex"); err == nil {
		t.Fatal("invalid statement timeout env accepted")
	}
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "-5s")
	if _, err := withDBTimeouts("postgres://u:p@127.0.0.1/artex"); err == nil {
		t.Fatal("negative statement timeout env accepted")
	}
}

func TestWithDBTimeoutsKeywordDSN(t *testing.T) {
	t.Setenv("ARTEX_DB_STATEMENT_TIMEOUT", "")
	t.Setenv("ARTEX_DB_LOCK_TIMEOUT", "")
	got, err := withDBTimeouts("host=127.0.0.1 user=u dbname=artex statement_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "statement_timeout=5000") || strings.Count(got, "statement_timeout=") != 1 {
		t.Fatalf("keyword DSN statement_timeout not respected: %s", got)
	}
	if !strings.Contains(got, "lock_timeout=30000") {
		t.Fatalf("keyword DSN lock default missing: %s", got)
	}
}
