package db

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Database timeouts bound how long one statement (or one lock wait) may hold
// a pooled connection. Without them a single hung or lock-blocked query holds
// its connection forever and silently stalls the single-goroutine subsystems
// (scheduler, notifier, log sink) and shutdown.
//
// Defaults are generous: ordinary runtime queries finish in milliseconds, so
// 60s only fires on a genuinely stuck statement. The two long-running paths
// are exempted explicitly rather than by raising the default for everyone:
// schema migration runs on a dedicated connection with timeouts disabled
// (see Open), and the long archive transactions disable them transaction-
// locally (see coordinateWithSchemaMigration).
//
// Operator control, highest precedence first:
//   - ARTEX_DB_STATEMENT_TIMEOUT / ARTEX_DB_LOCK_TIMEOUT environment
//     variables (Go duration such as "30s", plain seconds, or "0" to disable)
//   - statement_timeout / lock_timeout already present in the DSN
//   - the defaults below
const (
	defaultStatementTimeout = 60 * time.Second
	defaultLockTimeout      = 30 * time.Second
)

func parseTimeoutEnv(name string) (time.Duration, bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, false, nil
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs < 0 {
			return 0, true, fmt.Errorf("%s must not be negative: %q", name, raw)
		}
		return time.Duration(secs) * time.Second, true, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, true, fmt.Errorf("%s is not a valid duration: %q", name, raw)
	}
	if d < 0 {
		return 0, true, fmt.Errorf("%s must not be negative: %q", name, raw)
	}
	return d, true, nil
}

// timeoutMillis renders a duration the way PostgreSQL expects the
// statement_timeout / lock_timeout GUCs: integer milliseconds, 0 = disabled.
func timeoutMillis(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10)
}

// withDBTimeouts returns dsn with statement_timeout and lock_timeout runtime
// parameters applied per the precedence documented above. pgx forwards
// unrecognised DSN parameters to PostgreSQL as session defaults, so every
// pooled connection inherits them without per-query context plumbing.
func withDBTimeouts(dsn string) (string, error) {
	stmt, stmtFromEnv, err := parseTimeoutEnv("ARTEX_DB_STATEMENT_TIMEOUT")
	if err != nil {
		return "", err
	}
	lock, lockFromEnv, err := parseTimeoutEnv("ARTEX_DB_LOCK_TIMEOUT")
	if err != nil {
		return "", err
	}

	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			// Unparseable DSN: let the driver's Open surface the real error.
			return dsn, nil
		}
		q := u.Query()
		apply := func(key string, envVal time.Duration, fromEnv bool, def time.Duration) {
			switch {
			case fromEnv:
				q.Set(key, timeoutMillis(envVal))
			case q.Has(key):
				// Operator pinned it in the DSN; respect it.
			default:
				q.Set(key, timeoutMillis(def))
			}
		}
		apply("statement_timeout", stmt, stmtFromEnv, defaultStatementTimeout)
		apply("lock_timeout", lock, lockFromEnv, defaultLockTimeout)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}

	if strings.Contains(dsn, "=") {
		// Keyword/value DSN: pgx treats unknown keys as runtime parameters
		// there too. Append only what is missing (or env-forced).
		apply := func(key string, envVal time.Duration, fromEnv bool, def time.Duration) {
			present := strings.Contains(dsn, key+"=")
			switch {
			case fromEnv && present:
				// Cannot rewrite a keyword value reliably without a full
				// parser; the DSN value wins and the env var is ignored.
			case present:
			case fromEnv:
				dsn += " " + key + "=" + timeoutMillis(envVal)
			default:
				dsn += " " + key + "=" + timeoutMillis(def)
			}
		}
		apply("statement_timeout", stmt, stmtFromEnv, defaultStatementTimeout)
		apply("lock_timeout", lock, lockFromEnv, defaultLockTimeout)
		return dsn, nil
	}

	// Unrecognised DSN shape: leave it for the driver to reject clearly.
	return dsn, nil
}
