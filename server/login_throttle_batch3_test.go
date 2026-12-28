package server

import (
	"testing"
	"time"
)

// Batch 3: per-account login throttling on top of the per-IP bucket.
func TestAccountLoginThrottleThresholdAndBackoff(t *testing.T) {
	s := &Server{}
	attacker := "203.0.113.99"

	if _, blocked := s.accountLoginBlocked("alice", attacker); blocked {
		t.Fatal("fresh account already blocked")
	}
	for i := 0; i < accountLoginMaxFailures-1; i++ {
		s.recordAccountLoginFailure("alice")
	}
	if _, blocked := s.accountLoginBlocked("alice", attacker); blocked {
		t.Fatal("blocked below threshold")
	}
	s.recordAccountLoginFailure("alice")
	remain, blocked := s.accountLoginBlocked("alice", attacker)
	if !blocked || remain <= 0 || remain > accountLoginBaseLockout {
		t.Fatalf("first lockout: blocked=%v remain=%v, want (0,%v]", blocked, remain, accountLoginBaseLockout)
	}
	// Case-insensitive: the bucket is the account, not the spelling.
	if _, blocked := s.accountLoginBlocked("ALICE", attacker); !blocked {
		t.Fatal("account bucket not case-insensitive")
	}
	// Other accounts unaffected.
	if _, blocked := s.accountLoginBlocked("bob", attacker); blocked {
		t.Fatal("bob blocked by alice's failures")
	}

	// Expire the window, fail to threshold again: backoff doubles.
	s.authMu.Lock()
	a := s.accountFails["alice"]
	a.until = time.Now().Add(-time.Second)
	s.accountFails["alice"] = a
	s.authMu.Unlock()
	if _, blocked := s.accountLoginBlocked("alice", attacker); blocked {
		t.Fatal("expired lockout still blocking")
	}
	for i := 0; i < accountLoginMaxFailures; i++ {
		s.recordAccountLoginFailure("alice")
	}
	remain, blocked = s.accountLoginBlocked("alice", attacker)
	if !blocked || remain <= accountLoginBaseLockout || remain > 2*accountLoginBaseLockout {
		t.Fatalf("second lockout: blocked=%v remain=%v, want (%v,%v]", blocked, remain, accountLoginBaseLockout, 2*accountLoginBaseLockout)
	}
}

func TestAccountLoginKnownGoodIPBypassesLockout(t *testing.T) {
	s := &Server{}
	home := "198.51.100.7"
	attacker := "203.0.113.99"

	// Owner logs in from home once: that address is anchored.
	s.clearAccountLoginFailures("alice", home)
	// Attacker hammers the account from elsewhere into lockout.
	for i := 0; i < accountLoginMaxFailures; i++ {
		s.recordAccountLoginFailure("alice")
	}
	if _, blocked := s.accountLoginBlocked("alice", attacker); !blocked {
		t.Fatal("attacker not blocked after threshold")
	}
	// The owner at home is NOT locked out by the attacker's failures —
	// no account-lockout DoS.
	if _, blocked := s.accountLoginBlocked("alice", home); blocked {
		t.Fatal("known-good IP locked out by attacker's failures")
	}
	// A successful login resets the bucket for everyone.
	s.clearAccountLoginFailures("alice", home)
	if _, blocked := s.accountLoginBlocked("alice", attacker); blocked {
		t.Fatal("success did not clear account lockout")
	}
}
