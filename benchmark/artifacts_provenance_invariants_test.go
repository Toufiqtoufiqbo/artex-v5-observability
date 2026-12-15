package benchmark

import "testing"

// Gate D (Go side): the three worktree fields describe one fact. An artifact
// that claims a clean tree while carrying a non-empty `git status --short`
// fingerprint is claiming reproducibility it does not have.
func TestManifestWorktreeProvenanceInvariants(t *testing.T) {
	cases := []struct {
		name    string
		wantErr bool
		mutate  func(*RunManifest)
	}{
		{"clean artifact accepted", false, func(m *RunManifest) {
			m.WorktreeDirty, m.TreeFingerprint, m.WorktreeEntries = false, "", 0
		}},
		{"clean claim with a dirty fingerprint rejected", true, func(m *RunManifest) {
			m.WorktreeDirty, m.TreeFingerprint, m.WorktreeEntries = false, "M benchmark/cli.go\n", 1
		}},
		{"dirty claim with an empty fingerprint rejected", true, func(m *RunManifest) {
			m.WorktreeDirty, m.TreeFingerprint, m.WorktreeEntries = true, "", 0
		}},
		{"worktree_entries disagreeing with the fingerprint rejected", true, func(m *RunManifest) {
			m.WorktreeDirty, m.TreeFingerprint, m.WorktreeEntries = false, "", 3
		}},
		{"negative worktree_entries rejected", true, func(m *RunManifest) {
			m.WorktreeEntries = -1
		}},
		// A genuinely dirty artifact is rejected as evidence, not silently
		// accepted: the fields are consistent but the run is not reproducible.
		{"consistent dirty artifact rejected for a completed run", true, func(m *RunManifest) {
			m.WorktreeDirty, m.TreeFingerprint, m.WorktreeEntries = true, "M agent/planner.go\n", 1
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A blank manifest is valid except for the worktree fields, so start
			// from an otherwise-clean manifest and apply only this mutation.
			m := baseManifest()
			m.RunStatus, m.ExpectedCases, m.Cases = "completed", 1, 1
			c.mutate(&m)
			errs := m.Validate()
			got := false
			for _, e := range errs {
				if containsAny(e, "worktree") {
					got = true
				}
			}
			if got != c.wantErr {
				t.Fatalf("worktree provenance error = %v (want error: %v), all: %v", got, c.wantErr, errs)
			}
		})
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && len(s) >= len(sub) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}