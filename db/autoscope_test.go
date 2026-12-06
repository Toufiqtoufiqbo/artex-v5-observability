package db

import (
	"testing"
)

// Auto-inserting an asset must not be able to widen the task's own authorization:
// the asset's values are the model's assertion, and a root_domain scope row
// authorizes every host under that domain. An entry that widens is skipped; one
// that narrows (inside already-authorized scope) is recorded.
func TestAutoScopeContainment(t *testing.T) {
	authorized := []TaskScope{
		{Kind: "root_domain", Domain: "corp.example.com"},
		{Kind: "cidr", Net: "10.0.0.0/24"},
	}
	cases := []struct {
		name     string
		want     TaskScope
		expected bool // true = widen (must be refused)
	}{
		{"subdomain inside authorized root", TaskScope{Kind: "subdomain", Domain: "api.corp.example.com"}, false},
		{"the authorized root itself", TaskScope{Kind: "root_domain", Domain: "corp.example.com"}, false},
		{"a sibling root is wider", TaskScope{Kind: "root_domain", Domain: "corp.example.com.evil.net"}, true},
		{"an unrelated root", TaskScope{Kind: "root_domain", Domain: "victim-corp.com"}, true},
		{"just the TLD", TaskScope{Kind: "root_domain", Domain: "com"}, true},
		{"a suffix-only trick", TaskScope{Kind: "subdomain", Domain: "evilcorp.example.com"}, true},
		{"ip inside authorized cidr", TaskScope{Kind: "ip", Net: "10.0.0.7/32"}, false},
		{"ip outside authorized cidr", TaskScope{Kind: "ip", Net: "10.9.9.9/32"}, true},
		{"endpoint host inside root", TaskScope{Kind: "subdomain", Domain: "shop.corp.example.com"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// autoScopeContained returns true when the entry narrows the scope.
			if got := autoScopeContained(authorized, tc.want); got == tc.expected {
				t.Fatalf("autoScopeContained(...) = %v; widen=%v means contained should be %v", got, tc.expected, !tc.expected)
			}
		})
	}
	// An empty task scope authorizes nothing new (no scope rows at all → nothing
	// is contained, so even an in-root asset cannot bootstrap itself).
	if autoScopeContained(nil, TaskScope{Kind: "root_domain", Domain: "corp.example.com"}) {
		t.Fatal("an auto-insert must not create scope out of nothing")
	}
}