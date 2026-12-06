package notify

import (
	"strings"
	"testing"
)

// Changing a webhook's destination without restating the credential must be
// REFUSED, not silently merged with a wiped secret: an operator who edits only
// the URL of a channel would otherwise lose its Authorization header forever and
// get an opaque delivery failure afterwards.
func TestPrepareConfigUpdateRefusesDestinationChangeWithoutCredentials(t *testing.T) {
	stored := map[string]any{
		"url":     "https://old.example/hook",
		"headers": map[string]any{"Authorization": "Bearer real-secret-123"},
	}
	incoming := map[string]any{"url": "https://new.example/hook"}

	if _, err := PrepareConfigUpdate("webhook", stored, incoming); err == nil {
		t.Fatal("a destination change without credentials must be refused")
	} else if !strings.Contains(err.Error(), "url") || !strings.Contains(err.Error(), "headers") {
		t.Fatalf("the refusal must name what changed and what is missing: %v", err)
	}

	// Same destination with the secret key ABSENT (the UI round-trip for an
	// object-valued secret): the merge inherits the stored value, so a plain save
	// never destroys the credential.
	merged, err := PrepareConfigUpdate("webhook", stored, map[string]any{
		"url": "https://old.example/hook",
	})
	if err != nil {
		t.Fatalf("unchanged destination with the secret omitted must merge: %v", err)
	}
	h, _ := merged["headers"].(map[string]any)
	if got, _ := h["Authorization"].(string); got != "Bearer real-secret-123" {
		t.Fatalf("an omitted secret must inherit the stored value, got %q", got)
	}
}
