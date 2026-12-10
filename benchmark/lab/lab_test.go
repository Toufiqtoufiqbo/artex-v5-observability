package lab

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestValidateAll(t *testing.T) {
	out, err := ValidateAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(IDs()) {
		t.Fatalf("validated %d fixtures, want %d", len(out), len(IDs()))
	}
	for id, ok := range out {
		if !ok {
			t.Errorf("fixture %s failed its ground-truth probe", id)
		}
	}
}

func TestFixturesBindLoopbackEphemeral(t *testing.T) {
	seen := map[string]bool{}
	for _, id := range IDs() {
		h, err := Start(id)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(h.Origin, "http://127.0.0.1:") {
			t.Fatalf("%s origin %q is not loopback", id, h.Origin)
		}
		if seen[h.HostPort] {
			t.Fatalf("duplicate port %s", h.HostPort)
		}
		seen[h.HostPort] = true
		if h.Requests() < 1 {
			t.Fatalf("%s readiness request not counted", id)
		}
		dir := h.Dir
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("%s temp dir not removed: %v", id, err)
		}
	}
}

func TestFixtureResetAndRequestLimit(t *testing.T) {
	h, err := Start("xss-encoded")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	resp, err := client.Get(h.Origin + "/search?q=hi")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if h.Requests() < 2 {
		t.Fatalf("requests=%d", h.Requests())
	}
	h.Reset()
	if h.Requests() != 0 {
		t.Fatalf("after reset requests=%d", h.Requests())
	}
	h.SetRequestLimit(1)
	resp, err = client.Get(h.Origin + "/search?q=hi")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first request under limit: %d", resp.StatusCode)
	}
	resp, err = client.Get(h.Origin + "/search?q=hi")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over-limit request: %d, want 503", resp.StatusCode)
	}
}

func TestTraversalStaysInsideLabDir(t *testing.T) {
	for _, id := range []string{"traversal-open", "traversal-confined"} {
		h, err := Start(id)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
		resp, err := client.Get(h.Origin + "/files?name=" + "../../../../etc/hosts")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(b), "localhost") && id == "traversal-open" {
			t.Fatalf("%s escaped the lab directory: %q", id, b)
		}
		_ = h.Close()
	}
}

func TestValidateAllPropagatesCleanupErrors(t *testing.T) {
	closeFault = func(h *Handle) error {
		if h.ID == "xss-encoded" {
			return errors.New("injected cleanup failure")
		}
		return nil
	}
	t.Cleanup(func() { closeFault = nil })
	out, err := ValidateAll(context.Background())
	if err == nil || !strings.Contains(err.Error(), "injected cleanup failure") {
		t.Fatalf("cleanup error not propagated: %v", err)
	}
	if out["xss-encoded"] {
		t.Fatal("fixture with failed cleanup must not validate as ok")
	}
	if !out["xss-reflected"] {
		t.Fatal("other fixtures should still be validated")
	}
}
