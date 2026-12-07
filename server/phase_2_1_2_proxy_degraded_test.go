package server

// Phase 2.1.2: a persisted traffic_capture=true must not be advertised as an
// active capture pipeline when the recording proxy could not bind its public
// listener at startup.

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPhase212TrafficCaptureDegradedWhenProxyPortUnavailable(t *testing.T) {
	m0, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	previous := m0.pg.GetBool(settingTrafficCapture, false)
	if err := m0.pg.SetBool(settingTrafficCapture, true); err != nil {
		_ = m0.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m0.pg.SetBool(settingTrafficCapture, previous)
		_ = m0.Close()
	})

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := occupied.Addr().String()
	m, err := NewManager(t.TempDir(), addr)
	if err != nil {
		_ = occupied.Close()
		t.Fatalf("manager with persisted capture and occupied proxy port: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	if m.traffic != nil {
		t.Fatal("traffic store is active despite the bind failure")
	}
	if m.TrafficCaptureRequested() != true {
		t.Fatal("persisted capture preference was not loaded")
	}
	if m.TrafficEnabled() {
		t.Fatal("manager advertises capture as active with no proxy/store")
	}
	degraded, detail := m.TrafficCaptureDegraded()
	if !degraded || strings.TrimSpace(detail) == "" {
		t.Fatalf("degraded=%v detail=%q, want a non-empty bind failure", degraded, detail)
	}

	s := &Server{m: m}
	payload := s.settingsPayload()
	if payload["traffic_capture"] != false {
		t.Fatalf("settings traffic_capture = %v, want false while degraded", payload["traffic_capture"])
	}
	if payload["traffic_capture_requested"] != true || payload["traffic_capture_degraded"] != true {
		t.Fatalf("settings degraded reporting = requested:%v degraded:%v", payload["traffic_capture_requested"], payload["traffic_capture_degraded"])
	}
	if msg, _ := payload["traffic_capture_error"].(string); msg == "" {
		t.Fatal("settings payload does not explain why capture is unavailable")
	}

	rec := httptest.NewRecorder()
	s.getTraffic(rec, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET traffic status=%d body=%s", rec.Code, rec.Body.String())
	}
	var status struct {
		Enabled   bool   `json:"enabled"`
		Requested bool   `json:"requested"`
		Degraded  bool   `json:"degraded"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("traffic status json: %v", err)
	}
	if status.Enabled || !status.Requested || !status.Degraded || status.Error == "" {
		t.Fatalf("traffic status = %+v, want enabled=false requested=true degraded=true", status)
	}

	// Turning capture on again must fail loudly instead of persisting a state the
	// process cannot honor.
	if err := m.SetTrafficEnabled(true); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("SetTrafficEnabled(true) error = %v, want unavailable", err)
	}

	// Releasing the port and reopening the manager must recover the persisted
	// preference: the same setting now produces an active capture pipeline.
	if err := occupied.Close(); err != nil {
		t.Fatalf("release occupied port: %v", err)
	}
	m2, err := NewManager(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("manager reopen after port release: %v", err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	if !m2.TrafficEnabled() || !m2.TrafficCaptureRequested() {
		t.Fatalf("capture after port release: enabled=%v requested=%v", m2.TrafficEnabled(), m2.TrafficCaptureRequested())
	}
	if degraded, detail := m2.TrafficCaptureDegraded(); degraded {
		t.Fatalf("healthy capture reported degraded: %s", detail)
	}
}
