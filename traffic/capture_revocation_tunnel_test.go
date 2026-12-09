package traffic

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// Phase 2.2.1 — integration through the real recording proxy: revoking a task
// capture capability must tear down that task's established CONNECT tunnel, not
// another task's and not the operator's process-token tunnel. Loopback only.

func basicAuthFromTaskURL(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	pw, ok := u.User.Password()
	if !ok {
		t.Fatal("task proxy URL carries no password")
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw))
}

// connectViaRecordingProxy retries the CONNECT until mproxy's private listener
// is up; the gate itself accepts earlier and answers 503.
func connectViaRecordingProxy(t *testing.T, proxyAuth, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	u, err := url.Parse(proxyAuth)
	if err != nil {
		t.Fatalf("parse proxy: %v", err)
	}
	auth := basicAuthFromTaskURL(t, proxyAuth)
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, derr := net.DialTimeout("tcp", u.Host, 2*time.Second)
		if derr == nil {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, auth)
			br := bufio.NewReader(conn)
			resp, rerr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if rerr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == 200 {
					_ = conn.SetDeadline(time.Time{})
					return conn, br
				}
			}
			_ = conn.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("CONNECT %s via recording proxy did not become ready", target)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func echoOverTunnel(t *testing.T, conn net.Conn, br *bufio.Reader, payload string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("tunnel echo = %q, want %q", got, payload)
	}
	_ = conn.SetDeadline(time.Time{})
}

func expectTunnelRevoked(t *testing.T, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel still delivered a byte after capability revocation")
	}
}

func TestRecordingProxyRevocationClosesConnectTunnels(t *testing.T) {
	target, _ := startEchoServer(t)
	tr := openRecordingProxy(t, target)

	taskA, taskB := int64(701), int64(702)
	connA, brA := connectViaRecordingProxy(t, tr.ProxyAuthAddrForTask(taskA), target)
	defer connA.Close()
	connB, brB := connectViaRecordingProxy(t, tr.ProxyAuthAddrForTask(taskB), target)
	defer connB.Close()
	connOp, brOp := connectViaRecordingProxy(t, tr.ProxyAuthAddr(), target)
	defer connOp.Close()

	echoOverTunnel(t, connA, brA, "task-a")
	echoOverTunnel(t, connB, brB, "task-b")
	echoOverTunnel(t, connOp, brOp, "operator")

	tr.RevokeTaskCaptureToken(taskA)
	expectTunnelRevoked(t, connA, brA)
	// Only the exact revoked capability is affected.
	echoOverTunnel(t, connB, brB, "task-b-live")
	echoOverTunnel(t, connOp, brOp, "operator-live")

	// A revoked task gets a fresh capability on demand; the new tunnel works.
	reissuedA, reissuedBR := connectViaRecordingProxy(t, tr.ProxyAuthAddrForTask(taskA), target)
	defer reissuedA.Close()
	echoOverTunnel(t, reissuedA, reissuedBR, "task-a-reissued")

	tr.RevokeTaskCaptureToken(taskB)
	expectTunnelRevoked(t, connB, brB)
}
