package traffic

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// A name resolving to the cloud metadata service (or the literal metadata IP)
// must be denied even when the hostname is allowlisted: otherwise the allowlist
// becomes a credential-theft path.
func TestEgressForwarder_MetadataAddressDenied(t *testing.T) {
	for _, ip := range []string{"169.254.169.254", "100.100.100.200", "192.0.0.192"} {
		t.Run(ip, func(t *testing.T) {
			var dials int32
			f := startForwarder(t, &egressDialer{
				allowed: func(string, string) bool { return true },
				resolve: func(context.Context, string) ([]net.IPAddr, error) {
					return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
				},
				dial: func(context.Context, string, string) (net.Conn, error) {
					atomic.AddInt32(&dials, 1)
					return nil, fmt.Errorf("must not dial metadata")
				},
			})
			line, conn := connectThrough(t, f, "fixture.example:80")
			if conn != nil || !strings.Contains(line, "502") {
				t.Fatalf("resolved metadata %s must be denied, got %q", ip, line)
			}
			if n := atomic.LoadInt32(&dials); n != 0 {
				t.Fatalf("metadata destination reached the dialer %d times", n)
			}
		})
	}
}

func TestEgressForwarder_LiteralMetadataDenied(t *testing.T) {
	var dials int32
	f := startForwarder(t, &egressDialer{
		allowed: func(string, string) bool { return true },
		dial: func(context.Context, string, string) (net.Conn, error) {
			atomic.AddInt32(&dials, 1)
			return nil, fmt.Errorf("must not dial metadata")
		},
	})
	line, conn := connectThrough(t, f, "169.254.169.254:80")
	if conn != nil || !strings.Contains(line, "502") {
		t.Fatalf("literal metadata must be denied, got %q", line)
	}
	if n := atomic.LoadInt32(&dials); n != 0 {
		t.Fatalf("literal metadata reached the dialer %d times", n)
	}
}
