package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func writeBlob(t *testing.T, tf *Traffic, content []byte) string {
	t.Helper()
	sum := sha256.Sum256(content)
	hash := hex.EncodeToString(sum[:])
	path := filepath.Join(tf.dir, "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return hash
}

func seedBlobExchange(t *testing.T, tf *Traffic, id, host, hash string) {
	t.Helper()
	if _, err := tf.DB().Exec(
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		 VALUES(?,1,?,'GET','/',?,200,'text/plain',0,?,'')`,
		id, host, "http://"+host+"/", 100); err != nil {
		t.Fatal(err)
	}
	if _, err := tf.DB().Exec(
		`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
		 VALUES(?,'GET / HTTP/1.1','',NULL,'HTTP/1.1 200 OK','',?)`,
		id, hash); err != nil {
		t.Fatal(err)
	}
}

// A blob is shared by content hash. The task may read it when it owns at least
// one referencing exchange, must be denied when it owns none, and an unknown
// hash is denied identically (no existence oracle).
func TestScopedBlobSharedOwnershipAndUnknownHash(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	content := []byte("shared blob content")
	hash := writeBlob(t, tf, content)
	seedBlobExchange(t, tf, "blob-mine", "blob.local", hash)
	seedBlobExchange(t, tf, "blob-foreign", "blob.local", hash)

	tf.SetRawReadAuthz(true)
	allowed := []string{"blob-mine"}
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read(allowed)
	})
	tools := tf.Tools()
	ctx := WithTaskContext(context.Background(), "9")

	got, isErr := callTrafficTool(t, tools, "traffic_blob", ctx, map[string]any{"hash": hash})
	if isErr || !strings.Contains(got, string(content)) {
		t.Fatalf("shared blob read denied: err=%v %q", isErr, got)
	}

	allowed = []string{"some-other-id"}
	if _, isErr := callTrafficTool(t, tools, "traffic_blob", ctx, map[string]any{"hash": hash}); !isErr {
		t.Fatal("blob with no owned referencing exchange must be denied")
	}
	allowed = []string{}
	if _, isErr := callTrafficTool(t, tools, "traffic_blob", ctx, map[string]any{"hash": hash}); !isErr {
		t.Fatal("empty scope must deny blob reads")
	}
	allowed = []string{"blob-mine"}
	unknown := strings.Repeat("0", 64)
	if _, isErr := callTrafficTool(t, tools, "traffic_blob", ctx, map[string]any{"hash": unknown}); !isErr {
		t.Fatal("unknown blob hash must be denied")
	}
}

// Content addressed storage is only trustworthy if the bytes still match the
// name. A tampered or corrupted blob must fail closed instead of being served.
func TestBlobContentHashVerified(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	content := []byte("authentic bytes")
	hash := writeBlob(t, tf, content)
	seedBlobExchange(t, tf, "blob-mine", "blob.local", hash)
	tf.SetRawReadAuthz(true)
	tf.SetScopedRead(func(_ context.Context, read func([]string) error) error {
		return read([]string{"blob-mine"})
	})
	tools := tf.Tools()
	ctx := WithTaskContext(context.Background(), "10")

	if got, isErr := callTrafficTool(t, tools, "traffic_blob", ctx, map[string]any{"hash": hash}); isErr || !strings.Contains(got, "authentic bytes") {
		t.Fatalf("authentic blob not served: err=%v %q", isErr, got)
	}
	path := filepath.Join(tf.dir, "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.WriteFile(path, []byte("tampered bytes of a different length"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, isErr := callTrafficTool(t, tools, "traffic_blob", ctx, map[string]any{"hash": hash}); !isErr {
		t.Fatal("tampered blob was served")
	}
	if _, _, err := tf.BlobRange(hash, 0, 8); err == nil {
		t.Fatal("BlobRange accepted a tampered blob")
	}
}

// The read lease excludes traffic writers: while a read holds the lease, the
// writer mutex cannot be acquired, and a host deletion waits until the lease is
// released. This is the SQLite half of the cross-store lease; the PG half is
// exercised in the server package.
func TestReadLeaseExcludesTrafficWriters(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	seedScopedExchange(t, tf, "lease-id", "lease.local", 1, "body")

	started := make(chan struct{})
	release := make(chan struct{})
	leaseDone := make(chan error, 1)
	go func() {
		leaseDone <- tf.withReadLease(func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	if tf.wmu.TryLock() {
		tf.wmu.Unlock()
		t.Fatal("writer lock acquired while a read lease is held")
	}

	deleted := make(chan error, 1)
	go func() {
		n, err := tf.DeleteHost("lease.local")
		if err == nil && n != 1 {
			err = fmt.Errorf("deleted %d rows, want 1", n)
		}
		deleted <- err
	}()
	select {
	case err := <-deleted:
		t.Fatalf("DeleteHost completed during the read lease: %v", err)
	default:
	}
	close(release)
	if err := <-leaseDone; err != nil {
		t.Fatal(err)
	}
	if err := <-deleted; err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tf.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id='lease-id'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("DeleteHost did not remove the exchange after the lease")
	}
}

// Temp-table scopes live on a dedicated SQLite connection, so concurrent
// searches with different authorization sets cannot see each other's rows.
func TestConcurrentScopedSearchesIsolated(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("conc-%d", i)
		seedScopedExchange(t, tf, id, "conc.local", int64(i+1), "body")
	}
	tf.SetRawReadAuthz(true)
	tf.SetScopedRead(func(ctx context.Context, read func([]string) error) error {
		task := TaskIDFromContext(ctx)
		ids := []string{"conc-" + strings.TrimPrefix(task, "task-")}
		return read(ids)
	})
	tools := tf.Tools()

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := WithTaskContext(context.Background(), fmt.Sprintf("task-%d", i))
			got, isErr := callTrafficTool(t, tools, "traffic_search", ctx, map[string]any{
				"host": "conc.local", "limit": 10,
			})
			if isErr {
				errs <- fmt.Errorf("task %d denied: %s", i, got)
				return
			}
			var out searchEnvelope
			if err := json.Unmarshal([]byte(got), &out); err != nil {
				errs <- err
				return
			}
			if out.Total != 1 || len(out.Results) != 1 || out.Results[0].ID != fmt.Sprintf("conc-%d", i) {
				errs <- fmt.Errorf("task %d saw %+v", i, out)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
