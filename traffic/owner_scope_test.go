package traffic

import "testing"

// TestOwnerScopedQueries covers the task-id restriction the HTTP layer applies
// (PageQuery.Tasks / CountTasks / HostsForTasks): exchanges are matched through
// capture_ownership, so a caller only ever sees exchanges captured under its
// own tasks; unattributed exchanges are excluded by any filter.
func TestOwnerScopedQueries(t *testing.T) {
	tf, err := Open(t.TempDir(), ":0")
	if err != nil {
		t.Fatalf("open traffic store: %v", err)
	}
	defer tf.Close()

	seed := func(id, host string) {
		t.Helper()
		if _, err := tf.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/','http://'||?||'/',200,'text/plain',0,0,'')`, id, 1, host, host); err != nil {
			t.Fatalf("seed exchange %s: %v", id, err)
		}
		if _, err := tf.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,'','',NULL,'','',NULL)`, id); err != nil {
			t.Fatalf("seed body %s: %v", id, err)
		}
	}
	seed("ex-alice", "a.local")
	seed("ex-bob", "b.local")
	seed("ex-none", "c.local")
	own := func(exID string, taskID int64) {
		t.Helper()
		if _, err := tf.DB().Exec(`INSERT INTO capture_ownership(exchange_id,task_id,captured_at,source) VALUES(?,?,1,'proxy')`, exID, taskID); err != nil {
			t.Fatalf("seed ownership %s: %v", exID, err)
		}
	}
	own("ex-alice", 7)
	own("ex-bob", 8)

	ids := func(rows []ExchangeMeta) []string {
		out := make([]string, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}
	eq := func(got, want []string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	rows, total, err := tf.Page(PageQuery{Tasks: []int64{7}}, 0, 10)
	if err != nil || total != 1 || !eq(ids(rows), []string{"ex-alice"}) {
		t.Fatalf("Page(task 7) = %v total %d err %v", ids(rows), total, err)
	}
	rows, total, err = tf.Page(PageQuery{}, 0, 10)
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("Page(unrestricted) = %v total %d err %v", ids(rows), total, err)
	}
	rows, total, err = tf.Page(PageQuery{Tasks: []int64{}}, 0, 10)
	if err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("Page(no tasks) = %v total %d err %v", ids(rows), total, err)
	}
	// Filters compose with the ownership restriction.
	if _, total, err = tf.Page(PageQuery{Host: "b.local", Tasks: []int64{7}}, 0, 10); err != nil || total != 0 {
		t.Fatalf("Page(host b.local, task 7) total = %d err %v", total, err)
	}

	if n, err := tf.CountTasks([]int64{8}); err != nil || n != 1 {
		t.Fatalf("CountTasks(task 8) = %d err %v", n, err)
	}
	if n, err := tf.CountTasks(nil); err != nil || n != 3 {
		t.Fatalf("CountTasks(unrestricted) = %d err %v", n, err)
	}
	if n, err := tf.Count(); err != nil || n != 3 {
		t.Fatalf("Count() = %d err %v", n, err)
	}

	hosts, err := tf.HostsForTasks([]int64{8})
	if err != nil || len(hosts) != 1 || hosts[0].Host != "b.local" || hosts[0].Count != 1 {
		t.Fatalf("HostsForTasks(task 8) = %+v err %v", hosts, err)
	}
	if hosts, err = tf.HostsForTasks(nil); err != nil || len(hosts) != 3 {
		t.Fatalf("HostsForTasks(unrestricted) = %+v err %v", hosts, err)
	}
	if hosts, err = tf.Hosts(); err != nil || len(hosts) != 3 {
		t.Fatalf("Hosts() = %+v err %v", hosts, err)
	}

	if taskID, err := tf.CaptureOwner("ex-alice"); err != nil || taskID != 7 {
		t.Fatalf("CaptureOwner(ex-alice) = %d err %v", taskID, err)
	}
	if taskID, err := tf.CaptureOwner("ex-none"); err != nil || taskID != 0 {
		t.Fatalf("CaptureOwner(ex-none) = %d err %v", taskID, err)
	}
	if taskID, err := tf.CaptureOwner("missing"); err != nil || taskID != 0 {
		t.Fatalf("CaptureOwner(missing) = %d err %v", taskID, err)
	}

	if _, err := tf.DB().Exec(`UPDATE exchange_bodies SET req_blob='h1' WHERE id='ex-alice'`); err != nil {
		t.Fatal(err)
	}
	if got, err := tf.BlobExchangeIDs("h1"); err != nil || len(got) != 1 || got[0] != "ex-alice" {
		t.Fatalf("BlobExchangeIDs(h1) = %v err %v", got, err)
	}
	if got, err := tf.BlobExchangeIDs("h-unknown"); err != nil || len(got) != 0 {
		t.Fatalf("BlobExchangeIDs(unknown) = %v err %v", got, err)
	}
}
