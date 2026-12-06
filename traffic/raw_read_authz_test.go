package traffic

import (
	"context"
	"testing"
)

// Gate A 1.3: task-scoped raw read authorization. These test the authz logic;
// end-to-end `traffic_get` foreign-content confidentiality additionally relies
// on the trusted verifier wired by server (ActivityCitesTrafficID).
func TestRawReadAuthorizedFailClosed(t *testing.T) {
	tf, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	ctx := WithTaskContext(context.Background(), "1")

	// rawReadAuthz off (operator-global): allowed.
	if err := tf.rawReadAuthorized(ctx, "x"); err != nil {
		t.Fatalf("operator-global mode should allow: %v", err)
	}

	tf.SetRawReadAuthz(true)

	// agent mode + no trusted task -> deny.
	if err := tf.rawReadAuthorized(context.Background(), "x"); err != ErrTrafficNotAuthorized {
		t.Fatalf("missing task ctx not denied: %v", err)
	}

	// agent mode + no verifier -> deny.
	if err := tf.rawReadAuthorized(ctx, "x"); err != ErrTrafficNotAuthorized {
		t.Fatalf("nil verifier not denied: %v", err)
	}

	// verifier says foreign/unknown -> deny (safe, no existence leak).
	tf.SetOwnershipVerifier(func(context.Context, string, string) (bool, error) { return false, nil })
	if err := tf.rawReadAuthorized(ctx, "foreign-id"); err != ErrTrafficNotAuthorized {
		t.Fatalf("foreign id not denied: %v", err)
	}

	// verifier error -> deny.
	tf.SetOwnershipVerifier(func(context.Context, string, string) (bool, error) { return false, errTestAuthz })
	if err := tf.rawReadAuthorized(ctx, "x"); err != errTestAuthz {
		t.Fatalf("verifier error not propagated/failed-closed: %v", err)
	}

	// verifier true -> allowed.
	tf.SetOwnershipVerifier(func(_ context.Context, taskID, id string) (bool, error) {
		return taskID == "1", nil
	})
	if err := tf.rawReadAuthorized(ctx, "x"); err != nil {
		t.Fatalf("owned traffic denied: %v", err)
	}
}

var errTestAuthz = &testAuthzErr{}

type testAuthzErr struct{}

func (*testAuthzErr) Error() string { return "authz lookup failed" }

// Trusted task identity is read from context, not from tool arguments.
func TestTrafficTaskIDFromContextTrusted(t *testing.T) {
	if trafficTaskIDFromCtx(context.Background()) != "" {
		t.Fatal("empty ctx should have no trusted task")
	}
	if trafficTaskIDFromCtx(WithTaskContext(context.Background(), "42")) != "42" {
		t.Fatal("trusted task not read from ctx")
	}
}
