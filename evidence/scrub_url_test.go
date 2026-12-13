package evidence

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// A URL carried credentials that scrubHeader/ScrubSecrets cannot reach, and the
// snapshot is what lands in findings, markdown reports and export zips. The URL
// must be scrubbed at bind time, not by each consumer.
func TestScrubURLRemovesCredentialsFromQueryAndUserinfo(t *testing.T) {
	isRedacted := func(v string) bool {
		return v == secretPlaceholder || strings.Contains(v, "%5BREDACTED%5D")
	}
	cases := []struct{ in string }{
		{"https://shop.example.com/login?password=hunter2"},
		{"https://api.example.com/v1?token=LAB_ADMIN_TOKEN&page=2"},
		{"https://user:s3cret@admin.example.com/panel"},
	}
	for _, c := range cases {
		got := scrubURL(c.in)
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("scrubURL(%q) produced an unparsable URL: %q (%v)", c.in, got, err)
		}
		if u.User != nil {
			t.Errorf("scrubURL(%q) kept userinfo: %q", c.in, got)
		}
		for k, v := range u.Query() {
			if credentialParamRe.MatchString(k) && !isRedacted(v[0]) {
				t.Errorf("scrubURL(%q) kept %s=%q: %q", c.in, k, v[0], got)
			}
		}
		if strings.Contains(got, "password=hunter2") || strings.Contains(got, "token=LAB_ADMIN_TOKEN") ||
			strings.Contains(got, "user:s3cret@") {
			t.Errorf("scrubURL(%q) still carries the credential: %q", c.in, got)
		}
	}

	// Non-credential query values and the path must survive untouched.
	got := scrubURL("https://shop.example.com/checkout?step=2&coupon=SAVE10")
	if !regexp.MustCompile(`step=2`).MatchString(got) || !regexp.MustCompile(`coupon=SAVE10`).MatchString(got) {
		t.Fatalf("scrubURL dropped non-credential parameters: %q", got)
	}
	if got := scrubURL("https://shop.example.com/plain"); got != "https://shop.example.com/plain" {
		t.Fatalf("plain URL rewritten: %q", got)
	}
	if got := scrubURL(""); got != "" {
		t.Fatalf("empty URL rewritten: %q", got)
	}
}