package evidence

import (
	"net/url"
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
	if !regexpHas(got, `step=2`) || !regexpHas(got, `coupon=SAVE10`) {
		t.Fatalf("scrubURL dropped non-credential parameters: %q", got)
	}
	if got := scrubURL("https://shop.example.com/plain"); got != "https://shop.example.com/plain" {
		t.Fatalf("plain URL rewritten: %q", got)
	}
	if got := scrubURL(""); got != "" {
		t.Fatalf("empty URL rewritten: %q", got)
	}
}

func regexpHas(s, pattern string) bool {
	return strings.Contains(s, pattern)
}

// The fragment is the part no header or body scrubbing can reach, so the URL
// scrubber has to cover it. Both the bare form and the routed form are covered.
func TestScrubURLCleansCredentialFragments(t *testing.T) {
	cases := []struct{ in, wantGone string }{
		{"https://cb.example.local/callback#access_token=SECRET1", "SECRET1"},
		{"https://cb.example.local/callback#access_token=SECRET2&state=abc", "SECRET2"},
		{"https://cb.example.local/callback#/callback?access_token=SECRET3", "SECRET3"},
		{"https://cb.example.local/#/?token=SECRET4", "SECRET4"},
		{"https://cb.example.local/panel#api_key=SECRET5", "SECRET5"},
		{"https://cb.example.local/panel#authorization=Bearer%20SECRET6", "SECRET6"},
	}
	for _, c := range cases {
		got := scrubURL(c.in)
		if strings.Contains(got, c.wantGone) {
			t.Errorf("scrubURL(%q) kept the credential in the fragment: %q", c.in, got)
		}
		// The origin/path/route information is preserved.
		if !strings.HasPrefix(got, "https://cb.example.local/") {
			t.Errorf("scrubURL(%q) dropped the origin/path: %q", c.in, got)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("scrubURL(%q) unparsable: %v", c.in, err)
		}
		if u.User != nil {
			t.Errorf("scrubURL(%q) kept userinfo", c.in)
		}
	}
}

// Ordinary fragments must survive: a scrubber that rewrites "#section-2" would
// break references without protecting anything.
func TestScrubURLPreservesOrdinaryFragments(t *testing.T) {
	for _, in := range []string{
		"https://example.local/page#section-2",
		"https://example.local/page#/route/page",
		"https://example.local/page#step=checkout",
		"https://example.local/#top",
	} {
		if got := scrubURL(in); got != in {
			t.Fatalf("scrubURL(%q) rewrote an ordinary fragment: %q", in, got)
		}
	}
}

// URL-encoded parameter names and values must be handled, not bypassed.
func TestScrubURLHandlesEncodedParameterNames(t *testing.T) {
	for _, in := range []string{
		"https://example.local/cb?access%5Ftoken=SECRET7",
		"https://example.local/cb#access%5Ftoken=SECRET8",
	} {
		got := scrubURL(in)
		decoded, err := url.QueryUnescape(got)
		if err != nil {
			decoded = got
		}
		if strings.Contains(got, "SECRET7") || strings.Contains(got, "SECRET8") ||
			strings.Contains(decoded, "SECRET7") || strings.Contains(decoded, "SECRET8") {
			t.Fatalf("scrubURL(%q) left the credential: %q", in, got)
		}
	}
}

// A malformed URL must still be scrubbed rather than carried verbatim.
func TestScrubURLFallsBackToTextScrubbing(t *testing.T) {
	raw := "http://host/path?password=lab-secret\x7f"
	got := scrubURL(raw)
	if got == raw {
		t.Fatalf("unparsable URL stored verbatim: %q", got)
	}
	if !strings.Contains(got, secretPlaceholder) {
		t.Fatalf("unparsable URL not scrubbed: %q", got)
	}
}
