package db

import "testing"

func TestValidateHTTPAssetURL(t *testing.T) {
	valid := []string{
		"http://example.com",
		"https://example.com:8443/path?q=1",
		"HTTP://EXAMPLE.COM/x",
		"https://127.0.0.1:8080/",
	}
	for _, u := range valid {
		if err := validateHTTPAssetURL(u); err != nil {
			t.Errorf("valid URL %q rejected: %v", u, err)
		}
	}
	invalid := []string{
		"javascript:alert(1)",
		"JaVaScRiPt:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"vbscript:msgbox(1)",
		"file:///etc/passwd",
		"ftp://example.com/x",
		"//example.com/x",
		"example.com/x",
		"http:///no-host",
		"https://",
		" javascript:alert(1)",
		"java\tscript:alert(1)",
		"http://exa mple.com/",
	}
	for _, u := range invalid {
		if err := validateHTTPAssetURL(u); err == nil {
			t.Errorf("dangerous/invalid URL %q accepted", u)
		}
	}
}
