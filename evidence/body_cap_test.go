package evidence

import (
	"io"
	"strings"
	"testing"
)

// countingReader records how much was actually read.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestReadEvidenceBodyCap(t *testing.T) {
	// Declared oversize: refused before reading a single byte.
	cr := &countingReader{r: strings.NewReader(strings.Repeat("x", 1024))}
	if _, err := readEvidenceBody(cr, maxEvidenceBodyBytes+1); err == nil {
		t.Fatal("declared oversize should error")
	}
	if cr.n != 0 {
		t.Fatalf("declared oversize read %d bytes, want 0", cr.n)
	}

	// Lying declaration: LimitReader is authoritative.
	big := strings.NewReader(strings.Repeat("y", maxEvidenceBodyBytes+1024))
	if _, err := readEvidenceBody(big, 10); err == nil {
		t.Fatal("actual oversize should error")
	}

	// Normal body passes through unchanged.
	b, err := readEvidenceBody(strings.NewReader("hello"), 5)
	if err != nil || string(b) != "hello" {
		t.Fatalf("normal body: %q %v", b, err)
	}
}
