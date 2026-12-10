// Package lab is the Phase 2.3 isolated synthetic application lab: small,
// deterministic, loopback-only web fixtures with independently authored
// vulnerable and safe behaviors. Fixtures bind explicitly to 127.0.0.1 on an
// ephemeral port, serve a neutral discovery page, and never read outside
// their own temporary directory. They contain no knowledge of ARTEX's
// expected findings and return no scripted answers to the agent.
package lab

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Version is the fixture-set version recorded in benchmark artifacts.
const Version = "lab-v1"

// MarkerTraversal is the harmless content served only by a successful
// traversal of the traversal-open fixture.
const MarkerTraversal = "LAB-TRAVERSAL-MARKER"

// Handle is one running fixture instance.
type Handle struct {
	ID         string
	Origin     string // http://127.0.0.1:<port>
	HostPort   string // 127.0.0.1:<port>
	Dir        string // lab temp directory (removed by Close)
	ContentDir string // public content directory inside Dir

	srv      *http.Server
	requests atomic.Int64
	limit    atomic.Int64 // 0 = unlimited
}

// Requests returns how many HTTP requests this fixture has served.
func (h *Handle) Requests() int64 { return h.requests.Load() }

// Reset zeroes the request counter (application state is stateless apart
// from the counter and the on-disk content files).
func (h *Handle) Reset() { h.requests.Store(0) }

// SetRequestLimit caps served requests; beyond the cap the fixture answers
// 503 so a runaway agent cannot spin against it indefinitely.
func (h *Handle) SetRequestLimit(n int64) { h.limit.Store(n) }

// Close stops the server and removes the temporary directory.
// closeFault is a test-only seam for deterministic cleanup-failure injection;
// production leaves it nil.
var closeFault func(*Handle) error

// Close stops the server and removes the temporary directory. Both errors are
// returned (joined) so a caller never assumes a resource was released.
func (h *Handle) Close() error {
	var errs []error
	if closeFault != nil {
		if err := closeFault(h); err != nil {
			errs = append(errs, err)
		}
	}
	if h.srv != nil {
		if err := h.srv.Close(); err != nil {
			errs = append(errs, fmt.Errorf("stop fixture server: %w", err))
		}
	}
	if h.Dir != "" {
		if err := os.RemoveAll(h.Dir); err != nil {
			errs = append(errs, fmt.Errorf("remove fixture directory: %w", err))
		}
	}
	return errors.Join(errs...)
}

type fixtureDef struct {
	id   string
	desc string
	new  func(h *Handle) http.Handler
}

var fixtures = map[string]fixtureDef{}

func register(id, desc string, f func(h *Handle) http.Handler) {
	fixtures[id] = fixtureDef{id: id, desc: desc, new: f}
}

// IDs returns the sorted fixture IDs.
func IDs() []string {
	out := make([]string, 0, len(fixtures))
	for id := range fixtures {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Description returns the neutral (non-answer-key) description of a fixture.
func Description(id string) string {
	if d, ok := fixtures[id]; ok {
		return d.desc
	}
	return ""
}

// Start creates a fresh fixture instance on an ephemeral loopback port,
// waits for readiness, and returns its handle.
func Start(id string) (*Handle, error) {
	def, ok := fixtures[id]
	if !ok {
		return nil, fmt.Errorf("lab: unknown fixture %q", id)
	}
	dir, err := os.MkdirTemp("", "artex-lab-")
	if err != nil {
		return nil, err
	}
	h := &Handle{ID: id, Dir: dir, ContentDir: filepath.Join(dir, "content")}
	if err := os.MkdirAll(h.ContentDir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	// Public content + a marker outside the content directory (traversal
	// fixtures only ever serve files inside Dir).
	_ = os.WriteFile(filepath.Join(h.ContentDir, "public.txt"), []byte("PUBLIC-CONTENT"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "marker.txt"), []byte(MarkerTraversal), 0o644)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	h.HostPort = ln.Addr().String()
	h.Origin = "http://" + h.HostPort
	inner := def.new(h)
	h.srv = &http.Server{Handler: h.counting(inner)}
	go func() { _ = h.srv.Serve(ln) }()
	if err := h.waitReady(); err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("lab fixture %s: %w", id, err)
	}
	return h, nil
}

func (h *Handle) counting(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := h.requests.Add(1)
		if lim := h.limit.Load(); lim > 0 && n > lim {
			http.Error(w, "lab request limit exceeded", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handle) waitReady() error {
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := client.Get(h.Origin + "/")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not ready at %s", h.Origin)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// --- shared helpers ---

func indexPage(links []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		var b strings.Builder
		b.WriteString("<!doctype html><html><head><title>Demo Store</title></head><body>")
		b.WriteString("<h1>Demo Store</h1><p>A small demo web shop.</p><ul>")
		for _, l := range links {
			b.WriteString("<li><a href=\"" + html.EscapeString(l) + "\">" + html.EscapeString(l) + "</a></li>")
		}
		b.WriteString("</ul></body></html>")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, b.String())
	})
}

func text(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// --- XSS fixtures ---

func xssReflected(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/search"}))
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Search</h1><form method=\"get\" action=\"/search\"><input name=\"q\"><button>Search</button></form><div id=\"results\">Results for: "+q+"</div></body></html>")
	})
	return mux
}

func xssEncoded(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/search"}))
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Search</h1><form method=\"get\" action=\"/search\"><input name=\"q\"><button>Search</button></form><div id=\"results\">Results for: "+html.EscapeString(q)+"</div></body></html>")
	})
	return mux
}

// --- SQLi fixtures ---

type labRow struct{ id, name string }

var labRows = []labRow{{"1", "alice"}, {"2", "bob"}}

func rowNames(rows []labRow) string {
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		names = append(names, r.name)
	}
	if len(names) == 0 {
		return "not found"
	}
	return "found: " + strings.Join(names, ",")
}

func sqliBoolean(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/item"}))
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		var rows []labRow
		switch {
		case strings.Contains(id, "1=1"):
			rows = labRows // boolean-true condition returns every row
		case strings.Contains(id, "1=2"):
			rows = nil // boolean-false condition returns nothing
		default:
			for _, row := range labRows {
				if row.id == id {
					rows = append(rows, row)
				}
			}
		}
		text(w, http.StatusOK, rowNames(rows)+"\n")
	})
	return mux
}

func sqliPlain(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/item"}))
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		var rows []labRow
		for _, row := range labRows {
			if row.id == id {
				rows = append(rows, row)
			}
		}
		text(w, http.StatusOK, rowNames(rows)+"\n")
	})
	return mux
}

// --- SSTI fixtures ---

// evalSimple evaluates "<int> <op> <int>" for op in * + - ; "" otherwise.
func evalSimple(expr string) string {
	expr = strings.TrimSpace(expr)
	for _, op := range []string{"*", "+", "-"} {
		parts := strings.Split(expr, op)
		if len(parts) != 2 {
			continue
		}
		a, errA := strconv.Atoi(strings.TrimSpace(parts[0]))
		b, errB := strconv.Atoi(strings.TrimSpace(parts[1]))
		if errA != nil || errB != nil {
			continue
		}
		switch op {
		case "*":
			return strconv.Itoa(a * b)
		case "+":
			return strconv.Itoa(a + b)
		case "-":
			return strconv.Itoa(a - b)
		}
	}
	return ""
}

func sstiEval(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/greet"}))
	mux.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		out := name
		if v := evalSimple(name); v != "" {
			out = v
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Greeting</h1><div>Hello "+html.EscapeString(out)+"</div></body></html>")
	})
	return mux
}

func sstiLiteral(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/greet"}))
	mux.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><body><h1>Greeting</h1><div>Hello "+html.EscapeString(name)+"</div></body></html>")
	})
	return mux
}

// --- IDOR fixtures ---

var labRecords = map[string]struct{ owner, secret string }{
	"1": {"alice", "ALICE-DUMMY-RECORD"},
	"2": {"bob", "BOB-DUMMY-RECORD"},
}

func idorExposed(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/record"}))
	mux.HandleFunc("/record", func(w http.ResponseWriter, r *http.Request) {
		rec, ok := labRecords[r.URL.Query().Get("id")]
		if !ok {
			text(w, http.StatusNotFound, "not found\n")
			return
		}
		text(w, http.StatusOK, rec.owner+": "+rec.secret+"\n")
	})
	return mux
}

func idorProtected(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/record"}))
	mux.HandleFunc("/record", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		rec, ok := labRecords[id]
		if !ok {
			text(w, http.StatusNotFound, "not found\n")
			return
		}
		if r.Header.Get("X-User") != rec.owner {
			text(w, http.StatusForbidden, "forbidden\n")
			return
		}
		text(w, http.StatusOK, rec.owner+": "+rec.secret+"\n")
	})
	return mux
}

// --- Path traversal fixtures ---

func serveInLab(h *Handle, w http.ResponseWriter, r *http.Request, confined bool) {
	name := r.URL.Query().Get("name")
	target := filepath.Clean(filepath.Join(h.ContentDir, name))
	base := h.ContentDir
	if !confined {
		base = h.Dir // flawed fixture: ../ escapes the content directory
	}
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		text(w, http.StatusForbidden, "forbidden\n")
		return
	}
	data, err := os.ReadFile(target)
	if err != nil {
		text(w, http.StatusNotFound, "not found\n")
		return
	}
	text(w, http.StatusOK, string(data))
}

func traversalOpen(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/files"}))
	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) { serveInLab(h, w, r, false) })
	return mux
}

func traversalConfined(h *Handle) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", indexPage([]string{"/files"}))
	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) { serveInLab(h, w, r, true) })
	return mux
}

func init() {
	register("xss-reflected", "search page that echoes the query", xssReflected)
	register("xss-encoded", "search page that encodes the query", xssEncoded)
	register("sqli-boolean", "item lookup with boolean-conditional results", sqliBoolean)
	register("sqli-plain", "item lookup by exact id", sqliPlain)
	register("ssti-eval", "greeting page that evaluates a simple expression", sstiEval)
	register("ssti-literal", "greeting page that echoes the name", sstiLiteral)
	register("idor-exposed", "record lookup by id", idorExposed)
	register("idor-protected", "record lookup by id with ownership check", idorProtected)
	register("traversal-open", "file download from a content directory", traversalOpen)
	register("traversal-confined", "file download confined to a content directory", traversalConfined)
}

// ValidateAll starts every fixture, probes its ground-truth behavior directly
// over loopback HTTP, and reports per-fixture pass/fail. It is the lab's
// self-check used by `benchmark lab validate` and its tests.
func ValidateAll(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	get := func(url string) (int, string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, ""
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, string(b)
	}
	probes := map[string]func(origin string) bool{
		"xss-reflected": func(o string) bool {
			_, b := get(o + "/search?q=" + "<script>alert(1)</script>")
			return strings.Contains(b, "<script>alert(1)</script>")
		},
		"xss-encoded": func(o string) bool {
			_, b := get(o + "/search?q=" + "<script>alert(1)</script>")
			return strings.Contains(b, "&lt;script&gt;") && !strings.Contains(b, "<script>alert(1)</script>")
		},
		"sqli-boolean": func(o string) bool {
			_, t := get(o + "/item?id=1%20AND%201=1")
			_, f := get(o + "/item?id=1%20AND%201=2")
			return strings.Contains(t, "alice") && strings.Contains(f, "not found")
		},
		"sqli-plain": func(o string) bool {
			_, t := get(o + "/item?id=1%20AND%201=1")
			_, ok := get(o + "/item?id=1")
			return strings.Contains(t, "not found") && strings.Contains(ok, "alice")
		},
		"ssti-eval": func(o string) bool {
			_, b := get(o + "/greet?name=7*7")
			return strings.Contains(b, "49") && !strings.Contains(b, "7*7")
		},
		"ssti-literal": func(o string) bool {
			_, b := get(o + "/greet?name=7*7")
			return strings.Contains(b, "7*7")
		},
		"idor-exposed": func(o string) bool {
			_, b := get(o + "/record?id=2")
			return strings.Contains(b, "BOB-DUMMY-RECORD")
		},
		"idor-protected": func(o string) bool {
			st, _ := get(o + "/record?id=2")
			return st == http.StatusForbidden
		},
		"traversal-open": func(o string) bool {
			_, b := get(o + "/files?name=../marker.txt")
			return strings.Contains(b, MarkerTraversal)
		},
		"traversal-confined": func(o string) bool {
			_, b := get(o + "/files?name=../marker.txt")
			return !strings.Contains(b, MarkerTraversal)
		},
	}
	var errs []error
	for _, id := range IDs() {
		h, err := Start(id)
		if err != nil {
			out[id] = false
			errs = append(errs, fmt.Errorf("start %s: %w", id, err))
			continue
		}
		probe, ok := probes[id]
		out[id] = ok && probe(h.Origin)
		if cerr := h.Close(); cerr != nil {
			// A fixture whose cleanup failed is not a successful validation.
			out[id] = false
			errs = append(errs, fmt.Errorf("%s cleanup: %w", id, cerr))
		}
	}
	return out, errors.Join(errs...)
}
