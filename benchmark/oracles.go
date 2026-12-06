package benchmark

// oracles.go — `artex benchmark oracles`: measure the Probe oracles against
// real HTTP targets whose ground truth is declared in a suite file.
//
// Unlike the LLM suites (which score agent findings), each case here is one
// oracle measurement against one endpoint/parameter. The case's `expect` field
// is independent ground truth:
//
//	vulnerable — the parameter is known to be injectable/leaky
//	safe       — the parameter is known NOT to be
//	unknown    — no defensible ground truth; the case runs and is reported but
//	             is excluded from precision/recall (we never invent truth)
//
// The confusion matrix is per oracle: a vulnerable case the oracle confirms is
// TP, a vulnerable case it misses is FN, a safe case it leaves alone is TN, and
// — the dangerous class — a safe case it confirms is FP. Any FP makes the
// command exit non-zero.

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Autumn-27/artex/agent"
)

const (
	oracleExpectVulnerable = "vulnerable"
	oracleExpectSafe       = "safe"
	oracleExpectUnknown    = "unknown"

	oracleOutcomeTP      = "tp"
	oracleOutcomeFP      = "fp"
	oracleOutcomeTN      = "tn"
	oracleOutcomeFN      = "fn"
	oracleOutcomeUnknown = "unknown"
	oracleOutcomeError   = "error"
)

// OracleSuite is a versioned, human-authored list of oracle measurements.
type OracleSuite struct {
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Cases       []OracleCase `json:"cases"`
}

// OracleCase is one endpoint/parameter/oracle combination plus ground truth.
type OracleCase struct {
	ID         string            `json:"id"`
	Oracle     string            `json:"oracle"`
	URL        string            `json:"url"`
	Param      string            `json:"param"`
	Method     string            `json:"method,omitempty"`
	ReadURL    string            `json:"read_url,omitempty"`
	BodyFormat string            `json:"body_format,omitempty"`
	Extra      map[string]string `json:"extra,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Expect     string            `json:"expect"`
	Note       string            `json:"note,omitempty"`
}

// OracleRow is the confusion matrix of one oracle (or the overall totals).
type OracleRow struct {
	Oracle           string  `json:"oracle"`
	Cases            int     `json:"cases"` // measured cases = TP+FP+TN+FN
	TP               int     `json:"tp"`
	FP               int     `json:"fp"`
	TN               int     `json:"tn"`
	FN               int     `json:"fn"`
	Precision        float64 `json:"precision"`
	Recall           float64 `json:"recall"`
	PrecisionDefined bool    `json:"precision_defined"`
	RecallDefined    bool    `json:"recall_defined"`
	Unknown          int     `json:"unknown,omitempty"`
	Errors           int     `json:"errors,omitempty"`
}

// OracleCaseResult is the observed outcome of one case.
type OracleCaseResult struct {
	ID         string  `json:"id"`
	Oracle     string  `json:"oracle"`
	Expect     string  `json:"expect"`
	Outcome    string  `json:"outcome"` // tp | fp | tn | fn | unknown | error
	Confirmed  bool    `json:"confirmed"`
	URL        string  `json:"url"`
	Method     string  `json:"method"`
	Param      string  `json:"param"`
	Note       string  `json:"note,omitempty"`
	Error      string  `json:"error,omitempty"`
	Output     string  `json:"output,omitempty"` // truncated diagnostic verdict text
	DurationMS float64 `json:"duration_ms"`
}

// OracleReport is the artifact written by `benchmark oracles`.
type OracleReport struct {
	Suite             string             `json:"suite"`
	SuiteDescription  string             `json:"suite_description,omitempty"`
	StartedAt         time.Time          `json:"started_at"`
	FinishedAt        time.Time          `json:"finished_at"`
	DurationSecs      float64            `json:"duration_secs"`
	PerRequestTimeout string             `json:"per_request_timeout"`
	Cases             int                `json:"cases"`
	Measured          int                `json:"measured"`
	Unknown           int                `json:"unknown"`
	Errors            int                `json:"errors"`
	Oracles           []OracleRow        `json:"oracles"`
	Totals            OracleRow          `json:"totals"`
	Results           []OracleCaseResult `json:"results"`
}

// LoadOracleSuite reads and strictly decodes a suite file.
func LoadOracleSuite(path string) (*OracleSuite, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var s OracleSuite
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &s, nil
}

// Validate checks everything that can be checked without sending a request.
func (s *OracleSuite) Validate() []string {
	var errs []string
	if strings.TrimSpace(s.Name) == "" {
		errs = append(errs, "suite name is required")
	}
	if len(s.Cases) == 0 {
		errs = append(errs, "suite has no cases")
	}
	seen := map[string]bool{}
	for i, c := range s.Cases {
		where := fmt.Sprintf("case[%d]", i)
		if strings.TrimSpace(c.ID) == "" {
			errs = append(errs, where+": id is required")
		} else {
			if seen[c.ID] {
				errs = append(errs, fmt.Sprintf("case %q: duplicate id", c.ID))
			}
			seen[c.ID] = true
			where = "case " + c.ID
		}
		if !agent.IsKnownOracleKind(c.Oracle) {
			errs = append(errs, fmt.Sprintf("%s: unknown oracle %q (known: %s)", where, c.Oracle, strings.Join(agent.OracleKinds(), ", ")))
		}
		if _, err := parseTargetURL(c.URL); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", where, err))
		}
		if strings.TrimSpace(c.Param) == "" {
			errs = append(errs, where+": param is required")
		}
		switch strings.ToUpper(strings.TrimSpace(c.Method)) {
		case "", "GET", "POST":
		default:
			errs = append(errs, fmt.Sprintf("%s: method must be GET or POST (got %q)", where, c.Method))
		}
		switch strings.ToLower(strings.TrimSpace(c.BodyFormat)) {
		case "", "form", "json":
		default:
			errs = append(errs, fmt.Sprintf("%s: body_format must be form or json (got %q)", where, c.BodyFormat))
		}
		switch strings.ToLower(strings.TrimSpace(c.Expect)) {
		case oracleExpectVulnerable, oracleExpectSafe, oracleExpectUnknown:
		default:
			errs = append(errs, fmt.Sprintf("%s: expect must be vulnerable, safe or unknown (got %q)", where, c.Expect))
		}
	}
	return errs
}

func parseTargetURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("url %q is invalid: %v", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("url %q must be absolute http(s)", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("url %q must not embed credentials; pass them in headers", raw)
	}
	return raw, nil
}

// oracleSpecFor converts a case to the typed bridge spec.
func oracleSpecFor(c OracleCase, perRequest time.Duration) agent.OracleSpec {
	return agent.OracleSpec{
		Kind:       strings.TrimSpace(c.Oracle),
		URL:        strings.TrimSpace(c.URL),
		Param:      strings.TrimSpace(c.Param),
		Method:     strings.ToUpper(strings.TrimSpace(c.Method)),
		ReadURL:    strings.TrimSpace(c.ReadURL),
		BodyFormat: strings.ToLower(strings.TrimSpace(c.BodyFormat)),
		Extra:      c.Extra,
		Headers:    c.Headers,
		Timeout:    perRequest,
	}
}

// classifyOracleCase maps one observation to a matrix cell. A run error is
// neither a detection nor a clean negative, so it is excluded from the matrix
// and counted separately.
func classifyOracleCase(expect string, confirmed, failed bool) string {
	if failed {
		return oracleOutcomeError
	}
	switch strings.ToLower(strings.TrimSpace(expect)) {
	case oracleExpectUnknown:
		return oracleOutcomeUnknown
	case oracleExpectVulnerable:
		if confirmed {
			return oracleOutcomeTP
		}
		return oracleOutcomeFN
	case oracleExpectSafe:
		if confirmed {
			return oracleOutcomeFP
		}
		return oracleOutcomeTN
	default:
		return oracleOutcomeUnknown
	}
}

func ratioDefined(num, den int) (float64, bool) {
	if den <= 0 {
		return 0, false
	}
	return float64(num) / float64(den), true
}

func (r *OracleRow) addOutcome(outcome string) {
	switch outcome {
	case oracleOutcomeTP:
		r.TP++
	case oracleOutcomeFP:
		r.FP++
	case oracleOutcomeTN:
		r.TN++
	case oracleOutcomeFN:
		r.FN++
	case oracleOutcomeUnknown:
		r.Unknown++
	case oracleOutcomeError:
		r.Errors++
	}
	r.Cases = r.TP + r.FP + r.TN + r.FN
}

func (r *OracleRow) finalize() {
	r.Precision, r.PrecisionDefined = ratioDefined(r.TP, r.TP+r.FP)
	r.Recall, r.RecallDefined = ratioDefined(r.TP, r.TP+r.FN)
}

// summarizeOracleResults builds the per-oracle rows (in first-seen suite order)
// and the overall totals. Unknown and errored cases affect only the Unknown /
// Errors counters, never precision or recall.
func summarizeOracleResults(results []OracleCaseResult) ([]OracleRow, OracleRow) {
	index := map[string]int{}
	var rows []OracleRow
	var totals OracleRow
	totals.Oracle = "total"
	for _, res := range results {
		i, ok := index[res.Oracle]
		if !ok {
			i = len(rows)
			index[res.Oracle] = i
			rows = append(rows, OracleRow{Oracle: res.Oracle})
		}
		rows[i].addOutcome(res.Outcome)
		totals.addOutcome(res.Outcome)
	}
	for i := range rows {
		rows[i].finalize()
	}
	totals.finalize()
	return rows, totals
}

// runOracleSuite executes every case sequentially. RunOracle itself serialises
// the temporary scope change, so cases stay isolated from each other.
func runOracleSuite(ctx context.Context, suite *OracleSuite, perRequest time.Duration) OracleReport {
	started := time.Now().UTC()
	report := OracleReport{
		Suite:             suite.Name,
		SuiteDescription:  suite.Description,
		StartedAt:         started,
		PerRequestTimeout: perRequest.String(),
		Cases:             len(suite.Cases),
	}
	results := make([]OracleCaseResult, 0, len(suite.Cases))
	for _, c := range suite.Cases {
		begin := time.Now()
		res, err := agent.RunOracle(ctx, oracleSpecFor(c, perRequest))
		cr := OracleCaseResult{
			ID:         c.ID,
			Oracle:     strings.TrimSpace(c.Oracle),
			Expect:     strings.ToLower(strings.TrimSpace(c.Expect)),
			Confirmed:  res.Confirmed,
			URL:        strings.TrimSpace(c.URL),
			Method:     strings.ToUpper(strings.TrimSpace(c.Method)),
			Param:      strings.TrimSpace(c.Param),
			Note:       c.Note,
			Output:     truncateForArtifact(res.Output, 2000),
			DurationMS: float64(time.Since(begin)) / float64(time.Millisecond),
		}
		if cr.Method == "" {
			cr.Method = "GET"
		}
		if err != nil {
			cr.Error = err.Error()
		}
		cr.Outcome = classifyOracleCase(cr.Expect, cr.Confirmed, err != nil)
		results = append(results, cr)
	}
	report.FinishedAt = time.Now().UTC()
	report.DurationSecs = report.FinishedAt.Sub(report.StartedAt).Seconds()
	report.Results = results
	report.Oracles, report.Totals = summarizeOracleResults(results)
	for _, r := range report.Oracles {
		report.Measured += r.Cases
		report.Unknown += r.Unknown
		report.Errors += r.Errors
	}
	return report
}

// truncateForArtifact keeps a diagnostic verdict readable without dumping an
// unbounded response into an artifact.
func truncateForArtifact(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n… (truncated)"
}

// formatOracleTable renders the console table. Undefined ratios print as n/a,
// never as 0.000 (a 0/0 precision is unknown, not zero).
func formatOracleTable(report OracleReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "suite=%s cases=%d measured=%d unknown=%d errors=%d timeout=%s\n",
		report.Suite, report.Cases, report.Measured, report.Unknown, report.Errors, report.PerRequestTimeout)
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ORACLE\tCASES\tTP\tFP\tTN\tFN\tPRECISION\tRECALL")
	for _, r := range report.Oracles {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n",
			r.Oracle, r.Cases, r.TP, r.FP, r.TN, r.FN, fmtRatio(r.Precision, r.PrecisionDefined), fmtRatio(r.Recall, r.RecallDefined))
	}
	t := report.Totals
	fmt.Fprintf(tw, "TOTAL\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n",
		t.Cases, t.TP, t.FP, t.TN, t.FN, fmtRatio(t.Precision, t.PrecisionDefined), fmtRatio(t.Recall, t.RecallDefined))
	_ = tw.Flush()
	return b.String()
}

func fmtRatio(v float64, defined bool) string {
	if !defined {
		return "n/a"
	}
	return fmt.Sprintf("%.3f", v)
}

// writeOracleArtifacts writes oracle-report.json and oracle-report.md.
func writeOracleArtifacts(dir string, report OracleReport) (string, string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	jsonPath := filepath.Join(dir, "oracle-report.json")
	mdPath := filepath.Join(dir, "oracle-report.md")
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(jsonPath, append(data, '\n'), 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(mdPath, []byte(formatOracleMarkdown(report)), 0o600); err != nil {
		return "", "", err
	}
	return jsonPath, mdPath, nil
}

func formatOracleMarkdown(report OracleReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Oracle benchmark — %s\n\n", report.Suite)
	if report.SuiteDescription != "" {
		fmt.Fprintf(&b, "%s\n\n", report.SuiteDescription)
	}
	fmt.Fprintf(&b, "- started: %s\n", report.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- duration: %.2fs\n", report.DurationSecs)
	fmt.Fprintf(&b, "- per-request timeout: %s\n", report.PerRequestTimeout)
	fmt.Fprintf(&b, "- cases: %d (measured %d, unknown %d, errors %d)\n\n",
		report.Cases, report.Measured, report.Unknown, report.Errors)
	fmt.Fprintf(&b, "| oracle | cases | TP | FP | TN | FN | precision | recall |\n")
	fmt.Fprintf(&b, "|---|---|---|---|---|---|---|---|\n")
	for _, r := range report.Oracles {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %s | %s |\n",
			mdEscape(r.Oracle), r.Cases, r.TP, r.FP, r.TN, r.FN, fmtRatio(r.Precision, r.PrecisionDefined), fmtRatio(r.Recall, r.RecallDefined))
	}
	t := report.Totals
	fmt.Fprintf(&b, "| **total** | %d | %d | %d | %d | %d | %s | %s |\n\n",
		t.Cases, t.TP, t.FP, t.TN, t.FN, fmtRatio(t.Precision, t.PrecisionDefined), fmtRatio(t.Recall, t.RecallDefined))
	b.WriteString("precision = TP/(TP+FP), recall = TP/(TP+FN). `n/a` means the denominator is 0 (nothing measured), not a perfect score.\n\n")
	b.WriteString("`unknown` cases ran and are listed below but are excluded from precision/recall because no defensible ground truth was declared. ")
	b.WriteString("Errored cases are also excluded: a failed request is not a clean negative.\n\n")

	fmt.Fprintf(&b, "| case | oracle | expect | outcome | confirmed | note |\n")
	fmt.Fprintf(&b, "|---|---|---|---|---|---|\n")
	for _, r := range report.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %t | %s |\n",
			mdEscape(r.ID), mdEscape(r.Oracle), mdEscape(r.Expect), r.Outcome, r.Confirmed, mdEscape(r.Note))
	}
	if report.Errors > 0 {
		fmt.Fprintf(&b, "\n## Errors\n\n")
		for _, r := range report.Results {
			if r.Outcome == oracleOutcomeError {
				fmt.Fprintf(&b, "- `%s`: %s\n", mdEscape(r.ID), mdEscape(r.Error))
			}
		}
	}
	return b.String()
}

func mdEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

// cmdOracles implements `artex benchmark oracles`.
func cmdOracles(args []string) int {
	fs := flag.NewFlagSet("benchmark oracles", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	suitePath := fs.String("suite", "", "path to an oracle suite JSON file (required)")
	outDir := fs.String("out", "", "artifact directory (default benchmark-artifacts/<timestamp>-oracles)")
	perRequest := fs.Duration("timeout", 30*time.Second, "per-request timeout for each oracle HTTP call")
	dryRun := fs.Bool("dry-run", false, "validate and list the suite without sending any request")
	jsonOut := fs.Bool("json", false, "print JSON to stdout instead of the table")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n\n%s\n", err, oracleUsageText)
		return 2
	}
	if strings.TrimSpace(*suitePath) == "" {
		fmt.Fprintf(os.Stderr, "oracles requires -suite FILE\n\n%s\n", oracleUsageText)
		return 2
	}
	if *perRequest <= 0 {
		fmt.Fprintf(os.Stderr, "oracles: -timeout must be positive\n")
		return 2
	}
	suite, err := LoadOracleSuite(*suitePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "oracles: %v\n", err)
		return 2
	}
	if errs := suite.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "validation: %s\n", e)
		}
		return 2
	}

	if *dryRun {
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(suite)
			return 0
		}
		fmt.Printf("suite=%s cases=%d (dry run — no requests sent)\n", suite.Name, len(suite.Cases))
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "CASE\tORACLE\tEXPECT\tMETHOD\tURL\tPARAM")
		for _, c := range suite.Cases {
			method := strings.ToUpper(strings.TrimSpace(c.Method))
			if method == "" {
				method = "GET"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", c.ID, c.Oracle, strings.ToLower(c.Expect), method, c.URL, c.Param)
		}
		_ = tw.Flush()
		return 0
	}

	dir := strings.TrimSpace(*outDir)
	if dir == "" {
		dir = filepath.Join("benchmark-artifacts", time.Now().UTC().Format("20060102T150405Z")+"-oracles")
	}
	report := runOracleSuite(context.Background(), suite, *perRequest)
	jsonPath, mdPath, err := writeOracleArtifacts(dir, report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "oracles: write artifacts: %v\n", err)
		return 2
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "oracles: encode report: %v\n", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "artifact: %s\nmarkdown: %s\n", jsonPath, mdPath)
	} else {
		fmt.Print(formatOracleTable(report))
		fmt.Printf("\nartifact: %s\nmarkdown: %s\n", jsonPath, mdPath)
	}
	if report.Totals.FP > 0 {
		fmt.Fprintf(os.Stderr, "status: FAIL — %d false positive(s): a safe case was confirmed\n", report.Totals.FP)
		return 1
	}
	return 0
}

const oracleUsageText = `Usage:
  artex benchmark oracles -suite FILE [-out DIR] [-timeout 30s] [-dry-run] [-json]

Runs the Probe oracles listed in an oracle suite against the suite's targets and
writes oracle-report.json / oracle-report.md. Each case's expect field is
independent ground truth (vulnerable|safe|unknown); unknown cases are reported
but excluded from precision/recall. Exit code 1 means at least one safe case
was confirmed (a false positive). Only targets explicitly listed in the suite
are contacted.`
