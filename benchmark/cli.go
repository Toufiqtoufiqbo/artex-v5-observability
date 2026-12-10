package benchmark

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/benchmark/lab"
	"github.com/Autumn-27/artex/server"
	"github.com/Autumn-27/norma/llm"
)

// cli.go ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â `artex benchmark <cmd>` integration (ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§H). Commands:
//   list     ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â list suites/cases (ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§H1)
//   validate ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â validate suite/case ground truth (ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§H1)
//   run      ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â run a suite, write artifacts, print summary (ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§H2-H4)
//   compare  ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â compare two artifacts (ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§G2, ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§H)
//   report   ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â human-readable summary of an artifact

const usageText = `Usage:
  artex benchmark list [-suite ID]
  artex benchmark validate [-all] [-suite ID] [-case ID]
  artex benchmark lab list
  artex benchmark lab validate
  artex benchmark run -suite ID [-mode offline|live] [-dsn DSN] [-out DIR] [-seed N]
      [-repetitions N] [-max-provider-calls N] [-max-total-provider-calls N] [-max-total-tokens N] [-token-mode strict|advisory]
  artex benchmark compare -runs A,B [-out FILE] [-verbose]
  artex benchmark report -run FILE [-out FILE] [-summary]
  artex benchmark oracles -suite FILE [-out DIR] [-timeout 30s] [-dry-run] [-json]

Live runs (suite artex-live-synthetic-lab, -mode live) require
ARTEX_BENCHMARK_ALLOW_LIVE=1 and a configured provider-call cap
(-max-provider-calls or ARTEX_BENCHMARK_MAX_PROVIDER_CALLS; required
total call cap via -max-total-provider-calls or ARTEX_BENCHMARK_MAX_TOTAL_PROVIDER_CALLS; required total token cap via -max-total-tokens or ARTEX_BENCHMARK_MAX_TOTAL_TOKENS).

All commands are read-only except run/report/oracles writing to artifact directories.`

// Run is the benchmark subcommand dispatcher. Returns the process exit code.
func Run(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usageText)
		return 0
	}
	switch args[0] {
	case "list":
		return cmdList(args[1:])
	case "validate":
		return cmdValidate(args[1:])
	case "lab":
		return cmdLab(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "compare":
		return cmdCompare(args[1:])
	case "report":
		return cmdReport(args[1:])
	case "oracles":
		return cmdOracles(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown benchmark command: %s\n%s\n", args[0], usageText)
		return 2
	}
}

// parseFlags parses command flags with defaults.
func parseFlags(cmd string, args []string, defs map[string]string) (*flag.FlagSet, map[string]*string, error) {
	fs := flag.NewFlagSet("benchmark "+cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	vals := map[string]*string{}
	for name, def := range defs {
		vals[name] = fs.String(name, def, "")
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	return fs, vals, nil
}

func fv(vals map[string]*string, k string) string {
	if p, ok := vals[k]; ok && p != nil {
		return *p
	}
	return ""
}

func cmdList(args []string) int {
	_, vals, _ := parseFlags("list", args, map[string]string{"suite": ""})
	for _, s := range DefaultSuites {
		if fv(vals, "suite") != "" && fv(vals, "suite") != s.SuiteID {
			continue
		}
		fmt.Printf("suite=%s version=%s cases=%d\n", s.SuiteID, s.SuiteVersion, len(s.Cases))
		for _, c := range s.Cases {
			fmt.Printf("  case=%s category=%s tags=%v\n", c.ID, c.Category, c.Tags)
		}
	}
	for _, s := range planningSuites {
		if fv(vals, "suite") != "" && fv(vals, "suite") != s.SuiteID {
			continue
		}
		fmt.Printf("suite=%s version=%s cases=%d runner=planning\n", s.SuiteID, s.SuiteVersion, len(s.Cases))
		for _, c := range s.Cases {
			fmt.Printf("  case=%s category=%s\n", c.ID, c.Category)
		}
	}
	if ls := LiveSyntheticSuite(); fv(vals, "suite") == "" || fv(vals, "suite") == ls.SuiteID {
		fmt.Printf("suite=%s version=%s cases=%d runner=live-lab fixtures=%s\n", ls.SuiteID, ls.SuiteVersion, len(ls.Cases), lab.Version)
		for _, c := range ls.Cases {
			fmt.Printf("  case=%s category=%s fixture=%s\n", c.ID, c.Category, c.FixtureID)
		}
	}
	return 0
}

func cmdValidate(args []string) int {
	verbose := false
	filtered := []string{}
	for _, a := range args {
		if a == "-all" || a == "-verbose" {
			verbose = true
			continue
		}
		filtered = append(filtered, a)
	}
	_, vals, _ := parseFlags("validate", filtered, map[string]string{"suite": "", "case": ""})
	var errs []string
	for _, s := range DefaultSuites {
		if fv(vals, "suite") != "" && s.SuiteID != fv(vals, "suite") {
			continue
		}
		errs = append(errs, s.Validate()...)
		for _, c := range s.Cases {
			if fv(vals, "case") != "" && c.ID != fv(vals, "case") {
				continue
			}
			if fv(vals, "case") == "" {
				// already covered by suite.Validate
			}
		}
	}
	for _, s := range planningSuites {
		if fv(vals, "suite") != "" && s.SuiteID != fv(vals, "suite") {
			continue
		}
		errs = append(errs, s.Validate()...)
	}
	if ls := LiveSyntheticSuite(); fv(vals, "suite") == "" || fv(vals, "suite") == ls.SuiteID {
		errs = append(errs, ls.Validate()...)
	}
	if verbose && len(errs) == 0 {
		fmt.Printf("OK (validated %d cases in suite %s)\n", len(DefaultSuites[0].Cases), DefaultSuites[0].SuiteID)
	}
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "validation: %s\n", e)
		}
		return 2
	}
	fmt.Printf("OK (%d suites validated)\n", len(DefaultSuites))
	return 0
}

func cmdLab(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: artex benchmark lab list|validate")
		return 2
	}
	switch args[0] {
	case "list":
		fmt.Printf("lab version=%s fixtures=%d\n", lab.Version, len(lab.IDs()))
		for _, id := range lab.IDs() {
			fmt.Printf("  fixture=%s description=%q\n", id, lab.Description(id))
		}
		return 0
	case "validate":
		out, err := lab.ValidateAll(context.Background())
		failed := 0
		for _, id := range lab.IDs() {
			status := "ok"
			if !out[id] {
				status = "FAIL"
				failed++
			}
			fmt.Printf("  fixture=%-22s %s\n", id, status)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "lab validate: %v\n", err)
		}
		if failed > 0 || err != nil {
			fmt.Fprintf(os.Stderr, "lab validate: %d fixture(s) failed their ground-truth probe or cleanup\n", failed)
			return 1
		}
		fmt.Printf("OK (%d fixtures validated)\n", len(out))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown lab command: %s\n", args[0])
		return 2
	}
}

func cmdRun(args []string) int {
	_, vals, err := parseFlags("run", args, map[string]string{
		"suite": "artex-v5-offline-baseline", "mode": "offline", "dsn": "", "out": "", "seed": "",
		"repetitions": "1", "max-provider-calls": "0", "max-total-provider-calls": "0", "max-total-tokens": "0", "token-mode": "",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "usage error: %v\n%s\n", err, usageText)
		return 2
	}
	mode := fv(vals, "mode")
	if ls := LiveSuiteByID(fv(vals, "suite")); ls != nil {
		return cmdRunLive(ls, mode, fv(vals, "dsn"), fv(vals, "out"), fv(vals, "seed"),
			atoiOr(fv(vals, "repetitions"), 1), atoiOr(fv(vals, "max-provider-calls"), 0), atoiOr(fv(vals, "max-total-provider-calls"), 0), atoiOr(fv(vals, "max-total-tokens"), 0), fv(vals, "token-mode"))
	}
	if ps := PlanningSuiteByID(fv(vals, "suite")); ps != nil {
		return cmdRunPlanning(ps, mode, fv(vals, "dsn"), fv(vals, "out"), fv(vals, "seed"))
	}
	suite := SuiteByID(fv(vals, "suite"))
	if suite == nil {
		fmt.Fprintf(os.Stderr, "unknown suite: %s\n%s\n", fv(vals, "suite"), usageText)
		return 2
	}
	if errs := suite.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "validation: %s\n", e)
		}
		return 2
	}
	dsn := fv(vals, "dsn")
	if dsn == "" {
		dsn = os.Getenv("ARTEX_PG_DSN")
	}
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "no DSN: pass -dsn or set ARTEX_PG_DSN (must be a disposable benchmark DB)")
		return 2
	}

	dir := fv(vals, "out")
	if dir == "" {
		dir = filepath.Join("benchmark-artifacts", NewRunID(mode))
	}
	_ = os.MkdirAll(dir, 0o755)
	seed := time.Now().UnixNano()
	if s := fv(vals, "seed"); s != "" {
		if v, perr := strconv.ParseInt(s, 10, 64); perr == nil {
			seed = v
		}
	}
	runStart := time.Now().UTC()
	_ = os.Setenv("ARTEX_PG_DSN", dsn)
	_, configFP, redactions := EnvironmentSnapshot()
	gitHead := gitOutput("rev-parse", "HEAD")
	worktreeFingerprint := gitOutput("status", "--short")
	runner, err := NewRunner(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "runner: %v\n", err)
		return 2
	}
	defer runner.Close()

	ctx := context.Background()
	results := make([]CaseMetrics, 0, len(suite.Cases))
	allOK := true
	for _, c := range suite.Cases {
		r := CaseMetrics{CaseID: c.ID, Mode: mode}
		var prov llm.Provider
		var prof, model string
		if mode == "offline" {
			prov = NewScriptedProvider(c.Script)
		} else {
			p, pn, md, _, lerr := LiveProvider(runner.pg)
			if lerr != nil {
				r.Status = "execution_error"
				r.Errors = append(r.Errors, "live provider: "+lerr.Error())
				allOK = false
				results = append(results, r)
				continue
			}
			prov, prof, model = p, pn, md
		}
		runner.SetProvider(prov)
		res, rerr := runner.RunCase(ctx, c)
		res.Mode = mode
		if mode == "live" {
			res.ModelUsage = LiveModelUsage(runner.pg, res.TaskID)
			res.ModelUsage.Profile = prof
			res.ModelUsage.Model = model
		}
		if rerr != nil {
			res.Status = "execution_error"
			res.Errors = append(res.Errors, rerr.Error())
			allOK = false
		}
		if res.Status != "completed" {
			allOK = false
		}
		results = append(results, res)
	}

	sm := ComputeSuiteMetrics(suite, results, mode)
	manifest := RunManifest{
		RunID:             NewRunID(mode),
		Mode:              mode,
		Seed:              seed,
		BenchmarkSuite:    suite.SuiteID,
		SuiteVersion:      suite.SuiteVersion,
		Cases:             len(results),
		Version:           server.BuildVersion,
		Os:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		GoVersion:         runtime.Version(),
		ExecutionMode:     "benchmark-runner",
		StartedAt:         runStart,
		FinishedAt:        time.Now().UTC(),
		DurationSecs:      time.Since(runStart).Seconds(),
		ConfigFingerprint: configFP,
		Redactions:        redactions,
		GitHead:           gitHead,
		TreeFingerprint:   worktreeFingerprint,
		WorktreeEntries:   len(strings.Split(worktreeFingerprint, "\n")),
	}
	if errs := manifest.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "manifest: %s\n", e)
		}
	}
	art := RunArtifact{Manifest: manifest, Metrics: sm, Cases: results}
	if errs := art.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "artifact validation: %s\n", e)
		}
		return 2
	}
	artifactPath := filepath.Join(dir, "run.json")
	if err := art.Save(artifactPath); err != nil {
		fmt.Fprintf(os.Stderr, "save artifact: %v\n", err)
		return 2
	}
	printSummary(&sm, results)
	fmt.Printf("\nartifact: %s\n", artifactPath)
	if !allOK {
		fmt.Println("status: INCOMPLETE ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â some cases did not complete (see artifact)")
		return 1
	}
	fmt.Println("status: OK ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â all cases completed")
	return 0
}

func cmdCompare(args []string) int {
	verbose := false
	filtered := []string{}
	for _, a := range args {
		if a == "-verbose" {
			verbose = true
			continue
		}
		filtered = append(filtered, a)
	}
	_, vals, err := parseFlags("compare", filtered, map[string]string{"runs": "", "out": ""})
	if err != nil {
		fmt.Fprintf(os.Stderr, "usage error: %v\n%s\n", err, usageText)
		return 2
	}
	runs := strings.Split(fv(vals, "runs"), ",")
	if len(runs) != 2 || strings.TrimSpace(runs[0]) == "" || strings.TrimSpace(runs[1]) == "" {
		fmt.Fprintln(os.Stderr, "compare requires -runs A,B")
		return 2
	}
	a, err := LoadRunArtifact(strings.TrimSpace(runs[0]))
	if err != nil {
		fmt.Fprintf(os.Stderr, "load A: %v\n", err)
		return 2
	}
	b, err := LoadRunArtifact(strings.TrimSpace(runs[1]))
	if err != nil {
		fmt.Fprintf(os.Stderr, "load B: %v\n", err)
		return 2
	}
	cmp := ComputeComparison(a, b)
	if out := fv(vals, "out"); out != "" {
		b2, _ := json.MarshalIndent(cmp, "", "  ")
		_ = os.WriteFile(out, append(b2, '\n'), 0o600)
		fmt.Printf("comparison: %s\n", out)
	}
	fmt.Printf("runs: %s vs %s (suite %s@%s vs %s@%s, mode %s vs %s)\n",
		cmp.RunA, cmp.RunB, cmp.SuiteA, cmp.VersionA, cmp.SuiteB, cmp.VersionB, cmp.ModeA, cmp.ModeB)
	fmt.Printf("incompatible: %s\n", cmp.Incompatible)
	var totLostTP, totGainedTP, totLostFP, totGainedFP int
	for _, cc := range cmp.Cases {
		totLostTP += cc.LostTP
		totGainedTP += cc.GainedTP
		totLostFP += cc.LostFPsA
		totGainedFP += cc.GainedFPsB
		fmt.Printf("  case=%s status=%sÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%s TP=%dÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%d FP=%dÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%d FN(A)=%d FN(B)=%d\n",
			cc.CaseID, cc.StatusA, cc.StatusB, cc.A.CM.TP, cc.B.CM.TP, cc.A.CM.FP, cc.B.CM.FP, cc.A.CM.FN, cc.B.CM.FN)
		if verbose {
			for _, e := range cc.LostExpected {
				fmt.Printf("    - expected lost: %s\n", e.Fingerprint())
			}
			for _, e := range cc.GainedExpected {
				fmt.Printf("    + expected gained: %s\n", e.Fingerprint())
			}
			for _, af := range cc.LostFindings {
				fmt.Printf("    - finding lost: %s (%s)\n", af.Fingerprint, af.EvidenceState)
			}
			for _, af := range cc.GainedFindings {
				fmt.Printf("    + finding gained: %s (%s)\n", af.Fingerprint, af.EvidenceState)
			}
		}
	}
	fmt.Printf("totals: TP %dÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%d (ÃƒÆ’Ã†â€™Ãƒâ€¦Ã‚Â½ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â+%d/ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã¢â‚¬Â¹ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%d) FP %dÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%d (ÃƒÆ’Ã†â€™Ãƒâ€¦Ã‚Â½ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â+%d/ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã¢â‚¬Â¹ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢%d)\n",
		cmp.MetricsA.TP, cmp.MetricsB.TP, totGainedTP, totLostTP, cmp.MetricsA.FP, cmp.MetricsB.FP, totGainedFP, totLostFP)
	if cmp.Incompatible != "ok" {
		return 2
	}
	return 0
}

func cmdReport(args []string) int {
	summary := false
	filtered := []string{}
	for _, a := range args {
		if a == "-summary" {
			summary = true
			continue
		}
		filtered = append(filtered, a)
	}
	_, vals, _ := parseFlags("report", filtered, map[string]string{"run": "", "out": ""})
	run := fv(vals, "run")
	if run == "" {
		fmt.Fprintln(os.Stderr, "report requires -run FILE")
		return 2
	}
	ra, err := LoadRunArtifact(run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load: %v\n", err)
		return 2
	}
	if errs := ra.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "artifact validation: %s\n", e)
		}
	}
	printSummary(&ra.Metrics, ra.Cases)
	if summary {
		b, _ := json.MarshalIndent(ra.Manifest, "", "  ")
		fmt.Println(string(b))
	}
	if out := fv(vals, "out"); out != "" {
		var b strings.Builder
		fmt.Fprintf(&b, "# ARTEX v5 benchmark report ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â %s\n\n", ra.Manifest.RunID)
		fmt.Fprintf(&b, "- mode: %s, suite: %s@%s, version: %s\n", ra.Manifest.Mode, ra.Manifest.BenchmarkSuite, ra.Manifest.SuiteVersion, ra.Manifest.Version)
		fmt.Fprintf(&b, "- git head: %s\n\n", ra.Manifest.GitHead)
		fmt.Fprintf(&b, "| case | status | TP | FP | TN | FN | precision | recall | evidence |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, c := range ra.Cases {
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %s | %s | %s |\n",
				c.CaseID, c.Status, c.Metrics.TP, c.Metrics.FP, c.Metrics.TN, c.Metrics.FN,
				metricText(c.Metrics, "precision", c.Metrics.Precision),
				metricText(c.Metrics, "recall", c.Metrics.Recall),
				metricText(c.Metrics, "evidence_validity_rate", c.Metrics.EvidenceValidityRate))
		}
		_ = os.WriteFile(out, []byte(b.String()), 0o600)
		fmt.Printf("report written: %s\n", out)
	}
	return 0
}

func printSummary(sm *SuiteMetrics, cases []CaseMetrics) {
	fmt.Printf("suite=%s mode=%s cases=%d\n", sm.SuiteID, sm.Mode, len(cases))
	mi := sm.Micro
	fmt.Printf("micro: TP=%d FP=%d TN=%d FN=%d precision=%s recall=%s f1=%s specificity=%s\n",
		mi.TP, mi.FP, mi.TN, mi.FN,
		metricText(mi, "precision", mi.Precision), metricText(mi, "recall", mi.Recall),
		metricText(mi, "f1", mi.F1), metricText(mi, "specificity", mi.Specificity))
	if len(mi.UndefinedMetrics) > 0 {
		fmt.Printf("  undefined micro metrics (zero denominator, NOT zero): %s\n", strings.Join(mi.UndefinedMetrics, ", "))
	}
	ma := sm.Macro
	fmt.Printf("macro: precision=%s (n=%d) recall=%s (n=%d) f1=%s (n=%d) specificity=%s (n=%d)\n",
		fmtOpt(ma.Precision, ma.PrecisionCases), ma.PrecisionCases,
		fmtOpt(ma.Recall, ma.RecallCases), ma.RecallCases,
		fmtOpt(ma.F1, ma.F1Cases), ma.F1Cases,
		fmtOpt(ma.Specificity, ma.SpecificityCases), ma.SpecificityCases)
	fmt.Printf("case completion: %d/%d (%.1f%%) evidence validity: %s finding evidence coverage: %s\n",
		sm.CaseCompletionCount, len(cases), mi.CaseCompletionRate*100,
		metricText(mi, "evidence_validity_rate", mi.EvidenceValidityRate),
		metricText(mi, "finding_evidence_coverage", mi.FindingEvidenceCoverage))
	fmt.Printf("reliability: tasks=%d completed, failed=%d timed_out=%d incomplete=%d, tools invoked=%d failed=%d, evidence-check failures=%d\n",
		sm.Reliability.TasksCompleted, sm.Reliability.TasksFailed, sm.Reliability.TasksTimedOut,
		sm.Reliability.IncompleteResults, sm.Reliability.ToolInvocations, sm.Reliability.ToolFailures, sm.Reliability.EvidenceValidationFailures)
	var dedup DedupMetrics
	for _, c := range cases {
		dedup.Submissions += c.Dedup.Submissions
		dedup.New += c.Dedup.New
		dedup.Duplicates += c.Dedup.Duplicates
		dedup.EvidenceAttachments += c.Dedup.EvidenceAttachments
		dedup.Conflicts += c.Dedup.Conflicts
		dedup.Errors += c.Dedup.Errors
	}
	fmt.Printf("finding dedup: submissions=%d new=%d duplicates=%d evidence_attached=%d db_conflicts=%d errors=%d\n",
		dedup.Submissions, dedup.New, dedup.Duplicates, dedup.EvidenceAttachments, dedup.Conflicts, dedup.Errors)
	if sm.ModelUsage.Calls > 0 {
		fmt.Printf("model usage: calls=%d input=%d output=%d total=%d provider_errors=%d (usage_metadata_available=%v)\n",
			sm.ModelUsage.Calls, sm.ModelUsage.InputTokens, sm.ModelUsage.OutputTokens, sm.ModelUsage.TotalTokens, sm.ModelUsage.ProviderErrors, sm.ModelUsage.UsageMetadataAvailable)
	}
	if t := sm.Timings.TotalTaskDuration; t.Count > 0 {
		fmt.Printf("timings: total=%s planner=%s worker=%s tool=%s evval=%s findval=%s\n",
			fmtDur(t.Mean), fmtDur(sm.Timings.PlannerModelTime.Mean), fmtDur(sm.Timings.WorkerModelTime.Mean),
			fmtDur(sm.Timings.ToolExecutionTime.Mean), fmtDur(sm.Timings.EvidenceValidationTime.Mean), fmtDur(sm.Timings.FindingValidationTime.Mean))
	}
	for _, c := range cases {
		fmt.Printf("  case=%-40s status=%-11s TP=%d FP=%d TN=%d FN=%d evidence=%.2f tools=%d/%d dur=%s\n",
			c.CaseID, c.Status, c.Metrics.TP, c.Metrics.FP, c.Metrics.TN, c.Metrics.FN, c.Metrics.EvidenceValidityRate, c.ToolInvocations, c.ToolFailures, fmtDur(c.Timings.TotalTaskDuration.Mean))
	}
}

func fmtDur(ms float64) string { return fmt.Sprintf("%.0fms", ms) }

// cmdRunPlanning runs a planning suite through the planning runner. Modes:
//
//	offline ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â real Planner.Plan path (scripted provider, real add_intent tool)
//	legacy  ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â pre-IX.2.2 write path (AddNode), for a reproducible before/after
func cmdRunPlanning(s *PlanningSuite, mode, dsn, outDir, seedRaw string) int {
	if mode == "" {
		mode = "offline"
	}
	if mode != "offline" && mode != "legacy" {
		fmt.Fprintf(os.Stderr, "planning suites support -mode offline|legacy (got %q)\n", mode)
		return 2
	}
	if errs := s.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "validation: %s\n", e)
		}
		return 2
	}
	if dsn == "" {
		dsn = os.Getenv("ARTEX_PG_DSN")
	}
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "no DSN: pass -dsn or set ARTEX_PG_DSN (must be a disposable benchmark DB)")
		return 2
	}
	dir := outDir
	if dir == "" {
		dir = filepath.Join("benchmark-artifacts", NewRunID(mode))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "artifact dir: %v\n", err)
		return 2
	}
	seed := time.Now().UnixNano()
	if seedRaw != "" {
		if v, err := strconv.ParseInt(seedRaw, 10, 64); err == nil {
			seed = v
		}
	}
	_ = os.Setenv("ARTEX_PG_DSN", dsn)
	runner, err := NewPlanningRunner(dir, mode == "legacy")
	if err != nil {
		fmt.Fprintf(os.Stderr, "planning runner: %v\n", err)
		return 2
	}
	defer runner.Close()

	art := runner.RunSuite(context.Background(), s, seed, time.Now().UTC())
	path := filepath.Join(dir, "planning_run.json")
	if err := art.Save(path); err != nil {
		fmt.Fprintf(os.Stderr, "save artifact: %v\n", err)
		return 2
	}
	fmt.Print(art.Summary())
	fmt.Printf("\nartifact: %s\n", path)
	if art.Metrics.Passed != art.Metrics.MeasuredCases {
		fmt.Println("status: FAIL ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â planning ground truth not satisfied (see artifact)")
		return 1
	}
	fmt.Println("status: OK ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â all measured planning cases satisfied ground truth")
	return 0
}

// cmdRunLive executes the synthetic-lab suite against a real configured
// provider. It refuses to start without an explicit opt-in and a configured
// budget, prints the active model identity (never secrets) and limits first,
// stops on budget exhaustion, and writes one artifact per repetition plus a
// per-case consistency summary.
func cmdRunLive(suite *Suite, mode, dsn, outDir, seedRaw string, repetitions, flagMaxCalls, flagTotalCalls, flagMaxTokens int, flagTokenMode string) int {
	if mode != "live" {
		fmt.Fprintf(os.Stderr, "live suite %s requires -mode live (got %q); offline scripted runs are never labeled live\n", suite.SuiteID, mode)
		return 2
	}
	if repetitions <= 0 {
		repetitions = 1
	}
	maxCalls, maxTotalCalls, maxTokens, gerr := LiveGate(envGet, flagMaxCalls, flagTotalCalls, flagMaxTokens)
	if gerr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", gerr)
		return 2
	}
	if errs := suite.Validate(); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "validation: %s\n", e)
		}
		return 2
	}
	if dsn == "" {
		dsn = os.Getenv("ARTEX_PG_DSN")
	}
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "no DSN: pass -dsn or set ARTEX_PG_DSN (must be a disposable benchmark DB)")
		return 2
	}
	outDir0 := outDir
	if outDir0 == "" {
		outDir0 = filepath.Join("benchmark-artifacts", NewRunID("live"))
	}
	if err := os.MkdirAll(outDir0, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "artifact dir: %v\n", err)
		return 2
	}
	seed := time.Now().UnixNano()
	if seedRaw != "" {
		if v, err := strconv.ParseInt(seedRaw, 10, 64); err == nil {
			seed = v
		}
	}
	_ = os.Setenv("ARTEX_PG_DSN", dsn)
	_, configFP, redactions := EnvironmentSnapshot()
	gitHead := gitOutput("rev-parse", "HEAD")
	worktreeFingerprint := gitOutput("status", "--short")

	runner, err := NewLiveRunner(outDir0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "live runner: %v\n", err)
		return 2
	}
	defer runner.Close()

	prov, profName, model, provFormat, lerr := LiveProvider(runner.pg)
	if lerr != nil || prov == nil {
		fmt.Fprintf(os.Stderr, "live provider unavailable: %v\nNo default llm_profile is configured; live execution remains pending (offline suites are unaffected).\n", lerr)
		return 2
	}
	runner.SetProvider(prov)

	fmt.Printf("LIVE benchmark starting\n")
	fmt.Printf("  suite=%s mode=live fixtures=%s repetitions=%d cases=%d\n", suite.SuiteID, lab.Version, repetitions, len(suite.Cases))
	fmt.Printf("  provider profile=%s model=%s (secret never printed)\n", profName, model)
	fmt.Printf("  budget: max_provider_calls_per_case=%d max_provider_calls_total=%d max_total_tokens=%d\n", maxCalls, maxTotalCalls, maxTokens)
	fmt.Printf("  targets: loopback synthetic fixtures only (127.0.0.1, ephemeral ports)\n")

	tokenMode, merr := TokenModeFromEnv(envGet, flagTokenMode)
	if merr != nil {
		fmt.Fprintf(os.Stderr, "%v`n", merr)
		return 2
	}
	budget := &Budget{MaxCallsPerCase: maxCalls, MaxCallsTotal: maxTotalCalls, MaxTotalTokens: maxTokens, TokenMode: tokenMode, ProviderFormat: provFormat}
	if cerr := budget.CheckStrictSupport(); cerr != nil {
		fmt.Fprintf(os.Stderr, "%v`n", cerr)
		return 2
	}
	// Per-case execution limits from case data are honored by RunLiveCase
	// (fixture requests, tool invocations, timeout); provider calls/tokens by
	// the budget wrapper.

	type repSummary struct {
		RunID       string `json:"run_id"`
		Rep         int    `json:"rep"`
		TP          int    `json:"tp"`
		FP          int    `json:"fp"`
		TN          int    `json:"tn"`
		FN          int    `json:"fn"`
		Completed   int    `json:"completed_cases"`
		Calls       int    `json:"provider_calls"`       // delta for this repetition only
		Tokens      int    `json:"tokens"`               // delta for this repetition only
		Rejected    int    `json:"rejected_calls"`       // delta for this repetition only
		TotalCalls  int    `json:"total_provider_calls"` // cumulative at repetition end
		TotalTokens int    `json:"total_tokens"`         // cumulative at repetition end
		Stopped     bool   `json:"budget_stopped"`
	}
	var summaries []repSummary
	// Per-case detection consistency across repetitions.
	detected := map[string]int{}
	completed := map[string]int{}
	allOK := true
	runStart := time.Now().UTC()

	for rep := 1; rep <= repetitions; rep++ {
		repStart := budget.Snapshot()
		repDir := outDir0
		if repetitions > 1 {
			repDir = filepath.Join(outDir0, fmt.Sprintf("rep-%d", rep))
			_ = os.MkdirAll(repDir, 0o755)
		}
		results := make([]CaseMetrics, 0, len(suite.Cases))
		stopped := false
		for _, c := range suite.Cases {
			res, rerr := runner.RunLiveCase(context.Background(), c, budget)
			res.ModelUsage.Model = model
			res.ModelUsage.Profile = profName
			if rerr != nil {
				res.Status = "execution_error"
				res.Errors = append(res.Errors, rerr.Error())
			}
			if res.Status != "completed" {
				allOK = false
			}
			if runner.budgetExceeded(&res) {
				stopped = true
				allOK = false
			}
			if res.CM.TP > 0 {
				detected[c.ID]++
			}
			if res.Status == "completed" {
				completed[c.ID]++
			}
			results = append(results, res)
			if stopped {
				fmt.Fprintf(os.Stderr, "budget exhausted during case %s (rep %d); stopping live run (provider calls=%d tokens=%d)\n", c.ID, rep, budget.Calls(), budget.Tokens())
				break
			}
		}
		sm := ComputeSuiteMetrics(suite, results, "live")
		if !liveRunOK(results) {
			allOK = false
		}
		manifest := RunManifest{
			RunID:             NewRunID("live"),
			Mode:              "live",
			Seed:              seed,
			BenchmarkSuite:    suite.SuiteID,
			SuiteVersion:      suite.SuiteVersion,
			FixtureVersion:    lab.Version,
			TokenMode:         string(tokenMode),
			ProviderFormat:    provFormat,
			AccountingMethod:  "conservative-byte-bound+provider-usage",
			ConfigClass:       "norma-adapter",
			Model:             model,
			Cases:             len(results),
			Version:           server.BuildVersion,
			Os:                runtime.GOOS,
			Arch:              runtime.GOARCH,
			GoVersion:         runtime.Version(),
			ExecutionMode:     "benchmark-live-runner",
			StartedAt:         runStart,
			FinishedAt:        time.Now().UTC(),
			DurationSecs:      time.Since(runStart).Seconds(),
			ConfigFingerprint: configFP,
			Redactions:        redactions,
			GitHead:           gitHead,
			TreeFingerprint:   worktreeFingerprint,
			WorktreeEntries:   len(strings.Split(worktreeFingerprint, "\n")),
		}
		art := RunArtifact{Manifest: manifest, Metrics: sm, Cases: results}
		if errs := art.Validate(); len(errs) > 0 {
			for _, e := range errs {
				fmt.Fprintf(os.Stderr, "artifact validation: %s\n", e)
			}
			return 2
		}
		artifactPath := filepath.Join(repDir, "run.json")
		if err := art.Save(artifactPath); err != nil {
			fmt.Fprintf(os.Stderr, "save artifact: %v\n", err)
			return 2
		}
		fmt.Printf("rep %d/%d artifact: %s\n", rep, repetitions, artifactPath)
		printSummary(&sm, results)
		repDelta := repStart.DeltaSince(budget)
		completedCases := 0
		for _, c := range results {
			if c.Status == "completed" {
				completedCases++
			}
		}
		summaries = append(summaries, repSummary{
			RunID: manifest.RunID, Rep: rep,
			TP: sm.Micro.TP, FP: sm.Micro.FP, TN: sm.Micro.TN, FN: sm.Micro.FN,
			Completed: completedCases,
			Calls:     repDelta.Calls, Tokens: repDelta.Tokens, Rejected: repDelta.Rejected,
			TotalCalls: budget.Calls(), TotalTokens: budget.Tokens(), Stopped: stopped,
		})
		if stopped {
			break
		}
	}

	// Consistency summary (exploratory: N is tiny; no statistical claims).
	fmt.Println("\ndetection consistency (completed/TP across repetitions):")
	for _, c := range suite.Cases {
		fmt.Printf("  case=%-28s tp_in_%d/%d completed_%d/%d\n", c.ID, detected[c.ID], repetitions, completed[c.ID], repetitions)
	}
	summaryPath := filepath.Join(outDir0, "repetitions.json")
	if b, err := json.MarshalIndent(map[string]any{
		"suite": suite.SuiteID, "fixture_version": lab.Version, "model": model,
		"repetitions": summaries,
	}, "", "  "); err == nil {
		_ = os.WriteFile(summaryPath, append(b, '\n'), 0o600)
		fmt.Printf("repetitions summary: %s\n", summaryPath)
	}
	if !allOK {
		fmt.Println("status: INCOMPLETE ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â some cases did not complete or budget was exhausted (see artifacts)")
		return 1
	}
	fmt.Println("status: OK ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â all live cases completed")
	return 0
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// metricText renders a ratio, distinguishing an undefined metric from a
// measured zero.
func metricText(m Metrics, name string, v float64) string {
	if !isDefined(m, name) {
		return "undefined"
	}
	return fmt.Sprintf("%.3f", v)
}

// fmtOpt renders a macro average, "-" when no case contributed.
func fmtOpt(v float64, n int) string {
	if n == 0 {
		return "undefined"
	}
	return fmt.Sprintf("%.3f", v)
}

// liveRunOK reports whether every live case completed without a token-budget
// breach, incomplete evidence collection, or a cleanup failure. A run with any
// of those is never reported as OK.
func liveRunOK(results []CaseMetrics) bool {
	for _, c := range results {
		if c.Status != "completed" || c.BudgetBreach != nil || c.CleanupStatus == "failed" {
			return false
		}
		if c.CollectionState != "" && c.CollectionState != "complete" {
			return false
		}
	}
	return true
}
