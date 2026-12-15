package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/telemetry"
)

// cmdDiagnostics implements the `artex diagnostics` subcommands (Gate I4).
//
// Commands (candidate, still mirroring `benchmark` dispatch style):
//
//	artex diagnostics summary [-dir DIR]
//	artex diagnostics run      <run_id> [-dir DIR]
//	artex diagnostics task     <task_id> [-dir DIR]
//	artex diagnostics metrics  [-dir DIR]
func cmdDiagnostics(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Println("Usage:\n  artex diagnostics summary [-dir DIR]\n  artex diagnostics run <run_id> [-dir DIR]\n  artex diagnostics task <task_id> [-dir DIR]\n  artex diagnostics metrics [-dir DIR]")
		return 0
	}
	switch args[0] {
	case "summary":
		return cmdDiagnosticsSummary(args[1:])
	case "run":
		return cmdDiagnosticsFilter(args[1:], "run")
	case "task":
		return cmdDiagnosticsFilter(args[1:], "task")
	case "metrics":
		return cmdDiagnosticsMetrics(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown diagnostics command: %s\n", args[0])
		return 2
	}
}

// splitDirArg removes `-dir DIR` / `-dir=DIR` from args and returns the
// remaining positional arguments plus the directory (if one was given).
// Parsing only the subcommand's own arguments (never os.Args) is what makes
// `artex diagnostics summary -dir X` actually honour X.
func splitDirArg(args []string) (rest []string, dir string, have bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-dir" && i+1 < len(args):
			dir, have = args[i+1], true
			i++
		case strings.HasPrefix(a, "-dir="):
			dir, have = strings.TrimPrefix(a, "-dir="), true
		default:
			rest = append(rest, a)
		}
	}
	return rest, dir, have
}

// diagnosticsDir resolves the telemetry dir with the precedence
// -dir flag > ARTEX_TELEMETRY_DIR > default: an explicit flag beats the
// ambient environment.
func diagnosticsDir(args []string) (rest []string, dir string) {
	rest, flagDir, have := splitDirArg(args)
	if have {
		return rest, flagDir
	}
	return rest, defaultTelemetryDir()
}

func cmdDiagnosticsSummary(args []string) int {
	_, dir := diagnosticsDir(args)
	evs, err := telemetry.ReadEvents(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read events: %v\n", err)
		return 2
	}
	counts := map[string]int{}
	for _, e := range evs {
		counts[string(e.EventType)]++
	}
	out := map[string]any{
		"dir":          dir,
		"events_total": len(evs),
		"by_type":      counts,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return 0
}

func cmdDiagnosticsFilter(args []string, what string) int {
	rest, dir := diagnosticsDir(args)
	id := ""
	if len(rest) > 0 {
		id = rest[0]
	}
	evs, err := telemetry.ReadEvents(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read events: %v\n", err)
		return 2
	}
	for _, e := range evs {
		v := e.RunID
		if what == "task" {
			v = e.TaskID
		}
		if v == id || (id == "" && v != "") {
			b, _ := json.MarshalIndent(e, "", "  ")
			fmt.Println(string(b))
		}
	}
	return 0
}

func cmdDiagnosticsMetrics(args []string) int {
	_, dir := diagnosticsDir(args)
	// Snapshot the process registry if enabled; otherwise there is nothing to read.
	reg := telemetry.DefaultRegistry()
	snap := reg.Snapshot()
	if len(snap) == 0 {
		if _, err := telemetry.ReadEvents(dir); err != nil {
			fmt.Fprintf(os.Stderr, "read events: %v\n", err)
			return 2
		}
		fmt.Println("(no in-process metrics; run with telemetry enabled)")
	}
	b, _ := json.MarshalIndent(snap, "", "  ")
	fmt.Println(string(b))
	return 0
}

func defaultTelemetryDir() string {
	if v := os.Getenv("ARTEX_TELEMETRY_DIR"); v != "" {
		return v
	}
	return "data/telemetry"
}
