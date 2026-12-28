// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/benchmark"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
	"github.com/Autumn-27/artex/telemetry"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	// Subcommands run and exit without starting the backend. They dispatch
	// before flag parsing so their own flags are theirs alone.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "benchmark": // `artex benchmark list|validate|run|compare|report`
			return benchmark.Run(os.Args[2:])
		case "diagnostics": // `artex diagnostics summary|run|task|metrics`
			return cmdDiagnostics(os.Args[2:])
		case "backup": // `artex backup [-o FILE] [-data DIR] [-db-only]`
			return cmdBackup(os.Args[2:])
		case "restore": // `artex restore [-force] -yes ARCHIVE`
			return cmdRestore(os.Args[2:])
		}
	}
	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address (loopback by default; a wider bind needs ARTEX_ALLOW_NONLOOPBACK_BIND=1)")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable; a wider bind needs ARTEX_ALLOW_NONLOOPBACK_BIND=1)")
	)
	flag.Parse()

	// Z1 — least privilege: neither listener is exposed past loopback without an
	// explicit operator decision (see bind_policy.go).
	if err := checkBindPolicy("API server", *addr); err != nil {
		fmt.Fprintln(os.Stderr, "startup refused:", err)
		return 1
	}
	if *proxy != "" {
		if err := checkBindPolicy("traffic recording proxy", *proxy); err != nil {
			fmt.Fprintln(os.Stderr, "startup refused:", err)
			return 1
		}
	}

	// The data dir is served by the workspace file manager. It must never be
	// the base dir itself, or config.json / jwt.key become browsable.
	if err := validateDataDir(*dataDir, config.BaseDir()); err != nil {
		fmt.Fprintln(os.Stderr, "startup refused:", err)
		return 1
	}

	// Enable process-wide telemetry (Phase IX.2.3) when a dir is configured.
	if d := os.Getenv("ARTEX_TELEMETRY_DIR"); d != "" {
		telemetry.Enable(d)
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	// Phase 2.2.1 — trusted read roots for the LLM file tools. The skill root is
	// always readable; read_roots / ARTEX_READ_ROOTS add operator-approved source
	// trees. Neither is derived from an agent or tool argument.
	agent.SetSkillReadRoot(skillDir)
	agent.SetOperatorReadRoots(config.ReadRoots())
	log.Printf("[config] file-tool read roots: skill=%s extra=%v", skillDir, config.ReadRoots())
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No ReadTimeout/WriteTimeout: SSE streams and multi-hundred-MB uploads
		// are legitimate long-lived requests, and a blanket deadline would cut
		// them. Idle and header size are still bounded.
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20, // 1 MiB of request headers
	}

	go func() {
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	// A second signal during shutdown means "exit now": the bounded waits
	// below are the graceful path, this is the operator override. Registered
	// only once shutdown begins so the first signal is not replayed into it.
	forceCh := make(chan os.Signal, 1)
	signal.Notify(forceCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-forceCh
		log.Println("[shutdown] second signal received; exiting immediately")
		os.Exit(1)
	}()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		// A timed-out drain must be visible, not silently ignored: force the
		// listener and connections closed and record that some handlers may
		// still be finishing after this point.
		log.Printf("[shutdown] HTTP drain did not finish: %v; forcing close", err)
		_ = httpSrv.Close()
	}
	// Propagate cancellation explicitly, then join every tracked server-owned
	// worker before the deferred Manager.Close releases PostgreSQL and traffic.
	shutdown(agent.AbortShutdown)
	// Bounded join: a routine stuck past the deadline is logged and left
	// behind rather than hanging exit forever (the DB statement timeout
	// bounds the common stuck-query case well inside this budget).
	if !srv.WaitTimeout(30 * time.Second) {
		log.Println("[shutdown] background workers did not settle within 30s; exiting anyway")
	}
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
