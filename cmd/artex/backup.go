package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/backup"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// cmdBackup implements `artex backup`. It is an operator command: running it
// requires shell access to the host and the configured database credentials,
// which is the admin boundary — there is deliberately no HTTP endpoint.
//
// The archive contains secrets (password hashes, API keys, traffic bodies,
// jwt.key) and is not encrypted. See the backup package documentation.
func cmdBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	out := fs.String("o", "", "output archive path (default artex-backup-<UTC timestamp>.tar.gz; must not exist)")
	dataDir := fs.String("data", filepath.Join(config.BaseDir(), "data"), "data directory to include")
	dbOnly := fs.Bool("db-only", false, "back up only the database (no data dir, skills, or jwt.key)")
	includeConfig := fs.Bool("include-config", false, "also include config.json (contains the database password)")
	noJWTKey := fs.Bool("no-jwt-key", false, "exclude jwt.key (restored sessions will be invalidated)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "backup: unexpected arguments %v\n", fs.Args())
		return 2
	}
	dsn, source, err := db.DSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup:", err)
		return 1
	}
	output := *out
	if output == "" {
		output = "artex-backup-" + time.Now().UTC().Format("20060102-150405") + ".tar.gz"
	}
	opts := backup.CreateOptions{
		OutputPath:        output,
		ArtexVersion:      version,
		SourceDSNRedacted: config.Redact(dsn),
		Exporter:          &backup.PG{DSN: dsn},
	}
	if !*dbOnly {
		opts.DataDir = *dataDir
		opts.SkillsDir = config.SkillDir()
		if !*noJWTKey {
			opts.JWTKeyPath = filepath.Join(config.BaseDir(), "jwt.key")
		}
	}
	if *includeConfig {
		opts.ConfigPath = config.Path()
	}
	fmt.Printf("backing up database (%s, %s)%s\n", source, config.Redact(dsn),
		map[bool]string{true: "", false: " + data dir " + *dataDir}[*dbOnly])
	fmt.Println("note: database export is a consistent snapshot; stop the server first for an exact database/file match")
	res, err := backup.Create(context.Background(), opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup failed:", err)
		return 1
	}
	for _, w := range res.Warnings {
		fmt.Println("warning:", w)
	}
	for _, s := range res.Manifest.Skipped {
		fmt.Println("skipped:", s)
	}
	fmt.Print(res.Manifest.Summary())
	fmt.Printf("archive: %s (mode 0600)\n", res.Path)
	fmt.Println("WARNING: this archive contains secrets (password hashes, API keys, traffic, jwt.key) and is NOT encrypted.")
	fmt.Println("Store it like a credential; encrypt it (e.g. age/gpg) before copying it off this host.")
	return 0
}

// cmdRestore implements `artex restore`. Restore is guarded: the archive is
// verified (checksums, manifest, schema compatibility) before anything is
// written, -yes confirmation is required, and a non-empty target needs
// -force. Stop the server before restoring.
func cmdRestore(args []string) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDir := fs.String("data", filepath.Join(config.BaseDir(), "data"), "data directory destination")
	force := fs.Bool("force", false, "overwrite a non-empty target (truncate archive tables, overwrite files)")
	yes := fs.Bool("yes", false, "confirm the restore (required; without it only the plan is shown)")
	verifyOnly := fs.Bool("verify-only", false, "verify archive checksums/manifest/schema and print the summary, writing nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: artex restore [-data DIR] [-force] -yes ARCHIVE.tar.gz")
		return 2
	}
	archive := fs.Arg(0)
	m, err := backup.Verify(archive)
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore:", err)
		return 1
	}
	fmt.Print(m.Summary())
	if err := backup.CheckSchemaCompat(m); err != nil {
		fmt.Fprintln(os.Stderr, "restore refused:", err)
		return 1
	}
	if *verifyOnly {
		fmt.Println("archive verified OK (checksums, manifest, schema compatibility); nothing written")
		return 0
	}
	dsn, source, err := db.DSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore:", err)
		return 1
	}
	fmt.Printf("target database: %s (%s)\ntarget data dir: %s\n", source, config.Redact(dsn), *dataDir)
	if !*yes {
		fmt.Println("plan only: re-run with -yes to restore (add -force if the target is not empty). Stop the server first.")
		return 1
	}
	res, err := backup.Restore(context.Background(), backup.RestoreOptions{
		ArchivePath: archive,
		DataDir:     *dataDir,
		SkillsDir:   config.SkillDir(),
		JWTKeyPath:  filepath.Join(config.BaseDir(), "jwt.key"),
		ConfigPath:  config.Path(),
		Confirm:     *yes,
		Force:       *force,
		Importer:    &backup.PG{DSN: dsn},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore failed:", err)
		return 1
	}
	for _, w := range res.Warnings {
		fmt.Println("warning:", w)
	}
	fmt.Println("restore complete. Start the server; it will record/upgrade the schema version on startup.")
	return 0
}
