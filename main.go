package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/atbe/subhop/internal/agy"
	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/cli"
	"github.com/atbe/subhop/internal/codex"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/grok"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

// Build metadata injected via -ldflags "-X main.Version=vX.Y.Z -X main.Commit=... -X main.Date=...".
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// isReadOnlyCommand reports whether args invoke a strictly read-only command
// (including `doctor` without `--fix` and `doctor --fix --dry-run`) so OpenVaultReadOnly
// avoids creating directories, tightening permissions, or writing encryption.key.
func isReadOnlyCommand(args []string) bool {
	i := 0
	for i < len(args) {
		switch args[i] {
		case "--json", "--no-color", "--color", "--quiet", "-q":
			i++
		default:
			goto foundCmd
		}
	}
foundCmd:
	if i >= len(args) {
		return false
	}
	cmd := args[i]
	rest := args[i+1:]
	switch cmd {
	case "-h", "--help", "help", "-v", "--version", "version", "statusline", "whoami", "current", "active", "completion", "shell-init", "__complete", "__complete-accounts":
		return true
	case "doctor":
		hasFix := false
		hasDryRun := false
		for _, a := range rest {
			switch a {
			case "--fix":
				hasFix = true
			case "--dry-run":
				hasDryRun = true
			}
		}
		return !hasFix || hasDryRun
	case "config":
		if len(rest) > 0 && strings.EqualFold(rest[0], "get") {
			return true
		}
		for _, a := range rest {
			if a == "--init" || strings.EqualFold(a, "set") {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	build := config.RuntimeBuildInfo(Version, Commit, Date)
	paths, err := config.ResolvePaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	settings, err := config.LoadSettings(paths.ConfigFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: load settings: %v\n", err)
		return 1
	}
	var vault *store.Vault
	if isReadOnlyCommand(args) {
		vault, err = store.OpenVaultReadOnly(paths, settings)
	} else {
		vault, err = store.OpenVault(paths, settings)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: open vault: %v\n", err)
		return 1
	}
	defer func() { _ = vault.Close() }()

	claudeProv := claude.New(paths, vault, settings)
	claudeProv.SetVersion(build.Version)
	codexProv := codex.New(paths, vault, settings)
	codexProv.SetVersion(build.Version)
	grokProv := grok.New(paths, vault, settings)
	grokProv.SetVersion(build.Version)
	reg := provider.NewRegistry(
		claudeProv,
		agy.New(paths, vault, settings),
		codexProv,
		grokProv,
	)

	app := &cli.App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: reg,
		Cache:    provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		Build:    build,
	}
	return cli.Run(ctx, app, args)
}
