package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/atbe/subhop/internal/agy"
	"github.com/atbe/subhop/internal/claude"
	"github.com/atbe/subhop/internal/cli"
	"github.com/atbe/subhop/internal/codex"
	"github.com/atbe/subhop/internal/config"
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
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: open vault: %v\n", err)
		return 1
	}
	defer func() { _ = vault.Close() }()

	claudeProv := claude.New(paths, vault, settings)
	claudeProv.SetVersion(build.Version)
	codexProv := codex.New(paths, vault, settings)
	codexProv.SetVersion(build.Version)
	reg := provider.NewRegistry(
		claudeProv,
		agy.New(paths, vault, settings),
		codexProv,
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
