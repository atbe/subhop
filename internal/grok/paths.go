package grok

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	ProviderName = "grok"
)

// GrokPaths holds resolved filesystem locations for Grok CLI.
type GrokPaths struct {
	GrokHome           string
	AuthFile           string
	AuthLockFile       string
	ConfigFile         string
	SubTokenFile       string
	SubRouteFile       string
	ActiveSessionsFile string
}

// ResolveGrokPaths resolves Grok CLI paths from GROK_HOME (or ~/.grok).
func ResolveGrokPaths(home string, envLookup func(string) (string, bool)) GrokPaths {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	grokHome := ""
	if v, ok := envLookup("GROK_HOME"); ok {
		grokHome = expandTildePath(home, strings.TrimSpace(v))
	}
	if grokHome == "" {
		grokHome = filepath.Join(home, ".grok")
	}
	grokHome = filepath.Clean(grokHome)
	return GrokPaths{
		GrokHome:           grokHome,
		AuthFile:           filepath.Join(grokHome, "auth.json"),
		AuthLockFile:       filepath.Join(grokHome, "auth.json.lock"),
		ConfigFile:         filepath.Join(grokHome, "config.toml"),
		SubTokenFile:       filepath.Join(grokHome, "auth-xai-subscription-token.json"),
		SubRouteFile:       filepath.Join(grokHome, "xai-subscription-route.json"),
		ActiveSessionsFile: filepath.Join(grokHome, "active_sessions.json"),
	}
}

func expandTildePath(home, p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:])
	}
	return p
}
