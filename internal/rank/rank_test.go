package rank

import (
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func ptrFloat(v float64) *float64 { return &v }
func ptrTime(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}

func TestParseStrategy(t *testing.T) {
	cases := []struct {
		in   string
		want Strategy
		err  bool
	}{
		{"", StrategyMostHeadroom, false},
		{"most-headroom", StrategyMostHeadroom, false},
		{"MOST-HEADROOM", StrategyMostHeadroom, false},
		{"weekly-first", StrategyWeeklyFirst, false},
		{"5h-first", Strategy5hFirst, false},
		{"priority-weekly-first", StrategyPriorityWeeklyFirst, false},
		{"PRIORITY-WEEKLY-FIRST", StrategyPriorityWeeklyFirst, false},
		{"random", "", true},
	}
	for _, tc := range cases {
		got, err := ParseStrategy(tc.in)
		if tc.err && err == nil {
			t.Fatalf("ParseStrategy(%q) expected error", tc.in)
		}
		if !tc.err && (err != nil || got != tc.want) {
			t.Fatalf("ParseStrategy(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestSelectBestStrategiesAndSafetyFilters(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	accts := []store.AccountRecord{
		{ID: "a_quar", Provider: "agy", Alias: "quar", Email: "quar@example.com", Quarantined: true},
		{ID: "a_dis", Provider: "agy", Alias: "dis", Email: "dis@example.com", Disabled: true},
		{ID: "a_auth", Provider: "agy", Alias: "auth", Email: "auth@example.com"},
		{ID: "a_low", Provider: "agy", Alias: "low", Email: "low@example.com"},
		{ID: "a_high", Provider: "agy", Alias: "high", Email: "high@example.com"},
		{ID: "a_week", Provider: "agy", Alias: "week", Email: "week@example.com"},
		{ID: "a_five", Provider: "agy", Alias: "five", Email: "five@example.com"},
	}

	quotas := map[string]provider.QuotaSnapshot{
		"a_quar": {
			Provider: "agy", AccountID: "a_quar", BindingRemPct: ptrFloat(100),
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 100, ResetsAt: ptrTime(now.Add(1 * time.Hour))},
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 100, ResetsAt: ptrTime(now.Add(2 * time.Hour))},
			},
		},
		"a_dis": {
			Provider: "agy", AccountID: "a_dis", BindingRemPct: ptrFloat(100),
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 100, ResetsAt: ptrTime(now.Add(1 * time.Hour))},
			},
		},
		"a_auth": {
			Provider: "agy", AccountID: "a_auth", Error: "HTTP 401 invalid_grant re-login required", Stale: true,
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 99, ResetsAt: ptrTime(now.Add(1 * time.Hour))},
			},
		},
		"a_low": {
			Provider: "agy", AccountID: "a_low", BindingRemPct: ptrFloat(5),
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 5, ResetsAt: ptrTime(now.Add(10 * time.Minute))},
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 5, ResetsAt: ptrTime(now.Add(30 * time.Minute))},
			},
		},
		"a_high": {
			Provider: "agy", AccountID: "a_high", BindingRemPct: ptrFloat(92),
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 92, ResetsAt: ptrTime(now.Add(4 * time.Hour))},
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 95, ResetsAt: ptrTime(now.Add(6 * 24 * time.Hour))},
			},
		},
		"a_week": {
			Provider: "agy", AccountID: "a_week", BindingRemPct: ptrFloat(40),
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 40, ResetsAt: ptrTime(now.Add(3 * time.Hour))},
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 50, ResetsAt: ptrTime(now.Add(6 * time.Hour))},
			},
		},
		"a_five": {
			Provider: "agy", AccountID: "a_five", BindingRemPct: ptrFloat(30),
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 30, ResetsAt: ptrTime(now.Add(25 * time.Minute))},
				{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 80, ResetsAt: ptrTime(now.Add(5 * 24 * time.Hour))},
			},
		},
	}

	t.Run("most-headroom skips unsafe and picks highest remaining", func(t *testing.T) {
		res := SelectBest("agy", accts, quotas, "a_low", Options{Strategy: StrategyMostHeadroom})
		if !res.Found || res.Best == nil || res.Best.Record.ID != "a_high" {
			t.Fatalf("expected a_high, got %+v", res)
		}
		if res.AlreadyBest {
			t.Fatal("expected AlreadyBest=false")
		}
	})

	t.Run("weekly-first picks soonest weekly reset above min-pct", func(t *testing.T) {
		res := SelectBest("agy", accts, quotas, "a_high", Options{Strategy: StrategyWeeklyFirst})
		if !res.Found || res.Best == nil || res.Best.Record.ID != "a_week" {
			t.Fatalf("expected a_week, got %+v", res)
		}
	})

	t.Run("5h-first picks soonest 5h reset above min-pct", func(t *testing.T) {
		res := SelectBest("agy", accts, quotas, "a_high", Options{Strategy: Strategy5hFirst})
		if !res.Found || res.Best == nil || res.Best.Record.ID != "a_five" {
			t.Fatalf("expected a_five, got %+v", res)
		}
	})

	t.Run("explicit min-pct=0 allows 5% account", func(t *testing.T) {
		res := SelectBest("agy", accts, quotas, "a_high", Options{
			Strategy: Strategy5hFirst,
			MinPct:   0,
			HasMin:   true,
		})
		if !res.Found || res.Best == nil || res.Best.Record.ID != "a_low" {
			t.Fatalf("expected a_low with min-pct=0, got %+v", res)
		}
	})

	t.Run("already best detected cleanly", func(t *testing.T) {
		res := SelectBest("agy", accts, quotas, "a_high", Options{Strategy: StrategyMostHeadroom})
		if !res.Found || !res.AlreadyBest || res.Best.Record.ID != "a_high" {
			t.Fatalf("expected AlreadyBest=true for a_high, got %+v", res)
		}
	})
}

func TestSelectBestBucketMatching(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	accts := []store.AccountRecord{
		{ID: "acct1", Provider: "agy", Email: "one@example.com"},
		{ID: "acct2", Provider: "agy", Email: "two@example.com"},
	}
	quotas := map[string]provider.QuotaSnapshot{
		"acct1": {
			Provider: "agy", AccountID: "acct1",
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 90, ResetsAt: ptrTime(now.Add(2 * time.Hour))},
				{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 10, ResetsAt: ptrTime(now.Add(2 * time.Hour))},
			},
		},
		"acct2": {
			Provider: "agy", AccountID: "acct2",
			Buckets: []provider.Bucket{
				{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 20, ResetsAt: ptrTime(now.Add(2 * time.Hour))},
				{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 85, ResetsAt: ptrTime(now.Add(2 * time.Hour))},
			},
		},
	}

	gem := SelectBest("agy", accts, quotas, "", Options{Bucket: "Gemini"})
	if !gem.Found || gem.Best.Record.ID != "acct1" {
		t.Fatalf("expected acct1 for gemini bucket, got %+v", gem)
	}
	for _, b := range []string{"claude/gpt", "3p", "claude"} {
		res := SelectBest("agy", accts, quotas, "", Options{Bucket: b})
		if !res.Found || res.Best.Record.ID != "acct2" {
			t.Fatalf("expected acct2 for bucket %q, got %+v", b, res)
		}
	}

	// Claude Fable and Codex canonical bucket matching.
	clAccts := []store.AccountRecord{
		{ID: "c1", Provider: "claude", Email: "c1@example.com"},
		{ID: "c2", Provider: "claude", Email: "c2@example.com"},
	}
	clQuotas := map[string]provider.QuotaSnapshot{
		"c1": {
			Provider: "claude", AccountID: "c1",
			Buckets: []provider.Bucket{
				{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 95},
				{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 15},
			},
		},
		"c2": {
			Provider: "claude", AccountID: "c2",
			Buckets: []provider.Bucket{
				{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 50},
				{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 80},
			},
		},
	}
	fable := SelectBest("claude", clAccts, clQuotas, "", Options{Bucket: "fable"})
	if !fable.Found || fable.Best.Record.ID != "c2" {
		t.Fatalf("expected c2 for fable bucket, got %+v", fable)
	}
	codexMatch := FilterBuckets([]provider.Bucket{
		{ID: "codex-5h", Group: "Codex", Window: "5h", RemainingPct: 75},
		{ID: "other", Group: "Other", Window: "5h", RemainingPct: 10},
	}, "codex")
	if len(codexMatch) != 1 || codexMatch[0].ID != "codex-5h" {
		t.Fatalf("expected codex bucket match, got %+v", codexMatch)
	}
}

func TestSelectBestHealthyPreferredOverStaleAndDeterministicTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	t.Run("healthy beats stale-errored even if stale has higher cached pct", func(t *testing.T) {
		accts := []store.AccountRecord{
			{ID: "stale_high", Provider: "claude", Email: "a@example.com"},
			{ID: "healthy_mid", Provider: "claude", Email: "b@example.com"},
		}
		quotas := map[string]provider.QuotaSnapshot{
			"stale_high": {
				Provider: "claude", AccountID: "stale_high", Stale: true, Error: "HTTP 429 rate limited",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 95}},
			},
			"healthy_mid": {
				Provider: "claude", AccountID: "healthy_mid",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 60}},
			},
		}
		res := SelectBest("claude", accts, quotas, "", Options{})
		if !res.Found || res.Best.Record.ID != "healthy_mid" {
			t.Fatalf("expected healthy_mid over stale_high, got %+v", res)
		}
	})

	t.Run("falls back to non-auth stale cached quota if all accounts are rate-limited", func(t *testing.T) {
		accts := []store.AccountRecord{
			{ID: "s1", Provider: "claude", Email: "a@example.com"},
			{ID: "s2", Provider: "claude", Email: "b@example.com"},
		}
		quotas := map[string]provider.QuotaSnapshot{
			"s1": {
				Provider: "claude", AccountID: "s1", Stale: true, Error: "HTTP 429",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 40}},
			},
			"s2": {
				Provider: "claude", AccountID: "s2", Stale: true, Error: "HTTP 429",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 80}},
			},
		}
		res := SelectBest("claude", accts, quotas, "", Options{})
		if !res.Found || res.Best.Record.ID != "s2" {
			t.Fatalf("expected s2 stale fallback, got %+v", res)
		}
	})

	t.Run("tie-breaker order: headroom -> reset -> active -> email", func(t *testing.T) {
		t1 := now.Add(1 * time.Hour)
		t2 := now.Add(2 * time.Hour)
		accts := []store.AccountRecord{
			{ID: "z_later", Provider: "claude", Email: "a@example.com"},
			{ID: "b_email", Provider: "claude", Email: "b@example.com"},
			{ID: "c_active", Provider: "claude", Email: "c@example.com"},
		}
		quotas := map[string]provider.QuotaSnapshot{
			"z_later": {
				Provider: "claude", AccountID: "z_later",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 80, ResetsAt: &t2}},
			},
			"b_email": {
				Provider: "claude", AccountID: "b_email",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 80, ResetsAt: &t1}},
			},
			"c_active": {
				Provider: "claude", AccountID: "c_active",
				Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 80, ResetsAt: &t1}},
			},
		}
		// Active wins tie at same headroom + reset.
		res := SelectBest("claude", accts, quotas, "c_active", Options{})
		if !res.Found || !res.AlreadyBest || res.Best.Record.ID != "c_active" {
			t.Fatalf("expected active account c_active to win tie, got %+v", res)
		}
		// Without active tie, alphabetical email wins (b_email < c_active).
		res2 := SelectBest("claude", accts, quotas, "", Options{})
		if !res2.Found || res2.Best.Record.ID != "b_email" {
			t.Fatalf("expected b_email to win email tie-break, got %+v", res2)
		}
	})

	t.Run("no eligible account returns Found=false cleanly", func(t *testing.T) {
		accts := []store.AccountRecord{
			{ID: "q1", Provider: "agy", Quarantined: true},
			{ID: "e1", Provider: "agy"},
		}
		quotas := map[string]provider.QuotaSnapshot{
			"e1": {Provider: "agy", AccountID: "e1", BindingRemPct: ptrFloat(2)},
		}
		res := SelectBest("agy", accts, quotas, "e1", Options{})
		if res.Found || res.Best != nil {
			t.Fatalf("expected Found=false, got %+v", res)
		}
	})

	t.Run("claude bucket filter respects exhausted account-wide 5h limit", func(t *testing.T) {
		accts := []store.AccountRecord{
			{ID: "c_blocked", Provider: "claude", Email: "a@example.com"},
			{ID: "c_usable", Provider: "claude", Email: "b@example.com"},
		}
		quotas := map[string]provider.QuotaSnapshot{
			"c_blocked": {
				Provider: "claude", AccountID: "c_blocked",
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 0},
					{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 90},
				},
			},
			"c_usable": {
				Provider: "claude", AccountID: "c_usable",
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 50},
					{ID: "7d-fable", Group: "Fable", Window: "weekly", RemainingPct: 40},
				},
			},
		}
		res := SelectBest("claude", accts, quotas, "", Options{Bucket: "fable"})
		if !res.Found || res.Best.Record.ID != "c_usable" {
			t.Fatalf("expected c_usable when c_blocked has 0%% account-wide 5h, got %+v", res)
		}
	})
}

func TestSelectBestPriorityWeeklyFirstAndSelectRotation(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	accts := []store.AccountRecord{
		{ID: "p_dis", Provider: "agy", Email: "dis@example.com", Priority: 1000, Disabled: true},
		{ID: "p_quar", Provider: "agy", Email: "quar@example.com", Priority: 900, Quarantined: true},
		{ID: "p_low_tier", Provider: "agy", Email: "low@example.com", Priority: 10},
		{ID: "p_hi_late", Provider: "agy", Email: "hilate@example.com", Priority: 100},
		{ID: "p_hi_soon", Provider: "agy", Email: "hisoon@example.com", Priority: 100},
	}
	quotas := map[string]provider.QuotaSnapshot{
		"p_dis": {
			Provider: "agy", AccountID: "p_dis",
			Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 100, ResetsAt: ptrTime(now.Add(1 * time.Hour))}},
		},
		"p_quar": {
			Provider: "agy", AccountID: "p_quar",
			Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 100, ResetsAt: ptrTime(now.Add(1 * time.Hour))}},
		},
		"p_low_tier": {
			Provider: "agy", AccountID: "p_low_tier",
			Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 99, ResetsAt: ptrTime(now.Add(30 * time.Minute))}},
		},
		"p_hi_late": {
			Provider: "agy", AccountID: "p_hi_late",
			Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 95, ResetsAt: ptrTime(now.Add(5 * 24 * time.Hour))}},
		},
		"p_hi_soon": {
			Provider: "agy", AccountID: "p_hi_soon",
			Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 40, ResetsAt: ptrTime(now.Add(4 * time.Hour))}},
		},
	}

	// Priority-weekly-first skips disabled/quarantined high-priority accounts, prefers tier 100 over tier 10
	// despite tier 10 having more headroom and sooner reset, and breaks tier-100 ties by soonest weekly reset.
	res := SelectBest("agy", accts, quotas, "p_low_tier", Options{Strategy: StrategyPriorityWeeklyFirst})
	if !res.Found || res.Best == nil || res.Best.Record.ID != "p_hi_soon" {
		t.Fatalf("expected p_hi_soon, got %+v", res)
	}

	// Equal priority + equal weekly reset breaks tie by highest headroom.
	quotas["p_hi_late"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "p_hi_late",
		Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 95, ResetsAt: ptrTime(now.Add(4 * time.Hour))}},
	}
	resTie := SelectBest("agy", accts, quotas, "", Options{Strategy: StrategyPriorityWeeklyFirst})
	if !resTie.Found || resTie.Best.Record.ID != "p_hi_late" {
		t.Fatalf("expected p_hi_late on equal priority+weekly reset headroom tie-break, got %+v", resTie)
	}

	// SelectRotation delegates cleanly to SelectBest (inclusive minBackupPct, threshold check, force, bucket filter).
	rotHealthy := SelectRotation("agy", accts, quotas, "p_low_tier", 10, 25, false, Options{Strategy: StrategyPriorityWeeklyFirst})
	if rotHealthy.ShouldSwitch {
		t.Fatalf("expected healthy active (99%% > 10%%) not to rotate, got %+v", rotHealthy)
	}
	rotForced := SelectRotation("agy", accts, quotas, "p_low_tier", 10, 40, true, Options{Strategy: StrategyPriorityWeeklyFirst})
	if !rotForced.ShouldSwitch || rotForced.TargetID != "p_hi_late" {
		t.Fatalf("expected forced rotation to p_hi_late, got %+v", rotForced)
	}
	// Inclusive min-remaining: exact 40% backup qualifies when minBackupPct=40.
	quotas["p_hi_late"] = provider.QuotaSnapshot{
		Provider: "agy", AccountID: "p_hi_late",
		Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 39, ResetsAt: ptrTime(now.Add(4 * time.Hour))}},
	}
	rotExact := SelectRotation("agy", accts, quotas, "p_low_tier", 10, 40, true, Options{Strategy: StrategyPriorityWeeklyFirst})
	if !rotExact.ShouldSwitch || rotExact.TargetID != "p_hi_soon" || rotExact.TargetRem != 40 {
		t.Fatalf("expected inclusive minBackupPct=40 to select p_hi_soon, got %+v", rotExact)
	}
}

func TestSelectBestAPIKeyLastResort(t *testing.T) {
	accts := []store.AccountRecord{
		{ID: "oauth1", Provider: "claude", Email: "one@example.com", AuthMethod: "claude.ai", Plan: "max"},
		{ID: "oauth2", Provider: "claude", Email: "two@example.com", AuthMethod: "claude.ai", Plan: "pro"},
		{ID: "api1", Provider: "claude", Email: "api-key:11111111", Alias: "api-low", AuthMethod: "api-key", Plan: "api-key", Priority: 10},
		{ID: "api2", Provider: "claude", Email: "api-key:22222222", Alias: "api-high", AuthMethod: "api-key", Plan: "api-key", Priority: 50},
		{ID: "api_dis", Provider: "claude", Email: "api-key:33333333", Alias: "api-disabled", AuthMethod: "api-key", Plan: "api-key", Priority: 100, Disabled: true},
	}

	// 1. All OAuth exhausted, IncludeAPIKey=false: API keys are ignored.
	exhaustedQuotas := map[string]provider.QuotaSnapshot{
		"oauth1": {Provider: "claude", AccountID: "oauth1", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 0}}},
		"oauth2": {Provider: "claude", AccountID: "oauth2", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 2}}},
		"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		"api2":   {Provider: "claude", AccountID: "api2", Plan: "api-key", Source: "api-key"},
	}
	resOff := SelectBest("claude", accts, exhaustedQuotas, "oauth1", Options{IncludeAPIKey: false})
	if resOff.Found {
		t.Fatalf("expected no eligible account when IncludeAPIKey=false, got %+v", resOff)
	}

	// 2. All OAuth exhausted, IncludeAPIKey=true: selects highest-priority enabled API key (api2, skipping disabled api_dis).
	resFallback := SelectBest("claude", accts, exhaustedQuotas, "oauth1", Options{IncludeAPIKey: true})
	if !resFallback.Found || resFallback.Best == nil || resFallback.Best.Record.ID != "api2" || !resFallback.Best.APIKeyFallback {
		t.Fatalf("expected api2 as last-resort fallback, got %+v", resFallback)
	}

	// 3. Even a stale-cached OAuth account with headroom beats API-key fallback when IncludeAPIKey=true.
	staleOAuthQuotas := map[string]provider.QuotaSnapshot{
		"oauth1": {Provider: "claude", AccountID: "oauth1", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 0}}},
		"oauth2": {Provider: "claude", AccountID: "oauth2", Stale: true, Error: "429", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 25}}},
		"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		"api2":   {Provider: "claude", AccountID: "api2", Plan: "api-key", Source: "api-key"},
	}
	resOAuthFirst := SelectBest("claude", accts, staleOAuthQuotas, "oauth1", Options{IncludeAPIKey: true})
	if !resOAuthFirst.Found || resOAuthFirst.Best == nil || resOAuthFirst.Best.Record.ID != "oauth2" || resOAuthFirst.Best.APIKeyFallback {
		t.Fatalf("expected eligible OAuth account oauth2 to always outrank API-key fallback, got %+v", resOAuthFirst)
	}
}

func TestSelectRotationAPIKeyBehavior(t *testing.T) {
	accts := []store.AccountRecord{
		{ID: "oauth1", Provider: "claude", Email: "one@example.com", AuthMethod: "claude.ai", Plan: "max"},
		{ID: "oauth2", Provider: "claude", Email: "two@example.com", AuthMethod: "claude.ai", Plan: "pro"},
		{ID: "api1", Provider: "claude", Email: "api-key:11111111", Alias: "api-low", AuthMethod: "api-key", Plan: "api-key", Priority: 10},
		{ID: "api2", Provider: "claude", Email: "api-key:22222222", Alias: "api-high", AuthMethod: "api-key", Plan: "api-key", Priority: 50},
	}

	exhaustedQuotas := map[string]provider.QuotaSnapshot{
		"oauth1": {Provider: "claude", AccountID: "oauth1", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 0}}},
		"oauth2": {Provider: "claude", AccountID: "oauth2", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 2}}},
		"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		"api2":   {Provider: "claude", AccountID: "api2", Plan: "api-key", Source: "api-key"},
	}

	// 1. Active API key without --force holds (pay-per-token has no quota percentage).
	rotActiveAPI := SelectRotation("claude", accts, exhaustedQuotas, "api2", 10, 25, false, Options{IncludeAPIKey: true})
	if rotActiveAPI.ShouldSwitch || rotActiveAPI.TargetID != "" {
		t.Fatalf("expected active API key without force to hold, got %+v", rotActiveAPI)
	}

	// 2. Active exhausted OAuth with IncludeAPIKey=false holds (API keys excluded).
	rotOptOut := SelectRotation("claude", accts, exhaustedQuotas, "oauth1", 10, 25, false, Options{IncludeAPIKey: false})
	if rotOptOut.ShouldSwitch {
		t.Fatalf("expected exhausted OAuth with IncludeAPIKey=false not to switch to API key, got %+v", rotOptOut)
	}

	// 3. Active exhausted OAuth with IncludeAPIKey=true rotates to highest-priority API key.
	rotFallback := SelectRotation("claude", accts, exhaustedQuotas, "oauth1", 10, 25, false, Options{IncludeAPIKey: true})
	if !rotFallback.ShouldSwitch || rotFallback.TargetID != "api2" || !strings.Contains(rotFallback.Reason, "api-key") {
		t.Fatalf("expected rotation to api2 fallback, got %+v", rotFallback)
	}

	// 4. Forced rotation off an active API key when an OAuth backup has headroom moves back to OAuth.
	recoveredQuotas := map[string]provider.QuotaSnapshot{
		"oauth1": {Provider: "claude", AccountID: "oauth1", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 60}}},
		"oauth2": {Provider: "claude", AccountID: "oauth2", Buckets: []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 2}}},
		"api1":   {Provider: "claude", AccountID: "api1", Plan: "api-key", Source: "api-key"},
		"api2":   {Provider: "claude", AccountID: "api2", Plan: "api-key", Source: "api-key"},
	}
	rotBack := SelectRotation("claude", accts, recoveredQuotas, "api2", 10, 25, true, Options{IncludeAPIKey: true})
	if !rotBack.ShouldSwitch || rotBack.TargetID != "oauth1" || rotBack.TargetRem != 60 {
		t.Fatalf("expected forced rotation from api2 back to oauth1, got %+v", rotBack)
	}
}

func TestSelectBestAndRotateGCPPayGoLastResort(t *testing.T) {
	accts := []store.AccountRecord{
		{ID: "agy1", Provider: "agy", Email: "one@example.com", AuthMethod: "consumer", Plan: "Ultra"},
		{ID: "agy2", Provider: "agy", Email: "two@example.com", AuthMethod: "consumer", Plan: "Pro"},
		{ID: "paygo", Provider: "agy", Email: "work@example.com", Alias: "paygo", AuthMethod: "gcp", Plan: "paygo", ProjectID: "prod-proj"},
	}

	exhausted := map[string]provider.QuotaSnapshot{
		"agy1":  {Provider: "agy", AccountID: "agy1", Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 0}}},
		"agy2":  {Provider: "agy", AccountID: "agy2", Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 2}}},
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
	}

	// 1. PayGo excluded when IncludeAPIKey=false.
	resOff := SelectBest("agy", accts, exhausted, "agy1", Options{IncludeAPIKey: false})
	if resOff.Found {
		t.Fatalf("expected PayGo excluded when IncludeAPIKey=false, got %+v", resOff)
	}

	// 2. PayGo selected strictly last when all consumer accounts are exhausted and IncludeAPIKey=true.
	resFallback := SelectBest("agy", accts, exhausted, "agy1", Options{IncludeAPIKey: true})
	if !resFallback.Found || resFallback.Best == nil || resFallback.Best.Record.ID != "paygo" || !resFallback.Best.APIKeyFallback {
		t.Fatalf("expected paygo last-resort fallback, got %+v", resFallback)
	}
	if !strings.Contains(resFallback.Reason, "pay-as-you-go") {
		t.Fatalf("expected pay-as-you-go reason, got %q", resFallback.Reason)
	}

	// 3. Consumer account with headroom always outranks PayGo.
	healthy := map[string]provider.QuotaSnapshot{
		"agy1":  {Provider: "agy", AccountID: "agy1", Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 0}}},
		"agy2":  {Provider: "agy", AccountID: "agy2", Buckets: []provider.Bucket{{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 12}}},
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Source: "paygo"},
	}
	resConsumer := SelectBest("agy", accts, healthy, "agy1", Options{IncludeAPIKey: true})
	if !resConsumer.Found || resConsumer.Best == nil || resConsumer.Best.Record.ID != "agy2" || resConsumer.Best.APIKeyFallback {
		t.Fatalf("expected consumer agy2 to outrank paygo, got %+v", resConsumer)
	}

	// 4. Unauthenticated PayGo (revoked OAuth refresh token) is skipped.
	deadPayGo := map[string]provider.QuotaSnapshot{
		"agy1":  exhausted["agy1"],
		"agy2":  exhausted["agy2"],
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Error: "oauth refresh rejected: invalid_grant (HTTP 400)"},
	}
	resDead := SelectBest("agy", accts, deadPayGo, "agy1", Options{IncludeAPIKey: true})
	if resDead.Found {
		t.Fatalf("expected unauthenticated paygo to be skipped, got %+v", resDead)
	}

	// 4b. PayGo with non-auth token refresh / discovery error is also skipped.
	refreshErrPayGo := map[string]provider.QuotaSnapshot{
		"agy1":  exhausted["agy1"],
		"agy2":  exhausted["agy2"],
		"paygo": {Provider: "agy", AccountID: "paygo", Plan: "paygo", Error: "agy OAuth client discovery failed"},
	}
	resErr := SelectBest("agy", accts, refreshErrPayGo, "agy1", Options{IncludeAPIKey: true})
	if resErr.Found {
		t.Fatalf("expected refresh-errored paygo to be skipped, got %+v", resErr)
	}

	// 5. SelectRotation rotates exhausted consumer to PayGo and holds on PayGo without --force.
	rotToPayGo := SelectRotation("agy", accts, exhausted, "agy1", 10, 25, false, Options{IncludeAPIKey: true})
	if !rotToPayGo.ShouldSwitch || rotToPayGo.TargetID != "paygo" || !strings.Contains(rotToPayGo.Reason, "pay-as-you-go") {
		t.Fatalf("expected rotation to paygo, got %+v", rotToPayGo)
	}
	rotHold := SelectRotation("agy", accts, healthy, "paygo", 10, 10, false, Options{IncludeAPIKey: true})
	if rotHold.ShouldSwitch {
		t.Fatalf("expected hold on active paygo without --force, got %+v", rotHold)
	}
}
