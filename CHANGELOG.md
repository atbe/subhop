# Changelog

All notable changes to `subhop` are documented here.

## Unreleased

## v0.10.6

- Add Antigravity CLI (`agy` v1.6.1) quota header, cache self-healing, and slotted OS keyring support (#24):
  - Sent `X-Aicode-Account-Track: consumer` on `loadCodeAssist` and `retrieveUserQuotaSummary` for consumer accounts so unified `agy` v1.6.1 consumer tokens resolve `aicode-consumers` and `paidTier` (e.g. `Ultra`) and return canonical 5h/weekly quota buckets instead of an untracked 30+ line `All Models` per-model dump.
  - Sent `X-Goog-User-Project` on GCP/enterprise requests when a project ID is present, updated the CLI User-Agent to `antigravity/cli/1.6.1`, and mapped `gcp-ge-ultra-tier` and `gcp-standard-tier` tier display names.
  - Added automatic cache self-healing in `FetchQuotaWithForce` for consumer accounts carrying poisoned synthetic `All Models` / `window: "other"` cache entries from earlier `subhop` releases (respecting active backoff, persisting the newly discovered plan, and sanitizing synthetic dumps on backoff deferral or stale-error fallback).
  - Added `SlottedKeyring` support for `agy` v1.6.1's `gemini` / `antigravity-unified` keyring slot alongside legacy `gemini` / `antigravity` across macOS Keychain, Linux Secret Service, and Windows Credential Manager, covering live capture, bidirectional switching, idempotent rollback/roll-forward journal recovery, and `subhop doctor` (`agy.unified_keyring`) checks.

## v0.10.5

- Fix Antigravity (`agy` v1.6+) quota-limit modal detection, verified modal dismissal, and `subhop auto` quota-fetch resilience (#23):
  - Recognized `agy` v1.6+ quota-exhausted banners (`△`/`⚠` `You've reached your <plan> quota limit`, `argon_insufficient_credits`) and bottom `Quota limit reached` / `Add AI credits` dialogs as `StateStalled` with `ModalOpen: true`, while locating the input box above the modal, expanding narrow-terminal wrapped warning extraction, and recognizing `Orchestrator (...) · xhigh` model footers.
  - Replaced blind Escape sleeps in `ReloadPane` with `dismissOpenModal`: polls briefly for the first Escape to clear slow TUI redraws (avoiding double-Escape Rewind triggers), retries once if still open, and refuses to send `/exit` (`ExitSent: false`) if a strict blocking modal remains open; formally verified via `specs/ReloadHandoff.tla` (`VerifyModalDismiss` + `ReloadHandoffBuggyModalExit.cfg`).
  - Prevented active-account timeout starvation in `subhop auto tick` by prioritizing active accounts ahead of inactive accounts in `loadQuotas`, extending `auto tick` quota fetch timeout to 15s, bounding `agy usage --json` subprocess execution (half of remaining context, capped at 5s, with `cmd.WaitDelay = 200ms` so child processes cannot block pipe drain) so the remote API fallback always has budget, and using a detached 2s context with `UsageCache.ReleaseLease` on cancellation so leases never strand or record spurious error backoff.
  - Changed failed healthy-tick pane reload suppression in `internal/autofailover` from a 24h TTL (`PaneReloadTTL`) to a 15m self-healing cooldown (`PaneReloadFailureCooldown`) while preserving `FailedAttempts` at cap and keeping the 24h TTL for successfully reloaded panes.

## v0.10.4

- Sync Antigravity (`agy` v1.6+) per-track onboarding and Terms of Service flags in `~/.gemini/antigravity-cli/cache/onboarding.json` and guard reload against ToS/onboarding prompts (#22):
  - Atomically merge `consumerOnboardingComplete` + `onboardingComplete` (consumer track) and `enterpriseOnboardingComplete` (`gcp`/`adc`/`wif`/`gateway` track) with `0600` permissions, symlink rejection, and zero-write no-op when already synced, preserving all unrelated keys (`previousAuthMethod`, `cliTheme`, etc.).
  - Sync `cache/onboarding.json` across `CaptureLive`, `Login` (including `--no-activate` and pre-seeding temp `HOME` during `--method native`), `Switch` (same-account fast path and journaled `agy_onboarding` rollback/roll-forward recovery), isolated `subhop run agy` profiles, `subhop init`, `subhop auto tick`, and `subhop doctor --fix [--dry-run]`, plus added the `agy.onboarding` doctor check and `0600` permission target.
  - Classified Antigravity Terms of Service and color-scheme onboarding screens in `internal/mux` as `StateOther` (`agy onboarding/terms prompt`) after exit-banner and active conversation checks, refusing shell command injection and surfacing explicit timeout blockers on stalled relaunches.

## v0.10.3

- Write, journal, detect, and clear the Antigravity (`agy`) v1.5.32+ unified session marker (`~/.gemini/antigravity-unified-session`) alongside the v1.5.31 marker (`antigravity-oauth-token-unified-session`) (#21):
  - Switching to a GCP Pay-As-You-Go account now writes both markers so reloaded `agy` v1.5.32+ panes stay signed in (preserving model selection in `settings.json`) instead of opening a fresh browser login, and switching back to legacy accounts clears both markers cleanly.
  - Re-selecting an active PayGo account repairs live state left by older `subhop` builds missing the v1.5.32 marker instead of returning an idempotent no-op, and `subhop doctor` warns (`agy.unified_session_markers`) when only the legacy v1.5.31 marker is present.
  - Guarded `SUBHOP_AGY_TOKEN_FILE` overrides so flat paths keep `antigravity-unified-session` inside the token directory rather than escaping to its parent directory.

## v0.10.2

- Prevent Claude Code interactive modals from blocking running sessions across OAuth <-> API-key switches, API-key failover, post-switch reloads, and isolated `subhop run` sessions (#19):
  - Under `claude_auto_approve_moves` (default `true`; opt out via `subhop config set claude_auto_approve_moves false` or `SUBHOP_CLAUDE_AUTO_APPROVE_MOVES=0`), atomically merge `CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG="1"`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY="1"`, and `DISABLE_COST_WARNINGS="1"` into `<configHome>/settings.json` `env` alongside `~/.claude.json` `approvedAccountMoves`, preserving unrelated keys, permissions, shell operators (`SetEscapeHTML(false)`), and explicit user string opt-outs (such as `"0"` or `"false"`), while refusing symlink writes (with a FIFO-safe, size-bounded read-only check when a symlink target already enables all three).
  - Merged switch-dialog env vars into the pre-settle `settings.json` `apiKeyHelper` write during `Switch`, proactively synced on `add`/`login`/`import`/`restore`/`rebuild`/`config set`/`auto tick` (non-dry-run) with a lock-free zero-write fast path, and added a `claude.account_dialog` `subhop doctor` check.
  - Fixed isolated `subhop run --provider claude <api-key-account>` to approve `customApiKeyResponses.approved` in session `.claude.json` and seed switch-dialog env vars in session `settings.json` (stripping any subhop-managed `apiKeyHelper` and bounding host `settings.json` reads).

## v0.10.1

- Render Antigravity (`agy`) GCP Pay-As-You-Go accounts as a single `all models (pay-as-you-go)` line across all CLI and TUI views and sanitize legacy poisoned `usage-cache.json` snapshots (#18):
  - Stripped synthetic per-model 100% buckets from PayGo snapshots on cache-hit, stale-error fallback, cache-only, `fetchSingleQuota`, `usage`, `statusline`, and slot-building reads, plus added defense-in-depth guards across `render.go`, `tui_layouts.go`, `whoami --quota`, and TUI headroom/reset sorting.
  - Triggered one immediate `loadCodeAssist` tier classification on upgrade when an `AuthMethod="gcp"` account with `Plan=""` encounters a fresh unclassified legacy cache entry (respecting active backoff), persisting `Plan="paygo"` and replacing the poisoned cache entry without waiting for TTL expiry.

## v0.10.0

- Support Claude API-key accounts (`claude`) and opt-in last-resort failover with automatic OAuth return (#15):
  - Added `subhop add claude --api-key` (and stdin/env capture) plus `subhop use`, `subhop status`, `subhop doctor`, and TUI support for API-key-backed Claude accounts alongside OAuth subscriptions.
  - Wired `settings.json` `apiKeyHelper` hot-swap so running Claude Code sessions pick up API-key switches cleanly, with atomic rollback, isolated `subhop run` config support, and `approvedAccountMoves` exclusion for API-key accounts.
  - Added opt-in last-resort failover (`--allow-api-key` / `auto_failover.allow_api_key`) that falls back to an API-key account only when every OAuth account is exhausted and returns automatically to OAuth once an OAuth account recovers above the return floor (never bypassing return checks or stranding sessions on pay-per-token billing).
  - Added formal TLA+ protocol spec `specs/APIKeyFailover.tla` and extended `specs/BestSelection.tla` with buggy counterexamples verified in CI via `everystate`.
- Support Antigravity CLI (`agy`) unified sign-in storage and GCP Pay-As-You-Go last-resort failover (#17):
  - Added read/write/switch/rollback support for `agy`'s unified token file (`antigravity-oauth-token-unified`) and session marker (`antigravity-unified-session`), gated on marker presence with symlink/FIFO-safe reads, `Doctor` orphan detection, and `settings.json` GCP project/region fallback.
  - Classified GCP Pay-As-You-Go accounts via `loadCodeAssist` (failing closed on discovery errors instead of fabricating synthetic 100% buckets), ranked PayGo strictly as opt-in last-resort fallback (`allow_api_key`) behind OAuth subscriptions, and blocked stale-drift auto-heal from restoring PayGo when a healthy OAuth account is available or PayGo has refresh/quota errors.
  - Treated healthy active PayGo and API-key accounts as healthy for deferred busy-pane and stalled-pane catch-up reloads in `subhop auto tick`.
- Fixed `subhop reload` and `subhop auto` false double-Escape triggers on Antigravity CLI (`agy`) task drawers (#16):
  - Prevented task drawer substrings and generic TUI footer hints (`esc cancel`, `esc dismiss`, `↑/↓ navigate`) from misclassifying panes as open agy modals without agy chrome, and tightened Step 2 double-Escape retry to `afterEsc.ModalOpen && !promptActive` so lingering toasts beside an active composer and ticking task timer never trigger the Rewind modal.

## v0.9.4

- Self-heal stale background Antigravity CLI (`agy`) OAuth token clobbers during auto-failover and pane reloads (`internal/provider/types.go`, `internal/agy/provider.go`, `internal/autofailover/policy.go`, `internal/cli/commands_auto.go`, `internal/cli/commands_reload.go`, `internal/cli/commands_account.go`, `internal/cli/commands_best.go`, `specs/AutoFailover.tla`):
  - When an older running `agy` process refreshes its expired OAuth token in the background and overwrites `antigravity-oauth-token` back to an exhausted account (`<= trigger_pct`) or creates file-only keyring drift while the vault's active account is already healthy (`> trigger_pct`, not disabled or quarantined), `subhop auto tick` automatically restores the healthy active vault account (preserving the refreshed token in the old slot's snapshot) without consuming switch cooldown or hourly rate-cap budget, unblocking healthy-tick stalled-pane catch-up on the same tick.
  - Added lock-protected compare-and-swap guards (`SwitchOptions.ExpectVaultActiveID`, `SwitchOptions.ExpectLiveID`) inside `agy.Provider.Switch` under `ToolLock` + `SessionLock` so drift healing and pre-relaunch re-assertion can never overwrite a concurrent `subhop use` switch or an unrecognized/healthy manual `agy login`.
  - Re-assert the expected active `agy` account right before relaunching an exited pane (`BeforeRelaunch` during `auto tick`, `use --reload`, and `best --reload`) strictly when a known exhausted/outgoing account clobbered the shared token file (or caused file-only keyring drift) during the exit window, propagating re-assertion errors into `RecoverExited` retry tracking instead of silently relaunching onto a stale account.
  - Added `ShouldHealStaleTokenDrift`, `ShouldHealKeyringFileDrift`, and `ExhaustedAccountIDs` policy helpers and extended `specs/AutoFailover.tla` with `StaleTokenClobber`, `ManualHealthyLogin`, `NeverOverwriteHealthyManualLogin`, and counterexample `specs/AutoFailoverBuggyHealOverwritesHealthy.cfg` (24 buggy counterexamples + 6 fixed specs verified via `everystate`).

## v0.9.3

- Fixed `subhop auto` and `subhop reload` failing to detect and roll over quota-stalled Antigravity CLI (`agy`) sessions when bottom drawers, `Error ID:` lines, or feedback surveys push quota errors above the old 8-line tail window (`internal/mux/mux.go`, `internal/mux/codex.go`, `internal/autofailover/policy.go`, `internal/cli/commands_auto.go`):
  - Dynamically locate `agy`'s live input box across bottom drawers (`● Swarm(...)`, `● Agent(...)`, `● [HH:MM:SS] ... running`, wrapped narrow-terminal footers) for both pane classification and unsent-draft extraction, and scan turn-scoped trailing output immediately above the input box (skipping `Error ID:` lines, feedback survey prompts, startup toasts, and retry spinners while stopping at turn boundaries so prior pre-restart quota errors never false-positive and wrapped narrow-terminal warnings still match).
  - Dismiss `agy`'s CLI feedback survey overlay (`How's the CLI experience so far? / [1] Good [2] Fine [3] Bad [0] Skip`) via `Escape` before sending `/exit`.
  - Classify non-stalled panes with active background subagents (`N subagent(s)` / active `● Agent(...)` / running `● Swarm(...)`) as `StateBusy` (`BackgroundBusy=true`) instead of `StateIdle`, protecting live subagents during `--include-idle` and queuing them for idle drain on failover while allowing `--force` to exit directly without hanging on an interrupt loop (quota-stalled panes still roll over since subagents share the parent process's exhausted token).
  - Added healthy-tick stalled-pane catch-up in `subhop auto tick`: when the active account is healthy (`ActionHoldHealthy`) and reload is enabled, newly quota-stalled `agy`/`codex` panes (such as idle panes left on an old exhausted token after an earlier or manual switch) roll over cleanly onto the healthy active account at most once per `(pane_id, active_account_id)` via durable `ProviderState.PaneReloads` tracking (resetting automatically on account change, and queuing `RecoverExited` hints if an exit times out).
  - Extended `specs/AutoFailover.tla` with `EnforceCatchUpOnce`, `NoHealthyTickCatchUpLoop`, and counterexample `specs/AutoFailoverBuggyCatchUpLoop.cfg`, and extended `specs/ReloadHandoff.tla` with `stalled_drawer` and `busy_subagents` (23 buggy counterexamples + 6 fixed specs verified via `everystate`).

## v0.9.2

- Fixed `subhop reload` and `subhop auto` skipping idle/stalled Antigravity CLI (`agy` >= 1.5) sessions as "unsent draft text" when the empty input box displays mode-cycle placeholders (`Auto mode: edits & safe commands auto-approved (shift+tab to cycle)`, `Accept-edits mode`, `Plan mode`, `Best-of-N mode`, including wrapped and narrow-terminal truncated variants), while preserving unsent draft protection for real user input (`internal/mux/mux.go`).

## v0.9.1

- Automatically populate Claude Code's `approvedAccountMoves` map in `~/.claude.json` when Claude accounts are added, logged in, imported, restored, rebuilt, or switched so running or headless Claude Code sessions do not block on the interactive "This session belongs to another account" confirmation modal during live switches (#12):
  - Generates directed `"login:<src_accountUuid>:<src_organizationUuid>>login:<dst_accountUuid>:<dst_organizationUuid>": true` pairs across saved `subhop` Claude accounts, live `oauthAccount`, and existing `~/.claude.json` `knownAccounts` (skipping API-key-only or incomplete identities) in the same atomic `0600` mtime-advancing write as `oauthAccount`.
  - Added configurable opt-out via `claude_auto_approve_moves` in `config.json` (default `true`, persisted cleanly when set to `false`; re-enabling via `subhop config set claude_auto_approve_moves true` syncs immediately; disabling stops future writes and leaves any pre-existing entries untouched) and `SUBHOP_CLAUDE_AUTO_APPROVE_MOVES` env override, wired into `subhop config`, `config get/set`, and bash/zsh/fish completions.
  - Hardened global config merging and live sync: rejected JSON `null` documents cleanly (no nil-map panic), guarded generated payloads against exceeding the 4 MiB read cap, re-checked lock ownership right before writing, reloaded live `config.json` opt-out in long-running daemons (`auto run`), opened files with `O_NONBLOCK` on Unix in `ReadFileNoFollow` to prevent FIFO hangs, and surfaced sync errors consistently as warnings.

## v0.9.0

- Separated quota-stalled panes (`StateStalled` / JSON `state: "stalled"`) from plain idle panes (`StateIdle` / JSON `state: "idle"`) across `internal/mux`, `subhop reload`, `subhop auto`, `subhop use --reload`, `subhop best --reload`, and TUI `R` (#11):
  - Default reload now restarts only active quota-stalled sessions and leaves idle (non-working) panes untouched with zero terminal input.
  - Added `--include-idle` to `subhop reload`, `subhop use`, `subhop best`, and bash/zsh/fish completions; `--all` reloads busy and idle panes together while `--force` interrupts busy panes.
  - Tightened `isQuotaStalled` and `ClassifyCodexPane` so normal tool/conversation output (`Memory limit exceeded`, `recursion limit reached`, `/usage` modals, or stale Codex errors while `Working (... esc to interrupt)` is active) never false-positives as stalled, while recognizing Antigravity `Individual quota reached`, Gemini daily quota limits, and Codex `out of credits` banners.
  - Scoped `subhop auto` catch-up idle drain (`PendingReload.AllowIdleDrain` + `ReloadOptions.IncludeIdlePaneIDs`) strictly to panes previously observed `busy` at failover time (carried safely across back-to-back failovers), preventing transient capture failures on idle panes from bypassing the idle guard.
  - Updated live session badges to report `stalled` separately (e.g. `3 agy panes (1 stalled, 1 idle, 1 busy)`) and gated the TUI `[Reload]` pill and post-switch `[Y/n]` prompt on actual reloadable stalled panes.
  - Extended `specs/ReloadHandoff.tla` with `GuardIdle`, `idle_quota_text`, `NeverRestartIdleWithoutFlag`, and counterexample `specs/ReloadHandoffBuggyRestartIdle.cfg` in `Taskfile.yaml` and CI.

## v0.8.2

- Updated the default `subhop reload` / auto-failover continuation prompt (`internal/mux/mux.go`, `docs/cli.md`) to let resumed sessions know quota limits have likely recovered: `"this session was restarted, please continue where you left off, and if you hit quota limits those have likely gone back up now"`.

## v0.8.1

- Remember interactive TUI view preferences across sessions (`internal/config/settings.go`, `internal/cli/app.go`, `internal/cli/tui.go`, `internal/cli/commands_account.go`, `internal/cli/commands_watch.go`):
  - Provider tab switches (`Tab`, `Shift+Tab`, clicking a tab pill, or `Show all`) are automatically remembered in `config.json` (`tui_tab`; env override `SUBHOP_TUI_TAB`), opening directly in your last-used tab on next launch while falling back to `All` if a remembered provider currently has no accounts.
  - Sort order cycles (`s`, clicking `[sort:...]`) are automatically remembered in `config.json` (`tui_sort`; env override `SUBHOP_TUI_SORT`).
  - Strictly view-only: remembered `tui_tab` and `tui_sort` never alter non-TUI CLI commands (`use --best`, `rotate`, `status`) or `watch --auto` provider scope; explicit one-shot flags (`--provider`, `--layout`) never clobber untouched saved preferences.
  - Added easy one-step reset: press `0` inside the TUI (or select `Reset view defaults` in `?` help) or run `subhop config reset-view` to restore the default tab (`All`, or `default_provider` if configured), `default` sort, and `matrix` layout atomically.
- Coalesced tab, sort, and layout writes into a single atomic `TUIViewPatch` persistence worker under `ToolLock` with retry-preserving patch merges and race-free separation from `watch --auto`.
- Updated `subhop config`, `subhop config get/set` (`tui_tab`/`tab`, `tui_sort`/`sort`), `subhop config reset-view`, and bash/zsh/fish completions.

## v0.8.0

- Added 5 switchable, responsive TUI layouts with live keyboard (`v` forward, `V` backward) and clickable `[view:...]` header / footer switching (`internal/cli/tui_layouts.go`, `internal/cli/tui.go`, `internal/cli/tui_mouse.go`):
  - `matrix` (new default): dual-window side-by-side `5h │ 7d` rows per model family with vertical selection rail (`┃`/`│`), cutting multi-window height in half while keeping 5h vs 7d headroom immediately comparable.
  - `table`: crisp 1-line-per-account aligned column table (`#`, `PROV`, `ACCOUNT`, `BINDING QUOTA`, `OTHER WINDOWS`, `RESET`, `PACE`) adapting cleanly across wide, medium, and mobile widths.
  - `split`: master-detail inspector (2-column side-by-side on wide terminals `>= 94` cols, stacked top/bottom on narrower screens) pairing a compact scrollable account list with a rounded bordered Inspector card showing binding bottleneck, exact local reset times, and burn-rate projections.
  - `cards`: rounded Unicode bento cards (`╭─╮│╰─╯`) in a responsive 2-column grid (`>= 92` cols) or 1-column stack with 2D mouse/touch hitboxes, equalized pair heights, and state-colored borders.
  - `classic`: full v0.7.0 expanded vertical view preserved for users who want verbose timestamps on every row.
- Added atomic layout preference persistence (`tui_layout` in `config.json` under `ToolLock`, `subhop config get/set tui_layout`, `SUBHOP_LAYOUT` env override, and `--layout` flag on `subhop`, `subhop use`, and `subhop watch`, plus bash/zsh/fish completions).
- Made header and footer divider rules span full terminal width, aligned `RenderCompactSlotSummary` countdowns to the binding bucket's reset time, tightened `< 44`-col mobile footer bars, and guarded ultra-short viewports (`38x8`) against scroll-hint height overflow.
- Added unit and real Linux PTY tests covering all 5 layouts across 7 viewport sizes, 2D bento-card hitboxes, split inspector rendering, keyboard/click layout cycling, resize transitions, and config/env round-trips.

## v0.7.0

- Eliminated TUI flicker, mosh redraw churn, and mouse/resize race conditions (`internal/cli/tui.go`, `internal/cli/tui_mouse.go`, `internal/cli/render.go`, `internal/cli/picker_windows.go`):
  - Bracketed TUI redraws in DEC Mode 2026 synchronized output (`\x1b[?2026h` / `\x1b[?2026l`) with per-line EL (`\x1b[K`, skipped on exact-width lines to avoid VT100 pending-wrap last-column erase) and trailing ED (`\x1b[J`), and skipped writing identical frames on unchanged watch ticks.
  - Activated exit/action buttons on matching press+release (preventing delayed mouse release packets over SSH/mosh from leaking into post-switch `[Y/n]` prompts or shells, while enabling native drag-off cancellation).
  - Guarded mouse taps against stale terminal geometry by checking live terminal dimensions before hit-testing, redrawing and dropping taps that race a resize.
  - Moved picker `b` (`ResolveBest`) off the input loop into a cancellable background goroutine so `Ctrl+C`, `q`, `Esc`, and `SIGTERM` remain responsive during slow quota lookups.
  - Enabled `ENABLE_VIRTUAL_TERMINAL_PROCESSING` (`0x0004`) on native Windows console output and restored the original console mode on exit.
  - Sanitized status messages (stripping CSI/OSC/control sequences and collapsing newlines to one width-capped line), styled error statuses in red, and replaced UTF-8 byte-slice truncation in `classifyQuotaError` with display-width-aware truncation.
- Upgraded mobile, short-screen, and keyboard TUI ergonomics:
  - Collapsed non-selected accounts on short viewports (such as mobile terminals with soft keyboards open) into crisp 1-line compact summaries (`████░░ 76% 6d`) while keeping the highlighted account expanded, with exact 0/1/2-row scroll-hint budgeting.
  - Added compact narrow header tab labels (`< 56` cols), keycap-styled footer actions with 3-cell padded `[↑]`/`[↓]` touch targets, a concise `< 56`-col mobile footer bar, and an interactive `?` Actions & Shortcuts overlay with tappable full-width action rows.
  - Added direct empty-state recovery pills (`[Clear filter]` and `[Show All]`), an inline tappable `[Reload]` pill on the `sessions:` badge when idle/reloadable panes exist, and viewport navigation keys (`PgUp`, `PgDn`, `Home`, `End`, `g`, `G`).
- Expanded unit and Linux PTY regression coverage for press/release leak prevention, drag-off cancellation, stale-size tap drops, async `ResolveBest` cancellation, flicker-free frame deduplication, viewport navigation keys, `?` action menu, empty-state buttons, `[Reload]` pill taps, and status/UTF-8 sanitization.

## v0.6.0

- Added stdlib-only mouse and touch-tap interactions across the interactive `subhop`, `subhop use`, and `subhop watch` TUIs (`internal/cli/tui_mouse.go`, `internal/cli/tui.go`, #6):
  - Supports SGR 1006 and legacy X10/VT200 mouse reporting (`\x1b[?1000h\x1b[?1006h` on enter, disabled cleanly before cursor/alt-screen restore on exit) plus a `SUBHOP_NO_MOUSE=1` opt-out toggle.
  - Click or tap top provider filter tabs (`All`, `Claude`, `Antigravity`, `Codex`), `[sort:...]`, filter pills, account rows (highlights without accidental switching), scroll hints (`more above`/`more below`), mouse wheel / swipe-scroll, and footer action hints (`Enter switch`, `b best`, `/ filter`, `s sort`, `a alias`, `d disable`, `r refresh`, `R reload`, `Tab`, `q/Esc quit`).
  - Handles split escape/mouse reads safely (25ms bare-ESC flush vs 250ms in-progress sequence timeout), ignores extended mouse buttons (`cb >= 128`) and motion/drag events, computes cell-accurate Unicode/CJK/combining-mark widths for hitboxes, and implements `GetConsoleScreenBufferInfo` for real Windows console dimensions (`internal/cli/picker_windows.go`).
- Added responsive narrow-width TUI rendering and automatic full-viewport resize fill (`internal/cli/render.go`, `internal/cli/tui.go`):
  - Switches terminals narrower than 76 columns to a single-line aligned compact quota layout (shorter bars, compact reset countdowns, concise urgent burn cues) while preserving the full detailed layout on 80+ column terminals.
  - Wraps header badges and clickable footer hints at whole-token boundaries so `[sort:...]` and action labels never split mid-word across rows, and keeps narrow account headers on one clean line.
  - Pins the footer to the bottom of the terminal viewport and watches for resizes via both `SIGWINCH` and a 250ms fallback size check so collapsing a mobile keyboard or resizing a terminal automatically refills the full viewport and updates all touch hitboxes.
- Added unit and real Linux PTY tests covering SGR/X10 parsing, split reads, wide-character hitboxes, narrow layouts, and live PTY resize viewport refill.

## v0.5.1

- Fixed `hasPendingShellCommand` to strip right-aligned shell prompts (zsh `RPROMPT` / Starship / Powerlevel10k separated by 4+ spaces) before checking for typed user input so `--resume-exited` and `subhop auto` late-exit recovery work on shells with right-aligned status segments without false positives.
- Broadened exited-banner recognition in `isExitedAgentCapture` to match both `Resume with -c or:` and `Resume with -c (or command below):`.

## v0.5.0

- Added automatic limit-detection failover mode (`subhop auto on|off|status|tick|run|logs`, `internal/autofailover`, `specs/AutoFailover.tla` + 4 buggy counterexamples) with configurable cooldown, rolling 1h switch cap, hysteresis gain threshold, default `1%` trigger threshold, fail-closed quota error handling, systemd/launchd user service management with hardened PATH, and deferred catch-up reloads for busy/draft-holding panes.
- Hardened `subhop reload` and `subhop auto` handoff reliability (`internal/mux`, `internal/autofailover`, `internal/cli`) so interactive `agy` and `codex` panes never get orphaned at a bare shell prompt or stuck with truncated `/exit` fragments:
  - Detect and clear truncated or unsubmitted `/exit` input (`> it`, `> xit`, `> /ex`, `> /exit`) via `Escape` + `Ctrl+U` and retry cleanly up to 3 attempts, plus clean up any leftover partial `/exit` on timeout (`NeverPoisonInputBox`).
  - Narrow malformed-UUID detection to actual resume lines while unwrapping soft-wrapped UUIDs (`rex capture --unwrap --trim` with automatic cached fallback for older `rex` binaries, and `tmux capture-pane -J`), preventing false-positive aborts on shell history or narrow panes while keeping shell-injection rejection intact.
  - Capture authoritative pre-exit conversation UUID and process PID from argv before sending `/exit`, wait for the original PID to finish exiting, and fall back to the captured UUID when exit stdout omits one (preserving `-c` fallback for `Goodbye!` empty sessions).
  - Verify relaunch startup in `relaunchAndWaitForPrompt`: confirm shell idle state via `PaneShellChecker` (`rex` foreground PID / `tmux display-message`), never resend into a booting TUI, login screen, or trust prompt, submit Enter only when the command sits typed on the prompt line, and clear + resend once when shell prompt init silently swallows input.
  - Persist durable `RecoverExited` hints (with allowlisted `SanitizePersistedFlags`, `Executable`, and `ConversationID`) in `auto-state.json` whenever `/exit` was sent and timed out or relaunch failed; catch-up ticks recover late-exited panes (using `RecoverOnly` when active quota is unhealthy so live panes are never reloaded onto an unhealthy account), carry hints across back-to-back failover switches without resetting attempt limits, and strictly require a visible exited-agent banner with no typed shell input (`NeverHijackActiveShell`).
  - Added `subhop reload --resume-exited` (plus bash/zsh completions), raised default reload timeouts (`ExitTimeout=20s`, `ResumeTimeout=25s`, `SendDelay=120ms`), surfaced per-pane reload failure details in `subhop auto tick`, expanded `specs/ReloadHandoff.tla` (+ `ReloadHandoffBuggyVerifyExit.cfg` in CI) with `NeverPoisonInputBox`, `NeverHijackActiveShell`, and `NeverInjectIntoBootingTUI`, and added unit + chaos fault-matrix coverage.

## v0.4.0

- Added Quota Burn-Rate / Pace Engine (`internal/rank/pace.go`): pure `ComputePace` for `5h` and `weekly`/`7d` windows computing elapsed fraction, expected remaining %, delta %, status (`surplus`/`on-pace`/`fast`/`critical`), and capped estimated exhaustion time, rendered subtly across `status`, `list`, `usage`, `add`, picker, and `watch`.
- Added account controls (`subhop disable`, `subhop enable`, `subhop priority [provider] <target> <0-1000>`) saved atomically under `ToolLock` (`--json` supported) plus `priority-weekly-first` ranking strategy, lock-protected `SkipDisabled` enforcement for automatic selection, and updated `specs/BestSelection.tla` (+ `BestSelectionBuggyDisabled.cfg` and `BestSelectionBuggyPriority.cfg` in `Taskfile.yaml` and CI).
- Upgraded `subhop best`, `subhop rotate`, and `subhop run`: smart bare `subhop best` auto-targets single multi-account providers, `subhop best --all` switches every multi-account provider in one command (cleanly skipping single-account providers), interactive inline reload prompt wired into `best`, `rotate` unified onto `internal/rank`, and `subhop run [provider] --best` launches isolated sessions using `UsageCache` without mutating global live credentials.
- Added TUI superpowers shared across `subhop`, `subhop use`, and `subhop watch`: `/` live fuzzy filter (email/alias/provider/plan, `Enter` select, first `Esc` clear, second `Esc` quit), `s` sort cycling (`default` -> `headroom` -> `reset`), `b` jump-to-best in both picker and `watch`, `a` inline quick alias edit, `d` inline `Disabled` toggle (dimmed with `[disabled]` badge), `[p<N>]` priority badges, and clean `readNext` stdin-reader handoff eliminating lingering stdin reads after picker exit.
- Added self-healing `subhop doctor --fix [--dry-run]` repairing deterministic local issues only: descriptor-safe `O_NOFOLLOW` permission tightening (`0600`/`0700`), serialized `.takeover` cleanup of verified empty stale proper-lockfile dirs (never unlinking advisory flock anchor files), crash journal recovery (with strict destination path validation in `agy`), clean live account adoption, and provably false quarantine clearing, with `OpenVaultReadOnly` guaranteeing zero side effects on read-only `doctor` and `--dry-run`.
- Added `subhop config get <key>` and atomic validated `subhop config set <key> <value>` under `ToolLock` (`auto_reload`, `default_provider`, `default_strategy`, `storage_mode`, `warn_pct`, `usage_freshness_sec`, etc.), honoring `default_strategy` across `best`/`use --best`/`run --best`/`rotate`/`watch`/picker `b`, `warn_pct` in `statusline`, and `usage_freshness_sec` across `loadQuotas` and provider cache leases, while preventing plaintext-to-encrypted stranding and transient env-var leaks.
- Improved output and statusline UX: progress indicator prints only to `stderr` when `stderr` is a TTY and `NeedsFetch` is true (zero stdout `\r` pollution); `subhop statusline` adds smart compact local-part labels with short-domain disambiguation (no TLDs), `--max-age` (default `10m`) stale `~` cue, and `--help` copy-paste snippets for tmux, zsh, and starship.
- Added `subhop shell-init <bash|zsh|fish>` (`--with-aliases`, `--with-prompt`), updated `bash`/`zsh`/`fish` completions (with literal line-by-line bash candidate reading preventing `compgen -W` expansion), and added a reproducible 3-provider synthetic PTY demo GIF recorder (`scripts/record-demo.py`, `task demo`, refreshed `docs/assets/demo.gif`).

## v0.3.0

- Added OpenAI Codex (`codex`) provider (`internal/codex`) with ChatGPT OAuth and API-key mode support, `CODEX_HOME` and cross-OS keyring sync (macOS Keychain, Linux `secret-tool`, Windows CredMan), atomic journaled switching (`.journal-codex.json`), isolated per-account `subhop run codex`, isolated `subhop login --provider codex`, `wham/usage` quota polling with 180s freshness floor + 300ms stagger + strict HTTP 429 backoff, `doctor` checks, and `internal/mux` live `codex` pane reload (`subhop reload --provider codex`).
- Added pure deterministic account ranking (`internal/rank`) and `specs/BestSelection.tla` (+ 2 buggy counterexamples verified with `everystate`), powering `subhop best [provider]` and `subhop use [provider] --best` with `--strategy most-headroom|weekly-first|5h-first`, `--bucket`, `--min-pct`, `--dry-run`, `--reload`, and zero-churn `already_best: true` detection.
- Added `subhop statusline`: 0ms strictly cache-only (`UsageCache.Peek` + local `whoami` identity, zero network calls) status bar snippet supporting `--provider`, `--format compact|short|json`, `--warn-pct`, and `--no-color`.
- Added `subhop watch`: persistent alt-screen live quota dashboard refreshing strictly on `UsageCache` cadence (never busting 180s Claude/Codex floors, 60s Agy floor, or active HTTP 429 backoffs) with `j/k`, `Enter` in-place switch, `b` switch-to-best, `r` manual refresh, `R` inline pane reload, `Tab` provider filter, and immediate clean TTY restore on `q`/`Esc`/`SIGTERM`.
- Added non-blocking background `rex`/`tmux` live session badges (e.g. `2 agy panes (1 idle, 1 busy)`) and inline `R` pane reload hotkey across `subhop`, `subhop use`, and `subhop watch`, plus updated `bash`/`zsh`/`fish` completions.
- Added TLA+ trace-driven chaos conformance suite (`internal/chaos`, `task test:chaos`) replaying `SwitchProtocol`, `KeyringFallbackAndRecovery`, `ReloadHandoff`, and `LiveTokenReconcile` fault matrices against real providers and fake `secret-tool`/`rex`/`tmux` harnesses.
- Added SLSA build provenance (`actions/attest-build-provenance`), SPDX 2.3 SBOM generation and attestation (`packaging/sbom/generate-spdx.sh`), and automated Homebrew tap formula publishing (`atbe/homebrew-tap` `Formula/subhop.rb`) to `.github/workflows/release.yml`.

## v0.2.3

- Replaced spoofed `claude-code/2.1.0` `User-Agent` with honest `subhop/<version>` (`subhop/dev` fallback) across all Claude OAuth, profile, usage, and opt-in probe requests.
- Enforced active HTTP 429 server backoff windows in `UsageCache` even when `force=true` (`subhop usage --refresh` or TUI `r`), added a 6-minute `Post429MinInterval` floor after recent 429s, and added positive `[0%, +10%]` jitter to poll intervals to avoid lockstep polling.
- Staggered multi-account Claude usage fetches by `300ms` between consecutive live Claude requests (avoiding simultaneous IP bursts on `/api/oauth/usage`) while keeping Antigravity fetches concurrent.
- Added explicit `scope` to Claude `POST /v1/oauth/token` refresh requests (using the stored token scopes or Claude Code's 5 default scopes) and handled HTTP 429 `Retry-After` on token refresh cleanly without quarantining the slot.
- Hardened the strictly opt-in `fetchHaikuHeaderProbe` with honest `User-Agent`, Claude Code system prompt, and undated `claude-haiku-4-5` model ID.
- Added `claude.duplicate_lineage` check to `subhop doctor` (warning when two saved Claude slots share a refresh token fingerprint or `CLAUDE_CODE_OAUTH_TOKEN` is set in env) and documented Claude account safety practices in `README.md`.

## v0.2.2

- Fixed active Claude Code (and Antigravity) live-vs-vault token reconciliation: `subhop status`, `list`, `usage`, `doctor`, and `use` now reconcile verified fresher tokens rotated by native CLIs before refreshing, preventing false `invalid_grant` quarantine on healthy active accounts and automatically healing existing false quarantines.
- Fixed Claude Code refresh fault handling so pre-send network/DNS/cancellation errors (verified via `httptrace.ClientTrace`) clear `RefreshIntent` without quarantining the slot, and detached committed single-use refresh POSTs from interactive TUI cancellation.
- Fixed Antigravity OS keyring fallback and journal recovery across Linux, macOS, and Windows: timeout/locked-keychain/dead-socket/missing-logon-session errors now classify cleanly as `ErrKeyringUnavailable`, macOS `Delete` maps not-found to `ErrKeyringNotFound`, `RecoverJournal` no longer wedges on unavailable keyrings, and `auto` mode refuses silent file-only fallback when a readable keyring still holds another account (preventing keyring/file split-brain).
- Fixed post-`SaveRegistry` journal recovery in both `claude` and `agy` to roll forward instead of reverting live credentials when the target switch already committed, and added rollback on `SaveRegistry` failure in `claude`.
- Hardened `subhop reload` (`internal/mux`): active work spinners (`Generating...`/`Thinking...`) take precedence over casual `"rate limit"`/`"usage limit"` text in scrollback, Claude Code screens are explicitly excluded, `proc_darwin.go` now detects non-`agy` processes and `subhop run` sessions while preserving spaced flag values, `interruptBusyPane` returns an error on timeout, narrow-pane wrapped UUIDs are unwrapped, clean empty-session exits recover via `-c` without orphaning bare shells, unsent draft prompts and tmux copy-mode panes are skipped safely, wrapper/node/env-launched `agy` binaries are recognized, `ShellQuote` quotes leading `=` (zsh) and `%` (fish), and relaunch synchronizes with `.subhop.lock`.
- Added one-flow interactive `agy` reload UX: switching an `agy` account from the interactive TUI or `subhop use` now probes live idle/stalled `agy` panes and prompts `Reload N idle/stalled agy session(s) now? [Y/n]`, plus persisted `auto_reload` config (`SUBHOP_AUTO_RELOAD=1`).
- Made TUI `r` quota refresh asynchronous with generation guards (allowing `ForceRefresh` to supersede canceled claims without freezing `q`/`Esc`), and fixed multi-byte CSI escape sequence parsing (`PageUp`, `Shift+Arrow`, SGR mouse).
- Fixed `agy` OAuth client discovery on Homebrew Linux/macOS wrapper scripts (`KEY=VAL exec "/path/to/antigravity" "$@"`) by skipping leading shell env assignments and `exec` flags in `extractExecTarget`.
- Added `--provider <claude|agy>` (`-p`) filtering to `subhop export` and `subhop import` (with provider-scoped `--purge` and a clear warning whenever an archive includes single-use Claude refresh tokens), preventing accidental cross-machine Claude token cloning when syncing `agy` accounts.
- Fixed `agy` `FetchQuotaWithForce` on older `agy` binaries to surface remote errors (including HTTP 429 `Retry-After`) instead of masking them with CLI exit code 2, set `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` in isolated `agy` logins, added macOS Keychain subprocess timeouts + isolated session Keychain sync in `claude`, fixed Darwin/Windows test compilation (`internal/agy/keyring_linux_test.go`), removed stray zsh syntax in bash completions, and fixed `install.sh` `--version` fallback pinning + mandatory checksum verification.
- Added 3 new formally verified `everystate` TLA+ protocol specifications (`specs/KeyringFallbackAndRecovery.tla`, `specs/ReloadHandoff.tla`, `specs/LiveTokenReconcile.tla`) plus 9 negative `Buggy*.cfg` counterexample checks in `Taskfile.yaml` and CI, alongside cross-OS `darwin`/`windows` `go vet` + test compilation gates.

## v0.2.1

- Added `subhop whoami` (aliases: `current`, `active`) for an instant (<10ms, zero network by default) summary of live active accounts per provider with drift detection, `--provider`, `--quota`, `--json`, and shell completions.
- Fixed Antigravity OAuth client runtime discovery on binaries with non-NUL-terminated `.rodata` string packing so expired `access_token`s silently refresh via Google OAuth, persist back to the vault snapshot atomically, retry once on `HTTP 401`, and never misreport discovery/network failures as `re-auth needed`.
- Added automatic fallback from `agy usage --json` to the remote quota API with auto-refresh when the local `agy` binary lacks the `usage` subcommand or exits non-zero.
- Fixed headless Linux `subhop use agy` when `secret-tool` is installed and `DBUS_SESSION_BUS_ADDRESS` is set without an active `org.freedesktop.secrets` service: now classifies as `ErrKeyringUnavailable` and falls back cleanly to file-only storage in `auto` mode.
- Fixed `subhop reload` pane process detection to recognize `antigravity` / `antigravity.exe` basenames (e.g. Homebrew Caskroom installs) alongside `agy`, normalizing the relaunch command to `agy` while preserving all startup flags.

## v0.2.0

- Added `subhop reload` and `subhop use --reload` (plus `switch --reload`) for automatic live `agy` session reload across `rex` and `tmux` (`--mux auto|rex|tmux`) using pure Go 1.24 stdlib.
- Exact conversation-ID resume with strict canonical UUID validation (rejecting non-UUID terminal output to prevent shell injection) and automatic continuation prompt (`--prompt` / `--no-prompt`).
- Preserves original `agy` startup flags (`--dangerously-skip-permissions`, `--mode`, `--model`, `--effort`, `--add-dir`, `--agent`, `--project`, `--sandbox`, `--remote-control`, `--settings`, etc.) with POSIX single-quoting while stripping only old resume/initial-prompt flags (`-c`, `--continue`, `-r`, `--resume`, `--conversation`, `-i`, `--prompt-interactive`, `-p`, `--print`, `--prompt`).
- Safe pane classification distinguishing `idle` (including quota-stalled `agy` panes), `busy`, `self` (`REX_BLOCK` / `TMUX_PANE`), and non-`agy` panes, with modal/toast dismissal and `--dry-run` preview showing preserved flags.
- Updated shell completions (`bash`, `zsh`, `fish`) and CLI documentation.

## v0.1.0 (Initial Release)

- Unified single-binary CLI for managing and switching Claude Code (`claude`) and Antigravity (`agy`) accounts.
- Crash-safe, formally verified (`everystate` TLA+) switch protocol with provider-compatible locking, outgoing credential classification, single-use refresh-token protection, pre-write snapshots, and automatic rollback.
- Unified quota/usage reporting (normalized remaining % and reset timestamps) with lease-cached polling, AIMD backoff, and quota-aware `rotate`.
- Isolated parallel Claude sessions via `subhop run` (`CLAUDE_CONFIG_DIR`) and isolated login flows (`claude auth login` / `agy`).
- Self-updating binary (`upgrade`/`update` with Homebrew Cellar guard), `verify`, `doctor`, `init`, `config`, encrypted `export`/`import`, `backup`/`restore`, and dynamic shell completions (`bash`, `zsh`, `fish`).
