package cli

import (
	"fmt"
	"sort"
	"strings"
)

func (a *App) cmdCompletion(g GlobalFlags, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		_, _ = fmt.Fprintln(a.Stdout, "Usage: subhop completion <bash|zsh|fish>")
		return 0
	}
	script, err := CompletionScript(args[0])
	if err != nil {
		return a.fail(g, 2, err)
	}
	_, _ = fmt.Fprint(a.Stdout, script)
	return 0
}

// cmdDynamicComplete prints completion candidates (read-only, zero secrets) for shell scripts.
// Supported forms:
//
//	subhop __complete accounts [provider] [prefix]
//	subhop __complete providers [prefix]
//	subhop __complete-accounts [provider] [prefix]
func (a *App) cmdDynamicComplete(args []string) int {
	kind := "accounts"
	rest := args
	if len(rest) > 0 && (rest[0] == "accounts" || rest[0] == "providers") {
		kind = rest[0]
		rest = rest[1:]
	}

	switch kind {
	case "providers":
		prefix := ""
		if len(rest) > 0 {
			prefix = strings.ToLower(strings.TrimSpace(rest[0]))
		}
		if a.Registry == nil {
			return 0
		}
		for _, name := range a.Registry.Names() {
			if prefix == "" || strings.HasPrefix(name, prefix) {
				_, _ = fmt.Fprintln(a.Stdout, name)
			}
		}
		return 0

	case "accounts":
		if a.Vault == nil {
			return 0
		}
		reg, err := a.Vault.LoadRegistry()
		if err != nil {
			return 0
		}
		provFilter := ""
		prefix := ""
		if len(rest) == 1 {
			if a.isProviderName(rest[0]) {
				provFilter = strings.ToLower(rest[0])
			} else {
				prefix = strings.ToLower(strings.TrimSpace(rest[0]))
			}
		} else if len(rest) >= 2 {
			if a.isProviderName(rest[0]) {
				provFilter = strings.ToLower(rest[0])
			}
			prefix = strings.ToLower(strings.TrimSpace(rest[1]))
		}

		seen := make(map[string]struct{})
		var cands []string
		addCand := func(v string) {
			v = strings.TrimSpace(v)
			if v == "" {
				return
			}
			if prefix != "" && !strings.HasPrefix(strings.ToLower(v), prefix) {
				return
			}
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				cands = append(cands, v)
			}
		}
		for _, acct := range reg.AccountsForProvider(provFilter) {
			if acct.Alias != "" {
				addCand(acct.Alias)
			}
			if acct.Email != "" {
				addCand(acct.Email)
			}
			addCand(acct.ID)
		}
		sort.Strings(cands)
		for _, c := range cands {
			_, _ = fmt.Fprintln(a.Stdout, c)
		}
		return 0
	default:
		return 0
	}
}

// CompletionScript returns a shell completion script with dynamic account-name completion.
func CompletionScript(shell string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		return bashCompletionScript, nil
	case "zsh":
		return zshCompletionScript, nil
	case "fish":
		return fishCompletionScript, nil
	default:
		return "", fmt.Errorf("unsupported shell %q (expected bash, zsh, or fish)", shell)
	}
}

const bashCompletionScript = `# bash completion for subhop
_subhop_completions() {
  local cur prev cmd cmds config_keys
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="status statusline whoami current active list ls use switch best auto watch add login remove rm alias disable enable priority usage rotate run reload export import backup restore rebuild init doctor config completion shell-init upgrade update verify version help"
  config_keys="auto_reload auto_failover auto_providers auto_strategy auto_bucket auto_trigger_pct auto_min_pct auto_min_gain_pct auto_cooldown_sec auto_max_switches_per_hour auto_interval_sec auto_failover_reload auto_include_api_key auto_include_3p default_provider default_strategy tui_layout tui_tab tui_sort storage_mode agy_desktop_sync claude_auto_approve_moves warn_pct usage_freshness_sec encrypt_snapshots no_color no_update_check share_history_on_run rotate_threshold_pct min_backup_quota_pct backup_retention"

  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi

  cmd="${COMP_WORDS[1]}"
  case "${prev}" in
    --provider)
      COMPREPLY=( $(compgen -W "$(subhop __complete providers 2>/dev/null)" -- "${cur}") )
      return 0
      ;;
    --family)
      COMPREPLY=( $(compgen -W "gemini 3p" -- "${cur}") )
      return 0
      ;;
    --strategy)
      COMPREPLY=( $(compgen -W "most-headroom weekly-first 5h-first priority-weekly-first" -- "${cur}") )
      return 0
      ;;
    --bucket)
      COMPREPLY=( $(compgen -W "gemini claude fable claude/gpt codex grok" -- "${cur}") )
      return 0
      ;;
    --format)
      COMPREPLY=( $(compgen -W "compact short json" -- "${cur}") )
      return 0
      ;;
    --layout)
      COMPREPLY=( $(compgen -W "matrix table split cards classic" -- "${cur}") )
      return 0
      ;;
    --mux)
      COMPREPLY=( $(compgen -W "auto rex tmux" -- "${cur}") )
      return 0
      ;;
  esac

  case "${cmd}" in
    use|switch)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --layout --best --strategy --bucket --min-pct --include-api-key --dry-run --force --sync-desktop --close-desktop --relaunch --reload --mux --session --pane --block --all --include-idle --include-self --prompt --no-prompt --timeout --json --no-color --color" -- "${cur}") )
      else
        local prov="" cand=""
        if [[ ${COMP_CWORD} -ge 3 && "${COMP_WORDS[2]}" != -* ]]; then
          prov="${COMP_WORDS[2]}"
        fi
        while IFS= read -r cand; do
          [[ -n "${cand}" && "${cand}" == "${cur}"* ]] && COMPREPLY+=( "${cand}" )
        done <<< "$(subhop __complete providers 2>/dev/null)"
        while IFS= read -r cand; do
          [[ -n "${cand}" && "${cand}" == "${cur}"* ]] && COMPREPLY+=( "${cand}" )
        done <<< "$(subhop __complete accounts "${prov}" "${cur}" 2>/dev/null)"
      fi
      ;;
    run)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --best --strategy --bucket --min-pct --follow-active --cross-account-resume --resume --share-history" -- "${cur}") )
      else
        local prov="" cand=""
        if [[ ${COMP_CWORD} -ge 3 && "${COMP_WORDS[2]}" != -* ]]; then
          prov="${COMP_WORDS[2]}"
        fi
        while IFS= read -r cand; do
          [[ -n "${cand}" && "${cand}" == "${cur}"* ]] && COMPREPLY+=( "${cand}" )
        done <<< "$(subhop __complete providers 2>/dev/null)"
        while IFS= read -r cand; do
          [[ -n "${cand}" && "${cand}" == "${cur}"* ]] && COMPREPLY+=( "${cand}" )
        done <<< "$(subhop __complete accounts "${prov}" "${cur}" 2>/dev/null)"
      fi
      ;;
    remove|rm|alias|disable|enable|priority)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --yes --json" -- "${cur}") )
      else
        local prov="" cand=""
        if [[ ${COMP_CWORD} -ge 3 && "${COMP_WORDS[2]}" != -* ]]; then
          prov="${COMP_WORDS[2]}"
        fi
        while IFS= read -r cand; do
          [[ -n "${cand}" && "${cand}" == "${cur}"* ]] && COMPREPLY+=( "${cand}" )
        done <<< "$(subhop __complete providers 2>/dev/null)"
        while IFS= read -r cand; do
          [[ -n "${cand}" && "${cand}" == "${cur}"* ]] && COMPREPLY+=( "${cand}" )
        done <<< "$(subhop __complete accounts "${prov}" "${cur}" 2>/dev/null)"
      fi
      ;;
    best)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --all --strategy --bucket --min-pct --include-api-key --dry-run --force --sync-desktop --close-desktop --relaunch --reload --mux --session --pane --block --include-idle --include-self --prompt --no-prompt --timeout --json --no-color --color" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "$(subhop __complete providers 2>/dev/null)" -- "${cur}") )
      fi
      ;;
    auto)
      if [[ ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "status tick run on off enable disable install uninstall help" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "--provider --strategy --bucket --trigger-pct --min-pct --min-gain-pct --cooldown --max-per-hour --interval --reload --no-reload --include-3p --include-api-key --mux --prompt --no-prompt --dry-run --daemon --json --no-color --color" -- "${cur}") )
      fi
      ;;
    statusline)
      COMPREPLY=( $(compgen -W "--provider --format --warn-pct --max-age --json --no-color --color --help" -- "${cur}") )
      ;;
    watch)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --layout --interval --auto --no-color --color" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "$(subhop __complete providers 2>/dev/null)" -- "${cur}") )
      fi
      ;;
    reload)
      COMPREPLY=( $(compgen -W "--provider --mux --session --pane --block --all --force --include-idle --include-self --resume-exited --prompt --no-prompt --dry-run --timeout --json" -- "${cur}") )
      ;;
    status|list|ls)
      COMPREPLY=( $(compgen -W "--provider --no-usage --json" -- "${cur}") )
      ;;
    whoami|current|active)
      COMPREPLY=( $(compgen -W "--provider --quota --json" -- "${cur}") )
      ;;
    usage)
      COMPREPLY=( $(compgen -W "--provider --refresh --json" -- "${cur}") )
      ;;
    rotate)
      COMPREPLY=( $(compgen -W "--provider --family --min-remaining --threshold --force --refresh --dry-run --json" -- "${cur}") )
      ;;
    add)
      COMPREPLY=( $(compgen -W "--provider --alias --api-key --api-key-env --api-key-stdin --activate --json" -- "${cur}") )
      ;;
    login)
      COMPREPLY=( $(compgen -W "--provider --alias --method --gcp --project --region --no-browser --activate --json" -- "${cur}") )
      ;;
    export)
      COMPREPLY=( $(compgen -W "-o --out --passphrase-file --passphrase-stdin --json" -- "${cur}") )
      ;;
    import)
      COMPREPLY=( $(compgen -W "-i --in --purge --yes --passphrase-file --passphrase-stdin --json" -- "${cur}") )
      ;;
    backup)
      COMPREPLY=( $(compgen -W "list create restore --provider --latest --yes --json" -- "${cur}") )
      ;;
    doctor)
      COMPREPLY=( $(compgen -W "--provider --fix --dry-run --json --no-color --color" -- "${cur}") )
      ;;
    config)
      if [[ ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "get set reset-view --init --force --path --json" -- "${cur}") )
      elif [[ "${COMP_WORDS[2]}" == "get" || "${COMP_WORDS[2]}" == "set" ]]; then
        if [[ ${COMP_CWORD} -eq 3 ]]; then
          COMPREPLY=( $(compgen -W "${config_keys}" -- "${cur}") )
        else
          COMPREPLY=( $(compgen -W "--json" -- "${cur}") )
        fi
      elif [[ "${COMP_WORDS[2]}" == "reset-view" || "${COMP_WORDS[2]}" == "reset_view" ]]; then
        COMPREPLY=( $(compgen -W "--json" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "--init --force --path --json" -- "${cur}") )
      fi
      ;;
    init)
      COMPREPLY=( $(compgen -W "--dry-run --json" -- "${cur}") )
      ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
      ;;
    shell-init)
      COMPREPLY=( $(compgen -W "bash zsh fish --with-aliases --with-prompt --json --help" -- "${cur}") )
      ;;
    upgrade|update)
      COMPREPLY=( $(compgen -W "--check --version --json" -- "${cur}") )
      ;;
    verify)
      COMPREPLY=( $(compgen -W "--version --json" -- "${cur}") )
      ;;
    version)
      COMPREPLY=( $(compgen -W "--verbose --json" -- "${cur}") )
      ;;
  esac
}
complete -F _subhop_completions subhop
`

const zshCompletionScript = `#compdef subhop

_subhop_accounts() {
  local -a accts
  accts=(${(f)"$(subhop __complete accounts "$1" 2>/dev/null)"})
  _describe 'account' accts
}

_subhop_providers() {
  local -a provs
  provs=(${(f)"$(subhop __complete providers 2>/dev/null)"})
  _describe 'provider' provs
}

_subhop_config_keys() {
  _values 'config key' \
    auto_reload auto_failover auto_providers auto_strategy auto_bucket \
    auto_trigger_pct auto_min_pct auto_min_gain_pct auto_cooldown_sec \
    auto_max_switches_per_hour auto_interval_sec auto_failover_reload auto_include_api_key auto_include_3p \
    default_provider default_strategy tui_layout tui_tab tui_sort storage_mode agy_desktop_sync claude_auto_approve_moves \
    warn_pct usage_freshness_sec encrypt_snapshots no_color no_update_check \
    share_history_on_run rotate_threshold_pct min_backup_quota_pct backup_retention
}

_subhop() {
  local -a commands
  commands=(
    'status:Show active accounts, quota headroom, and warnings'
    'statusline:0ms strictly cache-only status bar snippet'
    'whoami:Instant summary of active live account per provider'
    'current:Alias for whoami'
    'active:Alias for whoami'
    'list:List saved accounts with quota and reset countdowns'
    'ls:Alias for list'
    'use:Switch active account (--best or interactive picker)'
    'switch:Alias for use'
    'best:Select and switch to the best healthy account'
    'auto:Automatic limit detection and failover (status, tick, run, on, off, install, uninstall)'
    'watch:Persistent alt-screen live quota dashboard'
    'add:Adopt currently logged-in CLI account'
    'login:Run isolated login for a new account'
    'remove:Remove a saved account from the vault'
    'rm:Alias for remove'
    'alias:Set or update an account alias'
    'disable:Disable an account from automatic best/rotate selection'
    'enable:Re-enable a disabled account'
    'priority:Set priority tier (0-1000) for an account'
    'usage:Show normalized remaining quota and reset timers'
    'rotate:Switch to the highest-headroom eligible account'
    'run:Launch an isolated parallel CLI session (--best supported)'
    'reload:Reload live agy/codex/grok multiplexer panes with exact conversation resume'
    'export:Write an encrypted PBKDF2 + AES-256-GCM archive'
    'import:Restore accounts from an encrypted archive'
    'backup:List, create, or restore vault backups'
    'restore:Restore a vault backup snapshot'
    'rebuild:Reconstruct registry.json from vault snapshots'
    'init:One-step onboarding and doctor check'
    'doctor:Run vault and provider health checks (--fix --dry-run)'
    'config:Show, initialize, get, or set config.json settings'
    'completion:Generate shell completion scripts (bash, zsh, fish)'
    'shell-init:Emit one-liner shell setup (completions, aliases, prompt)'
    'upgrade:Self-update subhop from GitHub Releases'
    'update:Alias for upgrade'
    'verify:Verify binary SHA-256 against GitHub Release'
    'version:Print version and binary SHA-256'
  )

  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi

  case "$words[2]" in
    use|switch)
      _arguments \
        '--provider[Target provider]:provider:_subhop_providers' \
        '--layout[TUI layout]:layout:(matrix table split cards classic)' \
        '--best[Select and switch to best healthy account]' \
        '--strategy[Ranking strategy]:strategy:(most-headroom weekly-first 5h-first priority-weekly-first)' \
        '--bucket[Quota bucket filter]:bucket:(gemini claude fable claude/gpt codex grok)' \
        '--min-pct[Skip accounts at or below remaining percent]:pct:' \
        '--include-api-key[Allow API-key fallback when no OAuth account is eligible]' \
        '--dry-run[Preview switch without mutating credentials]' \
        '--reload[Reload active multiplexer panes after switch]' \
        '--include-idle[With --reload, also reload idle panes]' \
        '--json[Output JSON]' \
        '*:account:_subhop_accounts "$words[3]"'
      _subhop_providers
      ;;
    best)
      _arguments \
        '--provider[Target provider]:provider:_subhop_providers' \
        '--all[Switch every multi-account provider to its best healthy account]' \
        '--strategy[Ranking strategy]:strategy:(most-headroom weekly-first 5h-first priority-weekly-first)' \
        '--bucket[Quota bucket filter]:bucket:(gemini claude fable claude/gpt codex grok)' \
        '--min-pct[Skip accounts at or below remaining percent]:pct:' \
        '--include-api-key[Allow API-key fallback when no OAuth account is eligible]' \
        '--dry-run[Preview ranked best without switching]' \
        '--reload[Reload active multiplexer panes after switch]' \
        '--include-idle[With --reload, also reload idle panes]' \
        '--json[Output JSON]' \
        '--no-color[Disable ANSI colors]' \
        '1:provider:_subhop_providers'
      ;;
    run)
      _arguments \
        '--provider[Target provider]:provider:_subhop_providers' \
        '--best[Select best healthy account before launching session]' \
        '--strategy[Ranking strategy with --best]:strategy:(most-headroom weekly-first 5h-first priority-weekly-first)' \
        '--bucket[Quota bucket filter with --best]:bucket:(gemini claude fable claude/gpt codex grok)' \
        '--min-pct[Skip accounts at or below remaining percent with --best]:pct:' \
        '--follow-active[Follow active account switches on clean exit]' \
        '--cross-account-resume[Allow resuming across distinct accounts]' \
        '--resume[Conversation ID to resume]:id:' \
        '--share-history[Share Claude history and project dirs]' \
        '*:account:_subhop_accounts "$words[3]"'
      _subhop_providers
      ;;
    statusline)
      _arguments \
        '--provider[Filter by provider]:provider:_subhop_providers' \
        '--format[Output format]:format:(compact short json)' \
        '--warn-pct[Warn threshold percent]:pct:' \
        '--max-age[Mark cached quota stale (~) after duration]:duration:' \
        '--json[Output JSON]' \
        '--no-color[Disable ANSI colors]' \
        '--help[Show usage and tmux/zsh/starship snippets]'
      ;;
    watch)
      _arguments \
        '--provider[Initial provider tab filter]:provider:_subhop_providers' \
        '--layout[TUI layout]:layout:(matrix table split cards classic)' \
        '--interval[Refresh check interval]:duration:' \
        '--auto[Auto-failover when active account hits limit]' \
        '--no-color[Disable ANSI colors]' \
        '1:provider:_subhop_providers'
      ;;
    auto)
      if (( CURRENT == 3 )); then
        _values 'subcommand' status tick run on off enable disable install uninstall help
      else
        _arguments \
          '--provider[Target provider(s)]:provider:_subhop_providers' \
          '--strategy[Ranking strategy]:strategy:(most-headroom weekly-first 5h-first priority-weekly-first)' \
          '--bucket[Quota bucket filter]:bucket:(gemini claude fable claude/gpt codex grok)' \
          '--trigger-pct[Switch when active remaining percent <= value]:pct:' \
          '--min-pct[Minimum candidate remaining percent]:pct:' \
          '--min-gain-pct[Minimum headroom gain over active]:pct:' \
          '--cooldown[Per-provider switch cooldown]:duration:' \
          '--max-per-hour[Max switches per provider per hour]:count:' \
          '--interval[Polling interval for run/install]:duration:' \
          '--reload[Reload active/quota-stalled agy/codex/grok panes after switch]' \
          '--no-reload[Skip pane reload after switch]' \
          '--include-3p[Also auto-switch agy when 3p Claude/GPT quota runs out]' \
          '--include-api-key[Allow API-key fallback when no OAuth account is eligible]' \
          '--dry-run[Preview without switching]' \
          '--daemon[Honor config auto_failover flag]' \
          '--json[Output JSON]'
      fi
      ;;
    remove|rm|alias|disable|enable|priority)
      _arguments \
        '--provider[Target provider]:provider:_subhop_providers' \
        '--json[Output JSON]'
      _subhop_providers
      _subhop_accounts "$words[3]"
      ;;
    doctor)
      _arguments \
        '--provider[Limit checks to provider]:provider:_subhop_providers' \
        '--fix[Safely repair deterministic local issues]' \
        '--dry-run[Preview repairs without modifying files]' \
        '--json[Output JSON]' \
        '--no-color[Disable ANSI colors]'
      ;;
    config)
      if (( CURRENT == 3 )); then
        _values 'subcommand' get set reset-view
        _arguments '--init[Write starter config.json]' '--force[Overwrite existing config.json]' '--path[Print config file path]' '--json[Output JSON]'
      elif [[ "$words[3]" == "get" || "$words[3]" == "set" ]]; then
        if (( CURRENT == 4 )); then
          _subhop_config_keys
        else
          _arguments '--json[Output JSON]'
        fi
      elif [[ "$words[3]" == "reset-view" ]]; then
        _arguments '--json[Output JSON]'
      fi
      ;;
    completion)
      _values 'shell' bash zsh fish
      ;;
    shell-init)
      _arguments '--with-aliases[Add shb/shw/shs aliases]' '--with-prompt[Add 0ms cache-only prompt helper]' '--json[Output JSON]' '1:shell:(bash zsh fish)'
      ;;
    whoami|current|active)
      _arguments '--provider[Provider (claude|agy|codex|grok)]:provider:(claude agy codex grok)' '--quota[Include compact quota suffix]' '--json[Output JSON]'
      ;;
    reload)
      _arguments '--provider[Provider (agy|codex|grok|claude)]:provider:(agy codex grok claude)' '--mux[Multiplexer (auto|rex|tmux)]:mux:(auto rex tmux)' '--session[Restrict to session]:session:' '*--pane[Target pane/block ID]:id:' '*--block[Target block ID]:id:' '--all[Reload all panes including busy and idle]' '--force[Also interrupt and reload busy panes]' '--include-idle[Also reload idle panes]' '--include-self[Include caller pane]' '--resume-exited[Recover exited agy/codex/grok panes]' '--prompt[Continuation prompt]:text:' '--no-prompt[Skip continuation prompt]' '--dry-run[Preview without sending input]' '--timeout[Per-pane timeout]:duration:' '--json[Output JSON]'
      ;;
    upgrade|update)
      _arguments '--check[Check without modifying binary]' '--version[Install specific tag]:tag:' '--json[Output JSON]'
      ;;
    verify)
      _arguments '--version[Verify against specific tag]:tag:' '--json[Output JSON]'
      ;;
    version)
      _arguments '--verbose[Include build metadata and SHA-256]' '--json[Output JSON]'
      ;;
  esac
}

_subhop "$@"
`

const fishCompletionScript = `# fish completion for subhop
complete -c subhop -f
complete -c subhop -n "__fish_use_subcommand" -a "status" -d "Show active accounts and quota headroom"
complete -c subhop -n "__fish_use_subcommand" -a "statusline" -d "0ms strictly cache-only status bar snippet"
complete -c subhop -n "__fish_use_subcommand" -a "whoami current active" -d "Instant summary of active live account per provider"
complete -c subhop -n "__fish_use_subcommand" -a "list ls" -d "List saved accounts"
complete -c subhop -n "__fish_use_subcommand" -a "use switch" -d "Switch active account"
complete -c subhop -n "__fish_use_subcommand" -a "best" -d "Select and switch to best healthy account"
complete -c subhop -n "__fish_use_subcommand" -a "auto" -d "Automatic limit detection and failover"
complete -c subhop -n "__fish_use_subcommand" -a "watch" -d "Persistent alt-screen live quota dashboard"
complete -c subhop -n "__fish_use_subcommand" -a "add" -d "Adopt live CLI account"
complete -c subhop -n "__fish_use_subcommand" -a "login" -d "Run isolated account login"
complete -c subhop -n "__fish_use_subcommand" -a "remove rm" -d "Remove saved account"
complete -c subhop -n "__fish_use_subcommand" -a "alias" -d "Set account alias"
complete -c subhop -n "__fish_use_subcommand" -a "disable" -d "Disable account from best/rotate selection"
complete -c subhop -n "__fish_use_subcommand" -a "enable" -d "Re-enable disabled account"
complete -c subhop -n "__fish_use_subcommand" -a "priority" -d "Set account priority tier (0-1000)"
complete -c subhop -n "__fish_use_subcommand" -a "usage" -d "Show quota and reset timers"
complete -c subhop -n "__fish_use_subcommand" -a "rotate" -d "Rotate to highest-headroom account"
complete -c subhop -n "__fish_use_subcommand" -a "run" -d "Launch isolated parallel session"
complete -c subhop -n "__fish_use_subcommand" -a "reload" -d "Reload live agy/codex/grok multiplexer panes"
complete -c subhop -n "__fish_use_subcommand" -a "export" -d "Export encrypted account archive"
complete -c subhop -n "__fish_use_subcommand" -a "import" -d "Import encrypted account archive"
complete -c subhop -n "__fish_use_subcommand" -a "backup" -d "Manage vault backups"
complete -c subhop -n "__fish_use_subcommand" -a "restore" -d "Restore vault backup"
complete -c subhop -n "__fish_use_subcommand" -a "rebuild" -d "Rebuild registry from snapshots"
complete -c subhop -n "__fish_use_subcommand" -a "init" -d "One-step onboarding"
complete -c subhop -n "__fish_use_subcommand" -a "doctor" -d "Health diagnostics and --fix self-healing"
complete -c subhop -n "__fish_use_subcommand" -a "config" -d "Show, initialize, get, or set config"
complete -c subhop -n "__fish_use_subcommand" -a "completion" -d "Generate shell completions"
complete -c subhop -n "__fish_use_subcommand" -a "shell-init" -d "Emit one-liner shell setup"
complete -c subhop -n "__fish_use_subcommand" -a "upgrade update" -d "Self-update from GitHub Releases"
complete -c subhop -n "__fish_use_subcommand" -a "verify" -d "Verify binary SHA-256"
complete -c subhop -n "__fish_use_subcommand" -a "version" -d "Print version info"
complete -c subhop -n "__fish_seen_subcommand_from completion shell-init" -a "bash zsh fish"
complete -c subhop -n "__fish_seen_subcommand_from shell-init" -l with-aliases -d "Add shb/shw/shs aliases"
complete -c subhop -n "__fish_seen_subcommand_from shell-init" -l with-prompt -d "Add 0ms cache-only prompt helper"
complete -c subhop -n "__fish_seen_subcommand_from use switch remove rm alias run disable enable priority" -a "(subhop __complete providers 2>/dev/null; subhop __complete accounts 2>/dev/null)"
complete -c subhop -n "__fish_seen_subcommand_from use switch run" -l best -d "Select best healthy account"
complete -c subhop -n "__fish_seen_subcommand_from best" -l all -d "Switch every multi-account provider to best"
complete -c subhop -n "__fish_seen_subcommand_from best use switch run" -l strategy -xa "most-headroom weekly-first 5h-first priority-weekly-first" -d "Ranking strategy"
complete -c subhop -n "__fish_seen_subcommand_from best use switch run" -l bucket -xa "gemini claude fable claude/gpt codex grok" -d "Quota bucket filter"
complete -c subhop -n "__fish_seen_subcommand_from best use switch run" -l min-pct -x -d "Minimum remaining percent"
complete -c subhop -n "__fish_seen_subcommand_from best watch" -a "(subhop __complete providers 2>/dev/null)"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l format -xa "compact short json" -d "Output format"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l warn-pct -x -d "Warn threshold percent"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l max-age -x -d "Stale threshold duration (default 10m)"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l no-color -d "Disable ANSI colors"
complete -c subhop -n "__fish_seen_subcommand_from doctor" -l fix -d "Safely repair deterministic local issues"
complete -c subhop -n "__fish_seen_subcommand_from doctor" -l dry-run -d "Preview repairs without modifying files"
complete -c subhop -n "__fish_seen_subcommand_from config" -n "not __fish_seen_subcommand_from get set reset-view reset_view" -a "get set reset-view" -d "Get, set, or reset TUI view config"
complete -c subhop -n "__fish_seen_subcommand_from config; and __fish_seen_subcommand_from reset-view reset_view" -l json -d "Output JSON"
complete -c subhop -n "__fish_seen_subcommand_from config; and __fish_seen_subcommand_from get set" -a "auto_reload auto_failover auto_providers auto_strategy auto_bucket auto_trigger_pct auto_min_pct auto_min_gain_pct auto_cooldown_sec auto_max_switches_per_hour auto_interval_sec auto_failover_reload auto_include_api_key auto_include_3p default_provider default_strategy tui_layout tui_tab tui_sort storage_mode agy_desktop_sync claude_auto_approve_moves warn_pct usage_freshness_sec encrypt_snapshots no_color no_update_check share_history_on_run rotate_threshold_pct min_backup_quota_pct backup_retention" -d "Config key"
complete -c subhop -n "__fish_seen_subcommand_from add" -l api-key -d "Add a managed Anthropic API-key account"
complete -c subhop -n "__fish_seen_subcommand_from add" -l api-key-env -d "Read API key from named env var"
complete -c subhop -n "__fish_seen_subcommand_from add" -l api-key-stdin -d "Read API key from stdin"
complete -c subhop -n "__fish_seen_subcommand_from add" -l activate -d "Switch to newly added API-key account immediately"
complete -c subhop -n "__fish_seen_subcommand_from auto best use switch" -l include-api-key -d "Allow API-key fallback when no OAuth account is eligible"
complete -c subhop -n "__fish_seen_subcommand_from auto" -l include-3p -d "Also auto-switch agy when 3p Claude/GPT quota runs out"
complete -c subhop -n "__fish_seen_subcommand_from auto" -n "not __fish_seen_subcommand_from status tick run on off enable disable install uninstall" -a "status tick run on off enable disable install uninstall" -d "Auto-failover subcommand"
complete -c subhop -n "__fish_seen_subcommand_from watch" -l auto -d "Auto-failover when active account hits limit"
complete -c subhop -n "__fish_seen_subcommand_from watch use switch" -l layout -xa "matrix table split cards classic" -d "Interactive TUI layout"
complete -c subhop -n "__fish_seen_subcommand_from reload use switch best" -l include-idle -d "Also reload idle panes not currently working"
complete -c subhop -n "__fish_seen_subcommand_from statusline best auto use switch watch doctor disable enable priority run" -l provider -xa "(subhop __complete providers 2>/dev/null)" -d "Target provider"
`
