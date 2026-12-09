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
  local cur prev cmd cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="status statusline whoami current active list ls use switch best watch add login remove rm alias usage rotate run reload export import backup restore rebuild init doctor config completion upgrade update verify version help"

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
      COMPREPLY=( $(compgen -W "most-headroom weekly-first 5h-first" -- "${cur}") )
      return 0
      ;;
    --bucket)
      COMPREPLY=( $(compgen -W "gemini claude fable claude/gpt codex" -- "${cur}") )
      return 0
      ;;
    --format)
      COMPREPLY=( $(compgen -W "compact short json" -- "${cur}") )
      return 0
      ;;
    --mux)
      COMPREPLY=( $(compgen -W "auto rex tmux" -- "${cur}") )
      return 0
      ;;
  esac

  case "${cmd}" in
    use|switch|remove|rm|alias|run)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --best --strategy --bucket --min-pct --dry-run --force --yes --sync-desktop --close-desktop --relaunch --reload --mux --session --pane --block --all --include-self --prompt --no-prompt --timeout --follow-active --cross-account-resume --resume --share-history --json" -- "${cur}") )
      else
        local prov=""
        if [[ ${COMP_CWORD} -ge 3 && "${COMP_WORDS[2]}" != -* ]]; then
          prov="${COMP_WORDS[2]}"
        fi
        local dyn
        dyn="$(subhop __complete providers 2>/dev/null) $(subhop __complete accounts "${prov}" "${cur}" 2>/dev/null)"
        COMPREPLY=( $(compgen -W "${dyn}" -- "${cur}") )
      fi
      ;;
    best)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --strategy --bucket --min-pct --dry-run --force --sync-desktop --close-desktop --relaunch --reload --mux --session --pane --block --all --include-self --prompt --no-prompt --timeout --json --no-color --color" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "$(subhop __complete providers 2>/dev/null)" -- "${cur}") )
      fi
      ;;
    statusline)
      COMPREPLY=( $(compgen -W "--provider --format --warn-pct --json --no-color --color" -- "${cur}") )
      ;;
    watch)
      if [[ "${cur}" == -* ]]; then
        COMPREPLY=( $(compgen -W "--provider --interval --no-color --color" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "$(subhop __complete providers 2>/dev/null)" -- "${cur}") )
      fi
      ;;
    reload)
      COMPREPLY=( $(compgen -W "--provider --mux --session --pane --block --all --force --include-self --prompt --no-prompt --dry-run --timeout --json" -- "${cur}") )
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
      COMPREPLY=( $(compgen -W "--provider --alias --json" -- "${cur}") )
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
      COMPREPLY=( $(compgen -W "--provider --json" -- "${cur}") )
      ;;
    config)
      COMPREPLY=( $(compgen -W "--init --force --path --json" -- "${cur}") )
      ;;
    init)
      COMPREPLY=( $(compgen -W "--dry-run --json" -- "${cur}") )
      ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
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
    'watch:Persistent alt-screen live quota dashboard'
    'add:Adopt currently logged-in CLI account'
    'login:Run isolated login for a new account'
    'remove:Remove a saved account from the vault'
    'rm:Alias for remove'
    'alias:Set or update an account alias'
    'usage:Show normalized remaining quota and reset timers'
    'rotate:Switch to the highest-headroom eligible account'
    'run:Launch an isolated parallel CLI session'
    'reload:Reload live agy multiplexer panes with exact conversation resume'
    'export:Write an encrypted PBKDF2 + AES-256-GCM archive'
    'import:Restore accounts from an encrypted archive'
    'backup:List, create, or restore vault backups'
    'restore:Restore a vault backup snapshot'
    'rebuild:Reconstruct registry.json from vault snapshots'
    'init:One-step onboarding and doctor check'
    'doctor:Run read-only vault and provider health checks'
    'config:Show or initialize config.json'
    'completion:Generate shell completion scripts (bash, zsh, fish)'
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
        '--best[Select and switch to best healthy account]' \
        '--strategy[Ranking strategy]:strategy:(most-headroom weekly-first 5h-first)' \
        '--bucket[Quota bucket filter]:bucket:(gemini claude fable claude/gpt codex)' \
        '--min-pct[Skip accounts at or below remaining percent]:pct:' \
        '--dry-run[Preview switch without mutating credentials]' \
        '--reload[Reload live multiplexer panes after switch]' \
        '--json[Output JSON]' \
        '*:account:_subhop_accounts "$words[3]"'
      _subhop_providers
      ;;
    best)
      _arguments \
        '--provider[Target provider]:provider:_subhop_providers' \
        '--strategy[Ranking strategy]:strategy:(most-headroom weekly-first 5h-first)' \
        '--bucket[Quota bucket filter]:bucket:(gemini claude fable claude/gpt codex)' \
        '--min-pct[Skip accounts at or below remaining percent]:pct:' \
        '--dry-run[Preview ranked best without switching]' \
        '--reload[Reload live multiplexer panes after switch]' \
        '--json[Output JSON]' \
        '--no-color[Disable ANSI colors]' \
        '1:provider:_subhop_providers'
      ;;
    statusline)
      _arguments \
        '--provider[Filter by provider]:provider:_subhop_providers' \
        '--format[Output format]:format:(compact short json)' \
        '--warn-pct[Warn threshold percent]:pct:' \
        '--json[Output JSON]' \
        '--no-color[Disable ANSI colors]'
      ;;
    watch)
      _arguments \
        '--provider[Initial provider tab filter]:provider:_subhop_providers' \
        '--interval[Refresh check interval]:duration:' \
        '--no-color[Disable ANSI colors]' \
        '1:provider:_subhop_providers'
      ;;
    remove|rm|alias|run)
      _subhop_providers
      _subhop_accounts "$words[3]"
      ;;
    completion)
      _values 'shell' bash zsh fish
      ;;
    whoami|current|active)
      _arguments '--provider[Provider (claude|agy|codex)]:provider:(claude agy codex)' '--quota[Include compact quota suffix]' '--json[Output JSON]'
      ;;
    reload)
      _arguments '--provider[Provider (agy|codex|claude)]:provider:(agy codex claude)' '--mux[Multiplexer (auto|rex|tmux)]:mux:(auto rex tmux)' '--session[Restrict to session]:session:' '*--pane[Target pane/block ID]:id:' '*--block[Target block ID]:id:' '--all[Also reload busy panes]' '--force[Also reload busy panes]' '--include-self[Include caller pane]' '--prompt[Continuation prompt]:text:' '--no-prompt[Skip continuation prompt]' '--dry-run[Preview without sending input]' '--timeout[Per-pane timeout]:duration:' '--json[Output JSON]'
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
complete -c subhop -n "__fish_use_subcommand" -a "watch" -d "Persistent alt-screen live quota dashboard"
complete -c subhop -n "__fish_use_subcommand" -a "add" -d "Adopt live CLI account"
complete -c subhop -n "__fish_use_subcommand" -a "login" -d "Run isolated account login"
complete -c subhop -n "__fish_use_subcommand" -a "remove rm" -d "Remove saved account"
complete -c subhop -n "__fish_use_subcommand" -a "alias" -d "Set account alias"
complete -c subhop -n "__fish_use_subcommand" -a "usage" -d "Show quota and reset timers"
complete -c subhop -n "__fish_use_subcommand" -a "rotate" -d "Rotate to highest-headroom account"
complete -c subhop -n "__fish_use_subcommand" -a "run" -d "Launch isolated parallel session"
complete -c subhop -n "__fish_use_subcommand" -a "reload" -d "Reload live agy multiplexer panes"
complete -c subhop -n "__fish_use_subcommand" -a "export" -d "Export encrypted account archive"
complete -c subhop -n "__fish_use_subcommand" -a "import" -d "Import encrypted account archive"
complete -c subhop -n "__fish_use_subcommand" -a "backup" -d "Manage vault backups"
complete -c subhop -n "__fish_use_subcommand" -a "restore" -d "Restore vault backup"
complete -c subhop -n "__fish_use_subcommand" -a "rebuild" -d "Rebuild registry from snapshots"
complete -c subhop -n "__fish_use_subcommand" -a "init" -d "One-step onboarding"
complete -c subhop -n "__fish_use_subcommand" -a "doctor" -d "Read-only health diagnostics"
complete -c subhop -n "__fish_use_subcommand" -a "config" -d "Show or initialize config"
complete -c subhop -n "__fish_use_subcommand" -a "completion" -d "Generate shell completions"
complete -c subhop -n "__fish_use_subcommand" -a "upgrade update" -d "Self-update from GitHub Releases"
complete -c subhop -n "__fish_use_subcommand" -a "verify" -d "Verify binary SHA-256"
complete -c subhop -n "__fish_use_subcommand" -a "version" -d "Print version info"
complete -c subhop -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
complete -c subhop -n "__fish_seen_subcommand_from use switch remove rm alias run" -a "(subhop __complete providers 2>/dev/null; subhop __complete accounts 2>/dev/null)"
complete -c subhop -n "__fish_seen_subcommand_from use switch" -l best -d "Select and switch to best healthy account"
complete -c subhop -n "__fish_seen_subcommand_from best use switch" -l strategy -xa "most-headroom weekly-first 5h-first" -d "Ranking strategy"
complete -c subhop -n "__fish_seen_subcommand_from best use switch" -l bucket -xa "gemini claude fable claude/gpt codex" -d "Quota bucket filter"
complete -c subhop -n "__fish_seen_subcommand_from best use switch" -l min-pct -x -d "Minimum remaining percent"
complete -c subhop -n "__fish_seen_subcommand_from best watch" -a "(subhop __complete providers 2>/dev/null)"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l format -xa "compact short json" -d "Output format"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l warn-pct -x -d "Warn threshold percent"
complete -c subhop -n "__fish_seen_subcommand_from statusline" -l no-color -d "Disable ANSI colors"
complete -c subhop -n "__fish_seen_subcommand_from statusline best use switch watch" -l provider -xa "(subhop __complete providers 2>/dev/null)" -d "Target provider"
`
