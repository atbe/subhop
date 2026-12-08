# subhop Documentation

Focused guides for installing, operating, verifying, and extending `subhop`.

## Guides

| Document | What it covers |
| --- | --- |
| [Architecture & Switch Protocol](architecture.md) | Package layout (`internal/*`), lock ordering, credential ownership rules, vault encryption, and provider adapters |
| [TLA+ Formal Specification](../specs/SwitchProtocol.tla) | Exhaustive `everystate` model of concurrent switches, single-use refresh tokens, rollback reconciliation, and stale-lock takeover |
| [Security Policy](../SECURITY.md) | Threat model, `0700`/`0600` vault guarantees, SHA-256 binary verification, and vulnerability reporting |
| [Contributing](../CONTRIBUTING.md) | Local Go 1.24 setup, zero-dependency policy, `task check` verification gate, and testing standards |
| [Changelog](../CHANGELOG.md) | Release history and notable changes |

## Planned Topic Guides

- **CLI Reference & Workflows** (`cli-reference.md`): Everyday usage for `status`, `use`, `rotate`, `run`, `export`/`import`, `backup`/`restore`, and dynamic shell completions.
- **Provider Storage & Troubleshooting** (`troubleshooting.md`): Claude Code (`~/.claude/.credentials.json`, macOS Keychain, `.claude.json`) and Antigravity (`agy` keyring/file sync, Desktop guard, `doctor` diagnostics).

## Visual Assets

Light and dark SVG assets live under [`docs/assets/`](assets/):

- `banner-dark.svg` / `banner-light.svg`: README hero banner
- `demo.gif`: Animated terminal walkthrough of the interactive `subhop` TUI and live quota bars
- `how-it-works-dark.svg` / `how-it-works-light.svg`: 3-step atomic switch protocol diagram
