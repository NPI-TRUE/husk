<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img src="assets/logo.svg" alt="husk" height="68">
  </picture>
</p>

Interactive CLI wrapper for local [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) with per-directory configs, git identity, network allowlists, host-binary kits, automatic host skills & MCP sync, and Antigravity (`agy`) support.

## Installation

```sh
cargo install --path .   # installs the husk command
husk init --global       # once: sets up global defaults
```

## Usage

From any project directory:

| Command | What it does |
| --- | --- |
| `husk` (or `husk run`) | Creates or attaches to the sandbox for the current directory (uses the last used agent by default) |
| `husk <agent>` | Quickly runs a specific agent (e.g. `husk claude`, `husk agy`, `husk codex`) and remembers it as the project default |
| `husk init` | Runs the setup wizard with multi-agent selection for the current directory (or `--global` for global defaults) |
| `husk edit` | Re-opens the setup wizard pre-filled with existing values |
| `husk status` | Shows effective config, configured agents, sandbox state, and config drift |
| `husk bash [agent]` | Opens an interactive bash shell inside the project's sandbox VM (`--agent`, `--user`, `-- <args>`) |
| `husk open` | Lists every existing sandbox from any directory, and lets you pick one to enter or remove (for Claude, also to resume a past conversation) |
| `husk ls` | Lists all saved per-directory configurations |
| `husk rm` | Removes all sandboxes for the current directory (`--agent <agent>` for a single one, `--config` to also remove saved config) |
| `husk recreate [agent]` | Destroys and recreates the sandbox from scratch |
| `husk prune` | Removes saved configs for directories that no longer exist |
| `husk inspect-bin <bin>` | Checks how host binaries would be packaged into a kit |
| `husk auth <status\|import\|set>` | Manages host-side `sbx` credential proxy secrets safely across sandboxes |
| `husk <agent> -- <args>` | Runs the agent and passes everything after `--` to it, e.g. `husk claude -- --resume` to pick up a past conversation |

Configs live in `~/.config/husk/` (out of repo). Host agent skills (and Antigravity plugins) and MCP servers are synced into each sandbox by default (`--no-sync-skills` / `--no-sync-mcp` to disable). Run `husk --help` for all flags (`--agent`, `--bin`, `--allow`, `--offline`, `--clone`, `--dry-run`).
