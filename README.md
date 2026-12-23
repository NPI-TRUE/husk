<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img src="assets/logo.svg" alt="husk" height="68">
  </picture>
</p>

Interactive CLI wrapper for local [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) with per-directory configs, git identity, network allowlists, host-binary kits, and Antigravity (`agy`) support.

## Installation

```sh
cargo install --path .   # installs the husk command
husk init --global       # once: sets up global defaults
```

## Usage

From any project directory:

| Command | What it does |
| --- | --- |
| `husk` (or `husk run`) | Creates or attaches to the sandbox for the current directory |
| `husk init` | Runs the setup wizard for the current directory (or `--global` for defaults) |
| `husk edit` | Re-opens the setup wizard pre-filled with existing values |
| `husk status` | Shows effective config, sandbox state, and config drift |
| `husk ls` | Lists all saved per-directory configurations |
| `husk rm` | Removes the current directory's sandbox (`--config` also deletes its config) |
| `husk recreate` | Destroys and recreates the current directory's sandbox from scratch |
| `husk prune` | Removes saved configs for directories that no longer exist |
| `husk inspect-bin <bin>` | Checks how host binaries would be packaged into a kit |
| `husk auth <status\|import\|set>` | Manages host-side `sbx` credential proxy secrets safely across sandboxes |

Configs live in `~/.config/husk/` (out of repo). Run `husk --help` for flags (`--agent`, `--bin`, `--allow`, `--offline`, `--clone`, `--dry-run`).
