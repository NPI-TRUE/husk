use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::config::schema::Agent;

#[derive(Debug, Parser)]
#[command(
    name = "husk",
    version,
    subcommand_precedence_over_arg = true,
    about = "Interactive CLI wrapper for local Docker Sandboxes (sbx)",
    long_about = "Manage global and per-directory Docker Sandbox (sbx) configurations with automatic host-binary kits, git identity, network policies, and Antigravity support.",
    after_help = "Quick agent switch:\n  husk <agent>    Run a specific agent (e.g. `husk claude`, `husk agy`, `husk codex`) and remember it as the project default"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub run_args: RunArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create or attach to the sandbox for the current directory (default action)
    Run(RunArgs),

    /// Interactively configure global defaults or per-directory overrides
    Init(ScopeArgs),

    /// Edit existing global or per-directory configuration interactively
    Edit(ScopeArgs),

    /// Show effective configuration, sandbox status, and config drift for the current directory
    Status {
        /// Inspect a specific agent instead of the default / last used one
        #[arg(short, long)]
        agent: Option<Agent>,
    },

    /// List all saved per-directory configurations
    Ls,

    /// Remove saved per-directory configurations whose directories no longer exist
    Prune {
        /// Preview which entries would be removed without deleting them
        #[arg(long)]
        dry_run: bool,
    },

    /// Open an interactive bash shell inside the project's sandbox VM
    Bash(BashArgs),

    /// Pick any existing sandbox from a list, whatever its directory, to enter or remove it
    Open,

    /// Remove all sandboxes associated with the current directory (or a single agent with `--agent`)
    Rm {
        /// Remove only the sandbox for a specific agent instead of all project sandboxes
        #[arg(short, long, conflicts_with = "all")]
        agent: Option<Agent>,

        /// Remove sandboxes for all agents in this project (default behavior)
        #[arg(long, hide = true)]
        all: bool,

        /// Also delete the saved per-directory configuration
        #[arg(long)]
        config: bool,
    },

    /// Remove and recreate the sandbox for the current directory from scratch
    Recreate(RunArgs),

    /// Inspect host binaries and check how they would be packaged into a kit
    InspectBin {
        /// Host command names or paths to inspect
        #[arg(required = true)]
        binaries: Vec<String>,
    },

    /// Manage host-side sbx credential proxy secrets (shared safely across sandboxes)
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// List secrets currently stored in the sbx host credential proxy
    Status,

    /// Import detected host environment API keys into the sbx credential proxy
    Import {
        /// Preview which environment variables would be imported without writing
        #[arg(long)]
        dry_run: bool,
    },

    /// Store or update a service secret in the sbx credential proxy (e.g. anthropic, openai, github)
    Set {
        /// Service name (omit to select interactively)
        service: Option<String>,

        /// Start OAuth flow when supported by sbx (e.g. openai)
        #[arg(long)]
        oauth: bool,
    },
}

#[derive(Debug, Args, Default, Clone)]
pub struct ScopeArgs {
    /// Target the global configuration (~/.config/husk/config.toml) instead of the current directory
    #[arg(short, long)]
    pub global: bool,
}

#[derive(Debug, Args, Default, Clone)]
pub struct BashArgs {
    /// Agent whose sandbox VM to open (defaults to the active/existing project sandbox)
    #[arg(value_name = "AGENT", conflicts_with = "agent")]
    pub target_agent: Option<Agent>,

    /// Override the agent whose sandbox VM to open
    #[arg(short, long)]
    pub agent: Option<Agent>,

    /// Username or UID to run bash as inside the sandbox (e.g. root)
    #[arg(short, long)]
    pub user: Option<String>,

    /// Target workspace directory (defaults to current working directory)
    #[arg(long)]
    pub dir: Option<PathBuf>,

    /// Extra arguments forwarded to bash after `--`
    #[arg(last = true)]
    pub bash_args: Vec<String>,
}

impl BashArgs {
    pub fn requested_agent(&self) -> Option<&Agent> {
        self.agent.as_ref().or(self.target_agent.as_ref())
    }
}

#[derive(Debug, Args, Default, Clone)]
pub struct RunArgs {
    /// Agent shortcut to run (e.g. `husk claude`, `husk agy`, `husk codex`)
    #[arg(value_name = "AGENT", conflicts_with = "agent")]
    pub target_agent: Option<Agent>,

    /// Override the agent to run (e.g. antigravity, agy, claude, codex, opencode, shell)
    #[arg(short, long)]
    pub agent: Option<Agent>,

    /// Host binary names or paths to include in the generated kit (repeatable)
    #[arg(short = 'b', long = "bin")]
    pub bins: Vec<String>,

    /// Additional allowed network hosts or URLs (repeatable)
    #[arg(long = "allow")]
    pub allow: Vec<String>,

    /// Additional denied network hosts or URLs (repeatable)
    #[arg(long = "deny")]
    pub deny: Vec<String>,

    /// Force offline mode (deny all outbound network access)
    #[arg(long, conflicts_with = "allow_all")]
    pub offline: bool,

    /// Allow all outbound network traffic (**)
    #[arg(long, conflicts_with = "offline")]
    pub allow_all: bool,

    /// Use an in-container git clone instead of a writable bind mount
    #[arg(long)]
    pub clone: bool,

    /// Skip syncing host agent skills into the sandbox for this run
    #[arg(long)]
    pub no_sync_skills: bool,

    /// Skip syncing host agent MCP servers into the sandbox for this run
    #[arg(long)]
    pub no_sync_mcp: bool,

    /// Remove the sandbox automatically after the agent exits
    #[arg(long)]
    pub rm: bool,

    /// Override sandbox name
    #[arg(long)]
    pub name: Option<String>,

    /// Print the generated kit and exact sbx commands without executing them
    #[arg(long)]
    pub dry_run: bool,

    /// Create the sandbox and apply policies without attaching interactively
    #[arg(short, long)]
    pub detach: bool,

    /// Target workspace directory (defaults to current working directory)
    #[arg(long)]
    pub dir: Option<PathBuf>,

    /// Extra arguments forwarded to the agent after `--`
    #[arg(last = true)]
    pub agent_args: Vec<String>,
}

impl RunArgs {
    pub fn requested_agent(&self) -> Option<&Agent> {
        self.agent.as_ref().or(self.target_agent.as_ref())
    }
}
