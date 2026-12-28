use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::cli::RunArgs;
use crate::config::network::{default_presets, normalize_host_pattern};

pub const BUILTIN_AGENTS: &[Agent] = &[
    Agent::Antigravity,
    Agent::Claude,
    Agent::Codex,
    Agent::Copilot,
    Agent::Cursor,
    Agent::Devin,
    Agent::DockerAgent,
    Agent::Droid,
    Agent::Kiro,
    Agent::Opencode,
    Agent::Shell,
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Agent {
    Antigravity,
    Claude,
    Codex,
    Copilot,
    Cursor,
    Devin,
    DockerAgent,
    Droid,
    Kiro,
    Opencode,
    Shell,
    Custom(String),
}

impl Agent {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Copilot => "copilot",
            Self::Cursor => "cursor",
            Self::Devin => "devin",
            Self::DockerAgent => "docker-agent",
            Self::Droid => "droid",
            Self::Kiro => "kiro",
            Self::Opencode => "opencode",
            Self::Shell => "shell",
            Self::Custom(name) => name.as_str(),
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::Antigravity => "antigravity (agy)".to_string(),
            other => other.as_str().to_string(),
        }
    }

    pub fn is_antigravity(&self) -> bool {
        matches!(self, Self::Antigravity)
    }

    pub fn is_builtin(&self) -> bool {
        !matches!(self, Self::Custom(_))
    }
}

impl fmt::Display for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Agent {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("agent name cannot be empty");
        }
        let lowered = trimmed.to_ascii_lowercase();
        let agent = match lowered.as_str() {
            "antigravity" | "agy" => Self::Antigravity,
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "copilot" => Self::Copilot,
            "cursor" => Self::Cursor,
            "devin" => Self::Devin,
            "docker-agent" => Self::DockerAgent,
            "droid" => Self::Droid,
            "kiro" => Self::Kiro,
            "opencode" => Self::Opencode,
            "shell" => Self::Shell,
            _ => Self::Custom(trimmed.to_string()),
        };
        Ok(agent)
    }
}

impl Serialize for Agent {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Agent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Agent::from_str(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum GitMode {
    #[default]
    Host,
    Custom,
    None,
}

impl fmt::Display for GitMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("host"),
            Self::Custom => f.write_str("custom"),
            Self::None => f.write_str("none"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GitConfig {
    #[serde(default)]
    pub mode: GitMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    #[default]
    Offline,
    Presets,
    Custom,
    AllowAll,
}

impl fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offline => f.write_str("offline"),
            Self::Presets => f.write_str("presets"),
            Self::Custom => f.write_str("custom"),
            Self::AllowAll => f.write_str("allow-all"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub mode: NetworkMode,
    #[serde(default)]
    pub presets: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default = "default_presets")]
    pub preset_defs: BTreeMap<String, Vec<String>>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::Presets,
            presets: vec!["github".to_string()],
            allow: Vec::new(),
            deny: Vec::new(),
            preset_defs: default_presets(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMapping {
    pub src: PathBuf,
    /// Relative destination inside the kit's `files/` tree (e.g. `home/.ripgreprc`)
    pub dst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct KitConfig {
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub files: Vec<FileMapping>,
    #[serde(default)]
    pub install_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SandboxConfig {
    #[serde(default)]
    pub clone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSyncConfig {
    /// Sync host agent skills (and Antigravity plugins) into the sandbox read-only
    #[serde(default = "default_true")]
    pub skills: bool,
    /// Sync host agent MCP servers into the sandbox via sbx's host MCP gateway
    #[serde(default = "default_true")]
    pub mcp: bool,
}

impl Default for HostSyncConfig {
    fn default() -> Self {
        Self {
            skills: true,
            mcp: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProjectSyncOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skills: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityConfig {
    /// Optional OCI, git, or local kit reference to launch instead of staging the host `agy` binary
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kit: Option<String>,
    /// Optional explicit path to the host `agy` binary (defaults to PATH / ~/.local/bin/agy)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<PathBuf>,
    /// Copy host Antigravity CLI settings, onboarding state, and themes into the generated kit when present
    #[serde(default)]
    pub copy_settings: bool,
    /// Use the host-side sbx OAuth credential proxy so raw tokens never enter the sandbox
    #[serde(default = "default_true")]
    pub credential_proxy: bool,
}

impl Default for AntigravityConfig {
    fn default() -> Self {
        Self {
            kit: None,
            binary_path: None,
            copy_settings: false,
            credential_proxy: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalConfig {
    #[serde(default = "default_agent")]
    pub default_agent: Agent,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_agents: Vec<Agent>,
    #[serde(default)]
    pub git: GitConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub kit: KitConfig,
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub sync: HostSyncConfig,
    #[serde(default)]
    pub antigravity: AntigravityConfig,
}

fn default_agent() -> Agent {
    Agent::Claude
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            default_agent: default_agent(),
            default_agents: Vec::new(),
            git: GitConfig::default(),
            network: NetworkConfig::default(),
            kit: KitConfig::default(),
            sandbox: SandboxConfig::default(),
            sync: HostSyncConfig::default(),
            antigravity: AntigravityConfig::default(),
        }
    }
}

impl GlobalConfig {
    /// Returns all globally configured agents, falling back to `default_agent` when `default_agents` is empty.
    pub fn configured_agents(&self) -> Vec<Agent> {
        let mut list = Vec::new();
        for agent in &self.default_agents {
            if !list.contains(agent) {
                list.push(agent.clone());
            }
        }
        if list.is_empty() {
            list.push(self.default_agent.clone());
        }
        list
    }

    /// Returns the effective fallback agent from global configuration.
    pub fn effective_default_agent(&self) -> Agent {
        if self.default_agents.is_empty() || self.default_agents.contains(&self.default_agent) {
            self.default_agent.clone()
        } else {
            self.default_agents
                .first()
                .cloned()
                .unwrap_or_else(|| self.default_agent.clone())
        }
    }
}

/// Returns all effective agents for a project, inheriting global `default_agents`
/// when the project has not defined an explicit agent list.
pub fn effective_project_agents(
    global: &GlobalConfig,
    project: Option<&ProjectConfig>,
) -> Vec<Agent> {
    let mut list = match project {
        Some(proj) => {
            let configured = proj.configured_agents();
            if configured.is_empty() {
                global.configured_agents()
            } else {
                configured
            }
        }
        None => global.configured_agents(),
    };
    if let Some(last) = project.and_then(|p| p.last_agent.as_ref())
        && !list.contains(last)
    {
        list.push(last.clone());
    }
    list
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProjectNetworkOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<NetworkMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presets: Option<Vec<String>>,
    #[serde(default)]
    pub extra_presets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
    #[serde(default)]
    pub extra_allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProjectKitOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binaries: Option<Vec<String>>,
    #[serde(default)]
    pub extra_binaries: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<FileMapping>>,
    #[serde(default)]
    pub extra_files: Vec<FileMapping>,
    #[serde(default)]
    pub install_commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProjectSandboxOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub mounts: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectConfig {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<Agent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<Agent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_agent: Option<Agent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitConfig>,
    #[serde(default)]
    pub network: ProjectNetworkOverride,
    #[serde(default)]
    pub kit: ProjectKitOverride,
    #[serde(default)]
    pub sandbox: ProjectSandboxOverride,
    #[serde(default)]
    pub sync: ProjectSyncOverride,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antigravity: Option<AntigravityConfig>,
}

impl ProjectConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            sandbox_name: None,
            agent: None,
            agents: Vec::new(),
            last_agent: None,
            git: None,
            network: ProjectNetworkOverride::default(),
            kit: ProjectKitOverride::default(),
            sandbox: ProjectSandboxOverride::default(),
            sync: ProjectSyncOverride::default(),
            antigravity: None,
        }
    }

    /// Returns all agents configured for this project, preserving order and deduplicating.
    pub fn configured_agents(&self) -> Vec<Agent> {
        let mut list = Vec::new();
        for agent in &self.agents {
            if !list.contains(agent) {
                list.push(agent.clone());
            }
        }
        if let Some(legacy) = &self.agent
            && !list.contains(legacy)
        {
            list.push(legacy.clone());
        }
        list
    }

    /// Returns the default agent for this project (last used takes precedence).
    pub fn default_agent(&self) -> Option<Agent> {
        if let Some(last) = &self.last_agent {
            return Some(last.clone());
        }
        self.agents.first().cloned().or_else(|| self.agent.clone())
    }

    /// Records an agent as used for this project, adding it to `agents` if missing and
    /// updating `last_agent`. Returns `true` if the configuration changed.
    pub fn record_used_agent(&mut self, agent: &Agent) -> bool {
        let mut changed = false;

        if let Some(legacy) = self.agent.take() {
            if !self.agents.contains(&legacy) {
                self.agents.push(legacy);
            }
            changed = true;
        }

        if !self.agents.contains(agent) {
            self.agents.push(agent.clone());
            changed = true;
        }

        if self.last_agent.as_ref() != Some(agent) {
            self.last_agent = Some(agent.clone());
            changed = true;
        }

        changed
    }

    pub fn format_agents_summary(&self) -> String {
        let configured = self.configured_agents();
        let default = self.default_agent();
        match configured.as_slice() {
            [] => match default {
                Some(agent) => format!("agent: {agent}"),
                None => "agent: inherit".to_string(),
            },
            [single] => format!("agent: {single}"),
            many => {
                let parts: Vec<String> = many
                    .iter()
                    .map(|agent| {
                        if default.as_ref() == Some(agent) {
                            format!("*{agent}")
                        } else {
                            agent.to_string()
                        }
                    })
                    .collect();
                format!("agents: {}", parts.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveNetwork {
    pub mode: NetworkMode,
    pub presets: Vec<String>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub preset_defs: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveConfig {
    pub project_path: PathBuf,
    pub sandbox_name: String,
    pub agent: Agent,
    pub git: GitConfig,
    pub network: EffectiveNetwork,
    pub kit: KitConfig,
    pub sandbox: SandboxConfig,
    pub sync: HostSyncConfig,
    pub antigravity: AntigravityConfig,
    pub rm_after_exit: bool,
}

impl EffectiveConfig {
    pub fn resolve(
        project_path: PathBuf,
        global: &GlobalConfig,
        project: Option<&ProjectConfig>,
        cli: &RunArgs,
    ) -> Result<Self> {
        if let Some(target) = &cli.target_agent
            && !target.is_builtin()
        {
            let known_custom = global.default_agent == *target
                || global.configured_agents().contains(target)
                || project.is_some_and(|p| {
                    p.configured_agents().contains(target) || p.last_agent.as_ref() == Some(target)
                });
            if !known_custom {
                let known = BUILTIN_AGENTS
                    .iter()
                    .map(Agent::display_label)
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "unknown command or agent '{}'. Known agents: {known}. Use `--agent {}` to run a custom agent.",
                    target.as_str(),
                    target.as_str()
                );
            }
        }

        let agent = cli
            .requested_agent()
            .cloned()
            .or_else(|| project.and_then(ProjectConfig::default_agent))
            .unwrap_or_else(|| global.effective_default_agent());

        let sandbox_name = cli
            .name
            .clone()
            .or_else(|| {
                let custom = project.and_then(|p| p.sandbox_name.as_deref())?;
                let configured = effective_project_agents(global, project);
                let single_matching =
                    configured.len() <= 1 && configured.first().is_none_or(|only| only == &agent);
                if single_matching {
                    Some(custom.to_string())
                } else {
                    Some(derive_custom_sandbox_name(custom, &agent))
                }
            })
            .unwrap_or_else(|| derive_sandbox_name(&agent, &project_path));

        let git = project
            .and_then(|p| p.git.clone())
            .unwrap_or_else(|| global.git.clone());

        let antigravity = project
            .and_then(|p| p.antigravity.clone())
            .unwrap_or_else(|| global.antigravity.clone());

        let mut net_mode = project
            .and_then(|p| p.network.mode)
            .unwrap_or(global.network.mode);
        if cli.offline {
            net_mode = NetworkMode::Offline;
        } else if cli.allow_all {
            net_mode = NetworkMode::AllowAll;
        } else if !cli.allow.is_empty() && net_mode == NetworkMode::Offline {
            net_mode = NetworkMode::Custom;
        }

        let mut presets = match project.and_then(|p| p.network.presets.clone()) {
            Some(replaced) => replaced,
            None => global.network.presets.clone(),
        };
        if let Some(p) = project {
            presets.extend(p.network.extra_presets.iter().cloned());
        }
        presets = dedup_preserve_order(presets);

        let mut allow_raw = match project.and_then(|p| p.network.allow.clone()) {
            Some(replaced) => replaced,
            None => global.network.allow.clone(),
        };
        if let Some(p) = project {
            allow_raw.extend(p.network.extra_allow.iter().cloned());
        }
        allow_raw.extend(cli.allow.iter().cloned());

        let mut allow = Vec::with_capacity(allow_raw.len());
        for entry in allow_raw {
            allow.push(normalize_host_pattern(&entry)?);
        }
        allow = dedup_preserve_order(allow);

        let mut deny_raw = global.network.deny.clone();
        if let Some(p) = project {
            deny_raw.extend(p.network.deny.iter().cloned());
        }
        deny_raw.extend(cli.deny.iter().cloned());
        let mut deny = Vec::with_capacity(deny_raw.len());
        for entry in deny_raw {
            deny.push(normalize_host_pattern(&entry)?);
        }
        deny = dedup_preserve_order(deny);

        let mut preset_defs = default_presets();
        for (k, v) in &global.network.preset_defs {
            preset_defs.insert(k.clone(), v.clone());
        }

        let mut binaries = match project.and_then(|p| p.kit.binaries.clone()) {
            Some(replaced) => replaced,
            None => global.kit.binaries.clone(),
        };
        if let Some(p) = project {
            binaries.extend(p.kit.extra_binaries.iter().cloned());
        }
        binaries.extend(cli.bins.iter().cloned());
        binaries = dedup_preserve_order(binaries);

        let mut files = match project.and_then(|p| p.kit.files.clone()) {
            Some(replaced) => replaced,
            None => global.kit.files.clone(),
        };
        if let Some(p) = project {
            files.extend(p.kit.extra_files.iter().cloned());
        }

        let mut install_commands = global.kit.install_commands.clone();
        if let Some(p) = project {
            install_commands.extend(p.kit.install_commands.iter().cloned());
        }

        let mut env = global.sandbox.env.clone();
        if let Some(p) = project {
            for (k, v) in &p.sandbox.env {
                env.insert(k.clone(), v.clone());
            }
        }

        let mut mounts = global.sandbox.mounts.clone();
        if let Some(p) = project {
            mounts.extend(p.sandbox.mounts.iter().cloned());
        }
        mounts = dedup_preserve_order(mounts);

        let mut ports = global.sandbox.ports.clone();
        if let Some(p) = project {
            ports.extend(p.sandbox.ports.iter().cloned());
        }
        ports = dedup_preserve_order(ports);

        let clone = cli.clone
            || project
                .and_then(|p| p.sandbox.clone)
                .unwrap_or(global.sandbox.clone);

        let cpus = project.and_then(|p| p.sandbox.cpus).or(global.sandbox.cpus);

        let memory = project
            .and_then(|p| p.sandbox.memory.clone())
            .or_else(|| global.sandbox.memory.clone());

        let sync = HostSyncConfig {
            skills: !cli.no_sync_skills
                && project
                    .and_then(|p| p.sync.skills)
                    .unwrap_or(global.sync.skills),
            mcp: !cli.no_sync_mcp && project.and_then(|p| p.sync.mcp).unwrap_or(global.sync.mcp),
        };

        Ok(Self {
            project_path,
            sandbox_name,
            agent,
            git,
            network: EffectiveNetwork {
                mode: net_mode,
                presets,
                allow,
                deny,
                preset_defs,
            },
            kit: KitConfig {
                binaries,
                files,
                install_commands,
            },
            sandbox: SandboxConfig {
                clone,
                cpus,
                memory,
                env,
                mounts,
                ports,
            },
            sync,
            antigravity,
            rm_after_exit: cli.rm,
        })
    }

    /// Hash of non-network sandbox creation settings (changes require recreating the sandbox).
    pub fn structural_hash(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Structural<'a> {
            project_path: &'a Path,
            agent: &'a Agent,
            git: &'a GitConfig,
            kit: &'a KitConfig,
            sandbox: &'a SandboxConfig,
            sync: &'a HostSyncConfig,
            antigravity: &'a AntigravityConfig,
        }
        let payload = serde_json::to_vec(&Structural {
            project_path: &self.project_path,
            agent: &self.agent,
            git: &self.git,
            kit: &self.kit,
            sandbox: &self.sandbox,
            sync: &self.sync,
            antigravity: &self.antigravity,
        })?;
        Ok(sha256_hex(&payload))
    }

    /// Hash of resolved network rules (can be updated in-place via `sbx policy`).
    pub fn network_hash(&self) -> Result<String> {
        let payload = serde_json::to_vec(&self.network)?;
        Ok(sha256_hex(&payload))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkRules {
    #[serde(default)]
    pub allow: BTreeSet<String>,
    #[serde(default)]
    pub deny: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxState {
    pub sandbox_name: String,
    pub project_path: PathBuf,
    pub structural_hash: String,
    /// Empty while network rules are not known to be fully applied.
    pub network_hash: String,
    /// Rules husk applied through `sbx policy` (`None` for states written by older versions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_rules: Option<NetworkRules>,
    /// Hosts allowed by the generated kit, which `sbx policy rm` cannot revoke.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub kit_allow: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kit_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ManagedMcpRegistry {
    #[serde(default)]
    pub servers: BTreeMap<String, ManagedMcpRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedMcpRecord {
    pub spec_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
}

/// Derives a deterministic, sbx-compliant sandbox name (2-63 ASCII chars).
pub fn derive_sandbox_name(agent: &Agent, project_path: &Path) -> String {
    let dir_name = project_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");
    let sanitized_agent = sanitize_slug(agent.as_str());
    let sanitized_dir = sanitize_slug(dir_name);

    let hash = sha256_hex(project_path.to_string_lossy().as_bytes());
    let short_hash = &hash[..6];

    let prefix = format!("husk-{sanitized_agent}-");
    let suffix = format!("-{short_hash}");
    let max_dir_len = 63usize.saturating_sub(prefix.len() + suffix.len());
    let trimmed_dir = sanitized_dir
        .chars()
        .take(max_dir_len)
        .collect::<String>()
        .trim_matches('-')
        .to_string();

    if trimmed_dir.is_empty() {
        format!("{prefix}ws{suffix}")
    } else {
        format!("{prefix}{trimmed_dir}{suffix}")
    }
}

/// Derives a per-agent sandbox name from a project-level custom sandbox name.
pub fn derive_custom_sandbox_name(base: &str, agent: &Agent) -> String {
    let sanitized_base = sanitize_slug(base);
    let sanitized_agent = sanitize_slug(agent.as_str());
    let suffix = format!("-{sanitized_agent}");
    let max_base_len = 63usize.saturating_sub(suffix.len());
    let trimmed_base = sanitized_base
        .chars()
        .take(max_base_len)
        .collect::<String>()
        .trim_matches('-')
        .to_string();

    if trimmed_base.is_empty() {
        format!("husk{suffix}")
    } else {
        format!("{trimmed_base}{suffix}")
    }
}

/// Checks if `sandbox_name` matches the deterministic `husk-<agent>-<dir>-<hash>` pattern
/// for `project_path`, returning the inferred agent when it does.
pub fn match_derived_project_sandbox(sandbox_name: &str, project_path: &Path) -> Option<Agent> {
    let rest = sandbox_name.strip_prefix("husk-")?;
    let hash = sha256_hex(project_path.to_string_lossy().as_bytes());
    let short_hash = &hash[..6];
    let without_hash = rest.strip_suffix(&format!("-{short_hash}"))?;

    let dir_name = project_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace");
    let sanitized_dir = sanitize_slug(dir_name);

    for (idx, ch) in without_hash.char_indices() {
        if ch != '-' || idx == 0 {
            continue;
        }
        let dir_part = &without_hash[idx + 1..];
        if dir_part.is_empty() {
            continue;
        }
        if dir_part == "ws" || sanitized_dir.starts_with(dir_part) {
            let candidate_slug = &without_hash[..idx];
            if let Ok(agent) = Agent::from_str(candidate_slug)
                && derive_sandbox_name(&agent, project_path) == sandbox_name
            {
                return Some(agent);
            }
        }
    }
    None
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "x".to_string()
    } else {
        trimmed
    }
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            result.push(trimmed);
        }
    }
    result
}
