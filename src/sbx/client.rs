use std::collections::BTreeSet;
use std::fmt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::config::network::ResolvedNetwork;
use crate::config::schema::{EffectiveConfig, NetworkRules};
use crate::inspect::git::GitIdentity;
use crate::inspect::host_sync::{HostMcpServer, HostMcpTransport};
use crate::kit::builder::{
    ANTIGRAVITY_CONTAINER_BIN, ANTIGRAVITY_MOUNT_TARGET, StagedAntigravity, StagedHostSkills,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbxCommand {
    pub args: Vec<String>,
}

impl SbxCommand {
    pub fn new<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    pub fn format_shell(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push("sbx".to_string());
        for arg in &self.args {
            parts.push(quote_if_needed(arg));
        }
        parts.join(" ")
    }

    /// Like `format_shell`, but hides env values, headers and MCP arguments, which may hold
    /// secrets. Use it for anything printed outside an explicit dry-run.
    pub fn format_redacted(&self) -> String {
        let mut args = Vec::with_capacity(self.args.len());
        let mut previous = "";
        for arg in &self.args {
            let redacted = match previous {
                "-e" => redact_after(arg, '='),
                "--header" => redact_after(arg, ':'),
                _ if arg.starts_with("--args=") => redact_after(arg, '='),
                _ => arg.clone(),
            };
            args.push(redacted);
            previous = arg;
        }
        Self { args }.format_shell()
    }
}

fn redact_after(arg: &str, separator: char) -> String {
    match arg.split_once(separator) {
        Some((key, _)) => format!("{key}{separator}<redacted>"),
        None => "<redacted>".to_string(),
    }
}

fn is_missing_rule(err: &anyhow::Error) -> bool {
    let message = err.to_string();
    [
        "remove-resource: not found",
        "no scoped policy found",
        // Only the kit's own rule is left for this resource.
        "which is managed by a kit",
    ]
    .iter()
    .any(|reason| message.contains(reason))
}

/// A child `sbx` command that ran and exited unsuccessfully.
#[derive(Debug)]
pub struct CommandExit {
    pub command: String,
    pub code: i32,
}

impl fmt::Display for CommandExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}` exited with status {}", self.command, self.code)
    }
}

impl std::error::Error for CommandExit {}

/// A sandbox as reported by `sbx ls --json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SandboxListing {
    pub name: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub workspaces: Vec<String>,
}

impl SandboxListing {
    /// Host path of the main workspace, without its `:TARGET` and `:ro` suffixes.
    pub fn project_dir(&self) -> Option<&str> {
        self.workspaces
            .first()
            .and_then(|workspace| workspace.split(':').next())
    }
}

pub fn parse_sandbox_listing(json: &str) -> Result<Vec<SandboxListing>> {
    serde_json::from_str(json).context("unexpected output from `sbx ls --json`")
}

pub struct SbxClient {
    binary: String,
}

impl Default for SbxClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SbxClient {
    pub fn new() -> Self {
        Self {
            binary: "sbx".to_string(),
        }
    }

    pub fn sandbox_exists(&self, name: &str) -> Result<bool> {
        let output = Command::new(&self.binary)
            .args(["inspect", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .with_context(|| {
                format!(
                    "failed to invoke `{}` (is Docker Sandboxes installed?)",
                    self.binary
                )
            })?;
        Ok(output.success())
    }

    pub fn validate_kit(&self, kit_dir: &Path) -> Result<()> {
        let output = Command::new(&self.binary)
            .args(["kit", "validate"])
            .arg(kit_dir)
            .output()
            .with_context(|| format!("failed to run `{} kit validate`", self.binary))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "generated kit failed validation ({}):\n{}\n{}",
                kit_dir.display(),
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(())
    }

    /// Hosts allowed by the kits of a sandbox: the agent's own kit and the one built by husk.
    pub fn kit_allowed_hosts(&self, sandbox_name: &str) -> Result<BTreeSet<String>> {
        #[derive(serde::Deserialize)]
        struct Listing {
            rules: Vec<Rule>,
        }
        #[derive(serde::Deserialize)]
        struct Rule {
            decision: String,
            #[serde(default)]
            resources: Vec<String>,
        }
        let output = self.run_capture(&SbxCommand::new([
            "policy",
            "ls",
            sandbox_name,
            "--type",
            "network",
            "--source",
            "kit",
            "--json",
        ]))?;
        let listing: Listing =
            serde_json::from_str(&output).context("unexpected output from `sbx policy ls`")?;
        Ok(listing
            .rules
            .into_iter()
            .filter(|rule| rule.decision == "allow")
            .flat_map(|rule| rule.resources)
            .collect())
    }

    /// Applies a policy change. Revoking a rule that no longer exists counts as success, since it
    /// may have been removed directly with `sbx policy rm`.
    pub fn apply_policy_change(&self, sandbox_name: &str, change: &PolicyChange) -> Result<()> {
        match self.run_capture(&change.command(sandbox_name)) {
            Err(err) if matches!(change, PolicyChange::Remove(_)) && is_missing_rule(&err) => {
                Ok(())
            }
            result => result.map(|_| ()),
        }
    }

    pub fn run_capture(&self, cmd: &SbxCommand) -> Result<String> {
        let output = Command::new(&self.binary)
            .args(&cmd.args)
            .output()
            .with_context(|| format!("failed to execute `{}`", cmd.format_redacted()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "command failed: {}\n{}\n{}",
                cmd.format_redacted(),
                stdout.trim(),
                stderr.trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    pub fn run_interactive(&self, cmd: &SbxCommand) -> Result<()> {
        let status = Command::new(&self.binary)
            .args(&cmd.args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| format!("failed to execute `{}`", cmd.format_redacted()))?;

        if !status.success() {
            let code = status
                .code()
                .or_else(|| status.signal().map(|signal| 128 + signal))
                .unwrap_or(1);
            return Err(CommandExit {
                command: cmd.format_redacted(),
                code,
            }
            .into());
        }
        Ok(())
    }

    pub fn remove_sandbox(&self, name: &str) -> Result<()> {
        let cmd = build_remove_command(name);
        self.run_capture(&cmd)?;
        Ok(())
    }

    pub fn stop_sandbox(&self, name: &str) -> Result<()> {
        let cmd = build_stop_command(name);
        self.run_capture(&cmd)?;
        Ok(())
    }

    pub fn list_sandbox_names(&self) -> Result<BTreeSet<String>> {
        let output = self.run_capture(&SbxCommand::new(["ls", "--quiet"]))?;
        let names = output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect();
        Ok(names)
    }

    pub fn list_sandboxes(&self) -> Result<Vec<SandboxListing>> {
        parse_sandbox_listing(&self.run_capture(&SbxCommand::new(["ls", "--json"]))?)
    }

    pub fn read_global_policy_text(&self) -> Option<String> {
        let output = Command::new(&self.binary)
            .args(["policy", "ls"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    }

    pub fn secret_ls(&self) -> Result<()> {
        self.run_interactive(&SbxCommand::new(["secret", "ls"]))
    }

    pub fn secret_import(&self, dry_run: bool) -> Result<()> {
        let mut args = vec!["secret", "import"];
        if dry_run {
            args.push("--dry-run");
        }
        self.run_interactive(&SbxCommand::new(args))
    }

    pub fn secret_set(&self, service: Option<&str>, oauth: bool) -> Result<()> {
        let mut args = vec!["secret".to_string(), "set".to_string()];
        if let Some(svc) = service {
            args.push(svc.to_string());
        }
        if oauth {
            args.push("--oauth".to_string());
        }
        self.run_interactive(&SbxCommand { args })
    }

    pub fn mcp_list_names(&self) -> Result<BTreeSet<String>> {
        let output = self.run_capture(&SbxCommand::new(["mcp", "ls", "--quiet"]))?;
        let names = output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect();
        Ok(names)
    }

    pub fn mcp_add(&self, cmd: &SbxCommand, interactive: bool) -> Result<()> {
        if interactive {
            self.run_interactive(cmd)
        } else {
            self.run_capture(cmd)?;
            Ok(())
        }
    }

    pub fn mcp_remove(&self, name: &str) -> Result<()> {
        let cmd = build_mcp_remove_command(name);
        self.run_capture(&cmd)?;
        Ok(())
    }
}

pub fn build_mcp_add_command(
    sbx_name: &str,
    server: &HostMcpServer,
    non_interactive: bool,
) -> SbxCommand {
    let mut args = vec!["mcp".to_string(), "add".to_string(), sbx_name.to_string()];
    match &server.transport {
        HostMcpTransport::Stdio {
            command,
            args: cmd_args,
            env,
            cwd,
        } => {
            if env.is_empty() {
                args.push("--command".to_string());
                args.push(command.clone());
                for a in cmd_args {
                    args.push(format!("--args={a}"));
                }
            } else {
                args.push("--command".to_string());
                args.push("/usr/bin/env".to_string());
                for (k, v) in env {
                    args.push(format!("--args={k}={v}"));
                }
                args.push(format!("--args={command}"));
                for a in cmd_args {
                    args.push(format!("--args={a}"));
                }
            }
            if let Some(dir) = cwd {
                args.push("--dir".to_string());
                args.push(dir.to_string_lossy().to_string());
            }
        }
        HostMcpTransport::Http { url, headers } => {
            args.push("--url".to_string());
            args.push(url.clone());
            for (k, v) in headers {
                args.push("--header".to_string());
                args.push(format!("{k}: {v}"));
            }
            if server.is_private_network_url() {
                args.push("--skip-ssrf-check".to_string());
            }
            if non_interactive {
                args.push("--skip-auth".to_string());
            }
        }
    }
    SbxCommand { args }
}

pub fn build_mcp_remove_command(sbx_name: &str) -> SbxCommand {
    SbxCommand::new(["mcp", "rm", "--force", sbx_name])
}

pub fn build_remove_command(sandbox_name: &str) -> SbxCommand {
    SbxCommand::new(["rm", "--force", sandbox_name])
}

pub fn build_stop_command(sandbox_name: &str) -> SbxCommand {
    SbxCommand::new(["stop", sandbox_name])
}

pub fn build_enter_command(sandbox_name: &str) -> SbxCommand {
    SbxCommand::new(["run", "--name", sandbox_name])
}

pub fn build_bash_command(
    sandbox_name: &str,
    project_path: &Path,
    user: Option<&str>,
    allocate_tty: bool,
    bash_args: &[String],
) -> SbxCommand {
    let mut args = vec!["exec".to_string(), "-i".to_string()];
    if allocate_tty {
        args.push("-t".to_string());
    }
    args.push("-w".to_string());
    args.push(project_path.to_string_lossy().to_string());
    if let Some(u) = user {
        args.push("-u".to_string());
        args.push(u.to_string());
    }
    args.push(sandbox_name.to_string());
    args.push("bash".to_string());
    args.extend(bash_args.iter().cloned());
    SbxCommand { args }
}

pub fn build_create_command(
    effective: &EffectiveConfig,
    git_identity: &GitIdentity,
    kit_dir: Option<&Path>,
    staged_antigravity: Option<&StagedAntigravity>,
    staged_skills: Option<&StagedHostSkills>,
    static_mcp_servers: Option<&[String]>,
) -> SbxCommand {
    let mut args: Vec<String> = vec![
        "create".to_string(),
        "--name".to_string(),
        effective.sandbox_name.clone(),
    ];

    if effective.sandbox.clone {
        args.push("--clone".to_string());
    }
    if let Some(cpus) = effective.sandbox.cpus {
        args.push("--cpus".to_string());
        args.push(cpus.to_string());
    }
    if let Some(memory) = &effective.sandbox.memory {
        args.push("--memory".to_string());
        args.push(memory.clone());
    }
    for port in &effective.sandbox.ports {
        args.push("--publish".to_string());
        args.push(port.clone());
    }
    for (k, v) in collect_env_vars(effective, git_identity) {
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }
    if let Some(dir) = kit_dir {
        args.push("--kit".to_string());
        args.push(dir.to_string_lossy().to_string());
    }
    if staged_skills.is_some_and(|s| s.disable_sbx_skills_store) {
        args.push("--skills".to_string());
        args.push("off".to_string());
    }
    if let Some(servers) = static_mcp_servers {
        args.push("--static-mcp".to_string());
        if servers.is_empty() {
            args.push("none".to_string());
        } else {
            args.push(servers.join(","));
        }
    }

    let agent_target = if effective.agent.is_antigravity() {
        effective
            .antigravity
            .kit
            .clone()
            .unwrap_or_else(|| "shell".to_string())
    } else {
        effective.agent.as_str().to_string()
    };
    args.push(agent_target);

    args.push(effective.project_path.to_string_lossy().to_string());

    if let Some(staged) = staged_antigravity {
        args.push(format!(
            "{}:{ANTIGRAVITY_MOUNT_TARGET}:ro",
            staged.host_dir.to_string_lossy()
        ));
    }

    if let Some(skills) = staged_skills {
        for mount in &skills.mounts {
            args.push(format!(
                "{}:{}:ro",
                mount.host_dir.to_string_lossy(),
                mount.container_target
            ));
        }
    }

    for mount in &effective.sandbox.mounts {
        args.push(mount.clone());
    }

    SbxCommand { args }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyChange {
    Remove(String),
    Deny(BTreeSet<String>),
    Allow(BTreeSet<String>),
}

impl PolicyChange {
    pub fn command(&self, sandbox_name: &str) -> SbxCommand {
        let (verb, hosts) = match self {
            Self::Remove(host) => {
                return SbxCommand::new([
                    "policy",
                    "rm",
                    "network",
                    "--force",
                    "--sandbox",
                    sandbox_name,
                    "--resource",
                    host,
                ]);
            }
            Self::Deny(hosts) => ("deny", hosts),
            Self::Allow(hosts) => ("allow", hosts),
        };
        let mut args = vec!["policy", verb, "network", "--sandbox", sandbox_name];
        if hosts.contains("**") {
            args.extend(["--protocol", "tcp,udp"]);
        }
        let joined = hosts.iter().cloned().collect::<Vec<_>>().join(",");
        args.push(&joined);
        SbxCommand::new(args)
    }

    /// Updates `rules` to reflect that this change was accepted by sbx.
    pub fn record(&self, rules: &mut NetworkRules) {
        match self {
            Self::Remove(host) => {
                rules.allow.remove(host);
                rules.deny.remove(host);
            }
            Self::Deny(hosts) => rules.deny.extend(hosts.iter().cloned()),
            Self::Allow(hosts) => rules.allow.extend(hosts.iter().cloned()),
        }
    }
}

/// Plans the changes from `applied` to `desired`. Stale rules go first because sbx refuses a
/// rule while the opposite decision exists for the same resource.
pub fn plan_policy_changes(applied: &NetworkRules, desired: &NetworkRules) -> Vec<PolicyChange> {
    let stale: BTreeSet<&String> = applied
        .allow
        .difference(&desired.allow)
        .chain(applied.deny.difference(&desired.deny))
        .collect();
    let mut changes: Vec<PolicyChange> = stale
        .into_iter()
        .map(|host| PolicyChange::Remove(host.clone()))
        .collect();

    let deny: BTreeSet<String> = desired.deny.difference(&applied.deny).cloned().collect();
    if !deny.is_empty() {
        changes.push(PolicyChange::Deny(deny));
    }
    let allow: BTreeSet<String> = desired.allow.difference(&applied.allow).cloned().collect();
    if !allow.is_empty() {
        changes.push(PolicyChange::Allow(allow));
    }
    changes
}

pub fn build_network_policy_commands(
    sandbox_name: &str,
    network: &ResolvedNetwork,
) -> Vec<SbxCommand> {
    plan_policy_changes(&NetworkRules::default(), &network.policy_rules())
        .iter()
        .map(|change| change.command(sandbox_name))
        .collect()
}

pub fn build_attach_command(
    effective: &EffectiveConfig,
    git_identity: &GitIdentity,
    antigravity_host_mode: bool,
    agent_args: &[String],
) -> SbxCommand {
    let envs = collect_env_vars(effective, git_identity);

    if antigravity_host_mode {
        let mut args = vec![
            "exec".to_string(),
            "-i".to_string(),
            "-t".to_string(),
            "-w".to_string(),
            effective.project_path.to_string_lossy().to_string(),
        ];
        for (k, v) in envs {
            args.push("-e".to_string());
            args.push(format!("{k}={v}"));
        }
        args.push(effective.sandbox_name.clone());
        args.push(ANTIGRAVITY_CONTAINER_BIN.to_string());
        args.extend(agent_args.iter().cloned());
        SbxCommand { args }
    } else {
        let mut args = vec![
            "run".to_string(),
            "--name".to_string(),
            effective.sandbox_name.clone(),
        ];
        if effective.rm_after_exit {
            args.push("--rm".to_string());
        }
        for (k, v) in envs {
            args.push("-e".to_string());
            args.push(format!("{k}={v}"));
        }
        if !agent_args.is_empty() {
            args.push("--".to_string());
            args.extend(agent_args.iter().cloned());
        }
        SbxCommand { args }
    }
}

fn collect_env_vars(
    effective: &EffectiveConfig,
    git_identity: &GitIdentity,
) -> Vec<(String, String)> {
    let mut env_map = effective.sandbox.env.clone();
    if let Some(name) = &git_identity.name {
        env_map
            .entry("GIT_AUTHOR_NAME".to_string())
            .or_insert_with(|| name.clone());
        env_map
            .entry("GIT_COMMITTER_NAME".to_string())
            .or_insert_with(|| name.clone());
    }
    if let Some(email) = &git_identity.email {
        env_map
            .entry("GIT_AUTHOR_EMAIL".to_string())
            .or_insert_with(|| email.clone());
        env_map
            .entry("GIT_COMMITTER_EMAIL".to_string())
            .or_insert_with(|| email.clone());
    }
    if effective.agent.is_antigravity() {
        env_map
            .entry("NODE_USE_SYSTEM_CA".to_string())
            .or_insert_with(|| "1".to_string());
        if effective.antigravity.credential_proxy {
            env_map
                .entry("AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string())
                .or_insert_with(|| "1".to_string());
        }
    }
    env_map.into_iter().collect()
}

fn quote_if_needed(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let safe = arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '=' | ','));
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}
