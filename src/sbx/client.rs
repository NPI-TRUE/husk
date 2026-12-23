use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::config::network::ResolvedNetwork;
use crate::config::schema::EffectiveConfig;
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

    pub fn run_capture(&self, cmd: &SbxCommand) -> Result<String> {
        let output = Command::new(&self.binary)
            .args(&cmd.args)
            .output()
            .with_context(|| format!("failed to execute `{}`", cmd.format_shell()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "command failed: {}\n{}\n{}",
                cmd.format_shell(),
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
            .with_context(|| format!("failed to execute `{}`", cmd.format_shell()))?;

        if !status.success() {
            let code = status.code().unwrap_or(1);
            bail!("`{}` exited with status {code}", cmd.format_shell());
        }
        Ok(())
    }

    pub fn remove_sandbox(&self, name: &str) -> Result<()> {
        let cmd = build_remove_command(name);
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

pub fn build_network_policy_commands(
    sandbox_name: &str,
    network: &ResolvedNetwork,
) -> Vec<SbxCommand> {
    let mut cmds = Vec::new();

    if network.offline {
        cmds.push(SbxCommand::new([
            "policy",
            "deny",
            "network",
            "--sandbox",
            sandbox_name,
            "--protocol",
            "tcp,udp",
            "**",
        ]));
        return cmds;
    }

    if network.allow_all {
        cmds.push(SbxCommand::new([
            "policy",
            "allow",
            "network",
            "--sandbox",
            sandbox_name,
            "--protocol",
            "tcp,udp",
            "**",
        ]));
    } else if !network.allow_hosts.is_empty() {
        cmds.push(SbxCommand::new([
            "policy",
            "allow",
            "network",
            "--sandbox",
            sandbox_name,
            &network.allow_hosts.join(","),
        ]));
    }

    if !network.deny_hosts.is_empty() {
        cmds.push(SbxCommand::new([
            "policy",
            "deny",
            "network",
            "--sandbox",
            sandbox_name,
            &network.deny_hosts.join(","),
        ]));
    }

    cmds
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
