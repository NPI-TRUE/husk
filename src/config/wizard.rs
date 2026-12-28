use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use inquire::{Confirm, MultiSelect, Select, Text};

use crate::config::network::{ANTIGRAVITY_PRESET_NAME, default_presets, normalize_host_pattern};
use crate::config::schema::{
    Agent, AntigravityConfig, BUILTIN_AGENTS, FileMapping, GitConfig, GitMode, GlobalConfig,
    HostSyncConfig, KitConfig, NetworkConfig, NetworkMode, ProjectConfig, ProjectKitOverride,
    ProjectNetworkOverride, ProjectSandboxOverride, ProjectSyncOverride, SandboxConfig,
    effective_project_agents,
};
use crate::inspect::binary::inspect_binary;
use crate::inspect::git::detect_host_git_identity;
use crate::kit::builder::parse_file_mapping;

pub fn run_global_wizard(initial: &GlobalConfig, cwd: &Path) -> Result<GlobalConfig> {
    println!("=== husk global configuration ===\n");

    let current_agents = initial.configured_agents();
    let default_agents = prompt_agents(
        "Default agents for projects (Space to toggle, Enter to confirm):",
        &current_agents,
    )?;
    let default_agent = if default_agents.contains(&initial.default_agent) {
        initial.default_agent.clone()
    } else {
        default_agents.first().cloned().unwrap_or(Agent::Claude)
    };
    let has_antigravity = default_agents.iter().any(Agent::is_antigravity);

    let antigravity = if has_antigravity {
        prompt_antigravity(&initial.antigravity)?
    } else {
        initial.antigravity.clone()
    };

    let git = prompt_git(&initial.git, cwd)?;
    let sync = prompt_sync(&initial.sync)?;
    let network = prompt_network(&initial.network, has_antigravity)?;
    let binaries = prompt_binaries(
        "Default host binaries to inject into kits (comma-separated, optional):",
        &initial.kit.binaries,
    )?;

    let configure_advanced = Confirm::new(
        "Configure advanced defaults (extra kit files, git clone mode, CPU/RAM, env vars)?",
    )
    .with_default(false)
    .prompt()?;

    let (files, install_commands, sandbox) = if configure_advanced {
        let files = prompt_extra_files(&initial.kit.files)?;
        let install_commands = prompt_csv_plain(
            "Extra kit install commands (comma-separated, optional):",
            &initial.kit.install_commands,
        )?;
        let sandbox = prompt_sandbox(&initial.sandbox)?;
        (files, install_commands, sandbox)
    } else {
        (
            initial.kit.files.clone(),
            initial.kit.install_commands.clone(),
            initial.sandbox.clone(),
        )
    };

    Ok(GlobalConfig {
        default_agent,
        default_agents,
        git,
        network,
        kit: KitConfig {
            binaries,
            files,
            install_commands,
        },
        sandbox,
        sync,
        antigravity,
    })
}

pub fn run_project_wizard(
    global: &GlobalConfig,
    existing: Option<&ProjectConfig>,
    cwd: &Path,
) -> Result<ProjectConfig> {
    println!("=== husk configuration for {} ===\n", cwd.display());

    let current_agents = effective_project_agents(global, existing);
    let agents = prompt_agents(
        "Agents for this project (Space to toggle, Enter to confirm):",
        &current_agents,
    )?;
    let has_antigravity = agents.iter().any(Agent::is_antigravity);

    let antigravity = if has_antigravity {
        let base_ag = existing
            .and_then(|p| p.antigravity.clone())
            .unwrap_or_else(|| global.antigravity.clone());
        Some(prompt_antigravity(&base_ag)?)
    } else {
        existing.and_then(|p| p.antigravity.clone())
    };

    let base_git = existing
        .and_then(|p| p.git.clone())
        .unwrap_or_else(|| global.git.clone());
    let git = prompt_git(&base_git, cwd)?;

    let base_sync = HostSyncConfig {
        skills: existing
            .and_then(|p| p.sync.skills)
            .unwrap_or(global.sync.skills),
        mcp: existing.and_then(|p| p.sync.mcp).unwrap_or(global.sync.mcp),
    };
    let chosen_sync = prompt_sync(&base_sync)?;

    let mut base_net = global.network.clone();
    if let Some(p) = existing {
        if let Some(mode) = p.network.mode {
            base_net.mode = mode;
        }
        if let Some(presets) = &p.network.presets {
            base_net.presets = presets.clone();
        } else {
            base_net
                .presets
                .extend(p.network.extra_presets.iter().cloned());
        }
        if let Some(allow) = &p.network.allow {
            base_net.allow = allow.clone();
        } else {
            base_net.allow.extend(p.network.extra_allow.iter().cloned());
        }
        base_net.deny.extend(p.network.deny.iter().cloned());
    }
    let chosen_net = prompt_network(&base_net, has_antigravity)?;

    let current_bins = existing
        .and_then(|p| p.kit.binaries.clone())
        .unwrap_or_else(|| {
            let mut combined = global.kit.binaries.clone();
            if let Some(p) = existing {
                combined.extend(p.kit.extra_binaries.iter().cloned());
            }
            combined
        });
    let chosen_bins = prompt_binaries(
        "Host binaries for this directory (comma-separated; pre-filled with inherited defaults):",
        &current_bins,
    )?;

    let configure_advanced = Confirm::new("Configure advanced overrides (sandbox name, extra kit files, clone mode, CPU/RAM, ports, env)?")
        .with_default(false)
        .prompt()?;

    let mut sandbox_name = existing.and_then(|p| p.sandbox_name.clone());
    let mut files_override = existing.and_then(|p| p.kit.files.clone());
    let mut install_commands = existing
        .map(|p| p.kit.install_commands.clone())
        .unwrap_or_default();
    let mut sandbox_override = existing.map(|p| p.sandbox.clone()).unwrap_or_default();

    if configure_advanced {
        let name_default = sandbox_name.as_deref().unwrap_or("");
        let entered_name = Text::new("Custom sandbox name (leave blank for automatic):")
            .with_default(name_default)
            .prompt()?;
        let trimmed = entered_name.trim();
        sandbox_name = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };

        let current_files = files_override
            .clone()
            .unwrap_or_else(|| global.kit.files.clone());
        files_override = Some(prompt_extra_files(&current_files)?);

        install_commands = prompt_csv_plain(
            "Extra kit install commands for this directory (comma-separated, optional):",
            &install_commands,
        )?;

        let merged_sandbox = SandboxConfig {
            clone: sandbox_override.clone.unwrap_or(global.sandbox.clone),
            cpus: sandbox_override.cpus.or(global.sandbox.cpus),
            memory: sandbox_override
                .memory
                .clone()
                .or_else(|| global.sandbox.memory.clone()),
            env: {
                let mut m = global.sandbox.env.clone();
                m.extend(sandbox_override.env.clone());
                m
            },
            mounts: {
                let mut m = global.sandbox.mounts.clone();
                m.extend(sandbox_override.mounts.clone());
                m
            },
            ports: {
                let mut p = global.sandbox.ports.clone();
                p.extend(sandbox_override.ports.clone());
                p
            },
        };
        let chosen_sandbox = prompt_sandbox(&merged_sandbox)?;
        sandbox_override = ProjectSandboxOverride {
            clone: Some(chosen_sandbox.clone),
            cpus: chosen_sandbox.cpus,
            memory: chosen_sandbox.memory,
            env: chosen_sandbox.env,
            mounts: chosen_sandbox.mounts,
            ports: chosen_sandbox.ports,
        };
    }

    let existing_last = existing.and_then(|p| p.last_agent.clone());

    let mut project = ProjectConfig::new(cwd.to_path_buf());
    project.sandbox_name = sandbox_name;
    project.agent = None;
    project.last_agent = existing_last.filter(|a| agents.contains(a));
    project.agents = agents;
    project.git = Some(git);
    project.network = ProjectNetworkOverride {
        mode: Some(chosen_net.mode),
        presets: Some(chosen_net.presets),
        extra_presets: Vec::new(),
        allow: Some(chosen_net.allow),
        extra_allow: Vec::new(),
        deny: chosen_net.deny,
    };
    project.kit = ProjectKitOverride {
        binaries: Some(chosen_bins),
        extra_binaries: Vec::new(),
        files: files_override,
        extra_files: Vec::new(),
        install_commands,
    };
    project.sandbox = sandbox_override;
    project.sync = ProjectSyncOverride {
        skills: Some(chosen_sync.skills),
        mcp: Some(chosen_sync.mcp),
    };
    project.antigravity = antigravity;
    Ok(project)
}

fn prompt_agents(prompt: &str, defaults: &[Agent]) -> Result<Vec<Agent>> {
    let mut candidates: Vec<Agent> = BUILTIN_AGENTS.to_vec();
    for agent in defaults {
        if !candidates.contains(agent) {
            candidates.push(agent.clone());
        }
    }

    let options: Vec<String> = candidates.iter().map(Agent::display_label).collect();
    let default_indices: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter_map(|(i, agent)| defaults.contains(agent).then_some(i))
        .collect();

    loop {
        let chosen = MultiSelect::new(prompt, options.clone())
            .with_default(&default_indices)
            .prompt()?;

        let selected: Vec<Agent> = candidates
            .iter()
            .filter(|a| chosen.contains(&a.display_label()))
            .cloned()
            .collect();

        if !selected.is_empty() {
            return Ok(selected);
        }
        println!("Please select at least one agent.\n");
    }
}

fn prompt_antigravity(current: &AntigravityConfig) -> Result<AntigravityConfig> {
    const OFFICIAL_KIT: &str = "docker.io/sbx/antigravity:latest";
    let modes = vec![
        "Host `agy` binary (mounted read-only into a shell sandbox)",
        "Official Docker Hardened Image kit (docker.io/sbx/antigravity:latest)",
        "Custom Antigravity kit reference (OCI / git / local path)",
    ];
    let default_idx = match current.kit.as_deref() {
        None => 0,
        Some(k) if k == OFFICIAL_KIT => 1,
        Some(_) => 2,
    };
    let mode = Select::new("Antigravity launch mode:", modes)
        .with_starting_cursor(default_idx)
        .prompt()?;

    let (kit, binary_path) = if mode.starts_with("Official") {
        (Some(OFFICIAL_KIT.to_string()), current.binary_path.clone())
    } else if mode.starts_with("Custom") {
        let kit_ref = Text::new("Antigravity kit reference:")
            .with_default(current.kit.as_deref().unwrap_or(""))
            .prompt()?;
        let trimmed = kit_ref.trim();
        (
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            },
            current.binary_path.clone(),
        )
    } else {
        let default_bin = current
            .binary_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let entered = Text::new(
            "Host `agy` binary path (leave blank to auto-detect from PATH / ~/.local/bin):",
        )
        .with_default(&default_bin)
        .prompt()?;
        let trimmed = entered.trim();
        (
            None,
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            },
        )
    };

    let credential_proxy = Confirm::new(
        "Enable sbx host OAuth credential proxy (recommended — keeps real tokens out of the sandbox)?",
    )
    .with_default(current.credential_proxy)
    .prompt()?;

    let copy_settings = Confirm::new(
        "Copy host Antigravity CLI settings, onboarding state, and themes into the sandbox kit when present?",
    )
    .with_default(current.copy_settings)
    .prompt()?;

    Ok(AntigravityConfig {
        kit,
        binary_path,
        copy_settings,
        credential_proxy,
    })
}

fn prompt_sync(current: &HostSyncConfig) -> Result<HostSyncConfig> {
    let skills = Confirm::new("Sync host agent skills into sandbox (read-only)?")
        .with_default(current.skills)
        .prompt()?;
    let mcp = Confirm::new("Sync host agent MCP servers into sandbox (via sbx host MCP gateway)?")
        .with_default(current.mcp)
        .prompt()?;
    Ok(HostSyncConfig { skills, mcp })
}

fn prompt_git(current: &GitConfig, cwd: &Path) -> Result<GitConfig> {
    let host_id = detect_host_git_identity(cwd);
    let host_hint = match (&host_id.name, &host_id.email) {
        (Some(n), Some(e)) => format!("Host git config (detected: {n} <{e}>)"),
        (Some(n), None) => format!("Host git config (detected: {n})"),
        _ => "Host git config (auto-detect at launch)".to_string(),
    };

    let options = vec![
        host_hint.clone(),
        "Custom git user.name and user.email".to_string(),
        "Disabled (use sbx default)".to_string(),
    ];
    let default_idx = match current.mode {
        GitMode::Host => 0,
        GitMode::Custom => 1,
        GitMode::None => 2,
    };

    let choice = Select::new("Git commit identity inside sandbox:", options)
        .with_starting_cursor(default_idx)
        .prompt()?;

    if choice == host_hint {
        Ok(GitConfig {
            mode: GitMode::Host,
            name: None,
            email: None,
        })
    } else if choice.starts_with("Custom") {
        let name = Text::new("Git user.name:")
            .with_default(
                current
                    .name
                    .as_deref()
                    .or(host_id.name.as_deref())
                    .unwrap_or(""),
            )
            .prompt()?;
        let email = Text::new("Git user.email:")
            .with_default(
                current
                    .email
                    .as_deref()
                    .or(host_id.email.as_deref())
                    .unwrap_or(""),
            )
            .prompt()?;
        Ok(GitConfig {
            mode: GitMode::Custom,
            name: Some(name.trim().to_string()).filter(|s| !s.is_empty()),
            email: Some(email.trim().to_string()).filter(|s| !s.is_empty()),
        })
    } else {
        Ok(GitConfig {
            mode: GitMode::None,
            name: None,
            email: None,
        })
    }
}

fn prompt_network(current: &NetworkConfig, has_antigravity: bool) -> Result<NetworkConfig> {
    let options = vec![
        "Presets (select from GitHub, Rust, npm, PyPI, Go, AI, Antigravity)",
        "Custom domains / URLs",
        "Offline (deny all outbound network)",
        "Allow all (**)",
    ];
    let default_idx = match current.mode {
        NetworkMode::Presets => 0,
        NetworkMode::Custom => 1,
        NetworkMode::Offline => 2,
        NetworkMode::AllowAll => 3,
    };

    let choice = Select::new("Outbound internet access:", options)
        .with_starting_cursor(default_idx)
        .prompt()?;

    let mut preset_defs = default_presets();
    for (k, v) in &current.preset_defs {
        preset_defs.insert(k.clone(), v.clone());
    }

    if choice.starts_with("Offline") {
        return Ok(NetworkConfig {
            mode: NetworkMode::Offline,
            presets: Vec::new(),
            allow: Vec::new(),
            deny: current.deny.clone(),
            preset_defs,
        });
    }

    if choice.starts_with("Allow all") {
        let deny = prompt_host_list(
            "Optional domains to still deny (comma-separated, leave blank for none):",
            &current.deny,
        )?;
        return Ok(NetworkConfig {
            mode: NetworkMode::AllowAll,
            presets: Vec::new(),
            allow: Vec::new(),
            deny,
            preset_defs,
        });
    }

    if choice.starts_with("Presets") {
        let preset_names: Vec<String> = preset_defs.keys().cloned().collect();
        let default_indices: Vec<usize> = preset_names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                let selected = current.presets.contains(name)
                    || (has_antigravity && name == ANTIGRAVITY_PRESET_NAME);
                selected.then_some(i)
            })
            .collect();

        let selected_presets = MultiSelect::new("Select network presets:", preset_names)
            .with_default(&default_indices)
            .prompt()?;

        let extra_allow = prompt_host_list(
            "Additional allowed domains or URLs (comma-separated, optional):",
            &current.allow,
        )?;

        return Ok(NetworkConfig {
            mode: NetworkMode::Presets,
            presets: selected_presets,
            allow: extra_allow,
            deny: current.deny.clone(),
            preset_defs,
        });
    }

    let allow = prompt_host_list(
        "Allowed domains or URLs (comma-separated, e.g. github.com, https://crates.io):",
        &current.allow,
    )?;
    Ok(NetworkConfig {
        mode: NetworkMode::Custom,
        presets: Vec::new(),
        allow,
        deny: current.deny.clone(),
        preset_defs,
    })
}

fn prompt_host_list(prompt: &str, current: &[String]) -> Result<Vec<String>> {
    let default_str = current.join(", ");
    let raw = Text::new(prompt).with_default(&default_str).prompt()?;
    let mut hosts = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            hosts.push(normalize_host_pattern(trimmed)?);
        }
    }
    Ok(hosts)
}

fn prompt_binaries(prompt: &str, current: &[String]) -> Result<Vec<String>> {
    loop {
        let default_str = current.join(", ");
        let raw = Text::new(prompt).with_default(&default_str).prompt()?;
        let entries: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        if entries.is_empty() {
            return Ok(entries);
        }

        let mut any_issue = false;
        println!();
        for name in &entries {
            match inspect_binary(name) {
                Ok(info) => {
                    println!(
                        "  {} -> {} {}",
                        info.command_name,
                        info.resolved_path.display(),
                        info.status_badge()
                    );
                    if info.has_warning() {
                        any_issue = true;
                    }
                }
                Err(err) => {
                    println!("  {name} -> [ERROR {err}]");
                    any_issue = true;
                }
            }
        }
        println!();

        if !any_issue {
            return Ok(entries);
        }

        let proceed = Confirm::new("Some binaries have warnings or errors. Keep this list anyway?")
            .with_default(false)
            .prompt()?;
        if proceed {
            return Ok(entries);
        }
    }
}

fn prompt_extra_files(current: &[FileMapping]) -> Result<Vec<FileMapping>> {
    let default_str = current
        .iter()
        .map(|f| format!("{}:{}", f.src.display(), f.dst))
        .collect::<Vec<_>>()
        .join(", ");
    let raw = Text::new(
        "Extra files to bake into the kit as HOST_PATH:KIT_REL_DEST (comma-separated, e.g. ~/.ripgreprc:home/.ripgreprc):",
    )
    .with_default(&default_str)
    .prompt()?;

    let mut mappings = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            mappings.push(parse_file_mapping(trimmed)?);
        }
    }
    Ok(mappings)
}

fn prompt_csv_plain(prompt: &str, current: &[String]) -> Result<Vec<String>> {
    let default_str = current.join(", ");
    let raw = Text::new(prompt).with_default(&default_str).prompt()?;
    Ok(raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect())
}

fn prompt_sandbox(current: &SandboxConfig) -> Result<SandboxConfig> {
    let clone = Confirm::new(
        "Use isolated in-container git clone (--clone) instead of writable bind mount?",
    )
    .with_default(current.clone)
    .prompt()?;

    let cpus_default = current.cpus.map(|c| c.to_string()).unwrap_or_default();
    let cpus_raw = Text::new("CPU limit (integer, leave blank for auto):")
        .with_default(&cpus_default)
        .prompt()?;
    let cpus = if cpus_raw.trim().is_empty() {
        None
    } else {
        Some(cpus_raw.trim().parse::<u32>()?)
    };

    let mem_raw = Text::new("Memory limit (e.g. 4g, 8g; leave blank for default):")
        .with_default(current.memory.as_deref().unwrap_or(""))
        .prompt()?;
    let memory = if mem_raw.trim().is_empty() {
        None
    } else {
        Some(mem_raw.trim().to_string())
    };

    let ports = prompt_csv_plain(
        "Published ports (comma-separated, e.g. 3000:3000, optional):",
        &current.ports,
    )?;

    let mounts = prompt_csv_plain(
        "Additional workspace mounts (comma-separated, e.g. /path/docs:ro, optional):",
        &current.mounts,
    )?;

    let env_default = current
        .env
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let env_raw = Text::new("Environment variables KEY=VALUE (comma-separated, optional):")
        .with_default(&env_default)
        .prompt()?;
    let mut env = BTreeMap::new();
    for pair in env_raw.split(',') {
        let trimmed = pair.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                env.insert(key.to_string(), v.trim().to_string());
            }
        }
    }

    Ok(SandboxConfig {
        clone,
        cpus,
        memory,
        env,
        mounts,
        ports,
    })
}
