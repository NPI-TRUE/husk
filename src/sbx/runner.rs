use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::Path;

use anyhow::{Context, Result, bail};
use inquire::Select;

use crate::cli::{BashArgs, RunArgs};
use crate::config::network::{ResolvedNetwork, deny_affects, resolve_network};
use crate::config::schema::{
    Agent, BUILTIN_AGENTS, EffectiveConfig, GlobalConfig, ManagedMcpRecord, ManagedMcpRegistry,
    NetworkRules, ProjectConfig, SandboxState, derive_custom_sandbox_name, derive_sandbox_name,
    effective_project_agents, match_derived_project_sandbox,
};
use crate::config::store::{
    AppPaths, canonicalize_project_dir, clear_last_sandbox_if_matches, delete_project,
    delete_sandbox_state, global_exists, list_project_sandbox_states, load_global,
    load_mcp_registry, load_project, load_sandbox_state, save_global, save_last_sandbox,
    save_mcp_registry, save_project, save_sandbox_state,
};
use crate::config::wizard::{run_global_wizard, run_project_wizard};
use crate::inspect::git::resolve_git_identity;
use crate::inspect::host_sync::{
    HostMcpServer, discover_host_mcps, discover_host_plugins, discover_host_skills,
    sanitize_mcp_server_name,
};
use crate::kit::builder::{build_kit, stage_antigravity_binary, stage_host_skills};
use crate::sbx::client::{
    SbxClient, SbxCommand, build_attach_command, build_bash_command, build_create_command,
    build_mcp_add_command, build_network_policy_commands, plan_policy_changes,
};
use crate::sbx::title::{TabTitleGuard, format_bash_tab_title, format_tab_title};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftStatus {
    InSync,
    NetworkOnly,
    Structural,
    UnknownState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSyncAction {
    Keep,
    Add,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMcpSync {
    pub sbx_name: String,
    pub spec_hash: String,
    pub action: McpSyncAction,
    pub server: HostMcpServer,
}

pub fn plan_mcp_sync(
    agent: &Agent,
    host_servers: &[HostMcpServer],
    existing_sbx_names: &BTreeSet<String>,
    registry: &ManagedMcpRegistry,
) -> Result<Vec<PlannedMcpSync>> {
    let mut planned = Vec::with_capacity(host_servers.len());
    let mut used_names = BTreeSet::new();

    for server in host_servers {
        let spec_hash = server.spec_hash()?;
        let base_name = sanitize_mcp_server_name(&server.name);
        let candidate = select_sbx_mcp_name(
            agent,
            &base_name,
            &spec_hash,
            &server.source,
            existing_sbx_names,
            registry,
            &used_names,
        );
        used_names.insert(candidate.clone());

        let action = if existing_sbx_names.contains(&candidate) {
            match registry.servers.get(&candidate) {
                Some(rec) if rec.spec_hash == spec_hash => McpSyncAction::Keep,
                _ => McpSyncAction::Replace,
            }
        } else {
            McpSyncAction::Add
        };

        planned.push(PlannedMcpSync {
            sbx_name: candidate,
            spec_hash,
            action,
            server: server.clone(),
        });
    }

    Ok(planned)
}

fn select_sbx_mcp_name(
    agent: &Agent,
    base_name: &str,
    spec_hash: &str,
    source: &Path,
    existing_sbx_names: &BTreeSet<String>,
    registry: &ManagedMcpRegistry,
    used_names: &BTreeSet<String>,
) -> String {
    let can_use_base = !used_names.contains(base_name)
        && (!existing_sbx_names.contains(base_name)
            || registry.servers.get(base_name).is_some_and(|rec| {
                rec.spec_hash == spec_hash || rec.source.as_deref() == Some(source)
            }));

    if can_use_base {
        return base_name.to_string();
    }

    let agent_prefix = sanitize_mcp_server_name(agent.as_str());
    let namespaced = format!("husk-{agent_prefix}-{base_name}");
    if !used_names.contains(&namespaced) {
        return namespaced;
    }

    let mut idx = 2usize;
    loop {
        let numbered = format!("{namespaced}-{idx}");
        if !used_names.contains(&numbered) {
            return numbered;
        }
        idx += 1;
    }
}

pub fn run_sandbox(paths: &AppPaths, args: &RunArgs, force_recreate: bool) -> Result<()> {
    let project_dir = canonicalize_project_dir(args.dir.as_deref())?;

    let global = if !global_exists(paths) && !args.dry_run && std::io::stdin().is_terminal() {
        println!("No global husk configuration found yet. Launching initial setup...\n");
        let cfg = run_global_wizard(&load_global(paths)?, &project_dir)?;
        let saved = save_global(paths, &cfg)?;
        println!("Saved global configuration to {}\n", saved.display());
        cfg
    } else {
        load_global(paths)?
    };

    let project = load_project(paths, &project_dir)?;
    let effective = EffectiveConfig::resolve(project_dir.clone(), &global, project.as_ref(), args)?;
    let git_identity = resolve_git_identity(&effective.git, &project_dir);
    let resolved_network = resolve_network(&effective)?;

    let antigravity_host_mode =
        effective.agent.is_antigravity() && effective.antigravity.kit.is_none();
    let staged_antigravity = if antigravity_host_mode {
        Some(stage_antigravity_binary(paths, &effective, args.dry_run)?)
    } else {
        None
    };

    let staged_skills = stage_host_skills(paths, &effective, antigravity_host_mode, args.dry_run)?;
    let host_mcps = if effective.sync.mcp {
        discover_host_mcps(&effective.agent, &project_dir)
    } else {
        Vec::new()
    };

    let built_kit = build_kit(
        paths,
        &effective,
        &git_identity,
        &resolved_network,
        antigravity_host_mode,
        args.dry_run,
    )?;

    if let Some(kit) = &built_kit {
        for bin in &kit.binaries {
            println!("  kit binary: {} {}", bin.command_name, bin.status_badge());
        }
    }

    if args.dry_run {
        let registry = load_mcp_registry(paths).unwrap_or_default();
        let planned_mcps = if effective.sync.mcp {
            plan_mcp_sync(&effective.agent, &host_mcps, &BTreeSet::new(), &registry)?
        } else {
            Vec::new()
        };
        let planned_mcp_names: Vec<String> =
            planned_mcps.iter().map(|p| p.sbx_name.clone()).collect();
        let mcp_cmds: Vec<SbxCommand> = planned_mcps
            .iter()
            .map(|p| build_mcp_add_command(&p.sbx_name, &p.server, false))
            .collect();

        let create_cmd = build_create_command(
            &effective,
            &git_identity,
            built_kit.as_ref().map(|k| k.dir.as_path()),
            staged_antigravity.as_ref(),
            staged_skills.as_ref(),
            Some(&planned_mcp_names),
        );
        let policy_cmds = build_network_policy_commands(&effective.sandbox_name, &resolved_network);
        let attach_cmd = build_attach_command(
            &effective,
            &git_identity,
            antigravity_host_mode,
            &args.agent_args,
        );

        println!("=== husk dry-run ===");
        println!("Workspace: {}", effective.project_path.display());
        println!("Sandbox:   {}", effective.sandbox_name);
        println!("Agent:     {}", effective.agent.display_label());
        if let Some(staged) = &staged_antigravity {
            println!("Antigravity host binary: {}", staged.host_binary.display());
        }
        if let Some(skills) = &staged_skills {
            let names = if skills.skill_names.is_empty() {
                "none found yet".to_string()
            } else {
                skills.skill_names.join(", ")
            };
            println!("Host skills ({}): {names}", skills.skill_names.len());
            if !skills.plugin_names.is_empty() {
                println!(
                    "Host plugins ({}): {}",
                    skills.plugin_names.len(),
                    skills.plugin_names.join(", ")
                );
            }
        }
        if effective.sync.mcp {
            if planned_mcps.is_empty() {
                println!("Host MCPs: none found");
            } else {
                println!("Host MCPs ({}):", planned_mcps.len());
                for item in &planned_mcps {
                    println!("  - {} ({})", item.sbx_name, item.server.summary());
                }
            }
        } else {
            println!("Host MCPs: disabled");
        }
        if let Some(kit) = &built_kit {
            println!("\n--- Generated v3 Kit ({}) ---", kit.dir.display());
            println!("{}", kit.kit_yaml.trim_end());
            if kit.has_dockerfile {
                println!("\n(includes kit.dockerfile + rootfs/ overlay)");
            }
        }
        println!("\n--- Commands ---");
        for cmd in &mcp_cmds {
            println!("{}", cmd.format_shell());
        }
        println!("{}", create_cmd.format_shell());
        for cmd in &policy_cmds {
            println!("{}", cmd.format_shell());
        }
        if !args.detach {
            println!("{}", attach_cmd.format_shell());
        }
        return Ok(());
    }

    let _title_guard = if !args.detach {
        Some(TabTitleGuard::start_static(format_tab_title(
            &effective.agent,
            &effective.project_path,
        )))
    } else {
        None
    };

    let client = SbxClient::new();
    let synced_mcp_names = if effective.sync.mcp {
        sync_host_mcps(paths, &client, &effective.agent, &host_mcps)?
    } else {
        Vec::new()
    };

    let create_cmd = build_create_command(
        &effective,
        &git_identity,
        built_kit.as_ref().map(|k| k.dir.as_path()),
        staged_antigravity.as_ref(),
        staged_skills.as_ref(),
        Some(&synced_mcp_names),
    );
    let attach_cmd = build_attach_command(
        &effective,
        &git_identity,
        antigravity_host_mode,
        &args.agent_args,
    );

    if !resolved_network.allow_all
        && !resolved_network.offline
        && let Some(policy_text) = client.read_global_policy_text()
        && policy_text.to_ascii_lowercase().contains("allow-all")
    {
        eprintln!(
            "Warning: global sbx network policy appears to be 'allow-all'. Per-sandbox allowlists will not restrict egress unless you run `sbx policy init deny-all`."
        );
    }

    let exists = client.sandbox_exists(&effective.sandbox_name)?;
    let structural_hash = effective.structural_hash()?;
    let network_hash = effective.network_hash()?;

    let mut need_create = !exists;
    let mut need_policy = !exists;
    let mut existing_state = None;

    if exists && force_recreate {
        println!("Removing existing sandbox '{}'...", effective.sandbox_name);
        client.remove_sandbox(&effective.sandbox_name)?;
        delete_sandbox_state(paths, &effective.sandbox_name)?;
        need_create = true;
        need_policy = true;
    } else if exists {
        let saved_state = load_sandbox_state(paths, &effective.sandbox_name)?;
        let current_kit_dir = built_kit.as_ref().map(|k| k.dir.as_path());
        let drift = evaluate_drift(
            saved_state.as_ref(),
            &structural_hash,
            &network_hash,
            current_kit_dir,
            &synced_mcp_names,
        );
        // An empty hash means an earlier run failed before enforcing the rules.
        let policy_pending = saved_state
            .as_ref()
            .is_some_and(|s| s.network_hash.is_empty());
        let network_changed = saved_state
            .as_ref()
            .is_none_or(|s| s.network_hash != network_hash);
        existing_state = saved_state;
        match drift {
            DriftStatus::InSync => {
                println!("Reattaching to sandbox '{}'...", effective.sandbox_name);
            }
            DriftStatus::NetworkOnly => {
                if std::io::stdin().is_terminal() && !policy_pending {
                    let choice = Select::new(
                        &format!(
                            "Network settings changed for sandbox '{}'. What would you like to do?",
                            effective.sandbox_name
                        ),
                        vec![
                            "Apply updated network policies and attach",
                            "Attach without changing policies",
                            "Recreate sandbox from scratch",
                        ],
                    )
                    .prompt()?;
                    match choice {
                        "Apply updated network policies and attach" => need_policy = true,
                        "Recreate sandbox from scratch" => {
                            client.remove_sandbox(&effective.sandbox_name)?;
                            delete_sandbox_state(paths, &effective.sandbox_name)?;
                            need_create = true;
                            need_policy = true;
                        }
                        _ => {}
                    }
                } else {
                    need_policy = true;
                }
            }
            DriftStatus::Structural | DriftStatus::UnknownState => {
                need_policy = network_changed;
                if std::io::stdin().is_terminal() {
                    let choice = Select::new(
                        &format!(
                            "Sandbox '{}' configuration changed (kit/agent/git/resources). What would you like to do?",
                            effective.sandbox_name
                        ),
                        vec![
                            "Attach to existing sandbox (only network rules are updated)",
                            "Recreate sandbox with updated configuration",
                        ],
                    )
                    .prompt()?;
                    if choice == "Recreate sandbox with updated configuration" {
                        client.remove_sandbox(&effective.sandbox_name)?;
                        delete_sandbox_state(paths, &effective.sandbox_name)?;
                        need_create = true;
                        need_policy = true;
                    }
                } else {
                    eprintln!(
                        "Note: sandbox '{}' has configuration drift; run `husk recreate` to apply structural changes.",
                        effective.sandbox_name
                    );
                }
            }
        }
    }

    if need_create {
        println!("Creating sandbox '{}'...", effective.sandbox_name);
        client.run_interactive(&create_cmd)?;
    }

    if need_policy {
        // Without a recreate, structural fields must keep describing the existing sandbox.
        let state = if need_create {
            Some(SandboxState {
                sandbox_name: effective.sandbox_name.clone(),
                project_path: effective.project_path.clone(),
                structural_hash,
                network_hash: String::new(),
                network_rules: Some(NetworkRules::default()),
                kit_allow: if built_kit.is_some() {
                    resolved_network.allow_hosts.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                },
                kit_dir: built_kit.as_ref().map(|k| k.dir.clone()),
                mcp_servers: synced_mcp_names,
            })
        } else {
            existing_state
        };
        apply_network_policy(
            paths,
            &client,
            &effective.sandbox_name,
            &resolved_network,
            &network_hash,
            state,
        )?;
    }

    persist_last_used_agent(
        paths,
        &project_dir,
        project,
        &effective.agent,
        args.requested_agent().is_some(),
    )?;
    save_last_sandbox(paths, &effective.sandbox_name)?;

    if args.detach {
        println!("{}", effective.sandbox_name);
        return Ok(());
    }

    let attach_res = client.run_interactive(&attach_cmd);

    if effective.rm_after_exit && antigravity_host_mode {
        let _ = client.remove_sandbox(&effective.sandbox_name);
        let _ = delete_sandbox_state(paths, &effective.sandbox_name);
        let _ = clear_last_sandbox_if_matches(paths, &effective.sandbox_name);
    } else if effective.rm_after_exit {
        let _ = delete_sandbox_state(paths, &effective.sandbox_name);
        let _ = clear_last_sandbox_if_matches(paths, &effective.sandbox_name);
    }

    attach_res
}

/// Brings the sandbox's network rules in line with `network`, failing if sbx rejects any of them.
/// Progress is saved after every accepted change so an interrupted update can be resumed.
fn apply_network_policy(
    paths: &AppPaths,
    client: &SbxClient,
    sandbox_name: &str,
    network: &ResolvedNetwork,
    network_hash: &str,
    mut state: Option<SandboxState>,
) -> Result<()> {
    let mut desired = network.policy_rules();
    let kit_leftovers = match &state {
        Some(state) if !network.offline && !network.allow_all => {
            revoke_kit_hosts(client, sandbox_name, &state.kit_allow, &mut desired)
        }
        _ => KitLeftovers::default(),
    };
    let known_rules = state.as_ref().and_then(|s| s.network_rules.clone());
    let rules_known = known_rules.is_some();
    if !rules_known {
        eprintln!(
            "Warning: the network rules already set on sandbox '{sandbox_name}' are unknown, so outdated ones cannot be revoked. Run `husk recreate` to start clean."
        );
    }
    let mut applied = known_rules.unwrap_or_default();

    if let Some(state) = &mut state {
        state.network_hash.clear();
        save_sandbox_state(paths, state)?;
    }

    for change in plan_policy_changes(&applied, &desired) {
        client
            .apply_policy_change(sandbox_name, &change)
            .with_context(|| {
                format!(
                    "could not enforce the network rules of sandbox '{sandbox_name}', so the agent was not started (run `husk` to retry or `husk recreate` to start clean)"
                )
            })?;
        change.record(&mut applied);
        if rules_known && let Some(state) = &mut state {
            state.network_rules = Some(applied.clone());
            save_sandbox_state(paths, state)?;
        }
    }

    if rules_known && let Some(state) = &mut state {
        state.network_hash = network_hash.to_string();
        save_sandbox_state(paths, state)?;
    }
    if !kit_leftovers.blocked.is_empty() {
        eprintln!(
            "Note: hosts still allowed by the kit of sandbox '{sandbox_name}' are now blocked by a deny rule: {}",
            kit_leftovers.blocked.join(", ")
        );
    }
    if !kit_leftovers.reachable.is_empty() {
        eprintln!(
            "Warning: hosts no longer in the allowlist may stay reachable through the kit of sandbox '{sandbox_name}' until `husk recreate`, because blocking them could affect hosts that are still needed: {}",
            kit_leftovers.reachable.join(", ")
        );
    }
    Ok(())
}

#[derive(Debug, Default)]
struct KitLeftovers {
    blocked: Vec<String>,
    reachable: Vec<String>,
}

/// Kit rules last as long as the sandbox, so hosts that left the allowlist need a deny rule.
/// Hosts whose denial could affect the allowlist or the agent's own kit are only reported.
fn revoke_kit_hosts(
    client: &SbxClient,
    sandbox_name: &str,
    kit_allow: &BTreeSet<String>,
    desired: &mut NetworkRules,
) -> KitLeftovers {
    let mut leftovers = KitLeftovers::default();
    let stale: Vec<&String> = kit_allow
        .iter()
        .filter(|host| !desired.allow.contains(*host) && !desired.deny.contains(*host))
        .collect();
    if stale.is_empty() {
        return leftovers;
    }

    let agent_hosts: Option<Vec<String>> = match client.kit_allowed_hosts(sandbox_name) {
        Ok(hosts) => Some(hosts.difference(kit_allow).cloned().collect()),
        Err(err) => {
            eprintln!("Warning: could not read the kit rules of sandbox '{sandbox_name}': {err:#}");
            None
        }
    };
    for host in stale {
        let blockable = agent_hosts.as_ref().is_some_and(|agent_hosts| {
            !desired
                .allow
                .iter()
                .chain(agent_hosts)
                .any(|needed| deny_affects(host, needed))
        });
        if blockable {
            leftovers.blocked.push(host.clone());
        } else {
            leftovers.reachable.push(host.clone());
        }
    }
    desired.deny.extend(leftovers.blocked.iter().cloned());
    leftovers
}

pub fn persist_last_used_agent(
    paths: &AppPaths,
    project_dir: &Path,
    existing_project: Option<ProjectConfig>,
    used_agent: &Agent,
    explicitly_requested: bool,
) -> Result<()> {
    match existing_project {
        Some(mut proj) => {
            if proj.agents.is_empty() && proj.agent.is_none() {
                if proj.last_agent.as_ref() != Some(used_agent) {
                    proj.last_agent = Some(used_agent.clone());
                    save_project(paths, &proj)?;
                }
            } else if proj.record_used_agent(used_agent) {
                save_project(paths, &proj)?;
            }
        }
        None if explicitly_requested => {
            let mut proj = ProjectConfig::new(project_dir.to_path_buf());
            proj.last_agent = Some(used_agent.clone());
            save_project(paths, &proj)?;
        }
        None => {}
    }
    Ok(())
}

pub fn show_status(
    paths: &AppPaths,
    dir: Option<&Path>,
    agent_override: Option<Agent>,
) -> Result<()> {
    let project_dir = canonicalize_project_dir(dir)?;
    let global = load_global(paths)?;
    let project = load_project(paths, &project_dir)?;
    let run_args = RunArgs {
        agent: agent_override,
        ..RunArgs::default()
    };
    let effective =
        EffectiveConfig::resolve(project_dir.clone(), &global, project.as_ref(), &run_args)?;
    let git_identity = resolve_git_identity(&effective.git, &project_dir);
    let resolved_network = resolve_network(&effective)?;

    let client = SbxClient::new();
    let exists = client
        .sandbox_exists(&effective.sandbox_name)
        .unwrap_or(false);
    let state = load_sandbox_state(paths, &effective.sandbox_name)?;
    let antigravity_host_mode =
        effective.agent.is_antigravity() && effective.antigravity.kit.is_none();
    let expected_kit_dir = build_kit(
        paths,
        &effective,
        &git_identity,
        &resolved_network,
        antigravity_host_mode,
        true,
    )
    .ok()
    .flatten()
    .map(|k| k.dir);
    let host_skills = if effective.sync.skills {
        discover_host_skills(&effective.agent)
    } else {
        Vec::new()
    };
    let host_plugins = if effective.sync.skills {
        discover_host_plugins(&effective.agent)
    } else {
        Vec::new()
    };
    let host_mcps = if effective.sync.mcp {
        discover_host_mcps(&effective.agent, &project_dir)
    } else {
        Vec::new()
    };
    let expected_mcp_names = if effective.sync.mcp {
        let registry = load_mcp_registry(paths).unwrap_or_default();
        let existing_names = client.mcp_list_names().unwrap_or_default();
        plan_mcp_sync(&effective.agent, &host_mcps, &existing_names, &registry)
            .map(|items| items.into_iter().map(|i| i.sbx_name).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let drift = if exists {
        evaluate_drift(
            state.as_ref(),
            &effective.structural_hash()?,
            &effective.network_hash()?,
            expected_kit_dir.as_deref(),
            &expected_mcp_names,
        )
    } else {
        DriftStatus::InSync
    };

    println!("Workspace:       {}", project_dir.display());
    println!(
        "Global config:   {} ({})",
        paths.global_config_file().display(),
        if global_exists(paths) {
            "present"
        } else {
            "defaults"
        }
    );
    println!(
        "Project config:  {}",
        if project.is_some() {
            paths
                .project_config_file(&project_dir)
                .display()
                .to_string()
        } else {
            "none (inheriting global)".to_string()
        }
    );

    let configured = effective_project_agents(&global, project.as_ref());
    if configured.len() > 1 {
        let default_agent = project
            .as_ref()
            .and_then(ProjectConfig::default_agent)
            .unwrap_or_else(|| global.effective_default_agent());
        let label = if project
            .as_ref()
            .is_some_and(|p| !p.configured_agents().is_empty())
        {
            "Project agents:"
        } else {
            "Agents (global):"
        };
        println!("{label}");
        for agent in &configured {
            let marker = if default_agent == *agent { "*" } else { " " };
            let agent_eff = EffectiveConfig::resolve(
                project_dir.clone(),
                &global,
                project.as_ref(),
                &RunArgs {
                    agent: Some(agent.clone()),
                    ..RunArgs::default()
                },
            )?;
            let agent_exists = client
                .sandbox_exists(&agent_eff.sandbox_name)
                .unwrap_or(false);
            let state_tag = if agent_exists {
                "exists"
            } else {
                "not created yet"
            };
            println!(
                "  {marker} {} -> {} ({state_tag})",
                agent.display_label(),
                agent_eff.sandbox_name
            );
        }
    }

    let last_used_tag =
        if project.as_ref().and_then(|p| p.last_agent.as_ref()) == Some(&effective.agent) {
            " (last used)"
        } else {
            ""
        };
    println!(
        "Agent:           {}{last_used_tag}",
        effective.agent.display_label()
    );
    println!("Sandbox name:    {}", effective.sandbox_name);
    println!(
        "Sandbox status:  {}",
        if exists {
            match drift {
                DriftStatus::InSync => "exists (in sync)",
                DriftStatus::NetworkOnly => "exists (network drift)",
                DriftStatus::Structural => "exists (structural drift — run `husk recreate`)",
                DriftStatus::UnknownState => "exists (untracked state)",
            }
        } else {
            "not created yet"
        }
    );
    println!(
        "Git identity:    {} ({} <{}>)",
        effective.git.mode,
        git_identity.name.as_deref().unwrap_or("-"),
        git_identity.email.as_deref().unwrap_or("-")
    );
    if resolved_network.offline {
        println!("Network:         offline (deny all)");
    } else if resolved_network.allow_all {
        println!("Network:         allow-all (**)");
    } else {
        println!(
            "Network:         {} ({} allowed hosts)",
            effective.network.mode,
            resolved_network.allow_hosts.len()
        );
        if !resolved_network.allow_hosts.is_empty() {
            println!(
                "  allow:         {}",
                resolved_network.allow_hosts.join(", ")
            );
        }
    }
    if !resolved_network.deny_hosts.is_empty() {
        println!(
            "  deny:          {}",
            resolved_network.deny_hosts.join(", ")
        );
    }
    println!(
        "Host binaries:   {}",
        if effective.kit.binaries.is_empty() {
            "none".to_string()
        } else {
            effective.kit.binaries.join(", ")
        }
    );
    if !effective.kit.files.is_empty() {
        println!("Extra kit files: {}", effective.kit.files.len());
    }
    if effective.sync.skills {
        let skill_summary = if host_skills.is_empty() {
            "none".to_string()
        } else {
            host_skills
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!(
            "Host skills:     enabled ({}: {skill_summary})",
            host_skills.len()
        );
        if !host_plugins.is_empty() {
            let plugin_summary = host_plugins
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!("Host plugins:    {} ({plugin_summary})", host_plugins.len());
        }
    } else {
        println!("Host skills:     disabled");
    }
    if effective.sync.mcp {
        let mcp_summary = if expected_mcp_names.is_empty() {
            "none".to_string()
        } else {
            expected_mcp_names.join(", ")
        };
        println!(
            "Host MCPs:       enabled ({}: {mcp_summary})",
            expected_mcp_names.len()
        );
    } else {
        println!("Host MCPs:       disabled");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSandboxCandidate {
    pub sandbox_name: String,
    pub agent: Option<Agent>,
}

impl ProjectSandboxCandidate {
    pub fn display_label(&self) -> String {
        match &self.agent {
            Some(agent) => format!("{} — {}", agent.display_label(), self.sandbox_name),
            None => self.sandbox_name.clone(),
        }
    }
}

pub fn collect_project_sandbox_candidates(
    project_dir: &Path,
    global: &GlobalConfig,
    project: Option<&ProjectConfig>,
    tracked_states: &[SandboxState],
) -> Result<Vec<ProjectSandboxCandidate>> {
    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push = |sandbox_name: String, agent: Option<Agent>| {
        if seen.insert(sandbox_name.clone()) {
            candidates.push(ProjectSandboxCandidate {
                sandbox_name,
                agent,
            });
        }
    };

    let active = EffectiveConfig::resolve(
        project_dir.to_path_buf(),
        global,
        project,
        &RunArgs::default(),
    )?;
    push(active.sandbox_name, Some(active.agent));

    let configured_agents = effective_project_agents(global, project);
    for agent in &configured_agents {
        let eff = EffectiveConfig::resolve(
            project_dir.to_path_buf(),
            global,
            project,
            &RunArgs {
                agent: Some(agent.clone()),
                ..RunArgs::default()
            },
        )?;
        push(eff.sandbox_name, Some(agent.clone()));
        push(derive_sandbox_name(agent, project_dir), Some(agent.clone()));
        if let Some(custom) = project.and_then(|p| p.sandbox_name.as_deref()) {
            push(
                derive_custom_sandbox_name(custom, agent),
                Some(agent.clone()),
            );
        }
    }

    for agent in BUILTIN_AGENTS {
        push(derive_sandbox_name(agent, project_dir), Some(agent.clone()));
        if let Some(custom) = project.and_then(|p| p.sandbox_name.as_deref()) {
            push(
                derive_custom_sandbox_name(custom, agent),
                Some(agent.clone()),
            );
        }
    }

    for state in tracked_states {
        if state.project_path == project_dir {
            let inferred_agent = match_derived_project_sandbox(&state.sandbox_name, project_dir);
            push(state.sandbox_name.clone(), inferred_agent);
        }
    }

    if let Some(custom) = project.and_then(|p| p.sandbox_name.as_deref()) {
        push(custom.to_string(), None);
    }

    Ok(candidates)
}

pub fn resolve_existing_project_sandboxes(
    project_dir: &Path,
    candidates: &[ProjectSandboxCandidate],
    existing_sbx_names: &BTreeSet<String>,
) -> Vec<ProjectSandboxCandidate> {
    let mut matched = Vec::new();
    let mut seen = BTreeSet::new();

    for candidate in candidates {
        if existing_sbx_names.contains(&candidate.sandbox_name)
            && seen.insert(candidate.sandbox_name.clone())
        {
            matched.push(candidate.clone());
        }
    }

    for name in existing_sbx_names {
        if !seen.contains(name)
            && let Some(agent) = match_derived_project_sandbox(name, project_dir)
        {
            seen.insert(name.clone());
            matched.push(ProjectSandboxCandidate {
                sandbox_name: name.clone(),
                agent: Some(agent),
            });
        }
    }

    matched
}

pub fn open_project_bash(paths: &AppPaths, args: &BashArgs) -> Result<()> {
    let project_dir = canonicalize_project_dir(args.dir.as_deref())?;
    let global = load_global(paths)?;
    let project = load_project(paths, &project_dir)?;
    let client = SbxClient::new();

    let sandbox_name = if args.requested_agent().is_some() {
        let effective = EffectiveConfig::resolve(
            project_dir.clone(),
            &global,
            project.as_ref(),
            &RunArgs {
                target_agent: args.target_agent.clone(),
                agent: args.agent.clone(),
                ..RunArgs::default()
            },
        )?;
        if !client.sandbox_exists(&effective.sandbox_name)? {
            bail!(
                "sandbox '{}' does not exist yet. Run `husk {}` first to create it.",
                effective.sandbox_name,
                effective.agent.as_str()
            );
        }
        effective.sandbox_name
    } else {
        let tracked_states = list_project_sandbox_states(paths, &project_dir)?;
        let existing = client.list_sandbox_names()?;
        let candidates = collect_project_sandbox_candidates(
            &project_dir,
            &global,
            project.as_ref(),
            &tracked_states,
        )?;
        let matched = resolve_existing_project_sandboxes(&project_dir, &candidates, &existing);

        match matched.as_slice() {
            [] => bail!(
                "no sandbox exists yet for {}. Run `husk` first to create one.",
                project_dir.display()
            ),
            [only] => only.sandbox_name.clone(),
            [first, ..] => {
                if std::io::stdin().is_terminal() {
                    let labels: Vec<String> = matched
                        .iter()
                        .map(ProjectSandboxCandidate::display_label)
                        .collect();
                    let chosen_label = Select::new(
                        "Multiple sandboxes exist for this project. Choose one to open bash in:",
                        labels,
                    )
                    .prompt()?;
                    matched
                        .iter()
                        .find(|c| c.display_label() == chosen_label)
                        .map(|c| c.sandbox_name.clone())
                        .unwrap_or_else(|| first.sandbox_name.clone())
                } else {
                    first.sandbox_name.clone()
                }
            }
        }
    };

    let allocate_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if allocate_tty && args.bash_args.is_empty() {
        eprintln!("Opening bash in sandbox '{sandbox_name}'...");
    }

    let _title_guard = if allocate_tty {
        Some(TabTitleGuard::start_static(format_bash_tab_title(
            &project_dir,
        )))
    } else {
        None
    };

    let _ = save_last_sandbox(paths, &sandbox_name);

    let cmd = build_bash_command(
        &sandbox_name,
        &project_dir,
        args.user.as_deref(),
        allocate_tty,
        &args.bash_args,
    );
    client.run_interactive(&cmd)
}

pub fn remove_current_sandbox(
    paths: &AppPaths,
    dir: Option<&Path>,
    agent_override: Option<Agent>,
    remove_config: bool,
) -> Result<()> {
    let project_dir = canonicalize_project_dir(dir)?;
    let global = load_global(paths)?;
    let project = load_project(paths, &project_dir)?;
    let client = SbxClient::new();

    if let Some(agent) = agent_override {
        let effective = EffectiveConfig::resolve(
            project_dir.clone(),
            &global,
            project.as_ref(),
            &RunArgs {
                agent: Some(agent),
                ..RunArgs::default()
            },
        )?;
        remove_single_sandbox(paths, &client, &effective.sandbox_name)?;
    } else {
        let tracked_states = list_project_sandbox_states(paths, &project_dir)?;
        let existing = client.list_sandbox_names()?;
        let candidates = collect_project_sandbox_candidates(
            &project_dir,
            &global,
            project.as_ref(),
            &tracked_states,
        )?;
        let to_remove = resolve_existing_project_sandboxes(&project_dir, &candidates, &existing);

        if to_remove.is_empty() {
            println!("No sandboxes exist for this project.");
        } else {
            for candidate in &to_remove {
                client.remove_sandbox(&candidate.sandbox_name)?;
                println!("Removed sandbox '{}'.", candidate.sandbox_name);
                delete_sandbox_state(paths, &candidate.sandbox_name)?;
                clear_last_sandbox_if_matches(paths, &candidate.sandbox_name)?;
            }
        }

        for state in &tracked_states {
            delete_sandbox_state(paths, &state.sandbox_name)?;
            clear_last_sandbox_if_matches(paths, &state.sandbox_name)?;
        }
    }

    if remove_config {
        if delete_project(paths, &project_dir)? {
            println!("Removed saved per-directory configuration.");
        } else {
            println!("No per-directory configuration existed for this workspace.");
        }
    }
    Ok(())
}

pub(crate) fn remove_single_sandbox(
    paths: &AppPaths,
    client: &SbxClient,
    sandbox_name: &str,
) -> Result<()> {
    if client.sandbox_exists(sandbox_name)? {
        client.remove_sandbox(sandbox_name)?;
        println!("Removed sandbox '{sandbox_name}'.");
    } else {
        println!("Sandbox '{sandbox_name}' does not exist.");
    }
    delete_sandbox_state(paths, sandbox_name)?;
    clear_last_sandbox_if_matches(paths, sandbox_name)?;
    Ok(())
}

pub fn init_or_edit_config(paths: &AppPaths, global_scope: bool, dir: Option<&Path>) -> Result<()> {
    let project_dir = canonicalize_project_dir(dir)?;
    if global_scope {
        let existing = load_global(paths)?;
        let updated = run_global_wizard(&existing, &project_dir)?;
        let saved = save_global(paths, &updated)?;
        println!("Saved global configuration to {}", saved.display());
    } else {
        if !global_exists(paths) {
            println!("No global configuration found yet. Creating global defaults first...\n");
            let global = run_global_wizard(&load_global(paths)?, &project_dir)?;
            let saved = save_global(paths, &global)?;
            println!("Saved global configuration to {}\n", saved.display());
        }
        let global = load_global(paths)?;
        let existing_project = load_project(paths, &project_dir)?;
        let updated_project = run_project_wizard(&global, existing_project.as_ref(), &project_dir)?;
        let saved = save_project(paths, &updated_project)?;
        println!("Saved per-directory configuration to {}", saved.display());
    }
    Ok(())
}

fn sync_host_mcps(
    paths: &AppPaths,
    client: &SbxClient,
    agent: &Agent,
    host_servers: &[HostMcpServer],
) -> Result<Vec<String>> {
    if host_servers.is_empty() {
        return Ok(Vec::new());
    }

    let existing_names = match client.mcp_list_names() {
        Ok(names) => names,
        Err(err) => {
            eprintln!("Warning: could not list existing sbx MCP servers: {err}");
            BTreeSet::new()
        }
    };
    let mut registry = load_mcp_registry(paths).unwrap_or_default();
    let planned = plan_mcp_sync(agent, host_servers, &existing_names, &registry)?;
    let interactive = std::io::stdin().is_terminal();

    let mut synced = Vec::with_capacity(planned.len());
    let mut registry_dirty = false;

    for item in planned {
        match item.action {
            McpSyncAction::Keep => {
                synced.push(item.sbx_name);
            }
            McpSyncAction::Replace => {
                if let Err(err) = client.mcp_remove(&item.sbx_name) {
                    eprintln!(
                        "Warning: failed to remove outdated MCP server '{}' from sbx: {err}",
                        item.sbx_name
                    );
                    continue;
                }
                let add_cmd = build_mcp_add_command(&item.sbx_name, &item.server, !interactive);
                println!(
                    "Syncing updated host MCP server '{}' into sbx...",
                    item.sbx_name
                );
                match client.mcp_add(&add_cmd, interactive) {
                    Ok(()) => {
                        registry.servers.insert(
                            item.sbx_name.clone(),
                            ManagedMcpRecord {
                                spec_hash: item.spec_hash,
                                source: Some(item.server.source.clone()),
                            },
                        );
                        registry_dirty = true;
                        synced.push(item.sbx_name);
                    }
                    Err(err) => {
                        eprintln!(
                            "Warning: failed to sync MCP server '{}' into sbx: {err}",
                            item.sbx_name
                        );
                    }
                }
            }
            McpSyncAction::Add => {
                let add_cmd = build_mcp_add_command(&item.sbx_name, &item.server, !interactive);
                println!("Syncing host MCP server '{}' into sbx...", item.sbx_name);
                match client.mcp_add(&add_cmd, interactive) {
                    Ok(()) => {
                        registry.servers.insert(
                            item.sbx_name.clone(),
                            ManagedMcpRecord {
                                spec_hash: item.spec_hash,
                                source: Some(item.server.source.clone()),
                            },
                        );
                        registry_dirty = true;
                        synced.push(item.sbx_name);
                    }
                    Err(err) => {
                        eprintln!(
                            "Warning: failed to sync MCP server '{}' into sbx: {err}",
                            item.sbx_name
                        );
                    }
                }
            }
        }
    }

    if registry_dirty {
        save_mcp_registry(paths, &registry)?;
    }

    Ok(synced)
}

pub fn evaluate_drift(
    state: Option<&SandboxState>,
    structural_hash: &str,
    network_hash: &str,
    current_kit_dir: Option<&Path>,
    current_mcp_servers: &[String],
) -> DriftStatus {
    let Some(saved) = state else {
        return DriftStatus::UnknownState;
    };
    let mut saved_mcps = saved.mcp_servers.clone();
    saved_mcps.sort();
    let mut current_mcps = current_mcp_servers.to_vec();
    current_mcps.sort();

    if saved.structural_hash != structural_hash
        || saved.kit_dir.as_deref() != current_kit_dir
        || saved_mcps != current_mcps
    {
        DriftStatus::Structural
    } else if saved.network_hash != network_hash {
        DriftStatus::NetworkOnly
    } else {
        DriftStatus::InSync
    }
}
