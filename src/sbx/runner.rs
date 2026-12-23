use std::io::IsTerminal;
use std::path::Path;

use anyhow::Result;
use inquire::Select;

use crate::cli::RunArgs;
use crate::config::network::resolve_network;
use crate::config::schema::{
    Agent, EffectiveConfig, ProjectConfig, SandboxState, effective_project_agents,
};
use crate::config::store::{
    AppPaths, canonicalize_project_dir, delete_project, delete_sandbox_state, global_exists,
    load_global, load_project, load_sandbox_state, save_global, save_project, save_sandbox_state,
};
use crate::config::wizard::{run_global_wizard, run_project_wizard};
use crate::inspect::git::resolve_git_identity;
use crate::kit::builder::{build_kit, stage_antigravity_binary};
use crate::sbx::client::{
    SbxClient, build_attach_command, build_create_command, build_network_policy_commands,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftStatus {
    InSync,
    NetworkOnly,
    Structural,
    UnknownState,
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

    let create_cmd = build_create_command(
        &effective,
        &git_identity,
        built_kit.as_ref().map(|k| k.dir.as_path()),
        staged_antigravity.as_ref(),
    );
    let policy_cmds = build_network_policy_commands(&effective.sandbox_name, &resolved_network);
    let attach_cmd = build_attach_command(
        &effective,
        &git_identity,
        antigravity_host_mode,
        &args.agent_args,
    );

    if args.dry_run {
        println!("=== husk dry-run ===");
        println!("Workspace: {}", effective.project_path.display());
        println!("Sandbox:   {}", effective.sandbox_name);
        println!("Agent:     {}", effective.agent.display_label());
        if let Some(staged) = &staged_antigravity {
            println!("Antigravity host binary: {}", staged.host_binary.display());
        }
        if let Some(kit) = &built_kit {
            println!("\n--- Generated v3 Kit ({}) ---", kit.dir.display());
            println!("{}", kit.kit_yaml.trim_end());
            if kit.has_dockerfile {
                println!("\n(includes kit.dockerfile + rootfs/ overlay)");
            }
        }
        println!("\n--- Commands ---");
        println!("{}", create_cmd.format_shell());
        for cmd in &policy_cmds {
            println!("{}", cmd.format_shell());
        }
        if !args.detach {
            println!("{}", attach_cmd.format_shell());
        }
        return Ok(());
    }

    let client = SbxClient::new();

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
        );
        match drift {
            DriftStatus::InSync => {
                println!("Reattaching to sandbox '{}'...", effective.sandbox_name);
            }
            DriftStatus::NetworkOnly => {
                if std::io::stdin().is_terminal() {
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
                if std::io::stdin().is_terminal() {
                    let choice = Select::new(
                        &format!(
                            "Sandbox '{}' configuration changed (kit/agent/git/resources). What would you like to do?",
                            effective.sandbox_name
                        ),
                        vec![
                            "Attach to existing sandbox as-is",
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
        for cmd in &policy_cmds {
            if let Err(err) = client.run_capture(cmd) {
                eprintln!("Warning: policy rule skipped or rejected: {err}");
            }
        }
    }

    if need_create || need_policy {
        save_sandbox_state(
            paths,
            &SandboxState {
                sandbox_name: effective.sandbox_name.clone(),
                project_path: effective.project_path.clone(),
                structural_hash,
                network_hash,
                kit_dir: built_kit.as_ref().map(|k| k.dir.clone()),
            },
        )?;
    }

    persist_last_used_agent(
        paths,
        &project_dir,
        project,
        &effective.agent,
        args.requested_agent().is_some(),
    )?;

    if args.detach {
        println!("{}", effective.sandbox_name);
        return Ok(());
    }

    let attach_res = client.run_interactive(&attach_cmd);

    if effective.rm_after_exit && antigravity_host_mode {
        let _ = client.remove_sandbox(&effective.sandbox_name);
        let _ = delete_sandbox_state(paths, &effective.sandbox_name);
    } else if effective.rm_after_exit {
        let _ = delete_sandbox_state(paths, &effective.sandbox_name);
    }

    attach_res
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
    let drift = if exists {
        evaluate_drift(
            state.as_ref(),
            &effective.structural_hash()?,
            &effective.network_hash()?,
            expected_kit_dir.as_deref(),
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
    Ok(())
}

pub fn remove_current_sandbox(
    paths: &AppPaths,
    dir: Option<&Path>,
    agent_override: Option<Agent>,
    remove_all: bool,
    remove_config: bool,
) -> Result<()> {
    let project_dir = canonicalize_project_dir(dir)?;
    let global = load_global(paths)?;
    let project = load_project(paths, &project_dir)?;
    let client = SbxClient::new();

    if remove_all {
        let agents = effective_project_agents(&global, project.as_ref());

        for agent in agents {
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
        }
    } else {
        let effective = EffectiveConfig::resolve(
            project_dir.clone(),
            &global,
            project.as_ref(),
            &RunArgs {
                agent: agent_override,
                ..RunArgs::default()
            },
        )?;
        remove_single_sandbox(paths, &client, &effective.sandbox_name)?;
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

fn remove_single_sandbox(paths: &AppPaths, client: &SbxClient, sandbox_name: &str) -> Result<()> {
    if client.sandbox_exists(sandbox_name)? {
        client.remove_sandbox(sandbox_name)?;
        println!("Removed sandbox '{sandbox_name}'.");
    } else {
        println!("Sandbox '{sandbox_name}' does not exist.");
    }
    delete_sandbox_state(paths, sandbox_name)?;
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

pub fn evaluate_drift(
    state: Option<&SandboxState>,
    structural_hash: &str,
    network_hash: &str,
    current_kit_dir: Option<&Path>,
) -> DriftStatus {
    let Some(saved) = state else {
        return DriftStatus::UnknownState;
    };
    if saved.structural_hash != structural_hash || saved.kit_dir.as_deref() != current_kit_dir {
        DriftStatus::Structural
    } else if saved.network_hash != network_hash {
        DriftStatus::NetworkOnly
    } else {
        DriftStatus::InSync
    }
}
