use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

use anyhow::Result;
use tempfile::TempDir;

use clap::{CommandFactory, Parser};
use husk::cli::{BashArgs, Cli, Command, RunArgs};
use husk::config::network::{deny_affects, normalize_host_pattern, resolve_network};
use husk::config::schema::{
    Agent, AntigravityConfig, EffectiveConfig, GitConfig, GitMode, GlobalConfig, ManagedMcpRecord,
    ManagedMcpRegistry, NetworkMode, ProjectConfig, SandboxState, derive_custom_sandbox_name,
    derive_sandbox_name, effective_project_agents, match_derived_project_sandbox,
};
use husk::config::store::{
    AppPaths, clear_last_sandbox_if_matches, list_project_sandbox_states, list_projects,
    load_global, load_last_sandbox, load_project, prune_missing_projects, save_global,
    save_last_sandbox, save_mcp_registry, save_project, save_sandbox_state,
};
use husk::inspect::binary::{BinaryKind, inspect_binary, inspect_resolved_path};
use husk::inspect::git::GitIdentity;
use husk::inspect::host_sync::{
    HostMcpServer, HostMcpTransport, agent_skills_layout, discover_host_mcps_from_home,
    discover_host_plugins_from_home, discover_host_skills_from_home, is_private_or_local_url,
};
use husk::kit::builder::{
    ANTIGRAVITY_CONTAINER_BIN, build_kit, build_kit_with_host_home,
    merge_trusted_workspace_into_settings, parse_file_mapping, shell_single_quote,
    stage_host_skills_from_items,
};
use husk::sbx::client::{
    build_attach_command, build_bash_command, build_create_command, build_mcp_add_command,
    build_network_policy_commands, build_remove_command, build_stop_command, parse_sandbox_listing,
};
use husk::sbx::open::{
    PickerAction, PickerMode, PickerState, format_sandbox_labels, husk_run_args,
};
use husk::sbx::runner::{
    DriftStatus, McpSyncAction, collect_project_sandbox_candidates, evaluate_drift,
    persist_last_used_agent, plan_mcp_sync, resolve_existing_project_sandboxes,
};

#[test]
fn normalizes_urls_wildcards_and_cidrs() -> Result<()> {
    assert_eq!(
        normalize_host_pattern("https://API.GitHub.com/repos/docker/cli?tab=1")?,
        "api.github.com"
    );
    assert_eq!(
        normalize_host_pattern("http://user:pass@crates.io:443/api")?,
        "crates.io:443"
    );
    assert_eq!(normalize_host_pattern("*")?, "**");
    assert_eq!(normalize_host_pattern("**")?, "**");
    assert_eq!(normalize_host_pattern("*.npmjs.org")?, "*.npmjs.org");
    assert_eq!(normalize_host_pattern("10.0.0.0/8")?, "10.0.0.0/8");
    assert_eq!(
        normalize_host_pattern("2001:db8::1/128")?,
        "2001:db8::1/128"
    );
    assert_eq!(
        normalize_host_pattern("https://registry.npmjs.org/@types/node")?,
        "registry.npmjs.org"
    );
    assert_eq!(
        normalize_host_pattern("https://user@example.com/a@b?c=d@e")?,
        "example.com"
    );
    assert!(normalize_host_pattern("   ").is_err());
    assert!(normalize_host_pattern("foo bar.com").is_err());
    Ok(())
}

#[test]
fn resolves_global_project_and_cli_precedence() -> Result<()> {
    let mut global = GlobalConfig {
        default_agent: Agent::Claude,
        ..Default::default()
    };
    global.kit.binaries = vec!["rg".to_string(), "jq".to_string()];
    global.network.mode = NetworkMode::Presets;
    global.network.presets = vec!["github".to_string()];

    let project_path = PathBuf::from("/tmp/example-project");
    let mut project = ProjectConfig::new(project_path.clone());
    project.agent = Some(Agent::Codex);
    project.kit.extra_binaries = vec!["fd".to_string()];
    project.network.extra_presets = vec!["rust".to_string()];
    project.network.extra_allow = vec!["https://docs.rs/clap".to_string()];

    let cli = RunArgs {
        bins: vec!["gh".to_string()],
        allow: vec!["https://example.com/v1".to_string()],
        ..RunArgs::default()
    };

    let effective = EffectiveConfig::resolve(project_path, &global, Some(&project), &cli)?;
    assert_eq!(effective.agent, Agent::Codex);
    assert_eq!(effective.kit.binaries, vec!["rg", "jq", "fd", "gh"]);
    assert_eq!(effective.network.presets, vec!["github", "rust"]);
    assert_eq!(effective.network.allow, vec!["docs.rs", "example.com"]);

    let net = resolve_network(&effective)?;
    assert!(!net.offline);
    assert!(!net.allow_all);
    assert!(net.allow_hosts.contains(&"github.com".to_string()));
    assert!(net.allow_hosts.contains(&"crates.io".to_string()));
    assert!(net.allow_hosts.contains(&"docs.rs".to_string()));
    assert!(net.allow_hosts.contains(&"example.com".to_string()));
    Ok(())
}

#[test]
fn antigravity_automatically_includes_required_domains_unless_offline() -> Result<()> {
    let mut global = GlobalConfig {
        default_agent: Agent::Antigravity,
        ..Default::default()
    };
    global.network.mode = NetworkMode::Custom;
    global.network.allow = vec!["crates.io".to_string()];

    let eff = EffectiveConfig::resolve(
        PathBuf::from("/tmp/ag-proj"),
        &global,
        None,
        &RunArgs::default(),
    )?;
    let net = resolve_network(&eff)?;
    assert!(net.allow_hosts.contains(&"accounts.google.com".to_string()));
    assert!(
        net.allow_hosts
            .contains(&"cloudaicompanion.googleapis.com".to_string())
    );
    assert!(net.allow_hosts.contains(&"crates.io".to_string()));

    let offline_cli = RunArgs {
        offline: true,
        ..RunArgs::default()
    };
    let eff_offline =
        EffectiveConfig::resolve(PathBuf::from("/tmp/ag-proj"), &global, None, &offline_cli)?;
    let net_offline = resolve_network(&eff_offline)?;
    assert!(net_offline.offline);
    assert!(net_offline.allow_hosts.is_empty());
    Ok(())
}

#[test]
fn derives_valid_unique_sandbox_names() {
    let a = derive_sandbox_name(&Agent::Antigravity, PathBuf::from("/work/my_app").as_path());
    let b = derive_sandbox_name(
        &Agent::Antigravity,
        PathBuf::from("/personal/my_app").as_path(),
    );
    assert_ne!(a, b);
    assert!(a.len() <= 63);
    assert!(a.starts_with("husk-antigravity-"));
    assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));

    let long_dir =
        "/a/very_long_directory_name_that_would_definitely_exceed_sixty_three_characters_easily";
    let long_name = derive_sandbox_name(&Agent::DockerAgent, PathBuf::from(long_dir).as_path());
    assert!(long_name.len() <= 63);
    assert!(
        long_name
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    );
}

#[test]
fn persists_configs_out_of_repo_and_prunes_missing_dirs() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));

    let global = GlobalConfig {
        default_agent: Agent::Antigravity,
        ..Default::default()
    };
    save_global(&paths, &global)?;
    assert_eq!(load_global(&paths)?, global);

    let live_dir = tmp.path().join("live-repo");
    fs::create_dir_all(&live_dir)?;
    let dead_dir = tmp.path().join("deleted-repo");

    let mut p_live = ProjectConfig::new(live_dir.clone());
    p_live.agent = Some(Agent::Claude);
    save_project(&paths, &p_live)?;

    let mut p_dead = ProjectConfig::new(dead_dir.clone());
    p_dead.agent = Some(Agent::Shell);
    save_project(&paths, &p_dead)?;

    assert_eq!(load_project(&paths, &live_dir)?, Some(p_live));
    assert_eq!(list_projects(&paths)?.len(), 2);

    let dry = prune_missing_projects(&paths, true)?;
    assert_eq!(dry, vec![dead_dir.clone()]);
    assert_eq!(list_projects(&paths)?.len(), 2);

    let pruned = prune_missing_projects(&paths, false)?;
    assert_eq!(pruned, vec![dead_dir]);
    assert_eq!(list_projects(&paths)?.len(), 1);
    Ok(())
}

#[test]
fn inspects_scripts_and_current_elf_binary() -> Result<()> {
    let tmp = TempDir::new()?;
    let script_path = tmp.path().join("demo.sh");
    fs::write(&script_path, "#!/usr/bin/env bash\necho hi\n")?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    let inspected = inspect_binary(&script_path.to_string_lossy())?;
    assert_eq!(inspected.command_name, "demo.sh");
    assert_eq!(
        inspected.kind,
        BinaryKind::Script {
            interpreter: "/usr/bin/env bash".to_string()
        }
    );
    assert!(inspected.has_warning());

    let self_exe = std::env::current_exe()?;
    let inspected_elf = inspect_resolved_path("test", "test", &self_exe)?;
    assert!(matches!(
        inspected_elf.kind,
        BinaryKind::ElfStatic { .. } | BinaryKind::ElfDynamic { .. } | BinaryKind::ElfLarge { .. }
    ));
    Ok(())
}

#[test]
fn builds_v3_kit_with_rootfs_overlay_and_without_dockerfile_when_config_only() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));

    let fake_bin = tmp.path().join("mytool");
    fs::write(&fake_bin, "#!/bin/sh\necho ok\n")?;
    let mut perms = fs::metadata(&fake_bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms)?;

    let extra_file = tmp.path().join("ripgreprc");
    fs::write(&extra_file, "--smart-case\n")?;

    let mut global = GlobalConfig {
        git: GitConfig {
            mode: GitMode::Custom,
            name: Some("Jane O'Doe".to_string()),
            email: Some("jane@example.com".to_string()),
        },
        ..Default::default()
    };
    global.kit.binaries = vec![fake_bin.to_string_lossy().to_string()];
    global.kit.files = vec![parse_file_mapping(&format!(
        "{}:home/.ripgreprc",
        extra_file.display()
    ))?];
    global.network.mode = NetworkMode::Custom;
    global.network.allow = vec!["github.com".to_string()];

    let eff =
        EffectiveConfig::resolve(tmp.path().to_path_buf(), &global, None, &RunArgs::default())?;
    let net = resolve_network(&eff)?;
    let git_id = GitIdentity {
        name: Some("Jane O'Doe".to_string()),
        email: Some("jane@example.com".to_string()),
    };

    let kit = build_kit(&paths, &eff, &git_id, &net, false, false)?
        .ok_or_else(|| anyhow::anyhow!("expected a generated v3 kit"))?;

    assert!(kit.has_dockerfile);
    assert!(kit.dir.join("kit.yaml").is_file());
    assert!(kit.dir.join("kit.dockerfile").is_file());
    let injected_bin = kit.dir.join("rootfs/usr/local/bin/mytool");
    assert!(injected_bin.is_file());
    assert_ne!(fs::metadata(&injected_bin)?.permissions().mode() & 0o111, 0);
    assert!(kit.dir.join("rootfs/home/agent/.ripgreprc").is_file());
    assert!(kit.kit_yaml.starts_with("# syntax=docker/sandbox-kit:3\n"));
    assert!(
        kit.kit_yaml.contains("schemaVersion: '3'")
            || kit.kit_yaml.contains("schemaVersion: \"3\"")
    );
    assert!(kit.kit_yaml.contains("com.docker.sandbox/network-policy@1"));
    assert!(kit.kit_yaml.contains("com.docker.sandbox/lifecycle@1"));
    assert!(kit.kit_yaml.contains("user: '0'") || kit.kit_yaml.contains("user: \"0\""));
    assert!(
        kit.kit_yaml
            .contains("chown \"$owner\" /home/agent '/home/agent/.ripgreprc'")
    );
    assert!(!kit.kit_yaml.contains("chown -R"));
    assert!(kit.kit_yaml.contains(&shell_single_quote("Jane O'Doe")));

    let mut cfg_only_global = GlobalConfig::default();
    cfg_only_global.network.mode = NetworkMode::Custom;
    cfg_only_global.network.allow = vec!["github.com".to_string()];
    let eff_cfg_only = EffectiveConfig::resolve(
        tmp.path().to_path_buf(),
        &cfg_only_global,
        None,
        &RunArgs::default(),
    )?;
    let net_cfg_only = resolve_network(&eff_cfg_only)?;
    let kit_cfg_only = build_kit(&paths, &eff_cfg_only, &git_id, &net_cfg_only, false, false)?
        .ok_or_else(|| anyhow::anyhow!("expected a config-only v3 kit"))?;

    assert!(!kit_cfg_only.has_dockerfile);
    assert!(kit_cfg_only.dir.join("kit.yaml").is_file());
    assert!(!kit_cfg_only.dir.join("kit.dockerfile").exists());
    Ok(())
}

#[test]
fn renders_sbx_commands_for_antigravity_and_offline_mode() -> Result<()> {
    let global = GlobalConfig {
        default_agent: Agent::Antigravity,
        antigravity: AntigravityConfig {
            kit: None,
            binary_path: None,
            copy_settings: false,
            credential_proxy: true,
        },
        ..Default::default()
    };

    let eff = EffectiveConfig::resolve(
        PathBuf::from("/workspace/demo"),
        &global,
        None,
        &RunArgs {
            offline: true,
            ..RunArgs::default()
        },
    )?;
    let git_id = GitIdentity {
        name: Some("Alice".to_string()),
        email: Some("alice@example.com".to_string()),
    };
    let staged = husk::kit::builder::StagedAntigravity {
        host_dir: PathBuf::from("/home/u/.cache/husk/agents/antigravity/bin"),
        host_binary: PathBuf::from("/home/u/.local/bin/agy"),
    };

    let create = build_create_command(&eff, &git_id, None, Some(&staged), None, None);
    let create_str = create.format_shell();
    assert!(create_str.contains("sbx create --name"));
    assert!(create_str.contains(
        "shell /workspace/demo /home/u/.cache/husk/agents/antigravity/bin:/opt/husk-agent/bin:ro"
    ));
    assert!(create_str.contains("GIT_AUTHOR_NAME=Alice"));
    assert!(create_str.contains("NODE_USE_SYSTEM_CA=1"));
    assert!(create_str.contains("AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1"));

    let net = resolve_network(&eff)?;
    let policies = build_network_policy_commands(&eff.sandbox_name, &net);
    assert_eq!(policies.len(), 1);
    assert!(policies[0].format_shell().contains("policy deny network"));
    assert!(policies[0].format_shell().contains("'**'"));

    let attach = build_attach_command(&eff, &git_id, true, &["--help".to_string()]);
    let attach_str = attach.format_shell();
    assert!(attach_str.starts_with("sbx exec -i -t -w /workspace/demo"));
    assert!(attach_str.ends_with(&format!("{ANTIGRAVITY_CONTAINER_BIN} --help")));

    let rm = build_remove_command(&eff.sandbox_name);
    assert_eq!(rm.args, vec!["rm", "--force", &eff.sandbox_name]);
    Ok(())
}

#[test]
fn emits_oauth_credential_proxy_capability_for_antigravity() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));

    let global_enabled = GlobalConfig {
        default_agent: Agent::Antigravity,
        antigravity: AntigravityConfig {
            credential_proxy: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let eff_enabled = EffectiveConfig::resolve(
        tmp.path().to_path_buf(),
        &global_enabled,
        None,
        &RunArgs::default(),
    )?;
    let net = resolve_network(&eff_enabled)?;
    let kit_enabled = build_kit(
        &paths,
        &eff_enabled,
        &GitIdentity::default(),
        &net,
        true,
        true,
    )?
    .ok_or_else(|| anyhow::anyhow!("expected antigravity kit"))?;

    assert!(
        kit_enabled
            .kit_yaml
            .contains("com.docker.sandbox/credential@1")
    );
    assert!(!kit_enabled.kit_yaml.contains("optional: true"));
    assert!(kit_enabled.kit_yaml.contains("service: antigravity"));
    assert!(kit_enabled.kit_yaml.contains("oauth2.googleapis.com"));
    assert!(
        kit_enabled
            .kit_yaml
            .contains("antigravity-proxy-managed-access-token")
    );
    assert!(
        kit_enabled
            .kit_yaml
            .contains("~/.gemini/antigravity-cli/antigravity-oauth-token")
    );
    assert!(
        !kit_enabled.kit_yaml.contains("ExpiresAt"),
        "expiry must not use sbx's integer ExpiresAt template variable"
    );

    let parsed: serde_yaml::Value = serde_yaml::from_str(&kit_enabled.kit_yaml)?;
    let capabilities = parsed["capabilities"]
        .as_sequence()
        .ok_or_else(|| anyhow::anyhow!("expected capabilities sequence"))?;
    let cred_cap = capabilities
        .iter()
        .find(|cap| cap["type"].as_str() == Some("com.docker.sandbox/credential@1"))
        .ok_or_else(|| anyhow::anyhow!("expected credential capability"))?;
    let oauth = &cred_cap["config"]["oauth"];
    let structure = &oauth["credentialFile"]["structure"];
    assert_eq!(structure["auth_method"].as_str(), Some("consumer"));
    assert_eq!(structure["unified"].as_bool(), Some(true));
    assert_eq!(
        structure["token"]["access_token"].as_str(),
        Some("{{.AccessToken}}")
    );
    assert_eq!(
        structure["token"]["refresh_token"].as_str(),
        Some("{{.RefreshToken}}")
    );
    assert_eq!(structure["token"]["token_type"].as_str(), Some("Bearer"));
    assert!(structure["token"].get("expiry").is_none());
    assert!(structure.get("expiry").is_none());

    let resource_hosts: Vec<&str> = oauth["resourceHosts"]
        .as_sequence()
        .ok_or_else(|| anyhow::anyhow!("expected resourceHosts sequence"))?
        .iter()
        .filter_map(serde_yaml::Value::as_str)
        .collect();
    assert!(resource_hosts.contains(&"aicode.googleapis.com"));
    assert!(resource_hosts.contains(&"businessaicode.googleapis.com"));
    assert!(resource_hosts.contains(&"daily-cloudcode-pa.googleapis.com"));
    assert!(resource_hosts.contains(&"people.googleapis.com"));
    assert!(resource_hosts.contains(&"www.googleapis.com"));

    let global_disabled = GlobalConfig {
        default_agent: Agent::Antigravity,
        antigravity: AntigravityConfig {
            credential_proxy: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let eff_disabled = EffectiveConfig::resolve(
        tmp.path().to_path_buf(),
        &global_disabled,
        None,
        &RunArgs::default(),
    )?;
    let kit_disabled = build_kit(
        &paths,
        &eff_disabled,
        &GitIdentity::default(),
        &net,
        true,
        true,
    )?
    .ok_or_else(|| anyhow::anyhow!("expected antigravity kit"))?;

    assert!(
        !kit_disabled
            .kit_yaml
            .contains("com.docker.sandbox/credential@1")
    );
    Ok(())
}

#[test]
fn detects_structural_and_network_drift() {
    let kit_a = PathBuf::from("/tmp/kits/husk-v3-aaa");
    let kit_b = PathBuf::from("/tmp/kits/husk-v3-bbb");
    let saved = SandboxState {
        sandbox_name: "husk-claude-demo-123456".to_string(),
        project_path: PathBuf::from("/tmp/demo"),
        structural_hash: "aaa".to_string(),
        network_hash: "bbb".to_string(),
        network_rules: None,
        kit_allow: BTreeSet::new(),
        kit_dir: Some(kit_a.clone()),
        mcp_servers: vec!["pviz".to_string()],
    };
    let mcps_same = vec!["pviz".to_string()];
    let mcps_changed = vec!["pviz".to_string(), "calendario".to_string()];
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "bbb", Some(&kit_a), &mcps_same),
        DriftStatus::InSync
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "ccc", Some(&kit_a), &mcps_same),
        DriftStatus::NetworkOnly
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "xxx", "bbb", Some(&kit_a), &mcps_same),
        DriftStatus::Structural
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "bbb", Some(&kit_b), &mcps_same),
        DriftStatus::Structural
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "bbb", Some(&kit_a), &mcps_changed),
        DriftStatus::Structural
    );
    assert_eq!(
        evaluate_drift(None, "aaa", "bbb", Some(&kit_a), &mcps_same),
        DriftStatus::UnknownState
    );
}

#[test]
fn parses_agent_shortcut_and_subcommands_unambiguously() -> Result<()> {
    Cli::command().debug_assert();

    let default_cli = Cli::try_parse_from(["husk"])?;
    assert!(default_cli.command.is_none());
    assert!(default_cli.run_args.requested_agent().is_none());

    let agy_cli = Cli::try_parse_from(["husk", "agy", "--offline"])?;
    assert!(agy_cli.command.is_none());
    assert_eq!(agy_cli.run_args.target_agent, Some(Agent::Antigravity));
    assert!(agy_cli.run_args.offline);

    let flags_first = Cli::try_parse_from(["husk", "--offline", "codex"])?;
    assert!(flags_first.command.is_none());
    assert_eq!(flags_first.run_args.target_agent, Some(Agent::Codex));
    assert!(flags_first.run_args.offline);

    let with_agent_args = Cli::try_parse_from(["husk", "claude", "--", "--version"])?;
    assert!(with_agent_args.command.is_none());
    assert_eq!(with_agent_args.run_args.target_agent, Some(Agent::Claude));
    assert_eq!(with_agent_args.run_args.agent_args, vec!["--version"]);

    let forwarded_only = Cli::try_parse_from(["husk", "--", "--help"])?;
    assert!(forwarded_only.command.is_none());
    assert!(forwarded_only.run_args.target_agent.is_none());
    assert_eq!(forwarded_only.run_args.agent_args, vec!["--help"]);

    let run_sub = Cli::try_parse_from(["husk", "run", "agy"])?;
    assert!(matches!(
        run_sub.command,
        Some(Command::Run(RunArgs {
            target_agent: Some(Agent::Antigravity),
            ..
        }))
    ));

    let recreate_sub = Cli::try_parse_from(["husk", "recreate", "claude"])?;
    assert!(matches!(
        recreate_sub.command,
        Some(Command::Recreate(RunArgs {
            target_agent: Some(Agent::Claude),
            ..
        }))
    ));

    let status_sub = Cli::try_parse_from(["husk", "status", "-a", "codex"])?;
    assert!(matches!(
        status_sub.command,
        Some(Command::Status {
            agent: Some(Agent::Codex)
        })
    ));

    let rm_default = Cli::try_parse_from(["husk", "rm"])?;
    assert!(matches!(
        rm_default.command,
        Some(Command::Rm {
            agent: None,
            all: false,
            config: false
        })
    ));

    let rm_single = Cli::try_parse_from(["husk", "rm", "--agent", "claude"])?;
    assert!(matches!(
        rm_single.command,
        Some(Command::Rm {
            agent: Some(Agent::Claude),
            all: false,
            config: false
        })
    ));

    let rm_all = Cli::try_parse_from(["husk", "rm", "--all", "--config"])?;
    assert!(matches!(
        rm_all.command,
        Some(Command::Rm {
            agent: None,
            all: true,
            config: true
        })
    ));

    assert!(Cli::try_parse_from(["husk", "rm", "--agent", "claude", "--all"]).is_err());

    let bash_default = Cli::try_parse_from(["husk", "bash"])?;
    assert!(matches!(
        bash_default.command,
        Some(Command::Bash(BashArgs {
            target_agent: None,
            agent: None,
            user: None,
            ..
        }))
    ));

    let bash_agent_and_args =
        Cli::try_parse_from(["husk", "bash", "agy", "-u", "root", "--", "-c", "ls -la"])?;
    assert!(matches!(
        bash_agent_and_args.command,
        Some(Command::Bash(BashArgs {
            target_agent: Some(Agent::Antigravity),
            agent: None,
            user: Some(ref u),
            ref bash_args,
            ..
        })) if u == "root" && bash_args == &vec!["-c".to_string(), "ls -la".to_string()]
    ));

    assert!(Cli::try_parse_from(["husk", "bash", "agy", "--agent", "claude"]).is_err());
    assert!(Cli::try_parse_from(["husk", "agy", "--agent", "claude"]).is_err());
    Ok(())
}

#[test]
fn resolves_multi_agent_projects_with_last_used_default_and_typo_protection() -> Result<()> {
    let global = GlobalConfig {
        default_agent: Agent::Claude,
        ..Default::default()
    };
    let project_path = PathBuf::from("/tmp/multi-agent-app");
    let mut project = ProjectConfig::new(project_path.clone());
    project.agents = vec![Agent::Claude, Agent::Antigravity];
    project.sandbox_name = Some("custom-proj".to_string());

    let eff_initial = EffectiveConfig::resolve(
        project_path.clone(),
        &global,
        Some(&project),
        &RunArgs::default(),
    )?;
    assert_eq!(eff_initial.agent, Agent::Claude);
    assert_eq!(eff_initial.sandbox_name, "custom-proj-claude");
    assert_eq!(
        project.format_agents_summary(),
        "agents: *claude, antigravity"
    );

    assert!(project.record_used_agent(&Agent::Antigravity));
    assert!(!project.record_used_agent(&Agent::Antigravity));
    assert_eq!(
        project.format_agents_summary(),
        "agents: claude, *antigravity"
    );

    let eff_last_used = EffectiveConfig::resolve(
        project_path.clone(),
        &global,
        Some(&project),
        &RunArgs::default(),
    )?;
    assert_eq!(eff_last_used.agent, Agent::Antigravity);
    assert_eq!(eff_last_used.sandbox_name, "custom-proj-antigravity");

    let typo_cli = RunArgs {
        target_agent: Some(Agent::Custom("cluade".to_string())),
        ..RunArgs::default()
    };
    assert!(
        EffectiveConfig::resolve(project_path.clone(), &global, Some(&project), &typo_cli).is_err()
    );

    let explicit_custom = RunArgs {
        agent: Some(Agent::Custom("my-agent".to_string())),
        ..RunArgs::default()
    };
    let eff_custom = EffectiveConfig::resolve(
        project_path.clone(),
        &global,
        Some(&project),
        &explicit_custom,
    )?;
    assert_eq!(eff_custom.agent, Agent::Custom("my-agent".to_string()));

    project.record_used_agent(&Agent::Custom("my-agent".to_string()));
    let shortcut_custom = RunArgs {
        target_agent: Some(Agent::Custom("my-agent".to_string())),
        ..RunArgs::default()
    };
    let eff_shortcut_custom =
        EffectiveConfig::resolve(project_path, &global, Some(&project), &shortcut_custom)?;
    assert_eq!(
        eff_shortcut_custom.agent,
        Agent::Custom("my-agent".to_string())
    );
    Ok(())
}

#[test]
fn persists_last_used_agent_and_migrates_legacy_project_config() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));
    let proj_dir = tmp.path().join("repo");
    fs::create_dir_all(&proj_dir)?;

    persist_last_used_agent(&paths, &proj_dir, None, &Agent::Claude, false)?;
    assert!(load_project(&paths, &proj_dir)?.is_none());

    persist_last_used_agent(&paths, &proj_dir, None, &Agent::Antigravity, true)?;
    let created = load_project(&paths, &proj_dir)?
        .ok_or_else(|| anyhow::anyhow!("expected project config to be created"))?;
    assert!(created.agents.is_empty());
    assert_eq!(created.last_agent, Some(Agent::Antigravity));
    assert_eq!(created.default_agent(), Some(Agent::Antigravity));

    let global_multi = GlobalConfig {
        default_agent: Agent::Claude,
        default_agents: vec![Agent::Claude, Agent::Antigravity, Agent::Codex],
        ..Default::default()
    };
    assert_eq!(
        effective_project_agents(&global_multi, Some(&created)),
        vec![Agent::Claude, Agent::Antigravity, Agent::Codex]
    );

    let legacy_dir = tmp.path().join("legacy-repo");
    fs::create_dir_all(&legacy_dir)?;
    let mut legacy = ProjectConfig::new(legacy_dir.clone());
    legacy.agent = Some(Agent::Codex);
    save_project(&paths, &legacy)?;

    let loaded_legacy = load_project(&paths, &legacy_dir)?
        .ok_or_else(|| anyhow::anyhow!("expected legacy project config"))?;
    assert_eq!(loaded_legacy.configured_agents(), vec![Agent::Codex]);
    assert_eq!(loaded_legacy.default_agent(), Some(Agent::Codex));

    persist_last_used_agent(
        &paths,
        &legacy_dir,
        Some(loaded_legacy),
        &Agent::Claude,
        true,
    )?;
    let migrated = load_project(&paths, &legacy_dir)?
        .ok_or_else(|| anyhow::anyhow!("expected migrated project config"))?;
    assert_eq!(migrated.agent, None);
    assert_eq!(migrated.agents, vec![Agent::Codex, Agent::Claude]);
    assert_eq!(migrated.last_agent, Some(Agent::Claude));
    assert_eq!(migrated.default_agent(), Some(Agent::Claude));
    Ok(())
}

#[test]
fn supports_global_multi_agent_defaults_and_inheritance() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));

    let global = GlobalConfig {
        default_agent: Agent::Antigravity,
        default_agents: vec![
            Agent::Antigravity,
            Agent::Claude,
            Agent::Custom("corp-agent".to_string()),
        ],
        ..Default::default()
    };
    save_global(&paths, &global)?;
    let loaded = load_global(&paths)?;
    assert_eq!(loaded, global);
    assert_eq!(
        loaded.configured_agents(),
        vec![
            Agent::Antigravity,
            Agent::Claude,
            Agent::Custom("corp-agent".to_string()),
        ]
    );
    assert_eq!(loaded.effective_default_agent(), Agent::Antigravity);

    let eff_default =
        EffectiveConfig::resolve(tmp.path().to_path_buf(), &loaded, None, &RunArgs::default())?;
    assert_eq!(eff_default.agent, Agent::Antigravity);

    let eff_custom_shortcut = EffectiveConfig::resolve(
        tmp.path().to_path_buf(),
        &loaded,
        None,
        &RunArgs {
            target_agent: Some(Agent::Custom("corp-agent".to_string())),
            ..RunArgs::default()
        },
    )?;
    assert_eq!(
        eff_custom_shortcut.agent,
        Agent::Custom("corp-agent".to_string())
    );

    let mut fallback_global = GlobalConfig {
        default_agent: Agent::Shell,
        default_agents: vec![Agent::Codex, Agent::Claude],
        ..Default::default()
    };
    assert_eq!(fallback_global.effective_default_agent(), Agent::Codex);
    fallback_global.default_agents.clear();
    assert_eq!(fallback_global.configured_agents(), vec![Agent::Shell]);
    assert_eq!(fallback_global.effective_default_agent(), Agent::Shell);
    Ok(())
}

#[test]
fn discovers_and_stages_host_skills_and_plugins_preserving_mount_inode() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let sync_root = tmp.path().join("sync-agy");

    let agy_skills = home.join(".gemini/config/skills");
    let shared_skills = home.join(".agents/skills");
    let external_skill = tmp.path().join("external-hf");

    fs::create_dir_all(agy_skills.join("guardrails/scripts"))?;
    fs::write(
        agy_skills.join("guardrails/SKILL.md"),
        format!(
            "---\nname: guardrails\n---\nRun python3 {}/guardrails/scripts/audit.py\n",
            agy_skills.display()
        ),
    )?;
    let script_path = agy_skills.join("guardrails/scripts/audit.py");
    fs::write(&script_path, "#!/usr/bin/env python3\nprint('ok')\n")?;
    let mut perms = fs::metadata(&script_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms)?;

    fs::create_dir_all(shared_skills.join("guardrails"))?;
    fs::write(
        shared_skills.join("guardrails/SKILL.md"),
        "lower priority duplicate",
    )?;
    fs::create_dir_all(&external_skill)?;
    fs::write(external_skill.join("SKILL.md"), "---\nname: hf-cli\n---\n")?;
    symlink(&external_skill, shared_skills.join("hf-cli"))?;
    symlink(
        tmp.path().join("does-not-exist"),
        shared_skills.join("broken-link"),
    )?;

    let plugins_dir = home.join(".gemini/config/plugins");
    fs::create_dir_all(plugins_dir.join("android/skills"))?;
    fs::write(
        plugins_dir.join("android/plugin.json"),
        r#"{"name":"android"}"#,
    )?;
    fs::write(
        plugins_dir.join("android/skills/SKILL.md"),
        "---\nname: android\n---\n",
    )?;
    fs::write(
        plugins_dir.join("android/mcp_config.json"),
        r#"{"mcpServers":{"adb":{"command":"adb-mcp"}}}"#,
    )?;
    fs::create_dir_all(plugins_dir.join("disabled-plug"))?;
    fs::write(
        plugins_dir.join("disabled-plug/plugin.json"),
        r#"{"name":"disabled-plug","disabled":true}"#,
    )?;

    let skills = discover_host_skills_from_home(&Agent::Antigravity, &home);
    assert_eq!(
        skills.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        vec!["guardrails", "hf-cli"]
    );
    let plugins = discover_host_plugins_from_home(&Agent::Antigravity, &home);
    assert_eq!(
        plugins.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["android"]
    );

    let layout = agent_skills_layout(&Agent::Antigravity, true);
    let staged = stage_host_skills_from_items(&sync_root, &layout, &skills, &plugins, false)?;
    assert_eq!(staged.mounts.len(), 2);
    assert_eq!(
        staged.mounts[0].container_target,
        "/home/agent/.gemini/config/skills"
    );
    assert_eq!(
        staged.mounts[1].container_target,
        "/home/agent/.gemini/config/plugins"
    );
    assert!(!staged.disable_sbx_skills_store);

    let staged_skills_dir = sync_root.join("skills");
    let inode_before = fs::metadata(&staged_skills_dir)?.ino();
    let rewritten_md = fs::read_to_string(staged_skills_dir.join("guardrails/SKILL.md"))?;
    assert!(rewritten_md.contains("/home/agent/.gemini/config/skills/guardrails/scripts/audit.py"));
    assert_ne!(
        fs::metadata(staged_skills_dir.join("guardrails/scripts/audit.py"))?
            .permissions()
            .mode()
            & 0o111,
        0
    );
    assert!(staged_skills_dir.join("hf-cli/SKILL.md").is_file());
    assert!(sync_root.join("plugins/android/plugin.json").is_file());
    assert!(!sync_root.join("plugins/android/mcp_config.json").exists());

    let reduced = &skills[..1];
    stage_host_skills_from_items(&sync_root, &layout, reduced, &plugins, false)?;
    let inode_after = fs::metadata(&staged_skills_dir)?.ino();
    assert_eq!(inode_before, inode_after);
    assert!(!staged_skills_dir.join("hf-cli").exists());
    Ok(())
}

#[test]
fn discovers_host_mcps_for_antigravity_claude_codex_and_opencode() -> Result<()> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let project = tmp.path().join("my-repo");
    fs::create_dir_all(&project)?;

    fs::create_dir_all(home.join(".gemini/config/plugins/plug1"))?;
    fs::write(
        home.join(".gemini/config/mcp_config.json"),
        r#"{
            "mcpServers": {
                "calendario": { "serverUrl": "https://192.168.1.111/mcp" },
                "pviz": { "command": "pviz", "args": ["mcp"] },
                "ignored": { "command": "foo", "disabled": true }
            }
        }"#,
    )?;
    fs::write(
        home.join(".gemini/config/plugins/plug1/plugin.json"),
        r#"{"name":"plug1"}"#,
    )?;
    fs::write(
        home.join(".gemini/config/plugins/plug1/mcp_config.json"),
        r#"{"mcpServers":{"plug-srv":{"url":"https://mcp.example.com/mcp"}}}"#,
    )?;

    let agy_mcps = discover_host_mcps_from_home(&Agent::Antigravity, &home, &project);
    let agy_names: Vec<&str> = agy_mcps.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(agy_names, vec!["calendario", "plug-srv", "pviz"]);
    assert!(agy_mcps[0].is_private_network_url());
    assert!(!agy_mcps[1].is_private_network_url());

    fs::write(
        home.join(".claude.json"),
        format!(
            r#"{{
                "mcpServers": {{
                    "pviz": {{ "type": "stdio", "command": "pviz", "args": ["mcp"] }}
                }},
                "projects": {{
                    "{}": {{
                        "mcpServers": {{
                            "proj-http": {{ "type": "http", "url": "https://api.example.com/mcp" }}
                        }}
                    }}
                }}
            }}"#,
            project.display()
        ),
    )?;
    let claude_mcps = discover_host_mcps_from_home(&Agent::Claude, &home, &project);
    assert_eq!(
        claude_mcps
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["proj-http", "pviz"]
    );

    fs::create_dir_all(home.join(".codex"))?;
    fs::write(
        home.join(".codex/config.toml"),
        "[mcp_servers.docs]\nurl = \"https://docs.example.com/mcp\"\n\n[mcp_servers.off]\ncommand = \"x\"\nenabled = false\n",
    )?;
    let codex_mcps = discover_host_mcps_from_home(&Agent::Codex, &home, &project);
    assert_eq!(
        codex_mcps
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["docs"]
    );

    fs::create_dir_all(home.join(".config/opencode"))?;
    fs::write(
        home.join(".config/opencode/opencode.json"),
        r#"{"mcp":{"local-tool":{"type":"local","command":["npx","-y","demo"]}}}"#,
    )?;
    let opencode_mcps = discover_host_mcps_from_home(&Agent::Opencode, &home, &project);
    assert_eq!(opencode_mcps.len(), 1);
    assert_eq!(opencode_mcps[0].name, "local-tool");

    assert!(is_private_or_local_url("https://192.168.1.111/mcp"));
    assert!(is_private_or_local_url("http://127.0.0.1:8080/mcp"));
    assert!(is_private_or_local_url("http://localhost:3000/mcp"));
    assert!(is_private_or_local_url("https://calendar.local/mcp"));
    assert!(!is_private_or_local_url("https://mcp.notion.com/mcp"));
    Ok(())
}

#[test]
fn plans_and_renders_sbx_mcp_commands_and_antigravity_startup_hook() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));

    let mut env = BTreeMap::new();
    env.insert("API_MODE".to_string(), "ro".to_string());
    let stdio_srv = HostMcpServer {
        name: "MyTool".to_string(),
        transport: HostMcpTransport::Stdio {
            command: "/usr/local/bin/mytool".to_string(),
            args: vec!["-y".to_string(), "serve".to_string()],
            env,
            cwd: Some(PathBuf::from("/srv/work")),
        },
        source: PathBuf::from("/home/u/.gemini/config/mcp_config.json"),
    };
    let stdio_cmd = build_mcp_add_command("mytool", &stdio_srv, false);
    assert_eq!(
        stdio_cmd.args,
        vec![
            "mcp",
            "add",
            "mytool",
            "--command",
            "/usr/bin/env",
            "--args=API_MODE=ro",
            "--args=/usr/local/bin/mytool",
            "--args=-y",
            "--args=serve",
            "--dir",
            "/srv/work",
        ]
    );

    let mut headers = BTreeMap::new();
    headers.insert("X-Key".to_string(), "abc".to_string());
    let http_srv = HostMcpServer {
        name: "calendario".to_string(),
        transport: HostMcpTransport::Http {
            url: "https://192.168.1.111/mcp".to_string(),
            headers,
        },
        source: PathBuf::from("/home/u/.gemini/config/mcp_config.json"),
    };
    let http_cmd = build_mcp_add_command("calendario", &http_srv, true);
    assert!(http_cmd.args.contains(&"--skip-ssrf-check".to_string()));
    assert!(http_cmd.args.contains(&"--skip-auth".to_string()));
    assert!(http_cmd.args.contains(&"X-Key: abc".to_string()));

    let mut existing = BTreeSet::new();
    existing.insert("calendario".to_string());
    existing.insert("mytool".to_string());
    let mut registry = ManagedMcpRegistry::default();
    registry.servers.insert(
        "calendario".to_string(),
        ManagedMcpRecord {
            spec_hash: http_srv.spec_hash()?,
            source: Some(http_srv.source.clone()),
        },
    );
    // `mytool` exists in sbx but is NOT in husk's registry -> user-managed, must namespace!
    let planned = plan_mcp_sync(
        &Agent::Antigravity,
        &[http_srv, stdio_srv],
        &existing,
        &registry,
    )?;
    assert_eq!(planned[0].sbx_name, "calendario");
    assert_eq!(planned[0].action, McpSyncAction::Keep);
    assert_eq!(planned[1].sbx_name, "husk-antigravity-mytool");
    assert_eq!(planned[1].action, McpSyncAction::Add);

    let global = GlobalConfig {
        default_agent: Agent::Antigravity,
        ..Default::default()
    };
    let eff =
        EffectiveConfig::resolve(tmp.path().to_path_buf(), &global, None, &RunArgs::default())?;
    assert!(eff.sync.skills);
    assert!(eff.sync.mcp);
    let net = resolve_network(&eff)?;
    let kit = build_kit(&paths, &eff, &GitIdentity::default(), &net, true, true)?
        .ok_or_else(|| anyhow::anyhow!("expected kit with MCP gateway startup hook"))?;
    assert!(kit.kit_yaml.contains("startup:"));
    assert!(kit.kit_yaml.contains("MCP_GATEWAY_URL"));
    assert!(kit.kit_yaml.contains("sbx-mcp-gateway"));

    let staged_claude_skills = stage_host_skills_from_items(
        &tmp.path().join("sync-claude"),
        &agent_skills_layout(&Agent::Claude, false),
        &[],
        &[],
        true,
    )?;
    let eff_claude = EffectiveConfig::resolve(
        tmp.path().to_path_buf(),
        &global,
        None,
        &RunArgs {
            agent: Some(Agent::Claude),
            ..RunArgs::default()
        },
    )?;
    let claude_create = build_create_command(
        &eff_claude,
        &GitIdentity::default(),
        None,
        None,
        Some(&staged_claude_skills),
        Some(&["pviz".to_string()]),
    );
    let claude_str = claude_create.format_shell();
    assert!(claude_str.contains("--skills off"));
    assert!(claude_str.contains("--static-mcp pviz"));
    assert!(claude_str.contains(":/home/agent/.claude/skills:ro"));

    let no_sync_cli = Cli::try_parse_from(["husk", "claude", "--no-sync-skills", "--no-sync-mcp"])?;
    let eff_no_sync = EffectiveConfig::resolve(
        tmp.path().to_path_buf(),
        &global,
        None,
        &no_sync_cli.run_args,
    )?;
    assert!(!eff_no_sync.sync.skills);
    assert!(!eff_no_sync.sync.mcp);
    Ok(())
}

#[test]
fn builds_sbx_bash_exec_command_for_tty_and_non_tty() {
    let project_path = PathBuf::from("/workspace/demo");

    let interactive = build_bash_command("husk-claude-demo-123456", &project_path, None, true, &[]);
    assert_eq!(
        interactive.args,
        vec![
            "exec",
            "-i",
            "-t",
            "-w",
            "/workspace/demo",
            "husk-claude-demo-123456",
            "bash",
        ]
    );

    let non_tty = build_bash_command(
        "husk-antigravity-demo-123456",
        &project_path,
        Some("root"),
        false,
        &["-c".to_string(), "echo hello".to_string()],
    );
    assert_eq!(
        non_tty.args,
        vec![
            "exec",
            "-i",
            "-w",
            "/workspace/demo",
            "-u",
            "root",
            "husk-antigravity-demo-123456",
            "bash",
            "-c",
            "echo hello",
        ]
    );
}

#[test]
fn matches_and_discovers_all_project_sandboxes_across_agents_and_states() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));
    let project_a = tmp.path().join("my_app");
    let project_b = tmp.path().join("other").join("my_app");
    fs::create_dir_all(&project_a)?;
    fs::create_dir_all(&project_b)?;

    let claude_a = derive_sandbox_name(&Agent::Claude, &project_a);
    let agy_a = derive_sandbox_name(&Agent::Antigravity, &project_a);
    let codex_a = derive_sandbox_name(&Agent::Codex, &project_a);
    let custom_agent_a = derive_sandbox_name(&Agent::Custom("corp-bot".to_string()), &project_a);
    let docker_agent_a = derive_sandbox_name(&Agent::DockerAgent, &project_a);
    let claude_b = derive_sandbox_name(&Agent::Claude, &project_b);

    assert_eq!(
        match_derived_project_sandbox(&claude_a, &project_a),
        Some(Agent::Claude)
    );
    assert_eq!(
        match_derived_project_sandbox(&docker_agent_a, &project_a),
        Some(Agent::DockerAgent)
    );
    assert_eq!(
        match_derived_project_sandbox(&custom_agent_a, &project_a),
        Some(Agent::Custom("corp-bot".to_string()))
    );
    assert_eq!(match_derived_project_sandbox(&claude_b, &project_a), None);
    assert_eq!(
        match_derived_project_sandbox("unrelated-sandbox", &project_a),
        None
    );

    let long_dir = PathBuf::from(
        "/a/very_long_directory_name_that_would_definitely_exceed_sixty_three_characters_easily",
    );
    let long_custom = derive_sandbox_name(&Agent::Custom("my-agent".to_string()), &long_dir);
    assert_eq!(
        match_derived_project_sandbox(&long_custom, &long_dir),
        Some(Agent::Custom("my-agent".to_string()))
    );

    save_mcp_registry(&paths, &ManagedMcpRegistry::default())?;
    save_sandbox_state(
        &paths,
        &SandboxState {
            sandbox_name: "manual-override-sbx".to_string(),
            project_path: project_a.clone(),
            structural_hash: "s1".to_string(),
            network_hash: "n1".to_string(),
            network_rules: None,
            kit_allow: BTreeSet::new(),
            kit_dir: None,
            mcp_servers: Vec::new(),
        },
    )?;
    save_sandbox_state(
        &paths,
        &SandboxState {
            sandbox_name: claude_b.clone(),
            project_path: project_b.clone(),
            structural_hash: "s2".to_string(),
            network_hash: "n2".to_string(),
            network_rules: None,
            kit_allow: BTreeSet::new(),
            kit_dir: None,
            mcp_servers: Vec::new(),
        },
    )?;

    let tracked_a = list_project_sandbox_states(&paths, &project_a)?;
    assert_eq!(tracked_a.len(), 1);
    assert_eq!(tracked_a[0].sandbox_name, "manual-override-sbx");

    let global = GlobalConfig {
        default_agent: Agent::Claude,
        ..Default::default()
    };
    let mut proj_cfg = ProjectConfig::new(project_a.clone());
    proj_cfg.last_agent = Some(Agent::Antigravity);
    proj_cfg.sandbox_name = Some("custom-proj".to_string());
    let custom_proj_agy = derive_custom_sandbox_name("custom-proj", &Agent::Antigravity);

    let candidates =
        collect_project_sandbox_candidates(&project_a, &global, Some(&proj_cfg), &tracked_a)?;

    let existing = BTreeSet::from([
        claude_a.clone(),
        agy_a.clone(),
        codex_a.clone(),
        custom_agent_a.clone(),
        custom_proj_agy.clone(),
        "custom-proj".to_string(),
        "manual-override-sbx".to_string(),
        claude_b.clone(),
        "unrelated-sbx".to_string(),
    ]);

    let resolved = resolve_existing_project_sandboxes(&project_a, &candidates, &existing);
    let resolved_names: Vec<&str> = resolved.iter().map(|c| c.sandbox_name.as_str()).collect();

    // Active/last-used agent sandbox must be first for bash selection.
    assert_eq!(
        resolved_names.first().copied(),
        Some(custom_proj_agy.as_str())
    );
    assert!(resolved_names.contains(&claude_a.as_str()));
    assert!(resolved_names.contains(&agy_a.as_str()));
    assert!(resolved_names.contains(&codex_a.as_str()));
    assert!(resolved_names.contains(&custom_agent_a.as_str()));
    assert!(resolved_names.contains(&"custom-proj"));
    assert!(resolved_names.contains(&"manual-override-sbx"));
    assert!(!resolved_names.contains(&claude_b.as_str()));
    assert!(!resolved_names.contains(&"unrelated-sbx"));
    assert_eq!(resolved_names.len(), 7);
    Ok(())
}

/// Stand-in for `sbx` that keeps sandboxes and per-sandbox rules on disk and, like the real CLI,
/// refuses a rule while the opposite decision exists for the same resource.
const FAKE_SBX: &str = r#"#!/bin/bash
echo "$*" >>"$FAKE_SBX/log"
case "$1" in
  inspect) [ -e "$FAKE_SBX/sandboxes/$2" ] ;;
  create) mkdir -p "$FAKE_SBX/sandboxes/$3"/{allow,deny} ;;
  rm) rm -r "$FAKE_SBX/sandboxes/$3" ;;
  run) exit "${FAKE_RUN_EXIT:-0}" ;;
  policy)
    if [ "$2" = ls ]; then
      [ -z "$FAKE_KIT_HOSTS" ] || kit="\"${FAKE_KIT_HOSTS//,/\",\"}\""
      echo "{\"rules\":[{\"decision\":\"allow\",\"resources\":[$kit]}]}"
      exit 0
    fi
    [ -z "$FAKE_POLICY_FAIL" ] || { echo "policy rejected" >&2; exit 1; }
    verb="$2"
    while [ $# -gt 1 ]; do [ "$1" = --sandbox ] && box="$FAKE_SBX/sandboxes/$2"; shift; done
    IFS=, read -ra hosts <<<"$1"
    for host in "${hosts[@]}"; do
      case "$verb" in
        rm) rm "$box"/*/"$host" 2>/dev/null || {
          case ",$FAKE_KIT_HOSTS," in
            *",$host,"*) echo "error: \"$host\" is covered by rule 1, which is managed by a kit" >&2 ;;
            *) echo "error: remove network rule: remove-resource: not found" >&2 ;;
          esac
          exit 1
        } ;;
        allow) [ ! -e "$box/deny/$host" ] && touch "$box/allow/$host" || exit 1 ;;
        deny) [ ! -e "$box/allow/$host" ] && touch "$box/deny/$host" || exit 1 ;;
      esac
    done ;;
esac
"#;

struct FakeHost {
    root: TempDir,
}

impl FakeHost {
    fn new() -> Result<Self> {
        let root = TempDir::new()?;
        for dir in ["bin", "home", "project", "config", "sandboxes"] {
            fs::create_dir(root.path().join(dir))?;
        }
        let sbx = root.path().join("bin/sbx");
        fs::write(&sbx, FAKE_SBX)?;
        fs::set_permissions(&sbx, fs::Permissions::from_mode(0o755))?;
        Ok(Self { root })
    }

    fn husk(&self, args: &[&str], envs: &[(&str, &str)]) -> Result<std::process::Output> {
        let root = self.root.path();
        let path = std::env::var("PATH").unwrap_or_default();
        Ok(std::process::Command::new(env!("CARGO_BIN_EXE_husk"))
            .args(args)
            .current_dir(root.join("project"))
            .stdin(std::process::Stdio::null())
            .env("PATH", format!("{}:{path}", root.join("bin").display()))
            .env("HOME", root.join("home"))
            .env("HUSK_CONFIG_DIR", root.join("config"))
            .env("HUSK_CACHE_DIR", root.join("cache"))
            .env("FAKE_SBX", root)
            .envs(envs.iter().copied())
            .output()?)
    }

    fn husk_ok(&self, args: &[&str]) -> Result<String> {
        let output = self.husk(args, &[])?;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(output.status.success(), "husk {args:?} failed: {stderr}");
        Ok(stderr)
    }

    fn rules(&self, decision: &str) -> Result<BTreeSet<String>> {
        let mut rules = BTreeSet::new();
        for sandbox in fs::read_dir(self.root.path().join("sandboxes"))? {
            for rule in fs::read_dir(sandbox?.path().join(decision))? {
                rules.insert(rule?.file_name().to_string_lossy().to_string());
            }
        }
        Ok(rules)
    }

    fn agent_starts(&self) -> Result<usize> {
        let log = fs::read_to_string(self.root.path().join("log"))?;
        Ok(log.lines().filter(|l| l.starts_with("run ")).count())
    }
}

#[test]
fn does_not_start_agent_when_network_policy_is_rejected() -> Result<()> {
    let host = FakeHost::new()?;
    for _ in 0..2 {
        let failed = host.husk(&["--offline"], &[("FAKE_POLICY_FAIL", "1")])?;
        assert!(!failed.status.success());
        assert_eq!(host.agent_starts()?, 0);
    }

    host.husk_ok(&["--offline"])?;
    assert_eq!(host.rules("deny")?, BTreeSet::from(["**".to_string()]));
    assert_eq!(host.agent_starts()?, 1);
    Ok(())
}

#[test]
fn network_changes_revoke_outdated_rules_on_existing_sandbox() -> Result<()> {
    let host = FakeHost::new()?;
    let everything = BTreeSet::from(["**".to_string()]);

    host.husk_ok(&["--allow", "old.example.com", "--deny", "evil.example.com"])?;
    assert!(host.rules("allow")?.contains("old.example.com"));
    assert!(host.rules("deny")?.contains("evil.example.com"));

    let stderr = host.husk_ok(&["--allow", "new.example.com"])?;
    assert!(host.rules("allow")?.contains("new.example.com"));
    assert!(!host.rules("allow")?.contains("old.example.com"));
    // The kit still allows it, so revoking the policy rule alone would not be enough.
    let blocked = BTreeSet::from(["old.example.com".to_string()]);
    assert_eq!(host.rules("deny")?, blocked);
    assert!(stderr.contains("blocked by a deny rule: old.example.com"));

    host.husk_ok(&["--offline"])?;
    assert!(host.rules("allow")?.is_empty());
    assert_eq!(host.rules("deny")?, everything);

    // Going through offline must not make husk forget what the kit allows.
    host.husk_ok(&["--allow", "new.example.com"])?;
    assert_eq!(host.rules("deny")?, blocked);

    host.husk_ok(&["--allow", "old.example.com"])?;
    assert!(host.rules("allow")?.contains("old.example.com"));
    assert!(host.rules("deny")?.is_empty());

    host.husk_ok(&["--allow-all"])?;
    assert_eq!(host.rules("allow")?, everything);
    assert!(host.rules("deny")?.is_empty());

    host.husk_ok(&["--offline"])?;
    assert!(host.rules("allow")?.is_empty());
    assert_eq!(host.rules("deny")?, everything);
    Ok(())
}

#[test]
fn denying_a_preset_host_overrides_the_preset() -> Result<()> {
    let host = FakeHost::new()?;
    host.husk_ok(&["--deny", "api.github.com"])?;
    assert!(!host.rules("allow")?.contains("api.github.com"));
    assert!(host.rules("allow")?.contains("github.com"));
    assert!(host.rules("deny")?.contains("api.github.com"));
    Ok(())
}

#[test]
fn enforces_offline_on_sandbox_with_state_from_older_version() -> Result<()> {
    let host = FakeHost::new()?;
    host.husk_ok(&[])?;
    let state_dir = host.root.path().join("cache/state");
    for entry in fs::read_dir(&state_dir)? {
        let path = entry?.path();
        let mut state: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
        if let Some(map) = state.as_object_mut() {
            assert!(map.remove("network_rules").is_some());
        }
        fs::write(&path, state.to_string())?;
    }

    let stderr = host.husk_ok(&["--offline"])?;
    assert!(stderr.contains("cannot be revoked"));
    assert!(host.rules("deny")?.contains("**"));
    Ok(())
}

#[test]
fn agent_failure_keeps_exit_code_and_hides_secrets() -> Result<()> {
    let host = FakeHost::new()?;
    fs::write(
        host.root.path().join("config/config.toml"),
        "[sandbox.env]\nMY_TOKEN = \"s3cr3t\"\n",
    )?;
    let output = host.husk(&[], &[("FAKE_RUN_EXIT", "42")])?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(42));
    assert!(stderr.contains("MY_TOKEN="));
    assert!(!stderr.contains("s3cr3t"));

    let server = HostMcpServer {
        name: "remote".to_string(),
        transport: HostMcpTransport::Http {
            url: "https://mcp.example.com".to_string(),
            headers: BTreeMap::from([("Authorization".to_string(), "Bearer s3cr3t".to_string())]),
        },
        source: PathBuf::from("/tmp/mcp.json"),
    };
    let redacted = build_mcp_add_command("remote", &server, true).format_redacted();
    assert!(redacted.contains("Authorization:"));
    assert!(!redacted.contains("s3cr3t"));
    Ok(())
}

#[test]
fn revoking_kit_hosts_never_blocks_hosts_still_needed() -> Result<()> {
    let host = FakeHost::new()?;
    host.husk_ok(&["--allow", "api.agent.com", "--allow", "*.example.com"])?;

    let output = host.husk(
        &["--allow", "api.example.com"],
        &[("FAKE_KIT_HOSTS", "api.agent.com,api.agent.com:443")],
    )?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(host.rules("deny")?.is_empty());
    assert!(stderr.contains("still needed: *.example.com, api.agent.com"));

    assert!(deny_affects("api.example.com", "api.example.com:443"));
    assert!(deny_affects("api.example.com", "*.example.com"));
    assert!(deny_affects("10.0.0.0/8", "example.com"));
    assert!(!deny_affects("*.example.com", "example.com"));
    assert!(!deny_affects("example.com", "notexample.com"));
    Ok(())
}

#[test]
fn tolerates_rules_already_removed_outside_husk() -> Result<()> {
    for kit_hosts in ["", "old.example.com"] {
        let host = FakeHost::new()?;
        host.husk_ok(&["--allow", "old.example.com"])?;
        for sandbox in fs::read_dir(host.root.path().join("sandboxes"))? {
            fs::remove_file(sandbox?.path().join("allow/old.example.com"))?;
        }

        let output = host.husk(&["--offline"], &[("FAKE_KIT_HOSTS", kit_hosts)])?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(host.rules("allow")?.is_empty());
        assert_eq!(host.rules("deny")?, BTreeSet::from(["**".to_string()]));
    }
    Ok(())
}

#[test]
fn copies_antigravity_settings_onboarding_themes_and_trusts_project_workspace() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("cfg"), tmp.path().join("cache"));
    let host_home = tmp.path().join("home");
    let project_dir = tmp.path().join("fresh-project");
    fs::create_dir_all(&project_dir)?;

    let agy_dir = host_home.join(".gemini/antigravity-cli");
    let cfg_dir = host_home.join(".gemini/config");
    fs::create_dir_all(agy_dir.join("cache"))?;
    fs::create_dir_all(agy_dir.join("themes"))?;
    fs::create_dir_all(&cfg_dir)?;

    let host_settings = br#"{"colorScheme":"tokyo night","trustedWorkspaces":["/other/project"]}"#;
    fs::write(agy_dir.join("settings.json"), host_settings)?;
    let host_onboarding = br#"{"consumerOnboardingComplete":true,"enterpriseOnboardingComplete":true,"onboardingComplete":true}"#;
    fs::write(agy_dir.join("cache/onboarding.json"), host_onboarding)?;
    fs::write(agy_dir.join("themes/my-theme.json"), r#"{"name":"custom"}"#)?;
    fs::write(agy_dir.join("themes/.hidden.json"), "ignored")?;
    fs::write(
        cfg_dir.join("config.json"),
        r#"{"plugins":{"swarm":{"enabled":true}}}"#,
    )?;
    fs::write(cfg_dir.join(".migrated"), "")?;

    let global = GlobalConfig {
        default_agent: Agent::Antigravity,
        antigravity: AntigravityConfig {
            copy_settings: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let eff = EffectiveConfig::resolve(project_dir.clone(), &global, None, &RunArgs::default())?;
    let net = resolve_network(&eff)?;

    let kit = build_kit_with_host_home(
        &paths,
        &eff,
        &GitIdentity::default(),
        &net,
        true,
        false,
        Some(&host_home),
    )?
    .ok_or_else(|| anyhow::anyhow!("expected generated antigravity kit"))?;

    assert!(kit.has_dockerfile);
    let rootfs = kit.dir.join("rootfs/home/agent");

    let staged_settings: serde_json::Value = serde_json::from_str(&fs::read_to_string(
        rootfs.join(".gemini/antigravity-cli/settings.json"),
    )?)?;
    assert_eq!(staged_settings["colorScheme"].as_str(), Some("tokyo night"));
    let trusted: Vec<&str> = staged_settings["trustedWorkspaces"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("expected trustedWorkspaces array"))?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let project_str = project_dir.to_string_lossy().to_string();
    assert_eq!(trusted, vec!["/other/project", project_str.as_str()]);
    assert_eq!(fs::read(agy_dir.join("settings.json"))?, host_settings);

    assert_eq!(
        fs::read(rootfs.join(".gemini/antigravity-cli/cache/onboarding.json"))?,
        host_onboarding
    );
    assert!(
        rootfs
            .join(".gemini/antigravity-cli/themes/my-theme.json")
            .is_file()
    );
    assert!(
        !rootfs
            .join(".gemini/antigravity-cli/themes/.hidden.json")
            .exists()
    );
    assert!(rootfs.join(".gemini/config/config.json").is_file());
    assert!(rootfs.join(".gemini/config/.migrated").is_file());

    assert!(
        kit.kit_yaml
            .contains("'/home/agent/.gemini/antigravity-cli/cache'")
    );
    assert!(
        kit.kit_yaml
            .contains("'/home/agent/.gemini/antigravity-cli/cache/onboarding.json'")
    );
    assert!(
        kit.kit_yaml
            .contains("'/home/agent/.gemini/antigravity-cli/themes/my-theme.json'")
    );
    assert!(
        kit.kit_yaml
            .contains("'/home/agent/.gemini/config/config.json'")
    );
    assert!(
        kit.kit_yaml
            .contains("'/home/agent/.gemini/config/.migrated'")
    );

    // Synthesize onboarding.json when host has settings.json but no onboarding.json yet.
    fs::remove_file(agy_dir.join("cache/onboarding.json"))?;
    let kit_fallback = build_kit_with_host_home(
        &paths,
        &eff,
        &GitIdentity::default(),
        &net,
        true,
        false,
        Some(&host_home),
    )?
    .ok_or_else(|| anyhow::anyhow!("expected fallback antigravity kit"))?;
    let fallback_onboarding: serde_json::Value = serde_json::from_str(&fs::read_to_string(
        kit_fallback
            .dir
            .join("rootfs/home/agent/.gemini/antigravity-cli/cache/onboarding.json"),
    )?)?;
    assert_eq!(
        fallback_onboarding["onboardingComplete"].as_bool(),
        Some(true)
    );
    assert_eq!(
        fallback_onboarding["consumerOnboardingComplete"].as_bool(),
        Some(true)
    );

    // Deduplication check for trustedWorkspaces helper.
    let deduped: serde_json::Value =
        serde_json::from_slice(&merge_trusted_workspace_into_settings(
            br#"{"trustedWorkspaces":["/repo/a"]}"#,
            PathBuf::from("/repo/a").as_path(),
        ))?;
    assert_eq!(
        deduped["trustedWorkspaces"].as_array().map(Vec::len),
        Some(1)
    );
    Ok(())
}

#[test]
fn open_lists_sandboxes_from_sbx_json() -> Result<()> {
    assert!(matches!(
        Cli::try_parse_from(["husk", "open"])?.command,
        Some(Command::Open)
    ));

    let sandboxes = parse_sandbox_listing(
        r#"[
          {"name": "husk-claude-demo-123456", "id": "1", "agent": "claude", "status": "running",
           "workspaces": ["/work/demo", "/cache/skills:/home/agent/.claude/skills:ro"]},
          {"name": "husk-antigravity-my-app-abcdef", "id": "2", "agent": "shell", "status": "running",
           "workspaces": ["/work/my-app"]},
          {"name": "other", "agent": "shell", "status": "stopped"}
        ]"#,
    )?;
    assert_eq!(
        format_sandbox_labels(&sandboxes),
        [
            "demo    claude       running  /work/demo",
            "my-app  antigravity  running  /work/my-app",
            "other   shell        stopped  -",
        ]
    );
    assert!(parse_sandbox_listing("[]")?.is_empty());
    assert!(parse_sandbox_listing("not json").is_err());
    Ok(())
}

#[test]
fn open_targets_the_project_and_agent_of_husk_sandboxes() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("config"), tmp.path().join("cache"));
    let project_dir = tmp.path().join("demo");
    fs::create_dir_all(&project_dir)?;

    let mut project = ProjectConfig::new(project_dir.clone());
    project.sandbox_name = Some("custom".to_string());
    save_project(&paths, &project)?;

    for name in [
        derive_sandbox_name(&Agent::Antigravity, &project_dir),
        derive_custom_sandbox_name("custom", &Agent::Antigravity),
    ] {
        assert!(husk_run_args(&paths, &name)?.is_none(), "untracked: {name}");
        save_sandbox_state(
            &paths,
            &SandboxState {
                sandbox_name: name.clone(),
                project_path: project_dir.clone(),
                structural_hash: String::new(),
                network_hash: String::new(),
                network_rules: None,
                kit_allow: BTreeSet::new(),
                kit_dir: None,
                mcp_servers: Vec::new(),
            },
        )?;
        let args = husk_run_args(&paths, &name)?
            .ok_or_else(|| anyhow::anyhow!("{name} should be recognised"))?;
        assert_eq!(args.agent, Some(Agent::Antigravity));
        assert_eq!(args.dir.as_ref(), Some(&project_dir));

        let effective = EffectiveConfig::resolve(
            project_dir.clone(),
            &load_global(&paths)?,
            load_project(&paths, &project_dir)?.as_ref(),
            &args,
        )?;
        assert_eq!(effective.sandbox_name, name);
    }

    fs::remove_dir_all(&project_dir)?;
    let name = derive_sandbox_name(&Agent::Antigravity, &project_dir);
    assert!(husk_run_args(&paths, &name)?.is_none());
    Ok(())
}

#[test]
fn persists_and_clears_last_opened_sandbox() -> Result<()> {
    let tmp = TempDir::new()?;
    let paths = AppPaths::from_roots(tmp.path().join("config"), tmp.path().join("cache"));

    assert_eq!(load_last_sandbox(&paths)?, None);

    save_last_sandbox(&paths, "husk-claude-alpha-111111")?;
    assert_eq!(
        load_last_sandbox(&paths)?,
        Some("husk-claude-alpha-111111".to_string())
    );

    // Clearing a different name keeps the recorded sandbox intact.
    clear_last_sandbox_if_matches(&paths, "other-sandbox")?;
    assert_eq!(
        load_last_sandbox(&paths)?,
        Some("husk-claude-alpha-111111".to_string())
    );

    clear_last_sandbox_if_matches(&paths, "husk-claude-alpha-111111")?;
    assert_eq!(load_last_sandbox(&paths)?, None);
    Ok(())
}

#[test]
fn open_picker_preselects_last_sandbox_navigates_with_jk_and_confirms_delete() -> Result<()> {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
    let sandboxes = parse_sandbox_listing(
        r#"[
          {"name": "alpha", "agent": "claude", "status": "stopped", "workspaces": ["/work/alpha"]},
          {"name": "beta", "agent": "codex", "status": "running", "workspaces": ["/work/beta"]},
          {"name": "gamma", "agent": "shell", "status": "running", "workspaces": ["/work/gamma"]}
        ]"#,
    )?;

    // Running sandboxes are sorted before stopped ones: [beta, gamma, alpha].
    // Starts in Normal mode (not search) with last opened sandbox selected.
    let mut state = PickerState::new(sandboxes.clone(), Some("gamma"), 0);
    assert_eq!(state.mode(), &PickerMode::Normal);
    assert_eq!(
        state.selected_sandbox().map(|s| s.name.as_str()),
        Some("gamma")
    );

    // j moves down to stopped sandbox alpha, clamping at the bottom; k moves up to beta.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('j'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.selected_sandbox().map(|s| s.name.as_str()),
        Some("alpha")
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('j'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.selected_sandbox().map(|s| s.name.as_str()),
        Some("alpha")
    );
    // s on an already-stopped sandbox does not prompt to stop.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('s'))),
        PickerAction::Continue
    );
    assert_eq!(state.mode(), &PickerMode::Normal);

    assert_eq!(
        state.handle_key(key(KeyCode::Char('k'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('k'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.selected_sandbox().map(|s| s.name.as_str()),
        Some("beta")
    );

    // s on a running sandbox asks for confirmation; n cancels, y confirms stop.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('s'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.mode(),
        &PickerMode::ConfirmStop {
            sandbox_name: "beta".to_string()
        }
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('n'))),
        PickerAction::Continue
    );
    assert_eq!(state.mode(), &PickerMode::Normal);

    assert_eq!(
        state.handle_key(key(KeyCode::Char('s'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('y'))),
        PickerAction::Stop("beta".to_string())
    );
    assert_eq!(state.mode(), &PickerMode::Normal);
    assert_eq!(build_stop_command("beta").args, vec!["stop", "beta"]);

    // d asks for confirmation; n/Esc/Enter cancels, y confirms delete.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('d'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.mode(),
        &PickerMode::ConfirmDelete {
            sandbox_name: "beta".to_string()
        }
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('n'))),
        PickerAction::Continue
    );
    assert_eq!(state.mode(), &PickerMode::Normal);

    assert_eq!(
        state.handle_key(key(KeyCode::Char('d'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        PickerAction::Continue
    );
    assert_eq!(state.mode(), &PickerMode::Normal);

    assert_eq!(
        state.handle_key(key(KeyCode::Char('d'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('y'))),
        PickerAction::Delete("beta".to_string())
    );
    assert_eq!(state.mode(), &PickerMode::Normal);

    // Enter opens the selected sandbox directly.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('j'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        PickerAction::Enter("gamma".to_string())
    );

    // Search is opt-in with `/`, and Esc clears filter before quitting.
    assert_eq!(
        state.handle_key(key(KeyCode::Char('/'))),
        PickerAction::Continue
    );
    assert_eq!(state.mode(), &PickerMode::Search);
    assert_eq!(
        state.handle_key(key(KeyCode::Char('a'))),
        PickerAction::Continue
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Char('l'))),
        PickerAction::Continue
    );
    assert_eq!(state.visible_count(), 1);
    assert_eq!(
        state.selected_sandbox().map(|s| s.name.as_str()),
        Some("alpha")
    );
    assert_eq!(
        state.handle_key(key(KeyCode::Enter)),
        PickerAction::Continue
    );
    assert_eq!(state.mode(), &PickerMode::Normal);
    assert_eq!(state.handle_key(key(KeyCode::Esc)), PickerAction::Continue);
    assert_eq!(state.visible_count(), 3);
    assert_eq!(
        state.selected_sandbox().map(|s| s.name.as_str()),
        Some("alpha")
    );
    assert_eq!(state.handle_key(key(KeyCode::Esc)), PickerAction::Quit);

    // Falls back to index 0 (first running sandbox) when the last opened sandbox no longer exists.
    let fallback = PickerState::new(sandboxes, Some("missing"), 0);
    assert_eq!(
        fallback.selected_sandbox().map(|s| s.name.as_str()),
        Some("beta")
    );
    Ok(())
}
