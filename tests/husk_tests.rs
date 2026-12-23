use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::Result;
use tempfile::TempDir;

use husk::cli::RunArgs;
use husk::config::network::{normalize_host_pattern, resolve_network};
use husk::config::schema::{
    Agent, AntigravityConfig, EffectiveConfig, GitConfig, GitMode, GlobalConfig, NetworkMode,
    ProjectConfig, SandboxState, derive_sandbox_name,
};
use husk::config::store::{
    AppPaths, list_projects, load_global, load_project, prune_missing_projects, save_global,
    save_project,
};
use husk::inspect::binary::{BinaryKind, inspect_binary, inspect_resolved_path};
use husk::inspect::git::GitIdentity;
use husk::kit::builder::{
    ANTIGRAVITY_CONTAINER_BIN, build_kit, parse_file_mapping, shell_single_quote,
};
use husk::sbx::client::{
    build_attach_command, build_create_command, build_network_policy_commands, build_remove_command,
};
use husk::sbx::runner::{DriftStatus, evaluate_drift};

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
            .contains("chown -R \"$owner\" '/home/agent/.ripgreprc'")
    );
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

    let create = build_create_command(&eff, &git_id, None, Some(&staged));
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
        kit_dir: Some(kit_a.clone()),
    };
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "bbb", Some(&kit_a)),
        DriftStatus::InSync
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "ccc", Some(&kit_a)),
        DriftStatus::NetworkOnly
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "xxx", "bbb", Some(&kit_a)),
        DriftStatus::Structural
    );
    assert_eq!(
        evaluate_drift(Some(&saved), "aaa", "bbb", Some(&kit_b)),
        DriftStatus::Structural
    );
    assert_eq!(
        evaluate_drift(None, "aaa", "bbb", Some(&kit_a)),
        DriftStatus::UnknownState
    );
}
