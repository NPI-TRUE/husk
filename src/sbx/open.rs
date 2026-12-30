use std::io::IsTerminal;
use std::path::Path;

use anyhow::{Result, bail};
use inquire::{Confirm, Select};

use crate::cli::RunArgs;
use crate::config::schema::Agent;
use crate::config::store::{AppPaths, load_global, load_project, load_sandbox_state};
use crate::sbx::client::{SandboxListing, SbxClient, build_enter_command};
use crate::sbx::runner::{
    collect_project_sandbox_candidates, remove_single_sandbox, resolve_existing_project_sandboxes,
    run_sandbox,
};

const ENTER: &str = "Enter";
const RESUME: &str = "Resume a conversation";
const START_NEW: &str = "Start a new conversation";
const REMOVE: &str = "Remove";
const BACK: &str = "Back to list";

/// Lists every sandbox known to sbx and lets the user enter or remove one, from any directory.
pub fn open_sandbox_picker(paths: &AppPaths) -> Result<()> {
    let client = SbxClient::new();
    if !std::io::stdin().is_terminal() {
        bail!("`husk open` needs an interactive terminal; use `sbx ls` to list sandboxes");
    }

    loop {
        let sandboxes = client.list_sandboxes()?;
        if sandboxes.is_empty() {
            println!("No sandboxes found. Run `husk` in a project directory to create one.");
            return Ok(());
        }

        let labels = format_sandbox_labels(&sandboxes);
        let Some(picked) = Select::new("Sandboxes:", labels.clone())
            .with_help_message("↑↓ to move, enter to select, type to filter, esc to quit")
            .prompt_skippable()?
        else {
            return Ok(());
        };
        let Some((sandbox, _)) = sandboxes
            .iter()
            .zip(&labels)
            .find(|(_, label)| **label == picked)
        else {
            continue;
        };

        let action = Select::new(
            &format!("What would you like to do with '{}'?", sandbox.name),
            sandbox_actions(&sandbox.agent),
        )
        .prompt_skippable()?;
        match action {
            Some(ENTER | START_NEW) => return enter_sandbox(paths, &client, &sandbox.name, &[]),
            Some(RESUME) => {
                return enter_sandbox(paths, &client, &sandbox.name, &["--resume".to_string()]);
            }
            Some(REMOVE) => {
                let confirmed = Confirm::new(&format!(
                    "Remove '{}' and everything stored only inside it?",
                    sandbox.name
                ))
                .with_default(false)
                .prompt_skippable()?;
                if confirmed == Some(true) {
                    remove_single_sandbox(paths, &client, &sandbox.name)?;
                }
            }
            _ => {}
        }
    }
}

/// Only Claude is known to accept `--resume`, so other agents get a plain "Enter".
pub fn sandbox_actions(agent: &str) -> Vec<&'static str> {
    if agent == Agent::Claude.as_str() {
        vec![RESUME, START_NEW, REMOVE, BACK]
    } else {
        vec![ENTER, REMOVE, BACK]
    }
}

pub fn format_sandbox_labels(sandboxes: &[SandboxListing]) -> Vec<String> {
    let width = |field: fn(&SandboxListing) -> &str| {
        sandboxes
            .iter()
            .map(|s| field(s).chars().count())
            .max()
            .unwrap_or(0)
    };
    let name_width = width(|s| &s.name);
    let agent_width = width(|s| &s.agent);
    let status_width = width(|s| &s.status);

    sandboxes
        .iter()
        .map(|s| {
            format!(
                "{:name_width$}  {:agent_width$}  {:status_width$}  {}",
                s.name,
                s.agent,
                s.status,
                s.project_dir().unwrap_or("-")
            )
        })
        .collect()
}

/// Sandboxes created by husk go through the usual run flow (drift checks, git identity, network
/// rules). Anything else is attached to directly.
fn enter_sandbox(
    paths: &AppPaths,
    client: &SbxClient,
    name: &str,
    agent_args: &[String],
) -> Result<()> {
    match husk_run_args(paths, name)? {
        Some(args) => {
            let args = RunArgs {
                agent_args: agent_args.to_vec(),
                ..args
            };
            run_sandbox(paths, &args, false)
        }
        None => client.run_interactive(&build_enter_command(name, agent_args)),
    }
}

/// Arguments that make `husk run` target an existing sandbox, or `None` if husk did not create it
/// or its project directory is gone.
pub fn husk_run_args(paths: &AppPaths, name: &str) -> Result<Option<RunArgs>> {
    let Some(state) = load_sandbox_state(paths, name)? else {
        return Ok(None);
    };
    if !state.project_path.is_dir() {
        return Ok(None);
    }
    let Some(agent) = husk_sandbox_agent(paths, &state.project_path, name)? else {
        return Ok(None);
    };
    Ok(Some(RunArgs {
        agent: Some(agent),
        name: Some(name.to_string()),
        dir: Some(state.project_path),
        ..RunArgs::default()
    }))
}

/// The agent as husk knows it: sbx reports Antigravity sandboxes as plain `shell`.
fn husk_sandbox_agent(paths: &AppPaths, project_dir: &Path, name: &str) -> Result<Option<Agent>> {
    let global = load_global(paths)?;
    let project = load_project(paths, project_dir)?;
    let candidates =
        collect_project_sandbox_candidates(project_dir, &global, project.as_ref(), &[])?;
    let existing = [name.to_string()].into();
    Ok(
        resolve_existing_project_sandboxes(project_dir, &candidates, &existing)
            .into_iter()
            .find_map(|c| c.agent),
    )
}
