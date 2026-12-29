use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;

use husk::cli::{AuthCommand, Cli, Command};
use husk::config::store::{AppPaths, list_projects, prune_missing_projects};
use husk::inspect::binary::inspect_binary;
use husk::sbx::client::{CommandExit, SbxClient};
use husk::sbx::open::open_sandbox_picker;
use husk::sbx::runner::{
    init_or_edit_config, open_project_bash, remove_current_sandbox, run_sandbox, show_status,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:?}");
            err.downcast_ref::<CommandExit>()
                .and_then(|exit| u8::try_from(exit.code).ok())
                .map_or(ExitCode::FAILURE, ExitCode::from)
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let paths = AppPaths::discover()?;

    match cli.command {
        None => run_sandbox(&paths, &cli.run_args, false),
        Some(Command::Run(args)) => run_sandbox(&paths, &args, false),
        Some(Command::Recreate(args)) => run_sandbox(&paths, &args, true),
        Some(Command::Init(scope)) | Some(Command::Edit(scope)) => {
            init_or_edit_config(&paths, scope.global, None)
        }
        Some(Command::Bash(args)) => open_project_bash(&paths, &args),
        Some(Command::Open) => open_sandbox_picker(&paths),
        Some(Command::Status { agent }) => show_status(&paths, None, agent),
        Some(Command::Rm {
            agent,
            all: _,
            config,
        }) => remove_current_sandbox(&paths, None, agent, config),
        Some(Command::Ls) => {
            let projects = list_projects(&paths)?;
            if projects.is_empty() {
                println!(
                    "No per-directory configurations saved under {}.",
                    paths.projects_dir().display()
                );
            } else {
                for (_, proj) in projects {
                    let exists_tag = if proj.path.exists() { "ok" } else { "missing" };
                    println!(
                        "[{exists_tag}] {} ({})",
                        proj.path.display(),
                        proj.format_agents_summary()
                    );
                }
            }
            Ok(())
        }
        Some(Command::Prune { dry_run }) => {
            let pruned = prune_missing_projects(&paths, dry_run)?;
            if pruned.is_empty() {
                println!("No stale project configurations found.");
            } else {
                for p in pruned {
                    if dry_run {
                        println!("Would remove config for missing directory: {}", p.display());
                    } else {
                        println!("Removed config for missing directory: {}", p.display());
                    }
                }
            }
            Ok(())
        }
        Some(Command::InspectBin { binaries }) => {
            for bin in binaries {
                match inspect_binary(&bin) {
                    Ok(info) => {
                        println!(
                            "{} -> {} ({} bytes) {}",
                            info.command_name,
                            info.resolved_path.display(),
                            info.size_bytes,
                            info.status_badge()
                        );
                    }
                    Err(err) => {
                        eprintln!("{bin} -> [ERROR {err}]");
                    }
                }
            }
            Ok(())
        }
        Some(Command::Auth { action }) => {
            let client = SbxClient::new();
            match action {
                AuthCommand::Status => client.secret_ls(),
                AuthCommand::Import { dry_run } => client.secret_import(dry_run),
                AuthCommand::Set { service, oauth } => client.secret_set(service.as_deref(), oauth),
            }
        }
    }
}
