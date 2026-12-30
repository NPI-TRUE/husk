use std::io::{IsTerminal, Write};
use std::path::Path;

use anyhow::{Result, bail};
use crossterm::cursor::{Hide, MoveToColumn, MoveUp, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::queue;
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType, disable_raw_mode, enable_raw_mode};

use crate::cli::RunArgs;
use crate::config::schema::Agent;
use crate::config::store::{
    AppPaths, load_global, load_last_sandbox, load_project, load_sandbox_state, save_last_sandbox,
};
use crate::sbx::client::{SandboxListing, SbxClient, build_enter_command};
use crate::sbx::runner::{
    collect_project_sandbox_candidates, remove_single_sandbox, resolve_existing_project_sandboxes,
    run_sandbox,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerMode {
    Normal,
    Search,
    ConfirmDelete { sandbox_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerAction {
    Continue,
    Enter(String),
    Delete(String),
    Quit,
}

#[derive(Debug, Clone)]
pub struct PickerState {
    sandboxes: Vec<SandboxListing>,
    labels: Vec<String>,
    visible: Vec<usize>,
    cursor: usize,
    query: String,
    mode: PickerMode,
}

impl PickerState {
    pub fn new(
        sandboxes: Vec<SandboxListing>,
        initial_selected: Option<&str>,
        fallback_cursor: usize,
    ) -> Self {
        let labels = format_sandbox_labels(&sandboxes);
        let visible: Vec<usize> = (0..sandboxes.len()).collect();
        let cursor = initial_selected
            .and_then(|name| sandboxes.iter().position(|s| s.name == name))
            .unwrap_or_else(|| fallback_cursor.min(sandboxes.len().saturating_sub(1)));
        Self {
            sandboxes,
            labels,
            visible,
            cursor,
            query: String::new(),
            mode: PickerMode::Normal,
        }
    }

    pub fn mode(&self) -> &PickerMode {
        &self.mode
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn visible_count(&self) -> usize {
        self.visible.len()
    }

    pub fn selected_sandbox(&self) -> Option<&SandboxListing> {
        self.visible
            .get(self.cursor)
            .and_then(|&idx| self.sandboxes.get(idx))
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> PickerAction {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return PickerAction::Quit;
        }

        match &self.mode {
            PickerMode::ConfirmDelete { sandbox_name } => match key.code {
                KeyCode::Char('y' | 'Y') => {
                    let name = sandbox_name.clone();
                    self.mode = PickerMode::Normal;
                    PickerAction::Delete(name)
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc | KeyCode::Enter => {
                    self.mode = PickerMode::Normal;
                    PickerAction::Continue
                }
                _ => PickerAction::Continue,
            },
            PickerMode::Search => {
                match key.code {
                    KeyCode::Esc => {
                        self.clear_filter_preserving_selection();
                        self.mode = PickerMode::Normal;
                    }
                    KeyCode::Enter => {
                        self.mode = PickerMode::Normal;
                    }
                    KeyCode::Backspace => {
                        self.query.pop();
                        self.refresh_visible();
                    }
                    KeyCode::Down => self.move_down(),
                    KeyCode::Up => self.move_up(),
                    KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        self.move_down();
                    }
                    KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        self.move_up();
                    }
                    KeyCode::Char(c)
                        if !key.modifiers.contains(KeyModifiers::CONTROL)
                            && !key.modifiers.contains(KeyModifiers::ALT) =>
                    {
                        self.query.push(c);
                        self.refresh_visible();
                    }
                    _ => {}
                }
                PickerAction::Continue
            }
            PickerMode::Normal => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.move_down();
                    PickerAction::Continue
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.move_up();
                    PickerAction::Continue
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    self.cursor = 0;
                    PickerAction::Continue
                }
                KeyCode::Char('G') | KeyCode::End => {
                    self.cursor = self.visible.len().saturating_sub(1);
                    PickerAction::Continue
                }
                KeyCode::Enter => match self.selected_sandbox() {
                    Some(sbx) => PickerAction::Enter(sbx.name.clone()),
                    None => PickerAction::Continue,
                },
                KeyCode::Char('d') => {
                    if let Some(sbx) = self.selected_sandbox() {
                        self.mode = PickerMode::ConfirmDelete {
                            sandbox_name: sbx.name.clone(),
                        };
                    }
                    PickerAction::Continue
                }
                KeyCode::Char('/') => {
                    self.mode = PickerMode::Search;
                    PickerAction::Continue
                }
                KeyCode::Esc => {
                    if !self.query.is_empty() {
                        self.clear_filter_preserving_selection();
                        PickerAction::Continue
                    } else {
                        PickerAction::Quit
                    }
                }
                KeyCode::Char('q') => PickerAction::Quit,
                _ => PickerAction::Continue,
            },
        }
    }

    fn move_down(&mut self) {
        if self.cursor + 1 < self.visible.len() {
            self.cursor += 1;
        }
    }

    fn move_up(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    fn refresh_visible(&mut self) {
        let selected_name = self.selected_sandbox().map(|s| s.name.clone());
        let needle = self.query.to_ascii_lowercase();
        self.visible = self
            .labels
            .iter()
            .enumerate()
            .filter(|(_, label)| needle.is_empty() || label.to_ascii_lowercase().contains(&needle))
            .map(|(idx, _)| idx)
            .collect();

        self.cursor = selected_name
            .and_then(|name| {
                self.visible
                    .iter()
                    .position(|&idx| self.sandboxes[idx].name == name)
            })
            .unwrap_or(0);
    }

    fn clear_filter_preserving_selection(&mut self) {
        let selected_name = self.selected_sandbox().map(|s| s.name.clone());
        self.query.clear();
        self.visible = (0..self.sandboxes.len()).collect();
        self.cursor = selected_name
            .and_then(|name| self.sandboxes.iter().position(|s| s.name == name))
            .unwrap_or(0);
    }

    fn viewport(&self, max_rows: usize) -> (usize, usize) {
        let total = self.visible.len();
        if total <= max_rows {
            return (0, total);
        }
        let half = max_rows / 2;
        let mut start = self.cursor.saturating_sub(half);
        if start + max_rows > total {
            start = total - max_rows;
        }
        (start, start + max_rows)
    }
}

struct RawModeGuard;

impl RawModeGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        let mut stdout = std::io::stdout();
        let _ = queue!(stdout, Hide);
        let _ = stdout.flush();
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let mut stdout = std::io::stdout();
        let _ = queue!(stdout, Show, ResetColor);
        let _ = stdout.flush();
        let _ = disable_raw_mode();
    }
}

/// Lists every sandbox known to sbx and lets the user enter or remove one, from any directory.
pub fn open_sandbox_picker(paths: &AppPaths) -> Result<()> {
    let client = SbxClient::new();
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("`husk open` needs an interactive terminal; use `sbx ls` to list sandboxes");
    }

    let mut use_last_opened = true;
    let mut fallback_cursor = 0usize;

    loop {
        let sandboxes = client.list_sandboxes()?;
        if sandboxes.is_empty() {
            println!("No sandboxes found. Run `husk` in a project directory to create one.");
            return Ok(());
        }

        let initial_selected = if use_last_opened {
            load_last_sandbox(paths)?
        } else {
            None
        };
        use_last_opened = false;

        let mut state = PickerState::new(sandboxes, initial_selected.as_deref(), fallback_cursor);
        match run_picker(&mut state)? {
            PickerAction::Enter(name) => return enter_sandbox(paths, &client, &name),
            PickerAction::Delete(name) => {
                fallback_cursor = state.cursor();
                remove_single_sandbox(paths, &client, &name)?;
            }
            PickerAction::Quit | PickerAction::Continue => return Ok(()),
        }
    }
}

fn run_picker(state: &mut PickerState) -> Result<PickerAction> {
    let _guard = RawModeGuard::enter()?;
    let mut stdout = std::io::stdout();
    let mut rendered_lines: u16 = 0;

    loop {
        rendered_lines = draw_picker(&mut stdout, state, rendered_lines)?;
        if let Event::Key(key) = event::read()? {
            match state.handle_key(key) {
                PickerAction::Continue => {}
                action => {
                    clear_rendered(&mut stdout, rendered_lines)?;
                    return Ok(action);
                }
            }
        }
    }
}

fn clear_rendered<W: Write>(out: &mut W, rendered_lines: u16) -> Result<()> {
    if rendered_lines > 0 {
        queue!(out, MoveUp(rendered_lines))?;
    }
    queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown))?;
    out.flush()?;
    Ok(())
}

fn draw_picker<W: Write>(out: &mut W, state: &PickerState, prev_lines: u16) -> Result<u16> {
    if prev_lines > 0 {
        queue!(out, MoveUp(prev_lines))?;
    }
    queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown))?;

    let (term_width, term_height) = terminal::size().unwrap_or((100, 24));
    let max_width = (term_width as usize).max(20);
    let max_rows = (term_height.saturating_sub(4) as usize).clamp(3, 15);
    let mut lines: u16 = 0;

    let header = match state.mode() {
        PickerMode::Search => format!("Sandboxes: /{}", state.query()),
        PickerMode::Normal | PickerMode::ConfirmDelete { .. } => {
            if state.query().is_empty() {
                "Sandboxes:".to_string()
            } else {
                format!("Sandboxes: (filter: {})", state.query())
            }
        }
    };
    queue!(
        out,
        SetAttribute(Attribute::Bold),
        Print(truncate_line(&header, max_width)),
        ResetColor,
        Print("\r\n"),
    )?;
    lines += 1;

    if state.visible.is_empty() {
        queue!(
            out,
            SetForegroundColor(Color::DarkGrey),
            Print(truncate_line("  (no matching sandboxes)", max_width)),
            ResetColor,
            Print("\r\n"),
        )?;
        lines += 1;
    } else {
        let (start, end) = state.viewport(max_rows);
        for (offset, &idx) in state.visible[start..end].iter().enumerate() {
            let row_pos = start + offset;
            let is_selected = row_pos == state.cursor;
            let prefix = if is_selected { "> " } else { "  " };
            let line = truncate_line(&format!("{prefix}{}", state.labels[idx]), max_width);
            if is_selected {
                queue!(
                    out,
                    SetForegroundColor(Color::Cyan),
                    SetAttribute(Attribute::Bold),
                    Print(line),
                    ResetColor,
                    Print("\r\n"),
                )?;
            } else {
                queue!(out, Print(line), Print("\r\n"))?;
            }
            lines += 1;
        }
    }

    match state.mode() {
        PickerMode::ConfirmDelete { sandbox_name } => {
            let prompt =
                format!("Remove '{sandbox_name}' and everything stored only inside it? [y/N]");
            queue!(
                out,
                SetForegroundColor(Color::Yellow),
                SetAttribute(Attribute::Bold),
                Print(truncate_line(&prompt, max_width)),
                ResetColor,
                Print("\r\n"),
            )?;
        }
        PickerMode::Search => {
            let help = "type to filter · ↑↓ move · enter apply · esc clear";
            queue!(
                out,
                SetForegroundColor(Color::DarkGrey),
                Print(truncate_line(help, max_width)),
                ResetColor,
                Print("\r\n"),
            )?;
        }
        PickerMode::Normal => {
            let help = if state.query().is_empty() {
                "j/k or ↑↓ move · enter open · d delete · / search · q quit"
            } else {
                "j/k or ↑↓ move · enter open · d delete · / search · esc clear filter · q quit"
            };
            queue!(
                out,
                SetForegroundColor(Color::DarkGrey),
                Print(truncate_line(help, max_width)),
                ResetColor,
                Print("\r\n"),
            )?;
        }
    }
    lines += 1;

    out.flush()?;
    Ok(lines)
}

fn truncate_line(text: &str, max_width: usize) -> String {
    if text.chars().count() <= max_width {
        text.to_string()
    } else if max_width > 1 {
        let mut out: String = text.chars().take(max_width - 1).collect();
        out.push('…');
        out
    } else {
        text.chars().take(max_width).collect()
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
fn enter_sandbox(paths: &AppPaths, client: &SbxClient, name: &str) -> Result<()> {
    match husk_run_args(paths, name)? {
        Some(args) => run_sandbox(paths, &args, false),
        None => {
            save_last_sandbox(paths, name)?;
            client.run_interactive(&build_enter_command(name))
        }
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
