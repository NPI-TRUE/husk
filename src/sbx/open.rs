use std::io::{IsTerminal, Write};
use std::path::Path;

use anyhow::{Result, bail};
use crossterm::cursor::{Hide, MoveToColumn, MoveUp, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::queue;
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType, disable_raw_mode, enable_raw_mode};

use crate::cli::RunArgs;
use crate::config::schema::{Agent, BUILTIN_AGENTS};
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
    ConfirmStop { sandbox_name: String },
    ConfirmDelete { sandbox_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerAction {
    Continue,
    Enter(String),
    Stop(String),
    Delete(String),
    Quit,
}

#[derive(Debug, Clone)]
struct SandboxRow {
    harness: String,
    folder: String,
    status: String,
    path: String,
}

#[derive(Debug, Clone, Copy)]
struct ColumnWidths {
    harness: usize,
    folder: usize,
    status: usize,
}

#[derive(Debug, Clone)]
pub struct PickerState {
    sandboxes: Vec<SandboxListing>,
    rows: Vec<SandboxRow>,
    widths: ColumnWidths,
    labels: Vec<String>,
    visible: Vec<usize>,
    cursor: usize,
    query: String,
    mode: PickerMode,
}

impl PickerState {
    pub fn new(
        mut sandboxes: Vec<SandboxListing>,
        initial_selected: Option<&str>,
        fallback_cursor: usize,
    ) -> Self {
        sort_sandboxes(&mut sandboxes);
        let (rows, widths) = build_sandbox_rows(&sandboxes);
        let labels = format_rows(&rows, widths);
        let visible: Vec<usize> = (0..sandboxes.len()).collect();
        let cursor = initial_selected
            .and_then(|name| sandboxes.iter().position(|s| s.name == name))
            .unwrap_or_else(|| fallback_cursor.min(sandboxes.len().saturating_sub(1)));
        Self {
            sandboxes,
            rows,
            widths,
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
            PickerMode::ConfirmStop { sandbox_name } => match key.code {
                KeyCode::Char('y' | 'Y') => {
                    let name = sandbox_name.clone();
                    self.mode = PickerMode::Normal;
                    PickerAction::Stop(name)
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc | KeyCode::Enter => {
                    self.mode = PickerMode::Normal;
                    PickerAction::Continue
                }
                _ => PickerAction::Continue,
            },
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
                KeyCode::Char('s') => {
                    if let Some(sbx) = self.selected_sandbox()
                        && sbx.status != "stopped"
                    {
                        self.mode = PickerMode::ConfirmStop {
                            sandbox_name: sbx.name.clone(),
                        };
                    }
                    PickerAction::Continue
                }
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
            .filter(|(idx, label)| {
                needle.is_empty()
                    || label.to_ascii_lowercase().contains(&needle)
                    || self.sandboxes[*idx]
                        .name
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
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
            PickerAction::Stop(name) => {
                fallback_cursor = state.cursor();
                client.stop_sandbox(&name)?;
                println!("Stopped sandbox '{name}'.");
            }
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
        PickerMode::Normal | PickerMode::ConfirmStop { .. } | PickerMode::ConfirmDelete { .. } => {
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
            draw_sandbox_row(out, &state.rows[idx], state.widths, is_selected, max_width)?;
            lines += 1;
        }
    }

    match state.mode() {
        PickerMode::ConfirmStop { sandbox_name } => {
            let display = state
                .sandboxes
                .iter()
                .position(|s| s.name == *sandbox_name)
                .map(|idx| format!("{} ({})", state.rows[idx].folder, state.rows[idx].harness))
                .unwrap_or_else(|| sandbox_name.clone());
            let prompt = format!("Stop '{display}'? [y/N]");
            queue!(
                out,
                SetForegroundColor(Color::Yellow),
                SetAttribute(Attribute::Bold),
                Print(truncate_line(&prompt, max_width)),
                ResetColor,
                Print("\r\n"),
            )?;
        }
        PickerMode::ConfirmDelete { sandbox_name } => {
            let display = state
                .sandboxes
                .iter()
                .position(|s| s.name == *sandbox_name)
                .map(|idx| format!("{} ({})", state.rows[idx].folder, state.rows[idx].harness))
                .unwrap_or_else(|| sandbox_name.clone());
            let prompt = format!("Remove '{display}' and everything stored only inside it? [y/N]");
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
                "j/k or ↑↓ move · enter open · s stop · d delete · / search · q quit"
            } else {
                "j/k or ↑↓ move · enter open · s stop · d delete · / search · esc clear filter · q quit"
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

fn draw_sandbox_row<W: Write>(
    out: &mut W,
    row: &SandboxRow,
    widths: ColumnWidths,
    is_selected: bool,
    max_width: usize,
) -> Result<()> {
    let pointer = if is_selected { "❯ " } else { "  " };
    let (status_dot, status_color) = match row.status.as_str() {
        "running" => ("● ", Color::Green),
        "stopped" => ("○ ", Color::DarkGrey),
        _ => ("• ", Color::Yellow),
    };

    let harness_col = format!("{:<width$}", row.harness, width = widths.harness);
    let folder_col = format!("{:<width$}", row.folder, width = widths.folder);
    let status_col = format!("{status_dot}{:<width$}", row.status, width = widths.status);

    let segments: [(&str, Option<Color>, bool); 8] = [
        (pointer, Some(Color::Cyan), is_selected),
        (
            &folder_col,
            if is_selected {
                Some(Color::White)
            } else {
                None
            },
            true,
        ),
        ("  ", None, false),
        (
            &harness_col,
            Some(if is_selected {
                Color::Cyan
            } else {
                Color::Magenta
            }),
            is_selected,
        ),
        ("  ", None, false),
        (&status_col, Some(status_color), is_selected),
        ("  ", None, false),
        (
            &row.path,
            Some(if is_selected {
                Color::Cyan
            } else {
                Color::DarkGrey
            }),
            false,
        ),
    ];

    let mut remaining = max_width;
    for (text, color, bold) in segments {
        if remaining == 0 {
            break;
        }
        let char_len = text.chars().count();
        let slice = if char_len <= remaining {
            remaining -= char_len;
            text.to_string()
        } else {
            let truncated = truncate_line(text, remaining);
            remaining = 0;
            truncated
        };
        if let Some(fg) = color {
            queue!(out, SetForegroundColor(fg))?;
        }
        if bold {
            queue!(out, SetAttribute(Attribute::Bold))?;
        }
        queue!(out, Print(slice), ResetColor)?;
    }
    queue!(out, Print("\r\n"))?;
    Ok(())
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

fn strip_short_hash(name: &str) -> &str {
    match name.rsplit_once('-') {
        Some((prefix, suffix))
            if !prefix.is_empty()
                && suffix.len() == 6
                && suffix.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            prefix
        }
        _ => name,
    }
}

fn split_display_name(sandbox: &SandboxListing) -> (String, String) {
    if let Some(rest) = sandbox.name.strip_prefix("husk-") {
        let without_hash = strip_short_hash(rest);
        for agent in BUILTIN_AGENTS {
            let slug = agent.as_str();
            if let Some(folder) = without_hash.strip_prefix(&format!("{slug}-"))
                && !folder.is_empty()
            {
                return (slug.to_string(), folder.to_string());
            }
        }
        if !sandbox.agent.is_empty()
            && let Some(folder) = without_hash.strip_prefix(&format!("{}-", sandbox.agent))
            && !folder.is_empty()
        {
            return (sandbox.agent.clone(), folder.to_string());
        }
        let harness = if sandbox.agent.is_empty() {
            "-".to_string()
        } else {
            sandbox.agent.clone()
        };
        return (harness, without_hash.to_string());
    }

    let harness = if sandbox.agent.is_empty() {
        "-".to_string()
    } else {
        sandbox.agent.clone()
    };
    (harness, sandbox.name.clone())
}

fn shorten_home_path(path: &str) -> String {
    if let Some(home) = std::env::var_os("HOME") {
        let home = home.to_string_lossy();
        if !home.is_empty() && home != "/" {
            if path == home {
                return "~".to_string();
            }
            if let Some(rest) = path.strip_prefix(&format!("{home}/")) {
                return format!("~/{rest}");
            }
        }
    }
    path.to_string()
}

fn build_sandbox_rows(sandboxes: &[SandboxListing]) -> (Vec<SandboxRow>, ColumnWidths) {
    let rows: Vec<SandboxRow> = sandboxes
        .iter()
        .map(|s| {
            let (harness, folder) = split_display_name(s);
            let path = s
                .project_dir()
                .map(shorten_home_path)
                .unwrap_or_else(|| "-".to_string());
            SandboxRow {
                harness,
                folder,
                status: s.status.clone(),
                path,
            }
        })
        .collect();

    let max_width =
        |f: fn(&SandboxRow) -> &str| rows.iter().map(|r| f(r).chars().count()).max().unwrap_or(0);
    let widths = ColumnWidths {
        harness: max_width(|r| &r.harness),
        folder: max_width(|r| &r.folder),
        status: max_width(|r| &r.status),
    };
    (rows, widths)
}

fn format_rows(rows: &[SandboxRow], widths: ColumnWidths) -> Vec<String> {
    rows.iter()
        .map(|r| {
            format!(
                "{:<folder_width$}  {:<harness_width$}  {:<status_width$}  {}",
                r.folder,
                r.harness,
                r.status,
                r.path,
                folder_width = widths.folder,
                harness_width = widths.harness,
                status_width = widths.status,
            )
        })
        .collect()
}

pub fn sort_sandboxes(sandboxes: &mut [SandboxListing]) {
    sandboxes.sort_by_key(|s| s.status != "running");
}

pub fn format_sandbox_labels(sandboxes: &[SandboxListing]) -> Vec<String> {
    let (rows, widths) = build_sandbox_rows(sandboxes);
    format_rows(&rows, widths)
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
