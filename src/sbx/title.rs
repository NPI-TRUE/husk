use std::io::{IsTerminal, Write};
use std::path::Path;

use crate::config::schema::Agent;

pub fn format_tab_title(agent: &Agent, project_path: &Path) -> String {
    let agent_label = match agent {
        Agent::Antigravity => "agy",
        other => other.as_str(),
    };
    format_title_parts(agent_label, project_path)
}

pub fn format_bash_tab_title(project_path: &Path) -> String {
    format_title_parts("bash", project_path)
}

fn format_title_parts(label: &str, project_path: &Path) -> String {
    let folder = project_path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("workspace");
    let clean_label = sanitize_osc_text(label);
    let clean_folder = sanitize_osc_text(folder);
    format!("husk · {clean_label} · {clean_folder}")
}

fn sanitize_osc_text(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

pub fn format_osc_title(title: &str) -> String {
    format!("\x1b]0;{title}\x07")
}

fn write_title(title: &str) {
    let seq = format_osc_title(title);
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(seq.as_bytes());
    let _ = stdout.flush();
}

pub struct TabTitleGuard {
    active: bool,
}

impl TabTitleGuard {
    pub fn start_static(title: String) -> Self {
        if !std::io::stdout().is_terminal() {
            return Self { active: false };
        }
        write_title(&title);
        Self { active: true }
    }
}

impl Drop for TabTitleGuard {
    fn drop(&mut self) {
        if self.active {
            write_title("");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_antigravity_as_agy_with_middle_dot() {
        let title = format_tab_title(&Agent::Antigravity, Path::new("/home/user/my-project"));
        assert_eq!(title, "husk · agy · my-project");
    }

    #[test]
    fn formats_other_agents_and_bash() {
        assert_eq!(
            format_tab_title(&Agent::Claude, Path::new("/tmp/demo")),
            "husk · claude · demo"
        );
        assert_eq!(
            format_bash_tab_title(Path::new("/tmp/demo")),
            "husk · bash · demo"
        );
    }

    #[test]
    fn strips_control_chars_from_folder_name() {
        let title = format_tab_title(&Agent::Antigravity, Path::new("/tmp/bad\x1b\x07name"));
        assert_eq!(title, "husk · agy · badname");
    }

    #[test]
    fn falls_back_when_path_has_no_file_name() {
        let title = format_tab_title(&Agent::Codex, Path::new("/"));
        assert_eq!(title, "husk · codex · workspace");
    }

    #[test]
    fn formats_osc_sequence() {
        assert_eq!(
            format_osc_title("husk · agy · demo"),
            "\x1b]0;husk · agy · demo\x07"
        );
    }
}
