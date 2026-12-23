use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use goblin::Object;
use goblin::elf::Elf;
use goblin::elf::header::{EM_AARCH64, EM_X86_64};

const MAX_FULL_PARSE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryKind {
    ElfStatic {
        arch: String,
    },
    ElfDynamic {
        arch: String,
        libraries: Vec<String>,
        extra_libraries: Vec<String>,
    },
    ElfLarge {
        arch: String,
    },
    Script {
        interpreter: String,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedBinary {
    pub input: String,
    pub command_name: String,
    pub resolved_path: PathBuf,
    pub size_bytes: u64,
    pub kind: BinaryKind,
}

impl InspectedBinary {
    pub fn has_warning(&self) -> bool {
        match &self.kind {
            BinaryKind::ElfStatic { .. } | BinaryKind::ElfLarge { .. } => false,
            BinaryKind::ElfDynamic {
                extra_libraries, ..
            } => !extra_libraries.is_empty(),
            BinaryKind::Script { .. } | BinaryKind::Unknown => true,
        }
    }

    pub fn status_badge(&self) -> String {
        match &self.kind {
            BinaryKind::ElfStatic { arch } => format!("[OK static {arch}]"),
            BinaryKind::ElfDynamic {
                arch,
                extra_libraries,
                ..
            } if extra_libraries.is_empty() => format!("[OK glibc-only {arch}]"),
            BinaryKind::ElfDynamic {
                arch,
                extra_libraries,
                ..
            } => format!(
                "[WARN dynamic {arch}; extra libs: {}]",
                extra_libraries.join(", ")
            ),
            BinaryKind::ElfLarge { arch } => format!("[OK elf {arch} (large)]"),
            BinaryKind::Script { interpreter } => {
                format!("[WARN script: {interpreter}]")
            }
            BinaryKind::Unknown => "[WARN unknown binary format]".to_string(),
        }
    }
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

pub fn resolve_command_path(input: &str) -> Result<(String, PathBuf)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("binary name cannot be empty");
    }

    let candidate_path = expand_tilde(trimmed);
    if trimmed.contains('/') {
        if !candidate_path.is_file() {
            bail!("binary not found at {}", candidate_path.display());
        }
        let command_name = candidate_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid binary file name: {}", candidate_path.display()))?
            .to_string();
        let resolved = fs::canonicalize(&candidate_path)
            .with_context(|| format!("failed to canonicalize {}", candidate_path.display()))?;
        return Ok((command_name, resolved));
    }

    let mut search_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    if let Some(home) = std::env::var_os("HOME") {
        let local_bin = PathBuf::from(home).join(".local").join("bin");
        if !search_dirs.contains(&local_bin) {
            search_dirs.push(local_bin);
        }
    }

    for dir in search_dirs {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            let resolved = fs::canonicalize(&candidate)
                .with_context(|| format!("failed to canonicalize {}", candidate.display()))?;
            return Ok((trimmed.to_string(), resolved));
        }
    }

    bail!("command '{trimmed}' not found in PATH or ~/.local/bin")
}

pub fn inspect_binary(input: &str) -> Result<InspectedBinary> {
    let (command_name, resolved_path) = resolve_command_path(input)?;
    inspect_resolved_path(input, &command_name, &resolved_path)
}

pub fn inspect_resolved_path(
    input: &str,
    command_name: &str,
    resolved_path: &Path,
) -> Result<InspectedBinary> {
    let meta = fs::metadata(resolved_path)
        .with_context(|| format!("failed to stat {}", resolved_path.display()))?;
    let size_bytes = meta.len();

    let mut header_buf = [0u8; 256];
    let n = {
        let mut f = File::open(resolved_path)
            .with_context(|| format!("failed to open {}", resolved_path.display()))?;
        f.read(&mut header_buf)
            .with_context(|| format!("failed to read header of {}", resolved_path.display()))?
    };
    let head = &header_buf[..n];

    let kind = if head.starts_with(b"#!") {
        let first_line = head
            .split(|&b| b == b'\n' || b == b'\r')
            .next()
            .unwrap_or(&[]);
        let interpreter = String::from_utf8_lossy(&first_line[2..]).trim().to_string();
        BinaryKind::Script { interpreter }
    } else if head.starts_with(b"\x7fELF") && size_bytes > MAX_FULL_PARSE_BYTES {
        let arch = Elf::parse_header(head)
            .map(|h| elf_arch_name(h.e_machine))
            .unwrap_or_else(|_| "unknown".to_string());
        BinaryKind::ElfLarge { arch }
    } else if head.starts_with(b"\x7fELF") {
        let bytes = fs::read(resolved_path)
            .with_context(|| format!("failed to read {}", resolved_path.display()))?;
        match Object::parse(&bytes) {
            Ok(Object::Elf(elf)) => {
                let arch = elf_arch_name(elf.header.e_machine);
                if elf.interpreter.is_none() && elf.libraries.is_empty() {
                    BinaryKind::ElfStatic { arch }
                } else {
                    let libraries: Vec<String> =
                        elf.libraries.iter().map(|s| (*s).to_string()).collect();
                    let extra_libraries: Vec<String> = libraries
                        .iter()
                        .filter(|lib| !is_standard_libc(lib))
                        .cloned()
                        .collect();
                    BinaryKind::ElfDynamic {
                        arch,
                        libraries,
                        extra_libraries,
                    }
                }
            }
            _ => BinaryKind::Unknown,
        }
    } else {
        BinaryKind::Unknown
    };

    Ok(InspectedBinary {
        input: input.to_string(),
        command_name: command_name.to_string(),
        resolved_path: resolved_path.to_path_buf(),
        size_bytes,
        kind,
    })
}

fn elf_arch_name(machine: u16) -> String {
    match machine {
        EM_X86_64 => "x86_64".to_string(),
        EM_AARCH64 => "aarch64".to_string(),
        other => format!("elf-machine-{other}"),
    }
}

fn is_standard_libc(lib: &str) -> bool {
    const STANDARD_PREFIXES: &[&str] = &[
        "libc.so",
        "libm.so",
        "libdl.so",
        "libpthread.so",
        "librt.so",
        "libresolv.so",
        "libgcc_s.so",
        "ld-linux",
        "libutil.so",
    ];
    STANDARD_PREFIXES.iter().any(|p| lib.starts_with(p))
}
