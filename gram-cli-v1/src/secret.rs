#![forbid(unsafe_code)]
//! Secret ingestion and 0600 file helpers.
//!
//! Secrets are read from files, environment variables, a hidden interactive
//! prompt, or a pipe. They are held in `Zeroizing` buffers and never echoed.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::args::Args;
use crate::error::CliError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    File(PathBuf),
    Env(String),
    Stdin,
    Prompt,
}

impl SecretSource {
    /// Parse `file:PATH`, `env:VAR`, `stdin` or `prompt`.
    pub fn parse(spec: &str) -> Result<Self, CliError> {
        if spec == "stdin" {
            return Ok(Self::Stdin);
        }
        if spec == "prompt" {
            return Ok(Self::Prompt);
        }
        if let Some(path) = spec.strip_prefix("file:") {
            if path.is_empty() {
                return Err(CliError::usage("secret source file: requires a path"));
            }
            return Ok(Self::File(PathBuf::from(path)));
        }
        if let Some(name) = spec.strip_prefix("env:") {
            if name.is_empty() {
                return Err(CliError::usage("secret source env: requires a variable name"));
            }
            return Ok(Self::Env(name.to_string()));
        }
        Err(CliError::usage(
            "secret source must be file:PATH, env:VAR, prompt or stdin",
        ))
    }

    pub fn read(&self, label: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
        match self {
            Self::File(path) => {
                let bytes = std::fs::read(path).map_err(|error| {
                    CliError::runtime(format!(
                        "cannot read {label} file '{}': {error}",
                        path.display()
                    ))
                })?;
                let mut bytes = Zeroizing::new(bytes);
                while matches!(bytes.last(), Some(b'\n') | Some(b'\r')) {
                    bytes.pop();
                }
                if bytes.is_empty() {
                    return Err(CliError::runtime(format!("{label} file is empty")));
                }
                Ok(bytes)
            }
            Self::Env(name) => {
                let value = std::env::var(name).map_err(|_| {
                    CliError::runtime(format!(
                        "{label} environment variable '{name}' is not set or not UTF-8"
                    ))
                })?;
                let mut bytes = Zeroizing::new(value.into_bytes());
                while matches!(bytes.last(), Some(b'\n') | Some(b'\r')) {
                    bytes.pop();
                }
                if bytes.is_empty() {
                    return Err(CliError::runtime(format!(
                        "{label} environment variable '{name}' is empty"
                    )));
                }
                Ok(bytes)
            }
            Self::Stdin => read_pipe_or_hidden(label),
            Self::Prompt => {
                if std::io::stdin().is_terminal() {
                    read_hidden(label)
                } else {
                    read_pipe(label)
                }
            }
        }
    }
}

fn trim_line_end(bytes: &mut Vec<u8>) {
    while matches!(bytes.last(), Some(b'\n') | Some(b'\r')) {
        bytes.pop();
    }
}

fn read_pipe(label: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| CliError::runtime(format!("cannot read {label} from stdin: {error}")))?;
    let mut bytes = Zeroizing::new(line.into_bytes());
    trim_line_end(&mut bytes);
    if bytes.is_empty() {
        return Err(CliError::runtime(format!("{label} on stdin is empty")));
    }
    Ok(bytes)
}

fn read_pipe_or_hidden(label: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if std::io::stdin().is_terminal() {
        read_hidden(label)
    } else {
        read_pipe(label)
    }
}

/// Hidden input through crossterm raw mode. `std::io::IsTerminal` is safe and
/// lets us use raw mode only for an actual terminal.
fn read_hidden(label: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    use crossterm::event::{read, Event, KeyCode, KeyEventKind};
    eprint!("{label}: ");
    let _ = std::io::stderr().flush();
    crossterm::terminal::enable_raw_mode()
        .map_err(|error| CliError::runtime(format!("cannot enter hidden input mode: {error}")))?;
    let mut out = Zeroizing::new(Vec::new());
    let result = (|| -> Result<(), CliError> {
        loop {
            match read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat => {
                    match key.code {
                        KeyCode::Char(character) => {
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                        KeyCode::Backspace => {
                            out.pop();
                        }
                        KeyCode::Enter => return Ok(()),
                        KeyCode::Esc => {
                            out.clear();
                            return Err(CliError::runtime(format!("{label} entry cancelled")));
                        }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    return Err(CliError::runtime(format!(
                        "cannot read hidden {label}: {error}"
                    )))
                }
            }
        }
    })();
    let _ = crossterm::terminal::disable_raw_mode();
    eprintln!();
    result?;
    trim_line_end(&mut out);
    if out.is_empty() {
        return Err(CliError::runtime(format!("{label} is empty")));
    }
    Ok(out)
}

/// Resolve a secret source from the common option family:
/// `--<name>-source`, `--<name>-file`, `--<name>-env`, `--<name>-stdin`.
/// The option name for the generic source is `source_option` (e.g. "password-source").
pub fn resolve_source(
    args: &Args,
    source_option: &str,
    file_option: &str,
    env_option: &str,
    stdin_flag: &str,
    default: Option<&str>,
) -> Result<Option<SecretSource>, CliError> {
    if let Some(spec) = args.opt(source_option) {
        return Ok(Some(SecretSource::parse(spec)?));
    }
    if let Some(path) = args.opt(file_option) {
        return Ok(Some(SecretSource::File(PathBuf::from(path))));
    }
    if let Some(name) = args.opt(env_option) {
        return Ok(Some(SecretSource::Env(name.to_string())));
    }
    if args.flag(stdin_flag) {
        return Ok(Some(SecretSource::Stdin));
    }
    match default {
        Some(spec) => Ok(Some(SecretSource::parse(spec)?)),
        None => Ok(None),
    }
}

pub fn read_secret(
    args: &Args,
    source_option: &str,
    file_option: &str,
    env_option: &str,
    stdin_flag: &str,
    label: &str,
    default: Option<&str>,
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    match resolve_source(
        args,
        source_option,
        file_option,
        env_option,
        stdin_flag,
        default,
    )? {
        Some(source) => Ok(Some(source.read(label)?)),
        None => Ok(None),
    }
}

pub fn random_array<const N: usize>() -> Result<[u8; N], CliError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| CliError::runtime("operating system randomness unavailable"))?;
    Ok(bytes)
}

/// Create a new file with mode 0600 (Unix) and write `bytes`. Refuses to
/// overwrite unless `force` is set. Generated wallet/token/bundle artifacts
/// use this helper.
pub fn write_file_0600(path: &Path, bytes: &[u8], force: bool) -> Result<(), CliError> {
    if force {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.is_dir() {
                return Err(CliError::runtime(format!(
                    "refusing to replace directory '{}'",
                    path.display()
                )));
            }
            std::fs::remove_file(path).map_err(|error| {
                CliError::runtime(format!(
                    "cannot replace '{}': {error}",
                    path.display()
                ))
            })?;
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::runtime(format!(
                "refusing to overwrite existing file '{}' (pass --force to replace)",
                path.display()
            ))
        } else {
            CliError::runtime(format!("cannot create '{}': {error}", path.display()))
        }
    })?;
    file.write_all(bytes)
        .map_err(|error| CliError::runtime(format!("cannot write '{}': {error}", path.display())))?;
    file.sync_all()
        .map_err(|error| CliError::runtime(format!("cannot sync '{}': {error}", path.display())))?;
    set_private_permissions(path)?;
    Ok(())
}

/// Atomically create an empty file whose Unix mode is 0600 from the very
/// creation syscall (`O_CREAT|O_EXCL` + mode 0600 via `OpenOptionsExt::mode`).
/// Used to pre-create the redb wallet file before the frozen wallet opens it,
/// so no group/world-readable window exists while it is written. Fails if the
/// path already exists (including a dangling symlink).
pub fn create_private_file(path: &Path) -> Result<(), CliError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::runtime(format!(
                "refusing to overwrite existing file '{}' (pass --force to replace)",
                path.display()
            ))
        } else {
            CliError::runtime(format!("cannot create '{}': {error}", path.display()))
        }
    })?;
    file.sync_all()
        .map_err(|error| CliError::runtime(format!("cannot sync '{}': {error}", path.display())))?;
    Ok(())
}

pub fn set_private_permissions(path: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path)
            .map_err(|error| CliError::runtime(format!("cannot stat '{}': {error}", path.display())))?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(path, permissions).map_err(|error| {
            CliError::runtime(format!(
                "cannot set 0600 permissions on '{}': {error}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn path_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

pub fn os_hex_arg(value: &OsString) -> String {
    value.to_string_lossy().into_owned()
}

/// Write a non-secret JSON artifact atomically-ish with 0600 permissions.
pub fn write_json_0600<T: serde::Serialize>(
    path: &Path,
    value: &T,
    force: bool,
) -> Result<(), CliError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_file_0600(path, &bytes, force)
}

/// Read at most `limit` bytes from a file (for public artifacts).
pub fn read_file_limited(path: &Path, limit: usize) -> Result<Vec<u8>, CliError> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| CliError::runtime(format!("cannot stat '{}': {error}", path.display())))?;
    if metadata.len() > limit as u64 {
        return Err(CliError::runtime(format!(
            "file '{}' is larger than the {limit} byte limit",
            path.display()
        )));
    }
    // Re-check during the read as well: a file that grows between stat and
    // read must not exceed the limit. Take one extra byte so an oversized
    // stream is detected even when the metadata lied.
    let file = std::fs::File::open(path)
        .map_err(|error| CliError::runtime(format!("cannot read '{}': {error}", path.display())))?;
    let mut buffer = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|error| CliError::runtime(format!("cannot read '{}': {error}", path.display())))?;
    if buffer.len() > limit {
        return Err(CliError::runtime(format!(
            "file '{}' is larger than the {limit} byte limit",
            path.display()
        )));
    }
    Ok(buffer)
}

/// Read stdin fully up to `limit` bytes (public artifact input).
pub fn read_stdin_limited(limit: usize) -> Result<Vec<u8>, CliError> {
    let mut buffer = Vec::new();
    std::io::stdin()
        .lock()
        .take(limit as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|error| CliError::runtime(format!("cannot read stdin: {error}")))?;
    if buffer.len() > limit {
        return Err(CliError::runtime(format!(
            "stdin exceeds the {limit} byte limit"
        )));
    }
    Ok(buffer)
}
