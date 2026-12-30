#![forbid(unsafe_code)]
//! Small strict argument parser. Secret *values* are never accepted on argv:
//! the raw token stream is scanned before any command parsing takes place.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::CliError;

/// Option names (without leading dashes) whose VALUE would be a secret.
/// They are rejected for every command and even before command dispatch.
pub const SECRET_FLAGS: &[&str] = &[
    "password",
    "wallet-password",
    "passphrase",
    "bip39-passphrase",
    "mnemonic",
    "seed",
    "secret",
    "token",
    "bearer-token",
    "rpc-token",
    "rpc-password",
    "public-wallet-rpc-token",
    "stratum-token",
    "stratum-password",
    "ovk",
    "dk",
    "private-key",
    "privkey",
    "sk",
    "signing-key",
    "view-key",
    "spending-key",
];

fn canonical_name(raw: &str) -> String {
    raw.trim_start_matches('-')
        .split('=')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .replace('_', "-")
}

/// Reject any argv token that looks like a secret-bearing flag. This runs on
/// the raw arguments, so `--password=x`, `--password x`, `--PASSWORD` and
/// `--wallet_password` are all caught. The offending value is never echoed.
pub fn reject_secret_flags(raw: &[String]) -> Result<(), CliError> {
    for token in raw {
        if !token.starts_with('-') {
            continue;
        }
        let name = canonical_name(token);
        if SECRET_FLAGS.iter().any(|candidate| *candidate == name) {
            return Err(CliError::usage(format!(
                "secret flag '--{name}' is refused: secrets must never appear in argv; \
                 use a source option (--password-source/--token-source/--mnemonic-source \
                 with file:PATH, env:VAR, prompt or stdin)"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Args {
    pub raw: Vec<String>,
    options: BTreeMap<String, Vec<String>>,
    flags: BTreeSet<String>,
    positionals: Vec<String>,
}

impl Args {
    pub fn parse(raw: &[String], bool_flags: &[&str]) -> Result<Self, CliError> {
        let mut options: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut flags: BTreeSet<String> = BTreeSet::new();
        let mut positionals = Vec::new();
        let mut index = 0usize;
        let mut positional_only = false;
        while index < raw.len() {
            let token = &raw[index];
            index += 1;
            if positional_only {
                positionals.push(token.clone());
                continue;
            }
            if token == "--" {
                positional_only = true;
                continue;
            }
            if token == "-h" || token == "--help" {
                flags.insert("help".into());
                continue;
            }
            if token == "-V" || token == "--version" {
                flags.insert("version".into());
                continue;
            }
            if let Some(rest) = token.strip_prefix("--") {
                let (name, inline) = match rest.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_string())),
                    None => (rest, None),
                };
                if name.is_empty() {
                    return Err(CliError::usage("empty option name"));
                }
                if bool_flags.contains(&name) {
                    if inline.is_some() {
                        return Err(CliError::usage(format!(
                            "flag '--{name}' does not take a value"
                        )));
                    }
                    flags.insert(name.to_string());
                    continue;
                }
                let value = match inline {
                    Some(value) => value,
                    None => {
                        let Some(value) = raw.get(index) else {
                            return Err(CliError::usage(format!(
                                "option '--{name}' requires a value"
                            )));
                        };
                        index += 1;
                        value.clone()
                    }
                };
                options.entry(name.to_string()).or_default().push(value);
                continue;
            }
            if token.starts_with('-') && token.len() > 1 {
                // Short options are not used apart from -h/-V. Treat unknown
                // short tokens as positionals so the command can report them.
                positionals.push(token.clone());
                continue;
            }
            positionals.push(token.clone());
        }
        Ok(Self {
            raw: raw.to_vec(),
            options,
            flags,
            positionals,
        })
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }

    pub fn opt(&self, name: &str) -> Option<&str> {
        self.options
            .get(name)
            .and_then(|values| values.last())
            .map(String::as_str)
    }

    pub fn all(&self, name: &str) -> &[String] {
        self.options.get(name).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn positionals(&self) -> &[String] {
        &self.positionals
    }

    pub fn has_opt(&self, name: &str) -> bool {
        self.options.contains_key(name)
    }

    pub fn req(&self, name: &str) -> Result<&str, CliError> {
        self.opt(name)
            .ok_or_else(|| CliError::usage(format!("missing required option '--{name}'")))
    }

    pub fn req_u64(&self, name: &str) -> Result<u64, CliError> {
        let text = self.req(name)?;
        parse_u64(name, text)
    }

    pub fn opt_u64(&self, name: &str) -> Result<Option<u64>, CliError> {
        self.opt(name).map(|text| parse_u64(name, text)).transpose()
    }

    pub fn opt_u32(&self, name: &str) -> Result<Option<u32>, CliError> {
        self.opt(name)
            .map(|text| {
                text.parse::<u32>()
                    .map_err(|_| CliError::usage(format!("--{name} must be an unsigned 32-bit integer")))
            })
            .transpose()
    }

    pub fn opt_u128(&self, name: &str) -> Result<Option<u128>, CliError> {
        self.opt(name)
            .map(|text| {
                text.parse::<u128>()
                    .map_err(|_| CliError::usage(format!("--{name} must be an unsigned integer")))
            })
            .transpose()
    }

    /// Fail on any option not listed in `allowed` (and not a universal flag).
    pub fn ensure_known(&self, allowed: &[&str]) -> Result<(), CliError> {
        for name in self.options.keys() {
            if !allowed.contains(&name.as_str()) {
                return Err(CliError::usage(format!("unknown option '--{name}'")));
            }
        }
        Ok(())
    }

    pub fn ensure_no_positionals(&self) -> Result<(), CliError> {
        if let Some(first) = self.positionals.first() {
            return Err(CliError::usage(format!(
                "unexpected argument '{}'",
                sanitize_positional(first)
            )));
        }
        Ok(())
    }
}

fn sanitize_positional(text: &str) -> String {
    // Never echo anything that may be a pasted secret longer than a simple
    // command word.
    if text.starts_with('-') || text.len() > 40 {
        "<argument>".into()
    } else {
        text.chars().take(40).collect()
    }
}

pub fn parse_u64(name: &str, text: &str) -> Result<u64, CliError> {
    text.parse::<u64>()
        .map_err(|_| CliError::usage(format!("--{name} must be an unsigned 64-bit integer")))
}
