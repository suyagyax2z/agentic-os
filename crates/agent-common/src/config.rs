//! Strict loading of `agentd.toml`.

use std::{fs, io, path::Path, path::PathBuf};

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config file: {0}")]
    Read(#[from] io::Error),
    #[error("cannot parse config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("{0} is out of range")]
    OutOfRange(&'static str),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub api: Api,
    pub log: Log,
    pub limits: Limits,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    pub user_socket: PathBuf,
    pub control_socket: PathBuf,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            user_socket: "/run/agentd/user".into(),
            control_socket: "/run/agentd/control".into(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    pub level: Level,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_clients: u32,
    pub request_timeout_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_clients: 64,
            request_timeout_secs: 30,
        }
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        if !(1..=1024).contains(&config.limits.max_clients) {
            return Err(ConfigError::OutOfRange("limits.max_clients"));
        }
        if !(1..=600).contains(&config.limits.request_timeout_secs) {
            return Err(ConfigError::OutOfRange("limits.request_timeout_secs"));
        }
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&fs::read_to_string(path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_gives_defaults() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.limits.max_clients, 64);
        assert_eq!(config.log.level, Level::Info);
    }

    #[test]
    fn misspelled_key_is_named_in_the_error() {
        let error = Config::parse("[limits]\nmax_client = 5").unwrap_err();
        assert!(error.to_string().contains("max_client"));
    }

    #[test]
    fn zero_clients_is_rejected() {
        assert!(Config::parse("[limits]\nmax_clients = 0").is_err());
    }
}
