//! Configuration file management for TLSChecker.
//!
//! This module handles loading, parsing, and merging configuration from TOML files
//! and command-line arguments. It supports a hierarchical configuration system where
//! settings can be specified in multiple places with clear precedence rules.
//!
//! # Configuration Precedence
//!
//! 1. Default values (lowest priority)
//! 2. Configuration file (tlschecker.toml or specified with --config)
//! 3. Command-line arguments (highest priority)
//!
//! # Example Configuration File
//!
//! ```toml
//! hosts = ["example.com", "example.com:8443"]
//! output = "summary"
//! fail_on = "critical"
//! check_revocation = true
//!
//! [prometheus]
//! enabled = true
//! address = "http://localhost:9091"
//! ```

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs;
use std::path::Path;

use crate::escape::escape;
use crate::exit::FailOn;

/// Main configuration structure for TLSChecker.
///
/// All fields are optional to support partial configuration and merging.
/// Missing values will be filled in by defaults or overridden by CLI arguments.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Config {
    /// List of hosts to check
    pub hosts: Option<Vec<String>>,
    /// Output format: json, text, summary
    pub output: Option<String>,
    /// Status level that fails the run: "critical" (default), "warning" or "never"
    pub fail_on: Option<FailOn>,
    /// Deprecated (v3): use `fail_on`. 0 = never, 1 = default; other values are rejected.
    pub exit_code: Option<i32>,
    /// Enable certificate revocation checking
    pub check_revocation: Option<bool>,
    /// Prometheus configuration
    pub prometheus: Option<PrometheusConfig>,
    /// Enable TLS configuration grading
    pub grade: Option<bool>,
    /// Certificates with fewer days left than this are Critical. Unset uses the
    /// default windows (15 days, or the last sixth of a short-lived
    /// certificate's lifetime); 0 makes only expired certificates Critical.
    pub min_validity: Option<i32>,
}

/// Prometheus integration configuration.
///
/// Controls whether metrics are pushed to a Prometheus Push Gateway
/// and specifies the gateway address.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PrometheusConfig {
    /// Enable prometheus metrics pushing
    pub enabled: Option<bool>,
    /// Prometheus push gateway address (e.g., "http://localhost:9091")
    pub address: Option<String>,
}

impl Config {
    /// Loads configuration from a TOML file.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the TOML configuration file
    ///
    /// # Returns
    ///
    /// * `Ok(Config)` - Successfully parsed configuration
    /// * `Err(ConfigError::Io)` - File could not be read
    /// * `Err(ConfigError::Parse)` - File contains invalid TOML
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use tlschecker::config::Config;
    /// let config = Config::from_file("tlschecker.toml")?;
    /// # Ok::<(), tlschecker::config::ConfigError>(())
    /// ```
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let content =
            fs::read_to_string(path.as_ref()).map_err(|e| ConfigError::Io(e.to_string()))?;

        let config: Config =
            toml::from_str(&content).map_err(|e| ConfigError::Parse(parse_error(&e, &content)))?;

        Ok(config)
    }

    /// Creates a default configuration with sensible defaults.
    ///
    /// # Default Values
    ///
    /// - `hosts`: None (must be provided)
    /// - `output`: "summary"
    /// - `fail_on`: None (resolves to "critical")
    /// - `exit_code`: None (deprecated; see `fail_on`)
    /// - `check_revocation`: false
    /// - `prometheus.enabled`: false
    /// - `prometheus.address`: "http://localhost:9091"
    /// - `grade`: false
    /// - `min_validity`: None (the default expiry windows; must stay
    ///   distinguishable from an explicit 0)
    ///
    /// # Returns
    ///
    /// A `Config` struct with default values.
    pub fn default() -> Self {
        Config {
            hosts: None,
            output: Some("summary".to_string()),
            fail_on: None,
            exit_code: None,
            check_revocation: Some(false),
            prometheus: Some(PrometheusConfig {
                enabled: Some(false),
                address: Some("http://localhost:9091".to_string()),
            }),
            grade: Some(false),
            min_validity: None,
        }
    }

    /// Merges this configuration with another, prioritizing the other's values.
    ///
    /// For each field, if the `other` config has a value (Some), it overrides
    /// this config's value. If the `other` value is None, keeps the current value.
    ///
    /// # Arguments
    ///
    /// * `other` - Configuration to merge (takes priority)
    ///
    /// # Returns
    ///
    /// The merged configuration with `other`'s values taking precedence.
    ///
    /// # Example
    ///
    /// ```
    /// # use tlschecker::config::Config;
    /// let defaults = Config::default();
    /// let file_config = Config::from_file("config.toml").unwrap_or_default();
    /// let merged = defaults.merge_with(file_config);
    /// ```
    pub fn merge_with(mut self, other: Config) -> Self {
        if other.hosts.is_some() {
            self.hosts = other.hosts;
        }
        if other.output.is_some() {
            self.output = other.output;
        }
        if other.fail_on.is_some() {
            self.fail_on = other.fail_on;
        }
        if other.exit_code.is_some() {
            self.exit_code = other.exit_code;
        }
        if other.check_revocation.is_some() {
            self.check_revocation = other.check_revocation;
        }
        if let Some(other_prom) = other.prometheus {
            if let Some(ref mut self_prom) = self.prometheus {
                if other_prom.enabled.is_some() {
                    self_prom.enabled = other_prom.enabled;
                }
                if other_prom.address.is_some() {
                    self_prom.address = other_prom.address;
                }
            } else {
                self.prometheus = Some(other_prom);
            }
        }
        if other.grade.is_some() {
            self.grade = other.grade;
        }
        if other.min_validity.is_some() {
            self.min_validity = other.min_validity;
        }
        self
    }

    /// Creates a Config from command-line arguments for merging.
    ///
    /// Converts CLI arguments into a Config structure that can be merged
    /// with file-based and default configurations. Only provided arguments
    /// (Some values) will override other configurations.
    ///
    /// # Arguments
    ///
    /// * `addresses` - List of hosts to check
    /// * `output` - Output format (json, text, summary)
    /// * `exit_code` - Deprecated `--exit-code` (0 or 1; see `fail_on`)
    /// * `prometheus` - Enable Prometheus metrics
    /// * `prometheus_address` - Prometheus push gateway address
    /// * `check_revocation` - Enable certificate revocation checking
    /// * `grade` - Enable TLS configuration grading
    /// * `min_validity` - Days below which a certificate is Critical
    /// * `fail_on` - Status level that fails the run
    ///
    /// # Returns
    ///
    /// A `Config` struct with only the specified CLI values set.
    #[allow(clippy::too_many_arguments)]
    pub fn from_cli_args(
        addresses: Option<Vec<String>>,
        output: Option<String>,
        exit_code: Option<i32>,
        prometheus: Option<bool>,
        prometheus_address: Option<String>,
        check_revocation: Option<bool>,
        grade: Option<bool>,
        min_validity: Option<i32>,
        fail_on: Option<FailOn>,
    ) -> Self {
        Config {
            hosts: addresses,
            output,
            fail_on,
            exit_code,
            check_revocation,
            prometheus: Some(PrometheusConfig {
                enabled: prometheus,
                address: prometheus_address,
            }),
            grade,
            min_validity,
        }
    }

    /// Generates an example configuration file in TOML format.
    ///
    /// Creates a sample configuration with all available options set to
    /// example values. Useful for bootstrapping a new configuration file.
    ///
    /// # Returns
    ///
    /// A pretty-printed TOML string containing example configuration.
    ///
    /// # Example
    ///
    /// ```
    /// # use tlschecker::config::Config;
    /// let example = Config::example_toml();
    /// println!("{}", example);
    /// // Save to file: std::fs::write("tlschecker.toml", example)?;
    /// ```
    pub fn example_toml() -> String {
        let example = Config {
            hosts: Some(vec![
                "example.com".to_string(),
                "example.com:8443".to_string(),
                "https://secure.example.com:9443".to_string(),
                "expired.badssl.com".to_string(),
            ]),
            output: Some("summary".to_string()),
            fail_on: Some(FailOn::Critical),
            // Deprecated: deliberately not advertised in the template.
            exit_code: None,
            check_revocation: Some(true),
            prometheus: Some(PrometheusConfig {
                enabled: Some(true),
                address: Some("http://localhost:9091".to_string()),
            }),
            grade: Some(false),
            min_validity: Some(30),
        };

        toml::to_string_pretty(&example)
            .unwrap_or_else(|_| "# Error generating example".to_string())
    }
}

/// Errors that can occur during configuration loading and parsing.
#[derive(Debug)]
pub enum ConfigError {
    /// I/O error (file not found, permission denied, etc.)
    Io(String),
    /// TOML parsing error (invalid syntax, type mismatch, etc.)
    Parse(String),
    /// Validation error (missing required fields, invalid values, etc.)
    Validation(String),
}

/// The parser's report: position, offending line, caret, then its message. The
/// message quotes values with their escapes decoded, so a `\n` in one would
/// start a line of its own; it is escaped to stay on one.
///
/// If `content`, the file, may hold the credentials of a Push Gateway's
/// address, which end in an `@`, the line is left out, and so is a value like
/// that in the message (#272). They are not looked for within the line: what
/// makes it an error is often a quote, a backslash or a line break in the
/// password, so nothing on it says where the password starts or ends.
fn parse_error(error: &toml::de::Error, content: &str) -> String {
    let report = error.to_string();
    let message = escape(error.message());
    if content.contains('@') {
        let position = report.lines().next().unwrap_or_default();
        return format!(
            "{position}\n{}\n(the line is not shown because the file may hold credentials)\n",
            without_value(&message)
        );
    }
    match message {
        Cow::Borrowed(_) => report,
        Cow::Owned(escaped) => report.replace(error.message(), &escaped),
    }
}

/// The message without the value it quotes, if that may hold credentials:
/// `invalid type: string "***", expected a boolean`.
fn without_value(message: &str) -> Cow<'_, str> {
    if !message.contains('@') && !message.contains("://") {
        return Cow::Borrowed(message);
    }
    let start = message.find('"').map_or(0, |i| i + 1);
    let end = message.rfind("\", expected ").unwrap_or(message.len());
    Cow::Owned(format!(
        "{}***{}",
        &message[..start],
        &message[end.max(start)..]
    ))
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(msg) => write!(f, "IO Error: {}", msg),
            ConfigError::Parse(msg) => write!(f, "Parse Error: {}", msg),
            ConfigError::Validation(msg) => write!(f, "Validation Error: {}", msg),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_config_from_toml() {
        let toml_content = r#"
            hosts = ["jpbd.dev", "google.cl"]
            output = "json"
            exit_code = 1
            check_revocation = true

            [prometheus]
            enabled = true
            address = "http://localhost:9092"
        "#;

        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(toml_content.as_bytes()).unwrap();

        let config = Config::from_file(temp_file.path()).unwrap();

        assert_eq!(
            config.hosts,
            Some(vec!["jpbd.dev".to_string(), "google.cl".to_string()])
        );
        assert_eq!(config.output, Some("json".to_string()));
        assert_eq!(config.exit_code, Some(1));
        assert_eq!(config.check_revocation, Some(true));

        let prometheus = config.prometheus.unwrap();
        assert_eq!(prometheus.enabled, Some(true));
        assert_eq!(
            prometheus.address,
            Some("http://localhost:9092".to_string())
        );
    }

    #[test]
    fn test_config_merge() {
        let base_config = Config {
            hosts: Some(vec!["base.com".to_string()]),
            output: Some("text".to_string()),
            fail_on: None,
            exit_code: Some(0),
            check_revocation: Some(false),
            prometheus: Some(PrometheusConfig {
                enabled: Some(false),
                address: Some("http://base:9091".to_string()),
            }),
            grade: Some(false),
            min_validity: Some(0),
        };

        let override_config = Config {
            hosts: Some(vec!["override.com".to_string()]),
            output: None,
            fail_on: None,
            exit_code: Some(1),
            check_revocation: Some(true),
            prometheus: Some(PrometheusConfig {
                enabled: Some(true),
                address: None,
            }),
            grade: Some(true),
            min_validity: Some(30),
        };

        let merged = base_config.merge_with(override_config);

        // Override config should take precedence where specified
        assert_eq!(merged.hosts, Some(vec!["override.com".to_string()]));
        assert_eq!(merged.output, Some("text".to_string())); // From base (not overridden)
        assert_eq!(merged.exit_code, Some(1)); // Overridden
        assert_eq!(merged.check_revocation, Some(true)); // Overridden

        let prometheus = merged.prometheus.unwrap();
        assert_eq!(prometheus.enabled, Some(true)); // Overridden
        assert_eq!(prometheus.address, Some("http://base:9091".to_string())); // From base
        assert_eq!(merged.grade, Some(true)); // Overridden
    }

    #[test]
    fn test_config_default() {
        let config = Config::default();

        assert_eq!(config.hosts, None);
        assert_eq!(config.output, Some("summary".to_string()));
        // None, not Some(0): a default must never read as the deprecated key
        // being set, nor as an explicit min_validity of 0.
        assert_eq!(config.exit_code, None);
        assert_eq!(config.fail_on, None);
        assert_eq!(config.min_validity, None);
        assert_eq!(config.check_revocation, Some(false));

        let prometheus = config.prometheus.unwrap();
        assert_eq!(prometheus.enabled, Some(false));
        assert_eq!(
            prometheus.address,
            Some("http://localhost:9091".to_string())
        );
    }

    #[test]
    fn test_config_from_cli_args() {
        let config = Config::from_cli_args(
            Some(vec!["cli.com".to_string()]),
            Some("json".to_string()),
            Some(2),
            Some(true),
            Some("http://cli:9091".to_string()),
            Some(true),
            Some(true),
            Some(45),
            Some(FailOn::Warning),
        );

        assert_eq!(config.hosts, Some(vec!["cli.com".to_string()]));
        assert_eq!(config.output, Some("json".to_string()));
        assert_eq!(config.exit_code, Some(2));
        assert_eq!(config.check_revocation, Some(true));
        assert_eq!(config.grade, Some(true));
        assert_eq!(config.min_validity, Some(45));
        assert_eq!(config.fail_on, Some(FailOn::Warning));

        let prometheus = config.prometheus.unwrap();
        assert_eq!(prometheus.enabled, Some(true));
        assert_eq!(prometheus.address, Some("http://cli:9091".to_string()));
    }

    #[test]
    fn test_invalid_toml() {
        let invalid_toml = "hosts = [invalid toml";

        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(invalid_toml.as_bytes()).unwrap();

        let result = Config::from_file(temp_file.path());
        assert!(result.is_err());

        match result.unwrap_err() {
            ConfigError::Parse(_) => {} // Expected
            other => panic!("Expected ParseError, got {:?}", other),
        }
    }

    #[test]
    fn test_example_toml_generation() {
        let example = Config::example_toml();

        // Should be valid TOML
        let parsed: Config = toml::from_str(&example).unwrap();

        // Should contain expected fields
        assert!(parsed.hosts.is_some());
        assert!(parsed.output.is_some());
        assert!(parsed.prometheus.is_some());
    }

    // ── ConfigError Display tests ────────────────────────────────────

    #[test]
    fn test_config_error_io_display() {
        let err = ConfigError::Io("file not found".to_string());
        assert_eq!(format!("{}", err), "IO Error: file not found");
    }

    #[test]
    fn test_config_error_parse_display() {
        let err = ConfigError::Parse("invalid syntax".to_string());
        assert_eq!(format!("{}", err), "Parse Error: invalid syntax");
    }

    #[test]
    fn test_config_error_validation_display() {
        let err = ConfigError::Validation("no hosts".to_string());
        assert_eq!(format!("{}", err), "Validation Error: no hosts");
    }

    // ── Config file not found ────────────────────────────────────────

    #[test]
    fn test_config_from_nonexistent_file() {
        let result = Config::from_file("/nonexistent/path/to/config.toml");
        assert!(result.is_err());
        match result.unwrap_err() {
            ConfigError::Io(_) => {} // Expected
            other => panic!("Expected Io error, got {:?}", other),
        }
    }

    // ── Config merge edge cases ──────────────────────────────────────

    #[test]
    fn test_config_merge_none_does_not_override() {
        let base = Config {
            hosts: Some(vec!["base.com".to_string()]),
            output: Some("json".to_string()),
            fail_on: None,
            exit_code: Some(1),
            check_revocation: Some(true),
            prometheus: Some(PrometheusConfig {
                enabled: Some(true),
                address: Some("http://base:9091".to_string()),
            }),
            grade: Some(true),
            min_validity: Some(60),
        };
        let empty_override = Config {
            hosts: None,
            output: None,
            fail_on: None,
            exit_code: None,
            check_revocation: None,
            prometheus: None,
            grade: None,
            min_validity: None,
        };
        let merged = base.merge_with(empty_override);
        assert_eq!(merged.hosts, Some(vec!["base.com".to_string()]));
        assert_eq!(merged.output, Some("json".to_string()));
        assert_eq!(merged.exit_code, Some(1));
        assert_eq!(merged.check_revocation, Some(true));
        assert_eq!(merged.grade, Some(true));
        assert_eq!(merged.min_validity, Some(60));
        assert!(merged.prometheus.is_some());
    }

    #[test]
    fn test_config_merge_prometheus_into_none() {
        let base = Config {
            hosts: None,
            output: None,
            fail_on: None,
            exit_code: None,
            check_revocation: None,
            prometheus: None,
            grade: None,
            min_validity: None,
        };
        let with_prom = Config {
            hosts: None,
            output: None,
            fail_on: None,
            exit_code: None,
            check_revocation: None,
            prometheus: Some(PrometheusConfig {
                enabled: Some(true),
                address: Some("http://new:9091".to_string()),
            }),
            grade: None,
            min_validity: None,
        };
        let merged = base.merge_with(with_prom);
        let prom = merged.prometheus.unwrap();
        assert_eq!(prom.enabled, Some(true));
        assert_eq!(prom.address, Some("http://new:9091".to_string()));
    }

    // ── TOML with grade field ────────────────────────────────────────

    #[test]
    fn test_config_from_toml_with_grade() {
        let toml_content = r#"
            hosts = ["example.com"]
            grade = true
        "#;
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(toml_content.as_bytes()).unwrap();

        let config = Config::from_file(temp_file.path()).unwrap();
        assert_eq!(config.grade, Some(true));
    }

    #[test]
    fn test_config_from_toml_without_grade_defaults_none() {
        let toml_content = r#"
            hosts = ["example.com"]
        "#;
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(toml_content.as_bytes()).unwrap();

        let config = Config::from_file(temp_file.path()).unwrap();
        assert_eq!(config.grade, None);
    }

    #[test]
    fn test_example_toml_contains_grade() {
        let example = Config::example_toml();
        let parsed: Config = toml::from_str(&example).unwrap();
        assert!(parsed.grade.is_some());
    }

    // ── min_validity config tests ────────────────────────────────────

    #[test]
    fn test_config_default_min_validity() {
        let config = Config::default();
        assert_eq!(config.min_validity, None);
    }

    #[test]
    fn test_config_merge_min_validity() {
        let base = Config::default();
        let override_config = Config {
            hosts: None,
            output: None,
            fail_on: None,
            exit_code: None,
            check_revocation: None,
            prometheus: None,
            grade: None,
            min_validity: Some(90),
        };
        let merged = base.merge_with(override_config);
        assert_eq!(merged.min_validity, Some(90));
    }

    #[test]
    fn test_config_from_toml_with_min_validity() {
        let toml_content = r#"
            hosts = ["example.com"]
            min_validity = 60
        "#;
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(toml_content.as_bytes()).unwrap();

        let config = Config::from_file(temp_file.path()).unwrap();
        assert_eq!(config.min_validity, Some(60));
    }

    #[test]
    fn test_config_from_toml_without_min_validity_defaults_none() {
        let toml_content = r#"
            hosts = ["example.com"]
        "#;
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(toml_content.as_bytes()).unwrap();

        let config = Config::from_file(temp_file.path()).unwrap();
        assert_eq!(config.min_validity, None);
    }

    // ── fail_on config tests ─────────────────────────────────────────

    #[test]
    fn test_config_from_toml_with_fail_on() {
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file
            .write_all(b"hosts = [\"example.com\"]\nfail_on = \"warning\"\n")
            .unwrap();
        let config = Config::from_file(temp_file.path()).unwrap();
        assert_eq!(config.fail_on, Some(FailOn::Warning));
    }

    /// The line quoted in a parse error is often the one with the Push
    /// Gateway's password, since a quote or a backslash in it breaks the TOML
    /// (#272).
    #[test]
    fn test_parse_errors_leave_out_credentials() {
        let error = |toml: &str| {
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(toml.as_bytes()).unwrap();
            Config::from_file(file.path()).unwrap_err().to_string()
        };
        for line in [
            r#"address = "http://bob:s3\qcret@gw:9091""#,
            r#"address = "http://bob:s3"cret@gw:9091""#,
            r#"address = "bob:s3\qcret@gw:9091" # see https://wiki/push"#,
            r#"address = "bob:s3://\qcret@gw""#,
            r#"address = bob:s3cret@gw:9091"#,
            r#"address = bob:s3"cret@gw:9091"#,
            // The rest of the password is on the next line.
            "address = \"http://bob:s3\ncret@gw:9091\"",
            "address = \"http://bob:\ns3cret\n@gw:9091\"",
            r#"address = ["http://bob:s3cret@gw:9091"]"#,
            r#"enabled = "http://bob:s3cret@gw:9091""#,
            r#"enabled = "bob:s3cret@gw:9091""#,
        ] {
            let error = error(&format!("[prometheus]\n{line}\n"));
            assert!(
                error.contains("TOML parse error at line "),
                "{line}: {error}"
            );
            for secret in ["bob", "s3", "cret"] {
                assert!(!error.contains(secret), "{line}: {error}");
            }
        }
        let error_of_value = error("prometheus = \"http://bob:s3cret@gw\"");
        assert!(
            error_of_value.contains("invalid type: string \"***\", expected struct"),
            "{error_of_value}"
        );
        // The line is quoted when the file has no credentials.
        let other = error("hosts = [\"a.com\", b]");
        assert!(other.contains("1 | hosts = [\"a.com\", b]\n"), "{other}");
    }

    #[test]
    fn test_config_from_toml_with_invalid_fail_on_is_parse_error() {
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file
            .write_all(b"hosts = [\"example.com\"]\nfail_on = \"bogus\"\n")
            .unwrap();
        match Config::from_file(temp_file.path()) {
            Err(ConfigError::Parse(_)) => {}
            other => panic!("Expected ParseError, got {:?}", other),
        }
    }

    #[test]
    fn test_config_merge_fail_on_last_some_wins() {
        let with = |fail_on| Config {
            fail_on,
            ..Config::default()
        };
        let merged = with(Some(FailOn::Never)).merge_with(with(Some(FailOn::Warning)));
        assert_eq!(merged.fail_on, Some(FailOn::Warning));
        let merged = with(Some(FailOn::Never)).merge_with(with(None));
        assert_eq!(merged.fail_on, Some(FailOn::Never));
    }

    #[test]
    fn test_example_toml_uses_fail_on_not_exit_code() {
        let example = Config::example_toml();
        assert!(example.contains("fail_on = \"critical\""), "{example}");
        assert!(!example.contains("exit_code"), "{example}");
        let parsed: Config = toml::from_str(&example).unwrap();
        assert_eq!(parsed.fail_on, Some(FailOn::Critical));
        assert_eq!(parsed.exit_code, None);
        assert_eq!(parsed.min_validity, Some(30));
    }

    #[test]
    fn test_example_toml_contains_min_validity() {
        let example = Config::example_toml();
        assert!(example.contains("min_validity"));
        let parsed: Config = toml::from_str(&example).unwrap();
        assert_eq!(parsed.min_validity, Some(30));
    }

    /// Collect every leaf key-path (e.g. `prometheus.address`) from a TOML
    /// document, so two schemas can be compared by the options they expose.
    fn toml_key_paths(doc: &str) -> std::collections::BTreeSet<String> {
        fn walk(value: &toml::Value, prefix: &str, out: &mut std::collections::BTreeSet<String>) {
            if let toml::Value::Table(table) = value {
                for (key, child) in table {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    out.insert(path.clone());
                    walk(child, &path, out);
                }
            }
        }

        let mut out = std::collections::BTreeSet::new();
        let value: toml::Value = toml::from_str(doc).expect("valid TOML");
        walk(&value, "", &mut out);
        out
    }

    /// Guards the "keep the canonical example in sync with the schema" contract
    /// noted in CLAUDE.md. `example_toml()` builds a full `Config` struct literal,
    /// so the compiler already forces every field to be *listed* — but a future
    /// `Option` field set to `None` would compile fine yet silently drop out of
    /// the generated TOML (and thus out of `--generate-config`). This asserts the
    /// example demonstrates every option the schema can express.
    #[test]
    fn test_example_toml_documents_every_config_field() {
        // A fully-populated Config. Adding a field to `Config`/`PrometheusConfig`
        // forces a value here (struct literals require every field), so this
        // reference can't silently fall behind the schema.
        let fully_populated = Config {
            hosts: Some(vec!["example.com".to_string()]),
            output: Some("summary".to_string()),
            fail_on: Some(FailOn::Critical),
            exit_code: Some(1),
            check_revocation: Some(true),
            prometheus: Some(PrometheusConfig {
                enabled: Some(true),
                address: Some("http://localhost:9091".to_string()),
            }),
            grade: Some(true),
            min_validity: Some(30),
        };

        let mut expected = toml_key_paths(&toml::to_string(&fully_populated).unwrap());
        // The deprecated `exit_code` is deliberately left out of the template:
        // `fail_on` replaces it.
        assert!(expected.remove("exit_code"));
        let example = toml_key_paths(&Config::example_toml());

        let missing: Vec<&String> = expected.difference(&example).collect();
        assert!(
            missing.is_empty(),
            "Config::example_toml() omits config keys {missing:?}; every option must \
             appear so `--generate-config` never ships an incomplete template."
        );
    }
}
