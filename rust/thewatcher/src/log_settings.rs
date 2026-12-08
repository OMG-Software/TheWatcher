//! Log file settings (port of `common/log_settings.hpp`): the `LOG_LEVEL`,
//! `LOG_MAX_SIZE_MB` and `LOG_MAX_FILES` config keys and the `--log-level`
//! option. Defaults keep the log readable and bounded: info, 10 MiB per file
//! and 5 rotated backups.

use std::fmt;

/// Severity, lowest first. `Off` disables the log file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Notice,
    Warning,
    Error,
    Critical,
    Off,
}

impl LogLevel {
    /// Parses a case-insensitive level name: trace, debug, info, notice,
    /// warning (or warn), error, critical, off.
    pub fn parse(text: &str) -> Result<Self, LogSettingsError> {
        match text.to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "notice" => Ok(Self::Notice),
            "warning" | "warn" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            "critical" => Ok(Self::Critical),
            "off" => Ok(Self::Off),
            _ => Err(LogSettingsError(format!("Unknown log level: {text}"))),
        }
    }

    /// The lower-case name `parse` accepts.
    pub fn name(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An invalid log setting; the message names the setting and the bad value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LogSettingsError(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSettings {
    pub level: LogLevel,
    /// Rotate when the live file reaches this many MiB; 0 disables rotation.
    pub max_size_mib: u64,
    /// Rotated backups kept next to the live file.
    pub max_files: u32,
}

impl Default for LogSettings {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            max_size_mib: 10,
            max_files: 5,
        }
    }
}

impl LogSettings {
    pub const BYTES_PER_MIB: u64 = 1024 * 1024;
    /// 1 TiB; guards the MiB-to-bytes multiplication.
    pub const MAX_SIZE_MIB_LIMIT: u64 = 1024 * 1024;
    pub const MAX_FILES_LIMIT: u32 = 1000;

    pub fn set_level(&mut self, text: &str) -> Result<(), LogSettingsError> {
        self.level = LogLevel::parse(text)?;
        Ok(())
    }

    /// `LOG_MAX_SIZE_MB`: a whole number of MiB, 0 to 1048576.
    pub fn set_max_size_mib(&mut self, text: &str) -> Result<(), LogSettingsError> {
        let value = parse_count(text, "LOG_MAX_SIZE_MB")?;
        if value > Self::MAX_SIZE_MIB_LIMIT {
            return Err(LogSettingsError(format!("LOG_MAX_SIZE_MB is too large: {text}")));
        }
        self.max_size_mib = value;
        Ok(())
    }

    /// `LOG_MAX_FILES`: a whole number of backups, 0 to `MAX_FILES_LIMIT`.
    pub fn set_max_files(&mut self, text: &str) -> Result<(), LogSettingsError> {
        let value = parse_count(text, "LOG_MAX_FILES")?;
        if value > u64::from(Self::MAX_FILES_LIMIT) {
            return Err(LogSettingsError(format!("LOG_MAX_FILES must be at most 1000: {text}")));
        }
        self.max_files = value as u32;
        Ok(())
    }

    /// The rotation threshold in bytes; 0 means never rotate.
    pub fn max_size_bytes(&self) -> u64 {
        self.max_size_mib * Self::BYTES_PER_MIB
    }
}

/// Parses a non-negative whole number (digits only, no sign, no spaces).
fn parse_count(text: &str, what: &str) -> Result<u64, LogSettingsError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LogSettingsError(format!(
            "{what} must be a non-negative whole number: {text}"
        )));
    }
    text.parse::<u64>()
        .map_err(|_| LogSettingsError(format!("{what} is too large: {text}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_level_names_in_any_case_when_parsed_then_each_maps_to_its_level() {
        // GIVEN every accepted name, in mixed case
        // WHEN parsed
        // THEN each gives its level, and "warn" is an alias of warning
        let cases = [
            ("TRACE", LogLevel::Trace),
            ("Debug", LogLevel::Debug),
            ("info", LogLevel::Info),
            ("notice", LogLevel::Notice),
            ("Warning", LogLevel::Warning),
            ("warn", LogLevel::Warning),
            ("error", LogLevel::Error),
            ("CRITICAL", LogLevel::Critical),
            ("off", LogLevel::Off),
        ];
        for (text, level) in cases {
            assert_eq!(LogLevel::parse(text), Ok(level), "{text}");
        }
    }

    #[test]
    fn given_an_unknown_level_when_parsed_then_the_error_names_it() {
        // GIVEN a name that is not a level
        // WHEN parsed
        // THEN the error repeats it
        assert_eq!(
            LogLevel::parse("loud"),
            Err(LogSettingsError("Unknown log level: loud".to_string()))
        );
    }

    #[test]
    fn given_defaults_when_read_then_they_are_info_10_mib_and_5_files() {
        // GIVEN default settings
        let settings = LogSettings::default();
        // WHEN read
        // THEN they match the C++ defaults
        assert_eq!(settings.level, LogLevel::Info);
        assert_eq!(settings.max_size_mib, 10);
        assert_eq!(settings.max_files, 5);
        assert_eq!(settings.max_size_bytes(), 10 * 1024 * 1024);
    }

    #[test]
    fn given_rotation_values_when_set_then_limits_and_format_are_enforced() {
        // GIVEN default settings
        let mut settings = LogSettings::default();
        // WHEN valid values are set
        // THEN they are stored, including 0 (rotation off, no backups)
        settings.set_max_size_mib("0").expect("size");
        settings.set_max_files("1000").expect("files");
        assert_eq!((settings.max_size_mib, settings.max_files), (0, 1000));
        // WHEN invalid values are set
        // THEN the C++ messages come back and the stored values are unchanged
        assert_eq!(
            settings.set_max_size_mib("-1"),
            Err(LogSettingsError(
                "LOG_MAX_SIZE_MB must be a non-negative whole number: -1".to_string()
            ))
        );
        assert_eq!(
            settings.set_max_size_mib("1048577"),
            Err(LogSettingsError("LOG_MAX_SIZE_MB is too large: 1048577".to_string()))
        );
        assert_eq!(
            settings.set_max_files("1001"),
            Err(LogSettingsError("LOG_MAX_FILES must be at most 1000: 1001".to_string()))
        );
        assert_eq!(
            settings.set_max_files("99999999999999999999999"),
            Err(LogSettingsError(
                "LOG_MAX_FILES is too large: 99999999999999999999999".to_string()
            ))
        );
        assert_eq!((settings.max_size_mib, settings.max_files), (0, 1000));
    }
}
