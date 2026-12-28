//! JSON the way the C++ server handled it with nlohmann/json.
//!
//! The REST API, the webhook payloads and the stored view configs all went
//! through nlohmann/json, and its behaviour is part of the API: request fields
//! are converted with `get<T>()` (an integer field given as 30.5 becomes 30, a
//! string where a number belongs is an error), optional fields use
//! `value(key, default)`, objects are written with their keys sorted, NaN is
//! written as `null`. A JSON error is the client's fault (answered 400 with
//! its message), so the messages keep nlohmann's texts, for example
//! `[json.exception.type_error.302] type must be number, but is string`, and
//! a malformed document is checked by a port of nlohmann's parser
//! ([`crate::json_syntax`]), which accepts what it accepted and words the
//! error as it did.
//!
//! `serde_json::Value` holds the documents. Its map is a `BTreeMap` (the
//! `preserve_order` feature must stay off), so keys come out sorted exactly
//! like nlohmann's `std::map`.

use serde_json::{Map, Number, Value};
use thewatcher::collector_config::{
    AnomalyConfig, CollectorConfig, DiskMonitorConfig, LogMonitorConfig, LoginMonitorConfig, NetworkInterfaceConfig,
    NetworkThresholds, PercentThresholds, ProcessWatchConfig,
};
use thewatcher::metrics::{
    CpuMetrics, DiskMetrics, LoginMetrics, LoginSession, MemoryMetrics, NetworkMetrics, ProcessInfo, SystemMetrics,
    TemperatureMetrics,
};

/// A malformed document or a value of the wrong type (a `json::exception` in
/// the C++). The message is nlohmann's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct JsonError(pub String);

fn type_error(code: u16, message: impl std::fmt::Display) -> JsonError {
    JsonError(format!("[json.exception.type_error.{code}] {message}"))
}

/// nlohmann's `type_name()`.
pub fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Parses a whole document (`json::parse`). nlohmann's syntax decides what is
/// accepted and the message for what is not ([`crate::json_syntax::check`]):
/// a leading UTF-8 byte order mark is skipped, anything but white space after
/// the value is an error, and a NUL byte between tokens ends the input. The
/// value is then built from the accepted bytes.
pub fn parse(text: &[u8]) -> Result<Value, JsonError> {
    let document = crate::json_syntax::check(text)?;
    let text = &text[document];
    // A document nlohmann accepts that serde_json refuses nests 128 levels or
    // more (nlohmann had no limit): that error keeps serde_json's reason. The
    // limit stays on purpose. Building, cloning, comparing, serialising and
    // dropping a `Value` all recurse once per level, so a request nested
    // without limit could overflow a server thread's stack, and a stack
    // overflow aborts the whole process. No API body or stored document comes
    // near that depth; nlohmann's own copy and dump() recursed as well.
    serde_json::from_slice(text).map_err(|error| {
        let full = error.to_string();
        // serde_json appends " at line L column C"; the position goes first here.
        let reason = full.split(" at line ").next().unwrap_or(&full);
        JsonError(format!(
            "[json.exception.parse_error.101] parse error at line {}, column {}: syntax error - {reason}",
            error.line(),
            error.column()
        ))
    })
}

/// The compact serialisation (`dump()`): no whitespace, keys sorted.
pub fn dump(value: &Value) -> String {
    // Serialising a Value cannot fail: its keys are strings and NaN is already null.
    serde_json::to_string(value).unwrap_or_default()
}

/// `j.at(key)`: the member, or an error when it is missing or `j` is not an object.
pub fn at<'a>(value: &'a Value, key: &str) -> Result<&'a Value, JsonError> {
    let Value::Object(map) = value else {
        return Err(type_error(
            304,
            format_args!("cannot use at() with {}", type_name(value)),
        ));
    };
    map.get(key)
        .ok_or_else(|| JsonError(format!("[json.exception.out_of_range.403] key '{key}' not found")))
}

/// `j.contains(key)`: false for anything that is not an object holding `key`.
pub fn contains(value: &Value, key: &str) -> bool {
    value.as_object().is_some_and(|map| map.contains_key(key))
}

/// `j.get<T>()`.
pub fn get<T: FromJson>(value: &Value) -> Result<T, JsonError> {
    T::from_json(value)
}

/// `j.at(key).get<T>()`.
pub fn get_at<T: FromJson>(value: &Value, key: &str) -> Result<T, JsonError> {
    T::from_json(at(value, key)?)
}

/// `j.value(key, fallback)`: the member converted to `T` when present (a wrong
/// type is an error, not the fallback), `fallback` when missing. Using it on
/// anything but an object is an error.
pub fn value<T: FromJson>(value: &Value, key: &str, fallback: T) -> Result<T, JsonError> {
    let Value::Object(map) = value else {
        return Err(type_error(
            306,
            format_args!("cannot use value() with {}", type_name(value)),
        ));
    };
    match map.get(key) {
        Some(member) => T::from_json(member),
        None => Ok(fallback),
    }
}

/// nlohmann's `is_number_integer()`: a whole number without a fraction or
/// exponent in the text (signed or unsigned).
pub fn is_number_integer(value: &Value) -> bool {
    value.as_number().is_some_and(|number| !number.is_f64())
}

/// nlohmann's `is_number_unsigned()`: a whole number without a sign.
pub fn is_number_unsigned(value: &Value) -> bool {
    value.as_number().is_some_and(Number::is_u64)
}

// ── Reading (`get<T>()`) ─────────────────────────────────────────────────────

/// A type `get<T>()` can produce.
pub trait FromJson: Sized {
    fn from_json(value: &Value) -> Result<Self, JsonError>;
}

fn number(value: &Value) -> Result<&Number, JsonError> {
    value
        .as_number()
        .ok_or_else(|| type_error(302, format_args!("type must be number, but is {}", type_name(value))))
}

impl FromJson for String {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| type_error(302, format_args!("type must be string, but is {}", type_name(value))))
    }
}

impl FromJson for bool {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        value
            .as_bool()
            .ok_or_else(|| type_error(302, format_args!("type must be boolean, but is {}", type_name(value))))
    }
}

impl FromJson for f64 {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        let number = number(value)?;
        Ok(match (number.as_u64(), number.as_i64()) {
            (Some(unsigned), _) => unsigned as f64,
            (None, Some(signed)) => signed as f64,
            _ => number.as_f64().unwrap_or(0.0),
        })
    }
}

// Integers convert like C++'s static_cast: a float is truncated toward zero
// and a whole number that does not fit wraps (two's complement). This is what
// nlohmann's get<int>() does; fields whose range matters are range-checked
// after reading, or read with the API's strict integer helper instead.

impl FromJson for i64 {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        let number = number(value)?;
        Ok(match (number.as_i64(), number.as_u64()) {
            (Some(signed), _) => signed,
            (None, Some(unsigned)) => unsigned as i64,
            _ => number.as_f64().unwrap_or(0.0) as i64,
        })
    }
}

impl FromJson for i32 {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        let number = number(value)?;
        Ok(match number.as_f64().filter(|_| number.is_f64()) {
            Some(float) => float as i32,
            None => i64::from_json(value)? as i32,
        })
    }
}

impl FromJson for u64 {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        let number = number(value)?;
        Ok(match (number.as_u64(), number.as_i64()) {
            (Some(unsigned), _) => unsigned,
            (None, Some(signed)) => signed as u64,
            _ => number.as_f64().unwrap_or(0.0) as u64,
        })
    }
}

impl<T: FromJson> FromJson for Vec<T> {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        let Value::Array(items) = value else {
            return Err(type_error(
                302,
                format_args!("type must be array, but is {}", type_name(value)),
            ));
        };
        items.iter().map(T::from_json).collect()
    }
}

impl FromJson for Value {
    fn from_json(value: &Value) -> Result<Self, JsonError> {
        Ok(value.clone())
    }
}

// ── Writing (`json(x)`) ──────────────────────────────────────────────────────

/// A type with a JSON form (nlohmann's `to_json`).
pub trait ToJson {
    fn to_json(&self) -> Value;
}

/// A double as nlohmann writes it: NaN and the infinities become null.
pub fn float(value: f64) -> Value {
    Number::from_f64(value).map_or(Value::Null, Value::Number)
}

impl<T: ToJson> ToJson for Vec<T> {
    fn to_json(&self) -> Value {
        Value::Array(self.iter().map(ToJson::to_json).collect())
    }
}

/// Builds the struct conversions of `NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT`:
/// writing puts every listed field under its own name; reading starts from
/// `Default` and replaces each field that is present (`j.value(name, default)`).
macro_rules! json_struct {
    ($type:ty { $($field:ident: $kind:ident),+ $(,)? }) => {
        impl ToJson for $type {
            fn to_json(&self) -> Value {
                let mut map = Map::new();
                $( map.insert(stringify!($field).to_string(), json_struct!(@write $kind, &self.$field)); )+
                Value::Object(map)
            }
        }

        impl FromJson for $type {
            fn from_json(json: &Value) -> Result<Self, JsonError> {
                let defaults = <$type>::default();
                Ok(Self {
                    $( $field: value(json, stringify!($field), defaults.$field)?, )+
                })
            }
        }
    };
    (@write float, $value:expr) => { float(*$value) };
    (@write floats, $value:expr) => { Value::Array($value.iter().copied().map(float).collect()) };
    (@write plain, $value:expr) => { Value::from($value.clone()) };
    (@write nested, $value:expr) => { ToJson::to_json($value) };
}

/// Write-only conversion for the metric structs (the API only renders them).
macro_rules! json_writer {
    ($type:ty { $($field:ident: $kind:ident),+ $(,)? }) => {
        impl ToJson for $type {
            fn to_json(&self) -> Value {
                let mut map = Map::new();
                $( map.insert(stringify!($field).to_string(), json_struct!(@write $kind, &self.$field)); )+
                Value::Object(map)
            }
        }
    };
}

// Field lists in the order of the C++ macros (the order is irrelevant on the
// wire, keys are sorted, but it makes the two easy to compare).

json_struct!(PercentThresholds {
    warning_percent: float,
    degraded_percent: float,
    critical_percent: float
});
json_struct!(NetworkThresholds {
    warning_mbps: float,
    degraded_mbps: float,
    critical_mbps: float
});
json_struct!(AnomalyConfig {
    multiplier: float,
    baseline_window_hours: plain
});
json_struct!(DiskMonitorConfig {
    mount_point: plain,
    device: plain,
    enabled: plain,
    thresholds: nested,
    anomaly: nested
});
json_struct!(NetworkInterfaceConfig {
    interface_name: plain,
    enabled: plain,
    thresholds: nested,
    anomaly: nested
});
json_struct!(ProcessWatchConfig {
    name: plain,
    expected_count: plain,
    enabled: plain
});
json_struct!(LogMonitorConfig {
    path: plain,
    pattern: plain,
    indicator_name: plain,
    severity: plain,
    enabled: plain,
    source: plain,
    target: plain
});
json_struct!(LoginMonitorConfig {
    enabled: plain,
    warning_users: plain,
    degraded_users: plain,
    critical_users: plain,
    readings: plain
});
json_struct!(CollectorConfig {
    cpu: nested,
    memory: nested,
    cpu_readings: plain,
    memory_readings: plain,
    disk_readings: plain,
    network_readings: plain,
    process_readings: plain,
    disks: nested,
    networks: nested,
    processes: nested,
    cpu_anomaly: nested,
    memory_anomaly: nested,
    stale_after_seconds: plain,
    logs: nested,
    logins: nested,
});

json_writer!(CpuMetrics {
    usage_percent: float,
    user_percent: float,
    system_percent: float,
    idle_percent: float,
    iowait_percent: float,
    per_core_usage: floats,
    frequency_mhz: float,
    num_physical_cores: plain,
    num_logical_cores: plain,
    load_avg_1m: float,
    load_avg_5m: float,
    load_avg_15m: float,
});
json_writer!(MemoryMetrics {
    total_bytes: plain,
    used_bytes: plain,
    free_bytes: plain,
    available_bytes: plain,
    cached_bytes: plain,
    buffers_bytes: plain,
    usage_percent: float,
    swap_total_bytes: plain,
    swap_used_bytes: plain,
    swap_free_bytes: plain,
});
json_writer!(DiskMetrics {
    device: plain,
    mount_point: plain,
    filesystem: plain,
    total_bytes: plain,
    used_bytes: plain,
    free_bytes: plain,
    usage_percent: float,
    read_bytes_per_sec: plain,
    write_bytes_per_sec: plain,
});
json_writer!(TemperatureMetrics {
    sensor_name: plain,
    sensor_label: plain,
    temperature_celsius: float
});
json_writer!(ProcessInfo {
    pid: plain,
    name: plain,
    status: plain,
    cpu_percent: float,
    memory_rss_bytes: plain,
    memory_vms_bytes: plain,
    username: plain,
    num_threads: plain,
});
json_writer!(NetworkMetrics {
    interface_name: plain,
    bytes_sent_per_sec: plain,
    bytes_recv_per_sec: plain,
    packets_sent_per_sec: plain,
    packets_recv_per_sec: plain,
    errors_in: plain,
    errors_out: plain,
    drops_in: plain,
    drops_out: plain,
    ip_address: plain,
    mac_address: plain,
    is_up: plain,
    is_loopback: plain,
});
json_writer!(LoginSession {
    username: plain,
    terminal: plain,
    remote_host: plain,
    login_time_ms: plain
});
json_writer!(LoginMetrics {
    available: plain,
    sessions: nested
});
json_writer!(SystemMetrics {
    cpu: nested,
    memory: nested,
    disks: nested,
    temperatures: nested,
    top_processes: nested,
    networks: nested,
    os_name: plain,
    os_version: plain,
    hostname: plain,
    platform: plain,
    uptime_seconds: float,
    logins: nested,
    watched_processes: plain,
});

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn given_an_object_when_dumped_then_keys_are_sorted_and_there_is_no_whitespace() {
        // GIVEN an object built out of order
        let mut map = Map::new();
        map.insert("zeta".into(), json!(1));
        map.insert("alpha".into(), json!([true, null]));
        // WHEN it is serialised
        // THEN it reads like nlohmann's dump(): sorted, compact
        assert_eq!(dump(&Value::Object(map)), r#"{"alpha":[true,null],"zeta":1}"#);
    }

    #[test]
    fn given_nan_when_written_then_it_is_null() {
        // GIVEN a double that is not a number
        // WHEN it becomes JSON
        // THEN it is null, as nlohmann dumps it
        assert_eq!(float(f64::NAN), Value::Null);
        assert_eq!(float(f64::INFINITY), Value::Null);
        assert_eq!(float(2.5), json!(2.5));
    }

    #[test]
    fn given_a_missing_key_when_read_with_at_then_the_error_names_the_key() {
        // GIVEN an object without "name"
        let body = json!({"other": 1});
        // WHEN "name" is required
        let error = get_at::<String>(&body, "name").unwrap_err();
        // THEN the message is nlohmann's out_of_range.403
        assert_eq!(error.0, "[json.exception.out_of_range.403] key 'name' not found");
    }

    #[test]
    fn given_a_value_of_the_wrong_type_when_read_then_the_error_names_both_types() {
        // GIVEN a string where a number belongs, and a number where a string belongs
        let body = json!({"limit": "ten", "name": 5, "flag": 1, "ids": {}});
        // WHEN they are read
        // THEN each error is nlohmann's type_error.302
        assert_eq!(
            get_at::<i64>(&body, "limit").unwrap_err().0,
            "[json.exception.type_error.302] type must be number, but is string"
        );
        assert_eq!(
            get_at::<String>(&body, "name").unwrap_err().0,
            "[json.exception.type_error.302] type must be string, but is number"
        );
        assert_eq!(
            get_at::<bool>(&body, "flag").unwrap_err().0,
            "[json.exception.type_error.302] type must be boolean, but is number"
        );
        assert_eq!(
            get_at::<Vec<i64>>(&body, "ids").unwrap_err().0,
            "[json.exception.type_error.302] type must be array, but is object"
        );
    }

    #[test]
    fn given_numbers_of_every_kind_when_read_as_integers_then_they_convert_like_static_cast() {
        // GIVEN a float, a negative number and an unsigned number too big for an int
        let body = json!({"float": 30.9, "negative": -3, "big": 4_294_967_301_u64});
        // WHEN they are read as integers
        // THEN the float is truncated and the big number wraps, as get<int>() does
        assert_eq!(get_at::<i32>(&body, "float").unwrap(), 30);
        assert_eq!(get_at::<i32>(&body, "negative").unwrap(), -3);
        assert_eq!(get_at::<i32>(&body, "big").unwrap(), 5);
        assert_eq!(get_at::<f64>(&body, "negative").unwrap(), -3.0);
    }

    #[test]
    fn given_value_with_a_default_when_the_key_is_missing_or_wrong_then_only_missing_uses_the_default() {
        // GIVEN an object with a string "role"
        let body = json!({"role": "viewer", "count": "x"});
        // WHEN optional fields are read
        // THEN a missing key gives the default and a wrong type is still an error
        assert_eq!(value(&body, "role", "group_viewer".to_string()).unwrap(), "viewer");
        assert_eq!(value(&body, "missing", 7_i64).unwrap(), 7);
        assert!(value(&body, "count", 0_i64).is_err());
        assert_eq!(
            value(&json!([1]), "role", 0_i64).unwrap_err().0,
            "[json.exception.type_error.306] cannot use value() with array"
        );
    }

    #[test]
    fn given_a_partial_collector_config_when_read_then_missing_fields_keep_their_defaults() {
        // GIVEN a config naming only the CPU warning level and one disk
        let body = json!({"cpu": {"warning_percent": 70}, "disks": [{"mount_point": "/"}]});
        // WHEN it is read
        let config: CollectorConfig = get(&body).unwrap();
        // THEN every other field is the C++ default
        assert_eq!(config.cpu.warning_percent, 70.0);
        assert_eq!(config.cpu.critical_percent, 95.0);
        assert_eq!(config.process_readings, 3);
        assert_eq!(config.disks[0].mount_point, "/");
        assert!(config.disks[0].enabled);
        assert_eq!(config.disks[0].anomaly.baseline_window_hours, 24);
    }

    #[test]
    fn given_a_collector_config_when_written_and_read_back_then_it_is_unchanged() {
        // GIVEN a config with a log monitor
        let mut config = CollectorConfig::default();
        config.logs.push(LogMonitorConfig {
            path: "/var/log/app.log".into(),
            pattern: "ERROR".into(),
            indicator_name: "App".into(),
            ..LogMonitorConfig::default()
        });
        // WHEN it goes through JSON
        let back: CollectorConfig = get(&config.to_json()).unwrap();
        // THEN nothing is lost
        assert_eq!(back, config);
    }

    #[test]
    fn given_a_stored_log_monitor_from_before_journal_support_when_read_then_it_is_a_file_monitor() {
        // GIVEN a log monitor stored without source and target
        let stored = serde_json::json!({
            "path": "/var/log/app.log",
            "pattern": "ERROR",
            "indicator_name": "App",
            "severity": "red",
            "enabled": true
        });
        // WHEN it is read
        let config: LogMonitorConfig = get(&stored).unwrap();
        // THEN it reads a file and names no target
        assert_eq!(config.source, "file");
        assert_eq!(config.target, "");
        assert_eq!(config.path, "/var/log/app.log");
    }

    #[test]
    fn given_a_journal_monitor_when_written_then_source_and_target_are_in_the_json() {
        // GIVEN a journal monitor
        let config = LogMonitorConfig {
            pattern: "failed".into(),
            indicator_name: "nginx".into(),
            source: "journal".into(),
            target: "nginx.service".into(),
            ..LogMonitorConfig::default()
        };
        // WHEN it is written
        let json = config.to_json();
        // THEN the API sees its source and unit, and an empty path
        assert_eq!(json["source"], "journal");
        assert_eq!(json["target"], "nginx.service");
        assert_eq!(json["path"], "");
    }

    #[test]
    fn given_malformed_text_when_parsed_then_the_error_is_a_parse_error_with_a_position() {
        // GIVEN text that is not JSON
        // WHEN it is parsed
        let error = parse(b"{\"a\": }").unwrap_err();
        // THEN the message says where it failed
        assert!(
            error
                .0
                .starts_with("[json.exception.parse_error.101] parse error at line 1, column "),
            "{}",
            error.0
        );
        // AND a byte order mark is skipped, as nlohmann does
        assert_eq!(parse(b"\xEF\xBB\xBF{\"a\":1}").unwrap(), json!({"a": 1}));
    }
}
