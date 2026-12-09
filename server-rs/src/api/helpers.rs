//! Input helpers shared by the route groups (the "Route helpers" section of
//! `server/api.cpp`): the clock, request bodies, integers, paths and query
//! limits.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::json;
use crate::sodium;
use crate::store::Store;
use crate::validation::{self, limits};

use super::Api;
use super::error::ApiError;
use super::request::Request;

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}

/// Shortens `value` to at most `max_bytes` without splitting a UTF-8
/// character (issue #147). A byte cut could leave a lead byte without its
/// continuation bytes.
pub fn truncate_utf8(value: &mut String, max_bytes: usize) {
    let kept = thewatcher::text_safety::truncate_utf8(value, max_bytes).len();
    value.truncate(kept);
}

/// Reject bodies where Content-Type is present but is not application/json
/// (L-3). Only the media type counts (the part before the first ';', trimmed
/// and compared case-insensitively per RFC 9110), so parameters such as
/// "; charset=utf-8" are fine but "application/jsonp" is not. A missing header,
/// or one header with an empty value, is tolerated for backward compatibility:
/// cpp-httplib's `get_header_value` gave the C++ server "" for both. An empty
/// value is also no way past the CSRF defences: a browser sends it only from a
/// script, cross-origin only after a preflight, and unsafe requests from
/// another origin are refused anyway. Content-Type is a single-value field, so
/// a request with two of them is refused as well, whatever they say.
pub fn is_json_content_type(request: &Request) -> bool {
    // Two Content-Type headers are refused whatever the second one holds, an
    // empty value included.
    if request.header_count("Content-Type") > 1 {
        return false;
    }
    let content_type = request.header("Content-Type");
    if content_type.is_empty() {
        return true;
    }
    let media_type = content_type.split(';').next().unwrap_or("");
    media_type
        .trim_matches([' ', '\t'])
        .eq_ignore_ascii_case("application/json")
}

/// Parses a JSON request body. Content-Type, when present, must be JSON (415);
/// malformed JSON is a 400 with nlohmann's message.
pub fn parse_json_body(request: &Request) -> Result<Value, ApiError> {
    if !is_json_content_type(request) {
        return Err(ApiError::UnsupportedMediaType(
            "Content-Type must be application/json".to_string(),
        ));
    }
    Ok(json::parse(&request.body)?)
}

/// As [`parse_json_body`], for routes whose body is optional: an empty body is `{}`.
pub fn parse_optional_json_body(request: &Request) -> Result<Value, ApiError> {
    if request.body.is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    parse_json_body(request)
}

/// Reads a JSON value as an integer. A float (30.5), string, bool or null is a
/// 400, never truncated or converted, so 0.5 cannot become a 0 sentinel.
pub fn json_integer(value: &Value, field: &str) -> Result<i64, ApiError> {
    if json::is_number_unsigned(value) {
        let number = value.as_u64().unwrap_or(0);
        return i64::try_from(number).map_err(|_| ApiError::bad_request(format!("{field} is out of range")));
    }
    if !json::is_number_integer(value) {
        return Err(ApiError::bad_request(format!("{field} must be an integer")));
    }
    Ok(json::get::<i64>(value)?)
}

/// [`json_integer`] plus an inclusive range check, narrowed to i32 only after it.
pub fn json_int_in_range(value: &Value, field: &str, min: i64, max: i64) -> Result<i32, ApiError> {
    let number = json_integer(value, field)?;
    validation::require_valid(validation::check_range(field, number, min, max))?;
    i32::try_from(number).map_err(|_| ApiError::bad_request(format!("{field} must be between {min} and {max}")))
}

impl Request {
    /// Parses the numeric `:id` path parameter: 400 "id must be a positive
    /// integer" when it is not one.
    pub fn path_id(&self) -> Result<i64, ApiError> {
        validation::parse_id(self.path_param("id"))
            .ok_or_else(|| ApiError::bad_request("id must be a positive integer"))
    }
}

/// Reads the `?name=` query value as a positive integer, clamped to `max`. A
/// missing parameter yields `fallback`. 400 "<name> must be a positive
/// integer" when the value is not one.
pub fn query_limit(request: &Request, name: &str, fallback: i32, max: i32) -> Result<i32, ApiError> {
    if !request.has_param(name) {
        return Ok(fallback);
    }
    validation::parse_positive_saturating(request.param(name), max)
        .ok_or_else(|| ApiError::bad_request(format!("{name} must be a positive integer")))
}

/// Reads a stored integer setting; a missing or corrupt value yields `fallback`.
pub fn setting_int(store: &dyn Store, key: &str, fallback: i32) -> Result<i32, ApiError> {
    let text = store.get_setting(key, "")?;
    Ok(validation::parse_int(&text, i32::MIN, i32::MAX).unwrap_or(fallback))
}

/// Maintenance and silence timestamps: 0 < value <= year 2100.
pub fn check_timestamp(field: &str, value: i64) -> Option<String> {
    validation::check_range(field, value, 1, limits::MAX_TIMESTAMP_MS)
}

/// Reads a JSON array of group ids; anything else is the caller's mistake.
pub fn parse_group_ids(value: &Value) -> Result<Vec<i64>, ApiError> {
    const MESSAGE: &str = "group_ids must be an array of group ids";
    let Value::Array(items) = value else {
        return Err(ApiError::bad_request(MESSAGE));
    };
    items
        .iter()
        .map(|item| {
            if json::is_number_integer(item) {
                Ok(json::get::<i64>(item)?)
            } else {
                Err(ApiError::bad_request(MESSAGE))
            }
        })
        .collect()
}

/// Argon2 hash of a new password (a 500 when libsodium cannot hash it).
pub fn hash_password(password: &str) -> Result<String, ApiError> {
    Ok(sodium::hash_password(password)?)
}

impl Api {
    /// Validates an agent id carried in a request body: length (400), then
    /// existence (404). "*" (every agent) is accepted only when
    /// `allow_wildcard` is set.
    pub fn check_body_agent(&self, agent_id: &str, allow_wildcard: bool) -> Result<(), ApiError> {
        validation::require_valid(validation::check_text(
            "agent_id",
            agent_id,
            limits::AGENT_ID_BYTES,
            false,
        ))?;
        if agent_id == "*" && allow_wildcard {
            return Ok(());
        }
        if agent_id.is_empty() || agent_id == "*" || self.store.get_agent(agent_id)?.is_none() {
            return Err(ApiError::not_found("agent not found"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with_content_type(value: &str) -> Request {
        let mut request = Request::new("POST", "/");
        request.headers.push(("content-type".into(), value.into()));
        request
    }

    #[test]
    fn given_content_types_when_checked_then_only_the_json_media_type_passes() {
        // GIVEN assorted Content-Type headers
        // WHEN they are checked
        // THEN the media type decides, ignoring parameters, case and padding
        assert!(is_json_content_type(&Request::new("POST", "/")));
        assert!(is_json_content_type(&request_with_content_type(
            "application/json; charset=utf-8"
        )));
        assert!(is_json_content_type(&request_with_content_type("  Application/JSON ")));
        assert!(!is_json_content_type(&request_with_content_type("application/jsonp")));
        assert!(!is_json_content_type(&request_with_content_type("text/plain")));
        assert!(!is_json_content_type(&request_with_content_type("   ")));
    }

    #[test]
    fn given_json_numbers_when_read_as_integers_then_only_whole_numbers_in_range_pass() {
        // GIVEN assorted JSON values
        // WHEN they are read as integers
        // THEN floats, strings and out-of-range numbers are refused
        assert_eq!(json_integer(&serde_json::json!(30), "n").ok(), Some(30));
        assert_eq!(json_integer(&serde_json::json!(-3), "n").ok(), Some(-3));
        assert_eq!(
            json_integer(&serde_json::json!(30.5), "n"),
            Err(ApiError::bad_request("n must be an integer"))
        );
        assert_eq!(
            json_integer(&serde_json::json!("1"), "n"),
            Err(ApiError::bad_request("n must be an integer"))
        );
        assert_eq!(
            json_integer(&serde_json::json!(u64::MAX), "n"),
            Err(ApiError::bad_request("n is out of range"))
        );
    }

    #[test]
    fn given_a_long_text_when_truncated_then_no_character_is_split() {
        // GIVEN text whose byte limit falls inside a two-byte character
        let mut text = "aé".to_string();
        // WHEN it is truncated to two bytes
        truncate_utf8(&mut text, 2);
        // THEN the whole character is dropped
        assert_eq!(text, "a");
    }
}
