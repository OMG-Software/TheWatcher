//! A view keeps its agent ids inside the JSON text of views.config_json, so
//! deleting an agent has to edit that text (port of `server/view_config.hpp`).

use serde_json::Value;

/// True when `value` is, or contains, a string equal to `text` once decoded.
fn json_mentions(value: &Value, text: &str) -> bool {
    match value {
        Value::String(s) => s == text,
        Value::Array(items) => items.iter().any(|item| json_mentions(item, text)),
        Value::Object(map) => map.values().any(|item| json_mentions(item, text)),
        _ => false,
    }
}

/// Returns the config JSON with `agent_id` removed from its "agent_ids" list
/// and every other key kept, or `None` when nothing has to change.
///
/// Ids are compared as decoded strings, so an id written with a JSON unicode
/// escape matches and a longer id ("node-ab") does not. A config that cannot
/// be read as a list of strings is never taken as "no agents":
/// - JSON that parses but is malformed (not an object, "agent_ids" not a list,
///   or a list with non-string entries) is walked, ignoring non-string entries
///   for matching; when it still holds the id this fails so the caller's
///   transaction rolls back and the id is not left behind, otherwise the row
///   is left alone.
/// - Text that is not JSON cannot be walked, so it is refused rather than
///   guessed at when it mentions the id or contains a backslash (an escape
///   could hide it).
pub fn remove_agent_from_view_config(config_json: &str, agent_id: &str) -> Result<Option<String>, String> {
    let refuse = || format!("a view config cannot be decoded and may reference agent {agent_id}");

    let Ok(mut cfg) = serde_json::from_str::<Value>(config_json) else {
        if config_json.contains(agent_id) || config_json.contains('\\') {
            return Err(refuse());
        }
        return Ok(None);
    };

    let Some(list) = cfg
        .get("agent_ids")
        .and_then(Value::as_array)
        .filter(|_| cfg.is_object())
    else {
        if json_mentions(&cfg, agent_id) {
            return Err(refuse());
        }
        return Ok(None);
    };

    let all_strings = list.iter().all(Value::is_string);
    let present = list.iter().any(|entry| entry.as_str() == Some(agent_id));
    if !present {
        return Ok(None);
    }
    if !all_strings {
        return Err(refuse());
    }

    let kept: Vec<Value> = list
        .iter()
        .filter(|entry| entry.as_str() != Some(agent_id))
        .cloned()
        .collect();
    cfg["agent_ids"] = Value::Array(kept);
    Ok(Some(crate::json::dump(&cfg)))
}
