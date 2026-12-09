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

    // Parsed as nlohmann's `json::parse` does, which skips a UTF-8 byte order mark.
    let Ok(mut cfg) = crate::json::parse(config_json.as_bytes()) else {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).expect("valid JSON")
    }

    #[test]
    fn given_a_valid_list_with_the_agent_and_other_keys_when_the_agent_is_removed_then_only_its_id_goes() {
        // GIVEN a valid list with the agent and other keys
        let config = r#"{"agent_ids":["node-a","node-b"],"keep":1}"#;

        // WHEN the agent is removed
        let updated = remove_agent_from_view_config(config, "node-a")
            .expect("allowed")
            .expect("changed");

        // THEN the id is removed and the other keys are kept
        let updated = parsed(&updated);
        assert_eq!(updated["agent_ids"], serde_json::json!(["node-b"]));
        assert_eq!(updated["keep"], 1);
    }

    #[test]
    fn given_a_list_without_the_agent_when_another_agent_is_removed_then_the_row_is_left_alone() {
        // GIVEN a list that does not hold node-c
        let config = r#"{"agent_ids":["node-a","node-b"],"keep":1}"#;

        // WHEN node-c is removed
        // THEN nothing changes
        assert_eq!(remove_agent_from_view_config(config, "node-c"), Ok(None));
    }

    #[test]
    fn given_an_id_written_with_a_json_escape_when_the_decoded_agent_is_removed_then_it_is_found_and_removed() {
        // GIVEN a list that holds an id written with a JSON escape
        let config = r#"{"agent_ids":["node\u002da","node-b"]}"#;

        // WHEN node-a is removed
        let updated = remove_agent_from_view_config(config, "node-a")
            .expect("allowed")
            .expect("changed");

        // THEN the decoded id is found and removed
        assert_eq!(parsed(&updated)["agent_ids"], serde_json::json!(["node-b"]));
    }

    #[test]
    fn given_a_longer_id_containing_the_agent_id_when_the_agent_is_removed_then_it_does_not_match() {
        // GIVEN a list that holds a longer id that contains the agent id
        let config = r#"{"agent_ids":["node-ab"]}"#;

        // WHEN node-a is removed
        // THEN node-ab does not block or change node-a
        assert_eq!(remove_agent_from_view_config(config, "node-a"), Ok(None));
    }

    #[test]
    fn given_a_list_mixing_strings_and_numbers_with_the_agent_escaped_when_removed_then_the_delete_is_aborted() {
        // GIVEN a list that mixes strings and numbers and contains the agent, escaped
        let config = r#"{"agent_ids":["node\u002da",42]}"#;

        // WHEN the agent is removed
        // THEN the delete is aborted
        assert!(remove_agent_from_view_config(config, "node-a").is_err());
    }

    #[test]
    fn given_a_mixed_list_without_the_agent_when_removed_then_the_row_is_left_alone() {
        // GIVEN a mixed list that does not contain the agent, even as a substring of another id
        let config = r#"{"agent_ids":["node-ab",42]}"#;

        // WHEN node-a is removed
        // THEN the row is left alone
        assert_eq!(remove_agent_from_view_config(config, "node-a"), Ok(None));
    }

    #[test]
    fn given_text_that_is_not_json_but_mentions_the_agent_or_could_hide_it_when_removed_then_the_delete_is_refused() {
        // GIVEN configs that are not valid JSON and mention the agent or hide it behind an escape
        // WHEN the agent is removed
        // THEN the delete is refused, naming the agent
        let refused = remove_agent_from_view_config("{agent_ids: node-a", "node-a").expect_err("refused");
        assert_eq!(
            refused,
            "a view config cannot be decoded and may reference agent node-a"
        );
        assert!(remove_agent_from_view_config(r#"{"agent_ids":["node\u002da""#, "node-a").is_err());
    }

    #[test]
    fn given_text_that_is_not_json_and_cannot_mention_the_agent_when_removed_then_the_row_is_left_alone() {
        // GIVEN a config that is not valid JSON and cannot mention the agent
        // WHEN the agent is removed
        // THEN the row is left alone
        assert_eq!(remove_agent_from_view_config("garbage", "node-a"), Ok(None));
    }

    #[test]
    fn given_agent_ids_that_is_not_a_list_but_holds_the_agent_id_when_removed_then_the_delete_is_aborted() {
        // GIVEN agent_ids that is not a list but holds the agent id
        // WHEN the agent is removed
        // THEN the delete is aborted
        assert!(remove_agent_from_view_config(r#"{"agent_ids":"node-a"}"#, "node-a").is_err());
    }

    #[test]
    fn given_a_config_without_the_agent_list_when_removed_then_the_row_is_left_alone() {
        // GIVEN valid JSON that never mentions the agent
        // WHEN the agent is removed
        // THEN the row is left alone
        assert_eq!(remove_agent_from_view_config("[1,2]", "node-a"), Ok(None));
        assert_eq!(remove_agent_from_view_config("{}", "node-a"), Ok(None));
    }

    #[test]
    fn given_a_valid_config_with_a_byte_order_mark_when_the_agent_is_removed_then_it_is_read_like_nlohmanns_parse() {
        // GIVEN a valid config that starts with a UTF-8 byte order mark
        let config = "\u{feff}{\"agent_ids\":[\"node-a\"]}";

        // WHEN the agent is removed
        let updated = remove_agent_from_view_config(config, "node-a")
            .expect("allowed")
            .expect("changed");

        // THEN the BOM is skipped, as nlohmann's json::parse skips it
        assert_eq!(parsed(&updated)["agent_ids"], serde_json::json!([]));
    }

    #[test]
    fn given_an_edited_config_when_dumped_then_it_is_compact_with_sorted_keys() {
        // GIVEN a config with keys in non-sorted order
        let config = r#"{ "zeta": 1, "agent_ids": ["a", "b"], "alpha": true }"#;

        // WHEN agent a is removed
        let updated = remove_agent_from_view_config(config, "a")
            .expect("allowed")
            .expect("changed");

        // THEN the text is nlohmann's dump(): compact, keys sorted
        assert_eq!(updated, r#"{"agent_ids":["b"],"alpha":true,"zeta":1}"#);
    }
}
