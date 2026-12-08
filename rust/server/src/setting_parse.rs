//! Stored integer settings (port of `server/setting_parse.hpp`).

/// Parses a stored integer setting the way `std::stoi` does (leading
/// whitespace and a sign are allowed), but only when the whole value is
/// consumed. A value that is not a whole number, has trailing text or does
/// not fit an `i32` logs a warning and yields `fallback`, so one bad row in the
/// settings table cannot stop the monitoring loop.
pub fn parse_int_setting(value: &str, fallback: i32, name: &str) -> i32 {
    match value
        .trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c'])
        .parse::<i32>()
    {
        Ok(parsed) if !value.is_empty() => parsed,
        _ => {
            log::warn!("Ignoring invalid integer setting {name}='{value}'; using {fallback}");
            fallback
        }
    }
}
