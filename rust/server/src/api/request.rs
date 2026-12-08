//! The request a handler sees (the part of `httplib::Request` the C++ routes
//! used): method, decoded path, query parameters, headers, body, the TCP peer
//! address and the `:name` path parameters of the matched route.

/// An HTTP request after the HTTP layer has read it completely.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// `GET`, `POST`, ... as sent.
    pub method: String,
    /// The path with percent escapes decoded (a '+' stays a '+'), without the query.
    pub path: String,
    /// Query parameters in order, decoded ('+' is a space).
    pub query: Vec<(String, String)>,
    /// Header names in lower case, values as sent, in order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The TCP peer's IP address as text (no port).
    pub remote_addr: String,
    /// `:name` captures of the matched route.
    pub path_params: Vec<(String, String)>,
}

impl Request {
    /// A request with no headers or parameters, for tests and the HTTP layer.
    pub fn new(method: &str, target: &str) -> Self {
        let (path, query) = split_target(target);
        Self {
            method: method.to_string(),
            path,
            query,
            ..Self::default()
        }
    }

    /// The first value of header `name` (case-insensitive), or "" when absent
    /// (`get_header_value`).
    pub fn header(&self, name: &str) -> &str {
        self.header_at(name, 0)
    }

    /// The `index`th value of header `name`, or "".
    pub fn header_at(&self, name: &str, index: usize) -> &str {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .nth(index)
            .map_or("", |(_, value)| value.as_str())
    }

    /// How many lines carry header `name` (`get_header_value_count`).
    pub fn header_count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .count()
    }

    /// True when the query has parameter `name` (`has_param`).
    pub fn has_param(&self, name: &str) -> bool {
        self.query.iter().any(|(key, _)| key == name)
    }

    /// The first value of query parameter `name`, or "" (`get_param_value`).
    pub fn param(&self, name: &str) -> &str {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map_or("", |(_, value)| value.as_str())
    }

    /// The `:name` capture of the matched route, or "".
    pub fn path_param(&self, name: &str) -> &str {
        self.path_params
            .iter()
            .find(|(key, _)| key == name)
            .map_or("", |(_, value)| value.as_str())
    }

    /// The value of cookie `name` in the Cookie header, or "". Like the C++
    /// route code it finds the first `name=` anywhere in the header and reads
    /// up to the next ';'.
    pub fn cookie(&self, name: &str) -> String {
        let cookie = self.header("Cookie");
        let needle = format!("{name}=");
        let Some(position) = cookie.find(&needle) else {
            return String::new();
        };
        let start = position + needle.len();
        let end = cookie[start..].find(';').map_or(cookie.len(), |offset| start + offset);
        cookie[start..end].to_string()
    }
}

/// Splits a request target into its decoded path and query parameters.
pub(crate) fn split_target(target: &str) -> (String, Vec<(String, String)>) {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key, true), percent_decode(value, true))
        })
        .collect();
    (percent_decode(path, false), query)
}

/// Decodes %XX escapes (and '+' as a space when `plus_is_space`). A malformed
/// escape is kept as written; bytes that are not UTF-8 become U+FFFD.
pub(crate) fn percent_decode(text: &str, plus_is_space: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len()
                && hex_value(bytes[index + 1]).is_some()
                && hex_value(bytes[index + 2]).is_some() =>
            {
                out.push(hex_value(bytes[index + 1]).unwrap_or(0) * 16 + hex_value(bytes[index + 2]).unwrap_or(0));
                index += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                index += 1;
            }
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_an_escaped_target_when_split_then_path_and_query_are_decoded() {
        // GIVEN a target with escapes in the path and a plus in the query
        // WHEN it is split
        let (path, query) = split_target("/api/a%20b+c?x=1+2&y=%41&flag");
        // THEN the path keeps '+', the query turns it into a space
        assert_eq!(path, "/api/a b+c");
        assert_eq!(
            query,
            vec![
                ("x".to_string(), "1 2".to_string()),
                ("y".to_string(), "A".to_string()),
                ("flag".to_string(), String::new())
            ]
        );
    }

    #[test]
    fn given_a_cookie_header_when_read_then_the_value_stops_at_the_semicolon() {
        // GIVEN a request with two cookies
        let mut request = Request::new("GET", "/");
        request
            .headers
            .push(("cookie".into(), "a=1; tw_session=tok; b=2".into()));
        // WHEN the session cookie is read
        // THEN it is the text up to the next ';'
        assert_eq!(request.cookie("tw_session"), "tok");
        assert_eq!(request.cookie("missing"), "");
    }
}
