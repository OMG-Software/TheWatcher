//! The response a handler fills in (the part of `httplib::Response` the C++
//! routes used).

use serde_json::Value;

use crate::json;

/// An HTTP response under construction. The default is `200` with no body.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub status: u16,
    /// Header names as written, in order. Names are unique (case-insensitive).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Set by a handler that already wrote its own audit line, so the
    /// post-routing step does not add a `permission_denied` line for the same
    /// 403 (the C++ used an internal `X-TW-Audited` header; this flag is never
    /// sent).
    audited: bool,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            audited: false,
        }
    }
}

impl Response {
    /// Sets header `name`, replacing an earlier value of the same name.
    pub fn set_header(&mut self, name: &str, value: &str) {
        if let Some(entry) = self.headers.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(name)) {
            entry.1 = value.to_string();
        } else {
            self.headers.push((name.to_string(), value.to_string()));
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }

    /// Sets the body and its Content-Type (`set_content`).
    pub fn set_content(&mut self, body: impl Into<Vec<u8>>, content_type: &str) {
        self.body = body.into();
        self.set_header("Content-Type", content_type);
    }

    /// Serialises `body` as the response. Issue #147: text is always valid
    /// UTF-8 here (invalid bytes were replaced with U+FFFD where they came in),
    /// so unlike the C++ no replacement happens at write time.
    pub fn set_json(&mut self, body: &Value) {
        self.set_content(json::dump(body), "application/json");
    }

    /// `{"error": message}` with an HTTP status (the one error shape of the API).
    pub fn set_error(&mut self, status: u16, message: &str) {
        self.status = status;
        self.set_json(&serde_json::json!({ "error": message }));
    }

    /// Marks the response as audited by its handler.
    pub fn mark_audited(&mut self) {
        self.audited = true;
    }

    pub fn is_audited(&self) -> bool {
        self.audited
    }

    /// The body as text, for tests.
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}
