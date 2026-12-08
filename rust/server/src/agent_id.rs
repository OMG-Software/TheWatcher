//! The one agent_id format (port of `server/agent_id.hpp`).

/// The longest agent_id enrollment accepts.
pub const MAX_AGENT_ID_LENGTH: usize = 64;

/// agent_id is a routing identity, a database key and a part of the ZAP
/// session identity, so it is limited to letters, digits and "._-": no ':'
/// (the session identity separator), no control characters and nothing that
/// is not ASCII. Enrollment checks it before creating an agent and the data
/// plane checks it on every frame, so a peer cannot get an unvalidated
/// identity into storage or JSON even with CURVE disabled.
pub fn is_valid_agent_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id.len() <= MAX_AGENT_ID_LENGTH
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
