//! Session tokens are stored hashed (port of `server/session_token.hpp`).

use crate::sodium::{SodiumError, sha256_hex};

/// Key in server_settings that records the one-time upgrade which cleared the
/// sessions stored as raw tokens. Present means the upgrade already ran.
pub const SESSION_TOKENS_HASHED_SETTING: &str = "session_tokens_hashed";

/// The lowercase hex SHA-256 of a session token. Stores keep this value
/// instead of the token, so a copy of the database (or a backup) cannot be
/// replayed as a login. A session token is 256 bits of randomness, so a plain
/// unsalted hash is enough: there is nothing to brute-force.
pub fn hash_session_token(token: &str) -> Result<String, SodiumError> {
    sha256_hex(token.as_bytes())
}

/// Hash of the "keep this session" argument of `delete_sessions_for_user`.
/// Empty stays empty, which matches no stored row, so an empty argument keeps
/// none.
pub fn hash_kept_session_token(keep_token: &str) -> Result<String, SodiumError> {
    if keep_token.is_empty() {
        Ok(String::new())
    } else {
        hash_session_token(keep_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_token_when_hashed_then_it_is_the_lowercase_hex_sha256() {
        // GIVEN a session token
        // WHEN it is hashed for storage
        let hash = hash_session_token("abc").unwrap();
        // THEN it is the SHA-256 digest in lowercase hex
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn given_an_empty_kept_token_when_hashed_then_it_stays_empty_and_matches_no_row() {
        // GIVEN no session to keep
        // WHEN the kept token is hashed
        // THEN it is empty, so no stored hash equals it
        assert_eq!(hash_kept_session_token("").unwrap(), "");
        assert_eq!(
            hash_kept_session_token("abc").unwrap(),
            hash_session_token("abc").unwrap()
        );
    }
}
