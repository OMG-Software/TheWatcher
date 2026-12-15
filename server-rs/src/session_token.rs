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

/// Length of [`public_session_id`], in hex digits.
pub const PUBLIC_SESSION_ID_LEN: usize = 32;

/// The session's public id: the first 128 bits, in lowercase hex, of the
/// SHA-256 of a fixed prefix and the token. It names one session and changes
/// with every sign-in, even of the same user, so a request can say which
/// session it was made under (`access::SESSION_HEADER`). It is not secret:
/// the token cannot be had from it, and the prefix keeps it apart from the
/// hash the stores keep ([`hash_session_token`]), which it never equals.
pub fn public_session_id(token: &str) -> Result<String, SodiumError> {
    let mut hex = sha256_hex(format!("thewatcher-session-id\0{token}").as_bytes())?;
    hex.truncate(PUBLIC_SESSION_ID_LEN);
    Ok(hex)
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
    fn given_a_token_when_its_public_id_is_taken_then_it_is_short_hex_and_not_the_stored_hash() {
        // GIVEN two session tokens
        // WHEN their public ids are taken
        let id = public_session_id("abc").unwrap();
        // THEN each is 32 lowercase hex digits, the same for the same token, another for
        // another token, and not a prefix of the hash the stores keep
        assert_eq!(id.len(), PUBLIC_SESSION_ID_LEN);
        assert!(id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(id, public_session_id("abc").unwrap());
        assert_ne!(id, public_session_id("abd").unwrap());
        assert!(!hash_session_token("abc").unwrap().starts_with(&id));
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
