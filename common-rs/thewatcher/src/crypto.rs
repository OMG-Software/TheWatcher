//! CURVE key handling (port of `common/crypto.hpp`).
//!
//! ZeroMQ CURVE uses X25519 keys, written as 40-character Z85 text in the
//! config file. The server key pin is the lowercase hex BLAKE2b-256 digest of
//! the server's Z85 public key *text* (libsodium `crypto_generichash` with a
//! 32-byte output and no key), exactly as the C++ server computes it.

use blake2::Blake2b;
use blake2::Digest;
use blake2::digest::consts::U32;
use x25519_dalek::{PublicKey, StaticSecret};

/// The Z85 alphabet (ZeroMQ RFC 32), in digit order.
pub const Z85_ALPHABET: &[u8; 85] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

/// Length of a Z85-encoded 32-byte CURVE key.
pub const Z85_KEY_LEN: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("CURVE z85 key must be exactly 40 characters")]
    KeyLength,
    #[error("Invalid z85 character")]
    InvalidCharacter,
    #[error("z85 decode overflow")]
    Overflow,
    #[error("Token length must be between 1 and 1024 bytes")]
    TokenLength,
    #[error("The operating system's random number generator failed: {0}")]
    Random(String),
}

/// A Z85-encoded X25519 key pair, in the format ZeroMQ CURVE options take.
#[derive(Clone, PartialEq, Eq)]
pub struct CurveKeyPair {
    pub public_key_z85: String,
    pub secret_key_z85: String,
}

// Never print the secret key, not even in a debug log.
impl std::fmt::Debug for CurveKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CurveKeyPair")
            .field("public_key_z85", &self.public_key_z85)
            .field("secret_key_z85", &"<redacted>")
            .finish()
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| CryptoError::Random(error.to_string()))?;
    Ok(bytes)
}

/// Generates a new CURVE key pair from the OS CSPRNG.
///
/// Same construction as libsodium's `crypto_box_keypair`, which the C++ agent
/// uses: 32 random secret bytes, public key = X25519(secret, base point). The
/// secret is stored unclamped; X25519 clamps it whenever it is used.
pub fn generate_curve_keypair() -> Result<CurveKeyPair, CryptoError> {
    let secret_bytes = random_bytes::<32>()?;
    let public = public_key_for_secret(&secret_bytes);
    Ok(CurveKeyPair {
        public_key_z85: z85_encode(&public),
        secret_key_z85: z85_encode(&secret_bytes),
    })
}

/// The X25519 public key for a 32-byte secret key.
pub fn public_key_for_secret(secret: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*secret);
    PublicKey::from(&secret).to_bytes()
}

/// Encodes a 32-byte key as 40 Z85 characters.
pub fn z85_encode(raw: &[u8; 32]) -> String {
    let mut out = String::with_capacity(Z85_KEY_LEN);
    // 32 bytes are exactly eight 4-byte groups, so there is no remainder.
    let (groups, _) = raw.as_chunks::<4>();
    for group in groups {
        let mut value = u32::from_be_bytes(*group);
        let mut encoded = [0u8; 5];
        // Most significant base-85 digit first.
        for slot in encoded.iter_mut().rev() {
            *slot = Z85_ALPHABET[(value % 85) as usize];
            value /= 85;
        }
        out.extend(encoded.iter().map(|&b| char::from(b)));
    }
    out
}

/// Decodes a 40-character Z85 key to its 32 raw bytes.
pub fn z85_decode(z85: &str) -> Result<[u8; 32], CryptoError> {
    let text = z85.as_bytes();
    if text.len() != Z85_KEY_LEN {
        return Err(CryptoError::KeyLength);
    }
    let mut raw = [0u8; 32];
    // 40 characters are exactly eight 5-character groups.
    let (chunks, _) = text.as_chunks::<5>();
    for (group, chunk) in chunks.iter().enumerate() {
        let mut value: u64 = 0;
        for &encoded in chunk {
            let digit = Z85_ALPHABET
                .iter()
                .position(|&c| c == encoded)
                .ok_or(CryptoError::InvalidCharacter)?;
            value = value * 85 + digit as u64;
        }
        // Five base-85 digits can exceed 32 bits ("#####" is 85^5 - 1).
        let value = u32::try_from(value).map_err(|_| CryptoError::Overflow)?;
        raw[group * 4..group * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    Ok(raw)
}

/// True when `key` is a well-formed 40-character Z85 CURVE key.
pub fn is_valid_z85_key(key: &str) -> bool {
    z85_decode(key).is_ok()
}

/// The server key pin: lowercase hex BLAKE2b-256 of the Z85 key text.
pub fn server_public_key_fingerprint(public_key_z85: &str) -> String {
    let digest = Blake2b::<U32>::digest(public_key_z85.as_bytes());
    to_hex(&digest)
}

/// `byte_count` CSPRNG bytes as `2 * byte_count` lowercase hex characters.
/// Fails for 0 bytes (an empty token would switch the check off) or more than 1024.
pub fn generate_hex_token(byte_count: usize) -> Result<String, CryptoError> {
    if byte_count == 0 || byte_count > 1024 {
        return Err(CryptoError::TokenLength);
    }
    let mut bytes = vec![0u8; byte_count];
    getrandom::fill(&mut bytes).map_err(|error| CryptoError::Random(error.to_string()))?;
    Ok(to_hex(&bytes))
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            // Writing to a String cannot fail.
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ZeroMQ RFC 32 test vector: these 8 bytes encode to "HelloWorld".
    const RFC32_BYTES: [u8; 8] = [0x86, 0x4F, 0xD2, 0x6F, 0xB5, 0x59, 0xF7, 0x5B];

    fn key_with_prefix(prefix: [u8; 8]) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&prefix);
        key
    }

    #[test]
    fn given_the_rfc32_vector_when_encoded_then_it_reads_hello_world() {
        // GIVEN a key starting with the RFC 32 test bytes
        let key = key_with_prefix(RFC32_BYTES);
        // WHEN it is Z85-encoded
        let z85 = z85_encode(&key);
        // THEN the text starts with "HelloWorld" and is 40 characters long
        assert!(z85.starts_with("HelloWorld"), "{z85}");
        assert_eq!(z85.len(), Z85_KEY_LEN);
    }

    #[test]
    fn given_any_key_when_encoded_and_decoded_then_the_bytes_round_trip() {
        // GIVEN a key with every byte value pattern
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37).wrapping_add(255);
        }
        // WHEN it is encoded then decoded
        // THEN the original bytes come back
        assert_eq!(z85_decode(&z85_encode(&key)), Ok(key));
    }

    #[test]
    fn given_malformed_z85_when_decoded_then_it_is_rejected() {
        // GIVEN text of the wrong length, with a bad character, or overflowing 32 bits
        // WHEN it is decoded
        // THEN the matching error is returned
        assert_eq!(z85_decode("short"), Err(CryptoError::KeyLength));
        let bad_char = format!("{}~", "0".repeat(39));
        assert_eq!(z85_decode(&bad_char), Err(CryptoError::InvalidCharacter));
        let overflow = format!("#####{}", "0".repeat(35));
        assert_eq!(z85_decode(&overflow), Err(CryptoError::Overflow));
    }

    #[test]
    fn given_the_rfc7748_secret_when_its_public_key_is_derived_then_it_matches_the_rfc() {
        // GIVEN Alice's private key from RFC 7748 section 6.1
        let secret: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c,
            0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        // WHEN the public key is derived (as crypto_box_keypair does)
        let public = public_key_for_secret(&secret);
        // THEN it is the RFC's public key
        let expected: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf,
            0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
        ];
        assert_eq!(public, expected);
    }

    #[test]
    fn given_a_generated_pair_when_inspected_then_both_keys_are_valid_and_match() {
        // GIVEN a freshly generated key pair
        let pair = generate_curve_keypair().expect("keypair");
        // WHEN both keys are decoded
        let secret = z85_decode(&pair.secret_key_z85).expect("secret");
        let public = z85_decode(&pair.public_key_z85).expect("public");
        // THEN the public key belongs to the secret key, and a second pair differs
        assert_eq!(public_key_for_secret(&secret), public);
        assert_ne!(generate_curve_keypair().expect("keypair"), pair);
    }

    #[test]
    fn given_a_key_pair_when_debug_printed_then_the_secret_is_redacted() {
        // GIVEN a key pair
        let pair = generate_curve_keypair().expect("keypair");
        // WHEN it is formatted for a log
        let printed = format!("{pair:?}");
        // THEN the secret key text does not appear
        assert!(!printed.contains(&pair.secret_key_z85));
        assert!(printed.contains(&pair.public_key_z85));
    }

    #[test]
    fn given_the_empty_string_when_fingerprinted_then_it_is_the_blake2b_256_vector() {
        // GIVEN empty input
        // WHEN fingerprinted
        // THEN it is the published BLAKE2b-256 digest of "" in lowercase hex
        assert_eq!(
            server_public_key_fingerprint(""),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
    }

    #[test]
    fn given_a_key_when_fingerprinted_then_it_is_64_hex_characters_and_stable() {
        // GIVEN a Z85 key
        let key = z85_encode(&key_with_prefix(RFC32_BYTES));
        // WHEN fingerprinted twice
        let first = server_public_key_fingerprint(&key);
        // THEN it is 64 lowercase hex characters and the same both times
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(first, server_public_key_fingerprint(&key));
    }

    #[test]
    fn given_token_sizes_when_generated_then_only_1_to_1024_bytes_are_allowed() {
        // GIVEN sizes at and past the limits
        // WHEN tokens are generated
        // THEN valid sizes give 2 hex characters per byte and invalid ones fail
        assert_eq!(generate_hex_token(16).expect("token").len(), 32);
        assert_eq!(generate_hex_token(1024).expect("token").len(), 2048);
        assert_eq!(generate_hex_token(0), Err(CryptoError::TokenLength));
        assert_eq!(generate_hex_token(1025), Err(CryptoError::TokenLength));
    }
}
