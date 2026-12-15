//! The libsodium calls the C++ server made, through the libsodium that
//! `zmq-sys` already builds and links for CURVE.
//!
//! Password hashes are `crypto_pwhash_str` strings (Argon2id, "interactive"
//! limits) stored by the C++ server; using the same library keeps every stored
//! hash verifiable and every new hash identical in form. SHA-256 (session
//! tokens, agent config revisions) and the random tokens use libsodium too,
//! exactly as before.

use std::ffi::{c_char, c_ulonglong};
use std::sync::OnceLock;

use libsodium_sys as ffi;

/// libsodium could not start (no usable random source) or failed an operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SodiumError(pub String);

/// Initialises libsodium once per process. Every function here calls it first,
/// so callers need not; `sodium_init` is itself thread-safe and idempotent.
pub fn init() -> Result<(), SodiumError> {
    static STATUS: OnceLock<i32> = OnceLock::new();
    // SAFETY: sodium_init takes no arguments and may be called from any thread.
    let status = *STATUS.get_or_init(|| unsafe { ffi::sodium_init() });
    if status < 0 {
        return Err(SodiumError("sodium_init failed".to_string()));
    }
    Ok(())
}

/// Fills `out` with cryptographically secure random bytes.
pub fn random_bytes(out: &mut [u8]) -> Result<(), SodiumError> {
    init()?;
    // SAFETY: the pointer and length describe `out`, which is valid for writes.
    unsafe { ffi::randombytes_buf(out.as_mut_ptr().cast(), out.len()) };
    Ok(())
}

/// `byte_count` random bytes as lowercase hex (`sodium_bin2hex`): 32 bytes for
/// a session token, 8 for a command id.
pub fn random_hex(byte_count: usize) -> Result<String, SodiumError> {
    let mut bytes = vec![0u8; byte_count];
    random_bytes(&mut bytes)?;
    Ok(to_hex(&bytes))
}

/// Lowercase hex of `bytes`, as `sodium_bin2hex` writes it.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}

/// SHA-256 of `data` (`crypto_hash_sha256`).
pub fn sha256(data: &[u8]) -> Result<[u8; 32], SodiumError> {
    init()?;
    let mut digest = [0u8; 32];
    // SAFETY: `digest` holds crypto_hash_sha256_BYTES (32) bytes; `data` is
    // valid for reads of its length.
    let status = unsafe { ffi::crypto_hash_sha256(digest.as_mut_ptr(), data.as_ptr(), data.len() as c_ulonglong) };
    if status != 0 {
        return Err(SodiumError("crypto_hash_sha256 failed".to_string()));
    }
    Ok(digest)
}

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> Result<String, SodiumError> {
    Ok(to_hex(&sha256(data)?))
}

/// Lowercase hex of libsodium's generic hash of `data`: unkeyed BLAKE2b with a
/// 32-byte digest (`crypto_generichash`). Enrollment tokens are looked up by
/// it (ADR-0021), so a lookup's time says nothing about the stored tokens.
pub fn generic_hash_hex(data: &[u8]) -> Result<String, SodiumError> {
    init()?;
    let mut digest = [0u8; 32];
    // SAFETY: `digest` holds the 32 bytes asked for (crypto_generichash_BYTES,
    // within its 16 to 64 range); `data` is valid for reads of its length; a
    // null key with length 0 means unkeyed.
    let status = unsafe {
        ffi::crypto_generichash(
            digest.as_mut_ptr(),
            digest.len(),
            data.as_ptr(),
            data.len() as c_ulonglong,
            std::ptr::null(),
            0,
        )
    };
    if status != 0 {
        return Err(SodiumError("crypto_generichash failed".to_string()));
    }
    Ok(to_hex(&digest))
}

/// Constant-time equality (`sodium_memcmp`). Lengths are compared first and
/// are not secret; for equal lengths the time does not depend on the content.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || init().is_err() {
        return false;
    }
    // SAFETY: both pointers are valid for reads of `a.len()` bytes (equal lengths checked above).
    unsafe { ffi::sodium_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) == 0 }
}

/// Hashes a password with `crypto_pwhash_str` at the interactive limits
/// (Argon2id, 2 passes, 64 MiB), as the C++ server did. Fails when the
/// memory cannot be allocated.
pub fn hash_password(password: &str) -> Result<String, SodiumError> {
    init()?;
    let mut out = [0 as c_char; ffi::crypto_pwhash_STRBYTES as usize];
    // SAFETY: the limit getters take no arguments. `out` holds
    // crypto_pwhash_STRBYTES bytes, the size crypto_pwhash_str writes (with
    // its NUL); the password pointer is valid for reads of its length.
    let status = unsafe {
        ffi::crypto_pwhash_str(
            out.as_mut_ptr(),
            password.as_ptr().cast(),
            password.len() as c_ulonglong,
            ffi::crypto_pwhash_opslimit_interactive() as c_ulonglong,
            ffi::crypto_pwhash_memlimit_interactive(),
        )
    };
    if status != 0 {
        return Err(SodiumError("crypto_pwhash_str failed (out of memory?)".to_string()));
    }
    // The hash is ASCII, NUL-terminated inside `out`.
    let bytes: Vec<u8> = out.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8(bytes).map_err(|_| SodiumError("crypto_pwhash_str returned non-ASCII".to_string()))
}

/// True when `password` matches a `crypto_pwhash_str` hash. A malformed or
/// over-long hash never matches.
pub fn verify_password(hash: &str, password: &str) -> bool {
    if init().is_err() {
        return false;
    }
    // libsodium reads the hash as a C string, so it needs a terminating NUL and
    // must fit crypto_pwhash_STRBYTES with it; an embedded NUL would cut it.
    let capacity = ffi::crypto_pwhash_STRBYTES as usize;
    if hash.len() >= capacity || hash.as_bytes().contains(&0) {
        return false;
    }
    let mut terminated = [0 as c_char; ffi::crypto_pwhash_STRBYTES as usize];
    for (slot, byte) in terminated.iter_mut().zip(hash.bytes()) {
        *slot = byte as c_char;
    }
    // SAFETY: `terminated` is a NUL-terminated string inside a buffer of
    // crypto_pwhash_STRBYTES bytes; the password pointer is valid for reads of its length.
    let status = unsafe {
        ffi::crypto_pwhash_str_verify(
            terminated.as_ptr(),
            password.as_ptr().cast(),
            password.len() as c_ulonglong,
        )
    };
    status == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_password_when_hashed_then_it_verifies_and_another_does_not() {
        // GIVEN a hashed password
        let hash = hash_password("correct horse").unwrap();
        // WHEN it is checked
        // THEN the right password matches, a wrong one does not, and the form is libsodium's Argon2id
        assert!(hash.starts_with("$argon2id$v=19$m=65536,t=2,p=1$"), "{hash}");
        assert!(verify_password(&hash, "correct horse"));
        assert!(!verify_password(&hash, "correct horsE"));
    }

    #[test]
    fn given_a_malformed_hash_when_verified_then_nothing_matches() {
        // GIVEN hashes that are empty, garbage or longer than libsodium accepts
        let too_long = "x".repeat(200);
        // WHEN a password is checked against them
        // THEN none matches
        assert!(!verify_password("", ""));
        assert!(!verify_password("not a hash", "not a hash"));
        assert!(!verify_password(&too_long, "x"));
    }

    #[test]
    fn given_known_input_when_hashed_with_the_generic_hash_then_the_digest_is_blake2b_256() {
        // GIVEN the empty text and "abc"
        // WHEN their generic hashes are computed
        // THEN they are BLAKE2b with a 32-byte digest (as Python's hashlib.blake2b(digest_size=32) gives),
        // not SHA-256
        assert_eq!(
            generic_hash_hex(b"").unwrap(),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            generic_hash_hex(b"abc").unwrap(),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        assert_ne!(generic_hash_hex(b"abc").unwrap(), sha256_hex(b"abc").unwrap());
    }

    #[test]
    fn given_known_input_when_hashed_with_sha256_then_the_digest_is_the_standard_one() {
        // GIVEN the text "abc"
        // WHEN its SHA-256 is computed
        // THEN it is the FIPS 180-2 test vector
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn given_random_hex_when_generated_then_it_has_two_digits_per_byte_and_differs_each_time() {
        // GIVEN two 32-byte tokens
        let first = random_hex(32).unwrap();
        let second = random_hex(32).unwrap();
        // WHEN they are compared
        // THEN each is 64 lowercase hex digits and they differ
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(first, second);
    }

    #[test]
    fn given_byte_strings_when_compared_in_constant_time_then_only_equal_ones_match() {
        // GIVEN equal, different and differently sized inputs
        // WHEN they are compared
        // THEN only the equal pair matches
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"tokem"));
        assert!(!constant_time_eq(b"token", b"token!"));
    }
}
