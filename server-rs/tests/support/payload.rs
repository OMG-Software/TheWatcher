//! Helpers for building hostile wire payloads.

/// Overwrites the bytes of the first `needle` in `payload` from offset `at`
/// on with `replacement` (the same length as what it replaces): the only way
/// to put invalid UTF-8 into a CBOR text string that Rust built from a `String`.
pub fn patch(payload: &mut [u8], needle: &[u8], at: usize, replacement: &[u8]) {
    let start = payload
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the placeholder is in the payload");
    payload[start + at..start + at + replacement.len()].copy_from_slice(replacement);
}
