//! Hand-built CBOR for the protocol tests. Deliberately independent of the
//! codec under test, so the tests pin the wire bytes rather than the codec's
//! own idea of them.
#![allow(dead_code)] // each test crate uses a different subset

/// A CBOR head with the minimal-width argument.
pub fn head(major: u8, value: u64) -> Vec<u8> {
    let m = major << 5;
    match value {
        0..=23 => vec![m | value as u8],
        24..=0xff => vec![m | 24, value as u8],
        0x100..=0xffff => [&[m | 25][..], &(value as u16).to_be_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[m | 26][..], &(value as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &value.to_be_bytes()].concat(),
    }
}

/// A CBOR head with an 8-byte argument, the way libcbor's `cbor_build_uint64`
/// and `cbor_build_negint64` items are serialized.
pub fn wide(major: u8, value: u64) -> Vec<u8> {
    [&[(major << 5) | 27][..], &value.to_be_bytes()].concat()
}

pub fn uint(value: u64) -> Vec<u8> {
    head(0, value)
}

/// An unsigned integer in libcbor's 9-byte form.
pub fn uint_wide(value: u64) -> Vec<u8> {
    wide(0, value)
}

/// A negative integer `-1 - encoded` in minimal form.
pub fn negint(encoded: u64) -> Vec<u8> {
    head(1, encoded)
}

pub fn text(value: &str) -> Vec<u8> {
    [head(3, value.len() as u64), value.as_bytes().to_vec()].concat()
}

pub fn bytes(value: &[u8]) -> Vec<u8> {
    [head(2, value.len() as u64), value.to_vec()].concat()
}

pub fn boolean(value: bool) -> Vec<u8> {
    vec![if value { 0xF5 } else { 0xF4 }]
}

pub fn double(value: f64) -> Vec<u8> {
    [&[0xFB][..], &value.to_be_bytes()].concat()
}

pub fn single(value: f32) -> Vec<u8> {
    [&[0xFA][..], &value.to_be_bytes()].concat()
}

/// A definite-length array of already-encoded items.
pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

/// An indefinite-length array of already-encoded items.
pub fn indefinite_array(items: &[Vec<u8>]) -> Vec<u8> {
    [&[0x9F][..], &items.concat(), &[0xFF]].concat()
}

/// `depth` nested one-element arrays around an unsigned integer 1.
pub fn nested(depth: usize) -> Vec<u8> {
    let mut out = vec![0x81; depth];
    out.push(0x01);
    out
}

/// A well-formed `[f64; 3]` threshold array.
pub fn thresholds(a: f64, b: f64, c: f64) -> Vec<u8> {
    array(&[double(a), double(b), double(c)])
}
