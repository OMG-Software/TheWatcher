//! CBOR read/write helpers and the SEC-03 structural pre-validation (port of
//! the `detail` helpers, `validate_cbor_item` and `validate_cbor_structure` in
//! `common/protocol.hpp`, `metrics.hpp` and `collector_config.hpp`).
//!
//! # Integer widths on the wire
//!
//! The C++ encoder builds integers with libcbor, which serializes an item at
//! the width it was built with: `cbor_build_uint64` / `cbor_build_negint64`
//! always produce the 9-byte form (`1B` / `3B` plus 8 bytes), however small the
//! value, and only `cbor_build_uint8` (frame type, protocol version, command
//! type) is minimal. Lengths and counts (strings, byte strings, arrays) are
//! always minimal. This module reproduces that exactly, so a Rust frame is
//! byte-identical to the frame the C++ agent would send for the same data.
//! Decoders on both sides accept any integer width, so this is a choice for
//! byte-for-byte reproducibility (and a simpler diff when comparing captures),
//! not a compatibility requirement.
//!
//! Doubles are always the 8-byte form (`cbor_build_float8`); NaN is written as
//! the canonical quiet NaN, as `cbor_encode_double` does.

use std::cell::Cell;
use std::marker::PhantomData;

use minicbor::Decoder;

use super::{ProtoError, Wire};
use crate::text_safety::replace_invalid_utf8;

/// Deepest nesting a legitimate frame needs is about 4 levels; this leaves headroom.
const MAX_DEPTH: usize = 8;

const MAJOR_UINT: u8 = 0;
const MAJOR_NEGINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;
const BREAK: u8 = 0xFF;

fn error(message: &str) -> ProtoError {
    ProtoError(message.to_string())
}

// ── Structural pre-validation (SEC-03) ───────────────────────────────────────

/// Structural scan of a whole CBOR payload before it is decoded: rejects
/// truncation, invalid headers, nesting deeper than 8, a definite container
/// whose declared count cannot fit in the remaining bytes, and trailing bytes.
///
/// The decoder never allocates from a declared length, but the scan is kept so
/// the accepted language is exactly the C++ one: libcbor's builder allocates
/// `count * 8` bytes up front for a definite array (a 9-byte payload could ask
/// for gigabytes) and frees children recursively (deep nesting overflowed the
/// stack), so the C++ side refuses these shapes before decoding.
pub fn validate_structure(bytes: &[u8]) -> Result<(), ProtoError> {
    let mut pos = 0;
    validate_item(bytes, &mut pos, 1)?;
    if pos != bytes.len() {
        return Err(error("Trailing bytes after CBOR payload"));
    }
    Ok(())
}

/// Scans one item starting at `pos` and advances `pos` past it, recursing into
/// containers and tags. Callers start with `depth` 1.
fn validate_item(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<(), ProtoError> {
    if depth > MAX_DEPTH {
        return Err(error("CBOR nesting too deep"));
    }
    let Some(&head) = bytes.get(*pos) else {
        return Err(error("Truncated CBOR payload"));
    };
    *pos += 1;
    let major = head >> 5;
    let info = head & 0x1F;

    let mut value: u64 = 0;
    match info {
        0..=23 => value = u64::from(info),
        24..=27 => {
            // 1, 2, 4 or 8 bytes of big-endian value follow.
            let len = 1usize << (info - 24);
            let Some(raw) = bytes.get(*pos..*pos + len) else {
                return Err(error("Truncated CBOR length"));
            };
            value = raw.iter().fold(0, |acc, &b| (acc << 8) | u64::from(b));
            *pos += len;
        }
        // 28-30 are reserved; 31 (indefinite) is only valid for the string and
        // container types handled below.
        31 if matches!(major, MAJOR_BYTES | MAJOR_TEXT | MAJOR_ARRAY | MAJOR_MAP) => {}
        _ => return Err(error("Invalid CBOR additional info")),
    }

    let remaining = (bytes.len() - *pos) as u64;
    match major {
        MAJOR_UINT | MAJOR_NEGINT | MAJOR_SIMPLE => Ok(()),
        MAJOR_BYTES | MAJOR_TEXT => {
            if info == 31 {
                // Indefinite-length string: definite-length chunks of the same
                // major type, terminated by a break byte.
                loop {
                    let Some(&chunk) = bytes.get(*pos) else {
                        return Err(error("Truncated CBOR string chunk"));
                    };
                    if chunk == BREAK {
                        *pos += 1;
                        return Ok(());
                    }
                    if chunk >> 5 != major || chunk & 0x1F == 31 {
                        return Err(error("Invalid CBOR string chunk"));
                    }
                    validate_item(bytes, pos, depth)?;
                }
            }
            if value > remaining {
                return Err(error("CBOR string length exceeds payload"));
            }
            *pos += value as usize;
            Ok(())
        }
        MAJOR_ARRAY | MAJOR_MAP => {
            // A map entry is a key and a value.
            let items_per_entry: u64 = if major == MAJOR_MAP { 2 } else { 1 };
            if info == 31 {
                // Indefinite-length container terminated by a break byte.
                loop {
                    let Some(&next) = bytes.get(*pos) else {
                        return Err(error("Truncated CBOR container"));
                    };
                    if next == BREAK {
                        *pos += 1;
                        return Ok(());
                    }
                    validate_item(bytes, pos, depth + 1)?;
                }
            }
            // The amplification vector: a declared count that cannot fit in the
            // remaining bytes (every item costs at least one) is rejected up front.
            if value > remaining / items_per_entry {
                return Err(error("CBOR container count exceeds payload"));
            }
            for _ in 0..value * items_per_entry {
                validate_item(bytes, pos, depth + 1)?;
            }
            Ok(())
        }
        // A tag: validate the tagged item.
        MAJOR_TAG => validate_item(bytes, pos, depth + 1),
        _ => Err(error("Invalid CBOR major type")),
    }
}

// ── Encoding ─────────────────────────────────────────────────────────────────

/// A head with the minimal-width argument (what libcbor writes for lengths and
/// for `cbor_build_uint8` items).
fn put_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xFF => out.extend([major | 24, value as u8]),
        0x100..=0xFFFF => {
            out.push(major | 25);
            out.extend((value as u16).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.push(major | 26);
            out.extend((value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(value.to_be_bytes());
        }
    }
}

/// A head with an 8-byte argument, whatever the value (libcbor's 64-bit items).
fn put_wide(out: &mut Vec<u8>, major: u8, value: u64) {
    out.push((major << 5) | 27);
    out.extend(value.to_be_bytes());
}

/// Starts a definite-length array of `len` elements.
pub fn put_array(out: &mut Vec<u8>, len: usize) {
    put_head(out, MAJOR_ARRAY, len as u64);
}

/// An 8-bit unsigned integer, minimal form (`cbor_build_uint8`).
pub fn put_uint8(out: &mut Vec<u8>, value: u8) {
    put_head(out, MAJOR_UINT, u64::from(value));
}

/// An unsigned integer in the 9-byte form (`cbor_build_uint64`).
pub fn put_uint64(out: &mut Vec<u8>, value: u64) {
    put_wide(out, MAJOR_UINT, value);
}

/// A signed integer in the 9-byte form: `cbor_build_uint64` for values >= 0,
/// `cbor_build_negint64` (-1 - n) below.
pub fn put_int64(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        put_wide(out, MAJOR_UINT, value as u64);
    } else {
        // CBOR negative integer n is encoded as -1 - n, which is !n.
        put_wide(out, MAJOR_NEGINT, !(value as u64));
    }
}

/// A C++ `int`, which the C++ encoder writes exactly like an int64.
pub fn put_int(out: &mut Vec<u8>, value: i32) {
    put_int64(out, i64::from(value));
}

/// A double as an 8-byte float (`cbor_build_float8`). Like
/// `cbor_encode_double`, any NaN becomes the canonical quiet NaN.
pub fn put_double(out: &mut Vec<u8>, value: f64) {
    let bits = if value.is_nan() { 0x7FF8 << 48 } else { value.to_bits() };
    out.push(0xFB);
    out.extend(bits.to_be_bytes());
}

pub fn put_bool(out: &mut Vec<u8>, value: bool) {
    out.push(if value { 0xF5 } else { 0xF4 });
}

pub fn put_string(out: &mut Vec<u8>, value: &str) {
    put_head(out, MAJOR_TEXT, value.len() as u64);
    out.extend(value.as_bytes());
}

pub fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    put_head(out, MAJOR_BYTES, value.len() as u64);
    out.extend(value);
}

/// A definite-length array of `Wire` values.
pub fn put_vec<T: Wire>(out: &mut Vec<u8>, values: &[T]) {
    put_array(out, values.len());
    for value in values {
        value.encode(out);
    }
}

pub fn put_string_vec(out: &mut Vec<u8>, values: &[String]) {
    put_array(out, values.len());
    for value in values {
        put_string(out, value);
    }
}

pub fn put_double_vec(out: &mut Vec<u8>, values: &[f64]) {
    put_array(out, values.len());
    for &value in values {
        put_double(out, value);
    }
}

// ── Decoding ─────────────────────────────────────────────────────────────────

/// A decode error from minicbor itself: input that is truncated or malformed
/// in a way the structural scan would already have refused.
fn decode_error(e: minicbor::decode::Error) -> ProtoError {
    ProtoError(e.to_string())
}

/// The next byte of the input, without consuming it.
fn peek(d: &Decoder<'_>) -> Result<u8, ProtoError> {
    d.input()
        .get(d.position())
        .copied()
        .ok_or_else(|| error("Truncated CBOR payload"))
}

/// The major type of the next item.
fn peek_major(d: &Decoder<'_>) -> Result<u8, ProtoError> {
    Ok(peek(d)? >> 5)
}

/// Skips one whole item.
pub fn skip(d: &mut Decoder<'_>) -> Result<(), ProtoError> {
    d.skip().map_err(decode_error)
}

/// Reads an unsigned integer of any width as a `u64`.
pub fn read_uint64(d: &mut Decoder<'_>) -> Result<u64, ProtoError> {
    if peek_major(d)? != MAJOR_UINT {
        return Err(error("Expected CBOR unsigned integer"));
    }
    d.u64().map_err(decode_error)
}

pub fn read_uint32(d: &mut Decoder<'_>) -> Result<u32, ProtoError> {
    u32::try_from(read_uint64(d)?).map_err(|_| error("CBOR integer does not fit uint32_t"))
}

pub fn read_uint8(d: &mut Decoder<'_>) -> Result<u8, ProtoError> {
    u8::try_from(read_uint64(d)?).map_err(|_| error("CBOR integer does not fit uint8_t"))
}

/// Reads an unsigned or negative integer of any width as an `i64`.
pub fn read_int64(d: &mut Decoder<'_>) -> Result<i64, ProtoError> {
    match peek_major(d)? {
        MAJOR_UINT => {
            let value = d.u64().map_err(decode_error)?;
            i64::try_from(value).map_err(|_| error("CBOR integer does not fit int64_t"))
        }
        MAJOR_NEGINT => {
            // The item encodes -1 - n; n must fit an i64 for the result to.
            let value = i128::from(d.int().map_err(decode_error)?);
            i64::try_from(value).map_err(|_| error("CBOR negative integer does not fit int64_t"))
        }
        _ => Err(error("Expected CBOR integer")),
    }
}

/// Reads an integer that must fit a C++ `int`.
pub fn read_int(d: &mut Decoder<'_>) -> Result<i32, ProtoError> {
    i32::try_from(read_int64(d)?).map_err(|_| error("CBOR integer does not fit int"))
}

/// Like [`read_int`] with the message the command payload decoders use, so a
/// value like 2^32 + 5 is refused instead of wrapping to 5.
pub fn read_int_narrowed(d: &mut Decoder<'_>) -> Result<i32, ProtoError> {
    i32::try_from(read_int64(d)?).map_err(|_| error("Integer out of range in command payload"))
}

/// Reads a float of any width (half, single or double). Simple values (null,
/// undefined, true, false) share the major type but carry no float payload and
/// are rejected, as in issue #139.
pub fn read_double(d: &mut Decoder<'_>) -> Result<f64, ProtoError> {
    match peek(d)? {
        0xF9 => {
            // Half precision; minicbor's half support is an optional feature, so widen by hand.
            let pos = d.position();
            let Some(raw) = d.input().get(pos + 1..pos + 3) else {
                return Err(error("Truncated CBOR payload"));
            };
            let value = half_to_f64(u16::from_be_bytes([raw[0], raw[1]]));
            d.set_position(pos + 3);
            Ok(value)
        }
        0xFA => d.f32().map(f64::from).map_err(decode_error),
        0xFB => d.f64().map_err(decode_error),
        _ => Err(error("Expected CBOR floating point value")),
    }
}

/// IEEE 754 binary16 to `f64` (exact: every half value is representable).
fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::from((bits >> 10) & 0x1F);
    let mantissa = f64::from(bits & 0x03FF);
    match exponent {
        0 => sign * mantissa * 2f64.powi(-24),
        31 if mantissa == 0.0 => sign * f64::INFINITY,
        31 => f64::NAN,
        _ => sign * (1024.0 + mantissa) * 2f64.powi(exponent - 25),
    }
}

/// Copies a definite-length text string. Indefinite strings and other types
/// are rejected. The C++ copies the bytes as they are; a Rust `String` cannot
/// hold invalid UTF-8, so a string with invalid UTF-8 is an error, unless a
/// [`LossyText`] scope is open on this thread: then every invalid byte becomes
/// U+FFFD, as the C++ server's ingest sanitising does (issue #56), and so does
/// every NUL. PostgreSQL cannot store a NUL in text, and the C++ server's
/// stores cut the value at the first one; a replacement keeps the rest of a
/// binary log line and lets both stores hold the same text.
pub fn read_string(d: &mut Decoder<'_>) -> Result<String, ProtoError> {
    let head = peek(d)?;
    if head >> 5 != MAJOR_TEXT || head & 0x1F == 31 {
        return Err(error("Expected definite CBOR string"));
    }
    if LOSSY.with(Cell::get).is_none() {
        return d
            .str()
            .map(str::to_owned)
            .map_err(|_| error("Invalid UTF-8 in CBOR string"));
    }
    let raw = read_definite_payload(d)?;
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text.to_owned(),
        Err(_) => {
            LOSSY.with(|state| state.set(Some(true)));
            replace_invalid_utf8(raw)
        }
    };
    if text.contains('\0') {
        LOSSY.with(|state| state.set(Some(true)));
        return Ok(text.replace('\0', "\u{FFFD}"));
    }
    Ok(text)
}

/// The bytes of a definite-length string item, without checking them, and
/// moves past it.
fn read_definite_payload<'b>(d: &mut Decoder<'b>) -> Result<&'b [u8], ProtoError> {
    let input = d.input();
    let start = d.position();
    let info = peek(d)? & 0x1F;
    let (head_len, len) = match info {
        0..=23 => (1, u64::from(info)),
        24..=27 => {
            let width = 1usize << (info - 24);
            let Some(raw) = input.get(start + 1..start + 1 + width) else {
                return Err(error("Truncated CBOR length"));
            };
            (1 + width, raw.iter().fold(0, |acc, &b| (acc << 8) | u64::from(b)))
        }
        _ => return Err(error("Invalid CBOR additional info")),
    };
    let begin = start + head_len;
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| begin.checked_add(len))
        .ok_or_else(|| error("CBOR string length exceeds payload"))?;
    let Some(payload) = input.get(begin..end) else {
        return Err(error("CBOR string length exceeds payload"));
    };
    d.set_position(end);
    Ok(payload)
}

thread_local! {
    /// `Some(replaced)` while a [`LossyText`] scope is open on this thread:
    /// `replaced` turns true once a string needed a replacement.
    static LOSSY: Cell<Option<bool>> = const { Cell::new(None) };
}

/// While alive, [`read_string`] on this thread replaces invalid UTF-8 instead
/// of failing. Scopes nest: dropping one restores the outer state. Not `Send`,
/// because the state it guards is per thread.
pub(crate) struct LossyText {
    outer: Option<bool>,
    _per_thread: PhantomData<*const ()>,
}

impl LossyText {
    pub(crate) fn begin() -> Self {
        let outer = LOSSY.with(|state| state.replace(Some(false)));
        Self {
            outer,
            _per_thread: PhantomData,
        }
    }

    /// True when a string read in this scope held invalid UTF-8.
    pub(crate) fn replaced(&self) -> bool {
        LOSSY.with(Cell::get) == Some(true)
    }
}

impl Drop for LossyText {
    fn drop(&mut self) {
        let replaced_here = self.replaced();
        // An outer scope also learns that something was replaced inside it.
        let restored = self.outer.map(|outer| outer || replaced_here);
        LOSSY.with(|state| state.set(restored));
    }
}

/// Copies a definite-length byte string. Indefinite strings and other types are rejected.
pub fn read_bytes(d: &mut Decoder<'_>) -> Result<Vec<u8>, ProtoError> {
    let head = peek(d)?;
    if head >> 5 != MAJOR_BYTES || head & 0x1F == 31 {
        return Err(error("Expected definite CBOR byte string"));
    }
    d.bytes().map(<[u8]>::to_vec).map_err(decode_error)
}

pub fn read_bool(d: &mut Decoder<'_>) -> Result<bool, ProtoError> {
    match peek(d)? {
        0xF4 | 0xF5 => d.bool().map_err(decode_error),
        _ => Err(error("Expected CBOR bool")),
    }
}

/// A CBOR array being read element by element.
///
/// C++ decoders take "an array of at least N elements" and ignore the rest.
/// This walks definite and indefinite arrays alike: read the known elements
/// with [`Seq::field`] / [`Seq::optional`], then call [`Seq::finish`] to skip
/// whatever a newer peer appended. Nothing is allocated from the declared count.
pub struct Seq {
    /// Elements still to be handed out; `None` for an indefinite-length array.
    remaining: Option<u64>,
    /// An indefinite array whose break byte has been consumed.
    ended: bool,
    /// The error for a value that is not an array or has too few elements.
    shape: &'static str,
}

impl Seq {
    /// Opens an array at the decoder's position. `min` is the number of
    /// required elements; fewer, or a non-array, fails with `shape`. (An
    /// indefinite array cannot be counted ahead, so it fails when a required
    /// element turns out to be missing.)
    pub fn open(d: &mut Decoder<'_>, min: u64, shape: &'static str) -> Result<Self, ProtoError> {
        if peek_major(d)? != MAJOR_ARRAY {
            return Err(error(shape));
        }
        let remaining = d.array().map_err(decode_error)?;
        if remaining.is_some_and(|n| n < min) {
            return Err(error(shape));
        }
        Ok(Self {
            remaining,
            ended: false,
            shape,
        })
    }

    /// Whether another element follows; if so the caller must read exactly one item.
    fn advance(&mut self, d: &mut Decoder<'_>) -> Result<bool, ProtoError> {
        match &mut self.remaining {
            Some(0) => Ok(false),
            Some(n) => {
                *n -= 1;
                Ok(true)
            }
            None if self.ended => Ok(false),
            None if peek(d)? == BREAK => {
                d.set_position(d.position() + 1);
                self.ended = true;
                Ok(false)
            }
            None => Ok(true),
        }
    }

    /// Whether at least `n` more elements remain (the C++ `cbor_array_size(item) >= k`
    /// checks for fields that only exist as a group). An indefinite array is
    /// counted by scanning ahead on a copy of the decoder.
    pub fn at_least(&self, d: &Decoder<'_>, n: u64) -> Result<bool, ProtoError> {
        match self.remaining {
            Some(remaining) => Ok(remaining >= n),
            None if self.ended => Ok(n == 0),
            None => {
                let mut probe = d.clone();
                for _ in 0..n {
                    if peek(&probe)? == BREAK {
                        return Ok(false);
                    }
                    skip(&mut probe)?;
                }
                Ok(true)
            }
        }
    }

    /// Reads the next element, which must exist.
    pub fn field<T>(
        &mut self,
        d: &mut Decoder<'_>,
        read: impl FnOnce(&mut Decoder<'_>) -> Result<T, ProtoError>,
    ) -> Result<T, ProtoError> {
        self.optional(d, read)?.ok_or_else(|| error(self.shape))
    }

    /// Reads the next element if the array has one (an appended field).
    pub fn optional<T>(
        &mut self,
        d: &mut Decoder<'_>,
        read: impl FnOnce(&mut Decoder<'_>) -> Result<T, ProtoError>,
    ) -> Result<Option<T>, ProtoError> {
        if self.advance(d)? { read(d).map(Some) } else { Ok(None) }
    }

    /// Skips the elements this build does not know, including nested ones.
    pub fn finish(mut self, d: &mut Decoder<'_>) -> Result<(), ProtoError> {
        while self.advance(d)? {
            skip(d)?;
        }
        Ok(())
    }
}

/// Reads an array of text strings.
pub fn read_string_vec(d: &mut Decoder<'_>) -> Result<Vec<String>, ProtoError> {
    let mut seq = Seq::open(d, 0, "Expected CBOR array")?;
    let mut out = Vec::new();
    while let Some(value) = seq.optional(d, read_string)? {
        out.push(value);
    }
    Ok(out)
}

/// Reads an array of `Wire` values (`read_vector` in the C++).
pub fn read_vec<T: Wire>(d: &mut Decoder<'_>) -> Result<Vec<T>, ProtoError> {
    let mut seq = Seq::open(d, 0, "Expected CBOR array")?;
    // Not pre-sized: the declared count is untrusted.
    let mut out = Vec::new();
    while let Some(value) = seq.optional(d, T::decode)? {
        out.push(value);
    }
    Ok(out)
}

/// Reads an array of floats of any width (`read_double_vector` in the C++).
pub fn read_double_vec(d: &mut Decoder<'_>) -> Result<Vec<f64>, ProtoError> {
    let mut seq = Seq::open(d, 0, "Expected CBOR array of doubles")?;
    let mut out = Vec::new();
    while let Some(value) = seq.optional(d, read_double)? {
        out.push(value);
    }
    Ok(out)
}
