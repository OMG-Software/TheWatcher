//! CBOR read/write helpers and the SEC-03 structural pre-validation (port of
//! `validate_cbor_item` / `validate_cbor_structure` in `common/protocol.hpp`).

use super::ProtoError;

/// Structural scan of a whole CBOR payload before it is decoded: rejects
/// truncation, invalid headers, nesting deeper than 8, a definite container
/// whose declared count cannot fit in the remaining bytes, and trailing bytes.
pub fn validate_structure(_bytes: &[u8]) -> Result<(), ProtoError> {
    todo!("proto workstream")
}
