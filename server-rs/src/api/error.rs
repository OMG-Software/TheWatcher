//! How a handler fails, and what the client is told (`respond_to_exception`,
//! `send_error` and `send_internal_error` of `server/api.cpp`).
//!
//! The one error shape of the API is `{"error": "<message>"}` with a status:
//!   400 malformed or out-of-range input   401 not signed in
//!   403 signed in but not allowed         404 unknown id
//!   409 conflict with existing data       415 body is not JSON
//!   500 server fault (generic message; the cause is logged)

use crate::json::JsonError;
use crate::store::StoreError;
use crate::validation::ValidationError;

use super::request::Request;
use super::response::Response;

/// What a route handler returns: `Ok` when it filled in the response, `Err`
/// when it failed and the framework must write the error response.
pub type HandlerResult = Result<(), ApiError>;

/// A failure inside a handler. `?` converts the errors handlers meet
/// ([`ValidationError`], [`JsonError`], [`StoreError`]) with the C++ mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// 400 with the message: a malformed body (JSON error) or a failed validation.
    BadRequest(String),
    /// 415 with the message: a JSON body arrived with another Content-Type.
    UnsupportedMediaType(String),
    /// 409 "an entry with this name already exists": a uniqueness violation from the store.
    UniqueViolation,
    /// Any other status with its own `{"error": message}` (401, 403, 404, 409, ...).
    Status(u16, String),
    /// 500 "internal error": a storage or runtime fault. The cause is logged,
    /// never sent.
    Internal(String),
}

impl ApiError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self::Status(status, message.into())
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Status(401, message.into())
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Status(403, message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::Status(404, message.into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Status(409, message.into())
    }

    pub fn internal(cause: impl std::fmt::Display) -> Self {
        Self::Internal(cause.to_string())
    }

    /// Writes the response for this failure. A fault is logged with the
    /// request that hit it.
    pub fn write(&self, request: &Request, response: &mut Response) {
        match self {
            Self::UnsupportedMediaType(message) => response.set_error(415, message),
            Self::BadRequest(message) => response.set_error(400, message),
            Self::UniqueViolation => response.set_error(409, "an entry with this name already exists"),
            Self::Status(status, message) => response.set_error(*status, message),
            Self::Internal(cause) => {
                // The path is quoted: it is percent-decoded client text.
                log::warn!("{} {:?} failed: {cause}", request.method, request.path);
                response.set_error(500, "internal error");
            }
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(message) | Self::UnsupportedMediaType(message) | Self::Status(_, message) => {
                f.write_str(message)
            }
            Self::UniqueViolation => f.write_str("an entry with this name already exists"),
            Self::Internal(cause) => write!(f, "internal error: {cause}"),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<ValidationError> for ApiError {
    fn from(error: ValidationError) -> Self {
        Self::BadRequest(error.0)
    }
}

impl From<JsonError> for ApiError {
    fn from(error: JsonError) -> Self {
        Self::BadRequest(error.0)
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::UniqueViolation(_) => Self::UniqueViolation,
            StoreError::Failed(cause) => Self::Internal(cause),
        }
    }
}

impl From<crate::sodium::SodiumError> for ApiError {
    fn from(error: crate::sodium::SodiumError) -> Self {
        Self::Internal(error.0)
    }
}
