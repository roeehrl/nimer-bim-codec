//! Structured errors returned by `nimer-bim-codec`.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidCfbf,
    EncryptedOrProtectedFile,
    CorruptPagedStream,
    UnsupportedWriteVersion,
    OpaqueMutationRefused,
    VerificationFailed,
    LimitExceeded,
    InvalidInput,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BimError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl BimError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn invalid_cfbf(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidCfbf, msg)
    }

    pub fn encrypted(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::EncryptedOrProtectedFile, msg)
    }

    pub fn corrupt_stream(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::CorruptPagedStream, msg)
    }

    pub fn unsupported_write_version(year: u16) -> Self {
        Self::new(
            ErrorCode::UnsupportedWriteVersion,
            format!(
                "Direct binary write is disabled for format year {year}; read and open-format export remain available"
            ),
        )
    }

    pub fn opaque_refused(id: impl Into<String>) -> Self {
        Self::new(
            ErrorCode::OpaqueMutationRefused,
            format!("Partial mutation refused for opaque element {}", id.into()),
        )
    }

    pub fn verification_failed(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::VerificationFailed, msg)
    }

    pub fn limit_exceeded(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::LimitExceeded, msg)
    }

    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, msg)
    }
}

impl fmt::Display for BimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)?;
        if let Some(d) = &self.detail {
            write!(f, " ({d})")?;
        }
        Ok(())
    }
}

impl std::error::Error for BimError {}

pub type BimResult<T> = Result<T, BimError>;
