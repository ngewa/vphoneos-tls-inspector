//! Definisi error terstruktur untuk vti-core (Phase 1 Read-Only).

use std::fmt;
use std::io;

/// Kesalahan terstruktur selama pemindaian diagnostik maupun operasi Controlled Patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtiError {
    PermissionDenied(String),
    NotFound(String),
    Io(String),
    Parse(String),
    Cancelled,
    InvalidInput(String),
    UnauthorizedMode(String),
    PolicyViolation(String),
    HashConflict(String),
    ValidationFailed(String),
    RollbackFailed(String),
}

impl VtiError {
    pub fn from_io(context: &str, err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::PermissionDenied => {
                VtiError::PermissionDenied(format!("{}: izin ditolak ({})", context, err))
            }
            io::ErrorKind::NotFound => {
                VtiError::NotFound(format!("{}: tidak ditemukan ({})", context, err))
            }
            _ => VtiError::Io(format!("{}: kesalahan I/O ({})", context, err)),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            VtiError::PermissionDenied(_) => "PERMISSION_DENIED",
            VtiError::NotFound(_) => "NOT_FOUND",
            VtiError::Io(_) => "IO_ERROR",
            VtiError::Parse(_) => "PARSE_ERROR",
            VtiError::Cancelled => "CANCELLED",
            VtiError::InvalidInput(_) => "INVALID_INPUT",
            VtiError::UnauthorizedMode(_) => "UNAUTHORIZED_MODE",
            VtiError::PolicyViolation(_) => "POLICY_VIOLATION",
            VtiError::HashConflict(_) => "HASH_CONFLICT",
            VtiError::ValidationFailed(_) => "VALIDATION_FAILED",
            VtiError::RollbackFailed(_) => "ROLLBACK_FAILED",
        }
    }
}

impl fmt::Display for VtiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VtiError::PermissionDenied(s)
            | VtiError::NotFound(s)
            | VtiError::Io(s)
            | VtiError::Parse(s)
            | VtiError::InvalidInput(s)
            | VtiError::UnauthorizedMode(s)
            | VtiError::PolicyViolation(s)
            | VtiError::HashConflict(s)
            | VtiError::ValidationFailed(s)
            | VtiError::RollbackFailed(s) => write!(f, "{}", s),
            VtiError::Cancelled => write!(f, "Pemindaian dibatalkan oleh pengguna"),
        }
    }
}

impl std::error::Error for VtiError {}
