//! Error types for Ledger communication

use snafu::Snafu;

/// Errors that can occur during Ledger communication
#[derive(Debug, Snafu)]
pub enum LedgerError {
    /// Device not found
    #[snafu(display("Ledger device not found"))]
    DeviceNotFound,

    /// Connection failed
    #[snafu(display("Failed to connect to device: {message}"))]
    ConnectionFailed { message: String },

    /// Communication error
    #[snafu(display("Communication error: {message}"))]
    CommunicationError { message: String },

    /// Device returned an error status
    #[snafu(display("Device error: {status} (0x{status:04X})"))]
    DeviceError { status: u16 },

    /// User rejected the operation
    #[snafu(display("User rejected the operation"))]
    UserRejected,

    /// Invalid response from device
    #[snafu(display("Invalid response: {message}"))]
    InvalidResponse { message: String },

    /// Invalid derivation path
    #[snafu(display("Invalid derivation path: {path}"))]
    InvalidPath { path: String },

    /// Operation timeout
    #[snafu(display("Operation timed out"))]
    Timeout,

    /// App not open on device
    #[snafu(display("Keeta app not open on device"))]
    AppNotOpen,

    /// Unsupported operation
    #[snafu(display("Unsupported operation: {operation}"))]
    Unsupported { operation: String },
}

impl LedgerError {
    /// Create error from APDU status word
    pub fn from_status(sw: u16) -> Self {
        match sw {
            0x6985 => LedgerError::UserRejected,
            0x6A80 => LedgerError::InvalidResponse {
                message: "Invalid data".to_string(),
            },
            0x6A86 => LedgerError::InvalidResponse {
                message: "Invalid P1/P2".to_string(),
            },
            0x6B00 => LedgerError::InvalidPath {
                path: "Invalid derivation path".to_string(),
            },
            0x6D00 => LedgerError::AppNotOpen,
            0x6E00 => LedgerError::AppNotOpen,
            _ => LedgerError::DeviceError { status: sw },
        }
    }
}

/// Result type for Ledger operations
pub type LedgerResult<T> = Result<T, LedgerError>;
