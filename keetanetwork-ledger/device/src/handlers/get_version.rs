//! GET_VERSION command handler (INS 0x01)
//!
//! Returns the application version and capabilities.
//!
//! ## Request
//! - P1: 0x00 (unused)
//! - P2: 0x00 (unused)
//! - Data: None
//!
//! ## Response
//! - Major version (1 byte)
//! - Minor version (1 byte)
//! - Patch version (1 byte)
//! - Flags (1 byte):
//!   - Bit 0: Blind signing enabled
//!   - Bit 1: Debug mode
//!   - Bit 2-7: Reserved

use ledger_device_sdk::io::{Comm, Reply};

/// Application version
pub const VERSION_MAJOR: u8 = 0;
pub const VERSION_MINOR: u8 = 1;
pub const VERSION_PATCH: u8 = 0;

/// Handle GET_VERSION command
pub fn handler_get_version(comm: &mut Comm) -> Result<(), Reply> {
    // Build version response
    let flags: u8 = 0x00; // No special flags set

    // Append version info to response
    comm.append(&[VERSION_MAJOR, VERSION_MINOR, VERSION_PATCH, flags]);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_constants() {
        assert_eq!(VERSION_MAJOR, 0);
        assert_eq!(VERSION_MINOR, 1);
        assert_eq!(VERSION_PATCH, 0);
    }
}
