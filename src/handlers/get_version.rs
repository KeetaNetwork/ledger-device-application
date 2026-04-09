//! GET_VERSION command handler (INS 0x01)
//!
//! Returns the application version and capabilities.
//!
//! ## Request
//! - P1: 0x00 (unused)
//! - P2: 0x00 (unused)
//! - Data: None
//!
//! ## Response (4 bytes, Ethereum-style)
//! - Flags (1 byte):
//!   - Bit 0: Blind signing enabled
//!   - Bit 1-7: Reserved
//! - Major version (1 byte)
//! - Minor version (1 byte)
//! - Patch version (1 byte)

use crate::settings::is_blind_signing_enabled;
use ledger_device_sdk::io::{Comm, Reply};

/// Application version
pub const VERSION_MAJOR: u8 = 0;
pub const VERSION_MINOR: u8 = 1;
pub const VERSION_PATCH: u8 = 0;

/// Capability flags
const FLAG_BLIND_SIGNING_ENABLED: u8 = 0x01;

/// Handle GET_VERSION command
pub fn handler_get_version(comm: &mut Comm) -> Result<(), Reply> {
	// Build flags byte based on app configuration
	let mut flags: u8 = 0x00;
	if is_blind_signing_enabled() {
		flags |= FLAG_BLIND_SIGNING_ENABLED;
	}

	// Append response: flags first, then version (Ethereum convention)
	comm.append(&[flags, VERSION_MAJOR, VERSION_MINOR, VERSION_PATCH]);

	Ok(())
}
