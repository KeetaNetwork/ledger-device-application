//! Transport trait for Ledger communication
//!
//! Defines the interface for different transport implementations (USB, Bluetooth, etc.)

use crate::apdu::{ApduCommand, ApduResponse};
use crate::error::LedgerResult;

/// Ledger transport trait
///
/// Implementations handle the low-level communication with the device.
pub trait Transport {
    /// Send an APDU command and receive a response
    fn exchange(&self, command: &ApduCommand) -> LedgerResult<ApduResponse>;

    /// Close the transport connection
    fn close(&mut self) -> LedgerResult<()>;
}

/// Maximum APDU data size
pub const MAX_APDU_SIZE: usize = 255;

/// Ledger vendor ID
pub const LEDGER_VENDOR_ID: u16 = 0x2C97;

/// Known Ledger product IDs
pub mod product_ids {
    pub const NANO_S: u16 = 0x1011;
    pub const NANO_X: u16 = 0x4011;
    pub const NANO_SP: u16 = 0x5011;
    pub const STAX: u16 = 0x6011;
    pub const FLEX: u16 = 0x7011;
}

/// HID usage page for Ledger devices
pub const LEDGER_USAGE_PAGE: u16 = 0xFFA0;

/// Split data into chunks for multi-part APDU commands
pub fn chunk_data(data: &[u8], max_chunk_size: usize) -> Vec<&[u8]> {
    data.chunks(max_chunk_size).collect()
}
