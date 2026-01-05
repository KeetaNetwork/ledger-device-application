//! ASN.1 DER Parser for Keeta Network Blocks
//!
//! A minimal, no_std compatible DER decoder optimized for Ledger devices.
//! Zero-copy design - returns slices into the input buffer.

mod der;
mod keeta_block;
mod display;

pub use der::{DerError, DerParser, Tag, TagClass};
pub use keeta_block::{KeetaBlock, BlockHeader, Operation, TransferOp};
pub use display::DisplayFormatter;
