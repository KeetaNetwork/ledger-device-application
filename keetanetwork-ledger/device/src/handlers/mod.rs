//! APDU command handlers
//!
//! Each handler module implements a specific APDU instruction.

pub mod get_version;
pub mod get_public_key;
pub mod sign_tx;
