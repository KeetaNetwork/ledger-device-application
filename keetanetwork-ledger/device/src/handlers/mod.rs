//! APDU command handlers
//!
//! Each handler module implements a specific APDU instruction.

pub mod get_version;
pub mod get_address;
pub mod sign_block;
pub mod sign_message;
