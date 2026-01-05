//! # Keeta Network Ledger Integration
//!
//! This crate provides host-side communication with Ledger hardware wallets
//! running the Keeta Network application.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────┐     APDU      ┌─────────────────────┐
//! │   Your Application  │ ◄──────────► │   Ledger Device     │
//! │                     │    USB/BLE    │   (runs device/)    │
//! │  keetanetwork-ledger│               │                     │
//! └─────────────────────┘               └─────────────────────┘
//! ```
//!
//! ## Features
//!
//! - `usb` (default): USB HID transport via hidapi
//! - `async`: Async transport support via tokio
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use keetanetwork_ledger::{LedgerDevice, Algorithm};
//!
//! // Connect to Ledger
//! let device = LedgerDevice::connect()?;
//!
//! // Get address
//! let address = device.get_address(
//!     "m/44'/9999'/0'/0/0",
//!     Algorithm::Secp256k1,
//!     true, // display on device
//! )?;
//!
//! println!("Address: {}", address.address);
//! ```
//!
//! ## Device Application
//!
//! The Ledger device application source code is in the `device/` subdirectory.
//! See `device/README.md` for building and installing the device app.

pub mod apdu;
pub mod error;
pub mod transport;
pub mod types;

#[cfg(feature = "usb")]
pub mod usb;

// Re-exports
pub use apdu::{ApduCommand, ApduResponse};
pub use error::LedgerError;
pub use types::{Algorithm, DeviceInfo, KeetaAddress, SigningOptions};

#[cfg(feature = "usb")]
pub use usb::LedgerDevice;
