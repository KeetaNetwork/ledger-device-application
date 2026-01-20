//! Cryptographic utilities for the Keeta Ledger app

mod kdf;

// Always available
pub use kdf::{combine_seed_and_index, derive_private_key, Algorithm, KdfError};

// Device-only exports (use Ledger SDK)
#[cfg(feature = "device")]
pub use kdf::{derive_keeta_seed, parse_index, KEETA_SEED_PATH};
