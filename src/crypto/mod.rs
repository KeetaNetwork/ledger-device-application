//! Cryptographic utilities for the Keeta Ledger app

mod address;
mod kdf;
mod params;
mod signature;

// Always available
pub use address::{compress_pubkey, generate_address, MAX_ADDRESS_LEN};
pub use kdf::{combine_seed_and_index, derive_private_key, KdfError};
pub use params::Algorithm;
pub use signature::{der_to_raw_signature, normalize_low_s, SignatureError};

// Device-only exports (use Ledger SDK)
#[cfg(feature = "device")]
pub use kdf::{derive_keeta_seed, parse_index, KEETA_SEED_PATH};
