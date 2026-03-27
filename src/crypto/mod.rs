mod address;
pub mod ecies;
mod kdf;
mod params;
mod signature;

pub use address::{compress_pubkey, generate_address, MAX_ADDRESS_LEN};
pub use ecies::{EciesError, ECIES_OVERHEAD, MAX_ECIES_BUFFER};
#[cfg(feature = "device")]
pub use ecies::ecies_decrypt;
pub use kdf::{combine_seed_and_index, derive_private_key, sha3_impl::Sha3Hasher, KdfError};
pub use zeroize::Zeroizing;
pub use params::Algorithm;
pub use signature::{der_to_raw_signature, SignatureError, MAX_DER_SIG_LEN};

#[cfg(feature = "device")]
pub use kdf::{derive_keeta_seed, parse_index, KEETA_SEED_PATH};
