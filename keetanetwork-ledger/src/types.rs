//! Type definitions for Ledger communication

/// Supported cryptographic algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// ECDSA with secp256k1 curve
    #[default]
    Secp256k1 = 0x00,
    /// Ed25519 Edwards curve
    Ed25519 = 0x01,
    /// ECDSA with secp256r1 curve (NIST P-256)
    Secp256r1 = 0x06,
}

impl Algorithm {
    /// Get the byte representation for APDU
    pub fn as_byte(&self) -> u8 {
        *self as u8
    }

    /// Get public key size for this algorithm
    pub fn public_key_size(&self) -> usize {
        match self {
            Algorithm::Secp256k1 => 33,
            Algorithm::Ed25519 => 32,
            Algorithm::Secp256r1 => 33,
        }
    }
}

impl TryFrom<u8> for Algorithm {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Algorithm::Secp256k1),
            0x01 => Ok(Algorithm::Ed25519),
            0x06 => Ok(Algorithm::Secp256r1),
            _ => Err(()),
        }
    }
}

/// Signing options
#[derive(Debug, Clone, Copy, Default)]
pub struct SigningOptions {
    /// Skip pre-hashing (input is already 32-byte hash)
    pub raw: bool,
    /// Use SHA2-256 for certificate signing
    pub for_cert: bool,
}

impl SigningOptions {
    /// Convert to P2 byte for APDU
    pub fn as_byte(&self) -> u8 {
        let mut byte = 0u8;
        if self.raw {
            byte |= 0x01;
        }
        if self.for_cert {
            byte |= 0x02;
        }
        byte
    }
}

/// Device information
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    /// Application version (major, minor, patch)
    pub version: (u8, u8, u8),
    /// Device flags
    pub flags: u8,
}

impl DeviceInfo {
    /// Check if blind signing is enabled
    pub fn blind_signing_enabled(&self) -> bool {
        (self.flags & 0x01) != 0
    }

    /// Get version as string
    pub fn version_string(&self) -> String {
        format!("{}.{}.{}", self.version.0, self.version.1, self.version.2)
    }
}

/// Keeta address with associated public key
#[derive(Debug, Clone)]
pub struct KeetaAddress {
    /// Raw public key bytes
    pub public_key: Vec<u8>,
    /// Formatted Keeta address (keeta_...)
    pub address: String,
    /// Algorithm used
    pub algorithm: Algorithm,
}

/// Signature result
#[derive(Debug, Clone)]
pub struct Signature {
    /// Raw signature bytes (64 bytes, r || s)
    pub bytes: Vec<u8>,
    /// Algorithm used
    pub algorithm: Algorithm,
}

impl Signature {
    /// Get R component (first 32 bytes)
    pub fn r(&self) -> &[u8] {
        &self.bytes[..32]
    }

    /// Get S component (last 32 bytes)
    pub fn s(&self) -> &[u8] {
        &self.bytes[32..]
    }

    /// Convert to hex string
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes)
    }
}
