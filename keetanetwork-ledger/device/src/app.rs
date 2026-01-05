//! Main application logic and APDU command dispatcher

use alloc::vec::Vec;
use ledger_device_sdk::buttons::ButtonEvent;
use ledger_device_sdk::io::{Comm, Reply, StatusWords};

use crate::handlers::{
    get_address::handle_get_address,
    get_version::handle_get_version,
    sign_block::handle_sign_block,
    sign_message::handle_sign_message,
};
use crate::settings::AppSettings;
use crate::ui::home::show_home;

/// APDU Class byte for Keeta application
pub const CLA: u8 = 0xE0;

/// APDU Instruction codes
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Instruction {
    /// Get application version and capabilities
    GetVersion = 0x01,
    /// Derive and return public key/address
    GetAddress = 0x02,
    /// Sign a Keeta block (with clear signing)
    SignBlock = 0x03,
    /// Sign an arbitrary message (with prefix)
    SignMessage = 0x04,
    /// ECIES decryption operation
    Decrypt = 0x05,
    /// Get raw public key bytes
    GetPublicKey = 0x06,
    /// Get application settings
    GetSettings = 0x07,
    /// Verify address on device screen
    VerifyAddress = 0x08,
}

impl TryFrom<u8> for Instruction {
    type Error = StatusWords;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Instruction::GetVersion),
            0x02 => Ok(Instruction::GetAddress),
            0x03 => Ok(Instruction::SignBlock),
            0x04 => Ok(Instruction::SignMessage),
            0x05 => Ok(Instruction::Decrypt),
            0x06 => Ok(Instruction::GetPublicKey),
            0x07 => Ok(Instruction::GetSettings),
            0x08 => Ok(Instruction::VerifyAddress),
            _ => Err(StatusWords::BadIns),
        }
    }
}

/// Supported cryptographic algorithms
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Algorithm {
    /// ECDSA with secp256k1 curve (Bitcoin-compatible)
    #[default]
    Secp256k1 = 0x00,
    /// Ed25519 Edwards curve digital signatures
    Ed25519 = 0x01,
    /// ECDSA with secp256r1 curve (NIST P-256)
    Secp256r1 = 0x06,
}

impl TryFrom<u8> for Algorithm {
    type Error = StatusWords;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Algorithm::Secp256k1),
            0x01 => Ok(Algorithm::Ed25519),
            0x06 => Ok(Algorithm::Secp256r1),
            _ => Err(StatusWords::BadP1P2),
        }
    }
}

impl Algorithm {
    /// Get the public key size for this algorithm
    pub fn public_key_size(&self) -> usize {
        match self {
            Algorithm::Secp256k1 => 33, // Compressed
            Algorithm::Ed25519 => 32,   // Raw
            Algorithm::Secp256r1 => 33, // Compressed
        }
    }

    /// Get the signature size for this algorithm
    pub fn signature_size(&self) -> usize {
        64 // All algorithms produce 64-byte raw signatures
    }
}

/// Signing options passed via P2 parameter
#[derive(Debug, Clone, Copy, Default)]
pub struct SigningOptions {
    /// Skip pre-hashing, assume input is already 32-byte hash
    pub raw: bool,
    /// Use SHA2-256 for certificate signing (default is SHA3-256)
    pub for_cert: bool,
}

impl From<u8> for SigningOptions {
    fn from(p2: u8) -> Self {
        SigningOptions {
            raw: (p2 & 0x01) != 0,
            for_cert: (p2 & 0x02) != 0,
        }
    }
}

/// Main application state
pub struct KeetaApp {
    /// Application settings
    pub settings: AppSettings,
    /// Buffer for chunked data reception
    pub data_buffer: Vec<u8>,
    /// Current state for multi-part operations
    pub state: AppState,
}

/// Application state for multi-part operations
#[derive(Debug, Clone, Default)]
pub enum AppState {
    #[default]
    Idle,
    /// Receiving chunked block data for signing
    ReceivingBlock {
        algorithm: Algorithm,
        path: [u32; 5],
        options: SigningOptions,
    },
    /// Receiving chunked message data for signing
    ReceivingMessage {
        algorithm: Algorithm,
        path: [u32; 5],
        options: SigningOptions,
    },
    /// Receiving encrypted data for decryption
    ReceivingEncrypted {
        algorithm: Algorithm,
        path: [u32; 5],
    },
}

impl KeetaApp {
    /// Create a new application instance
    pub fn new() -> Self {
        KeetaApp {
            settings: AppSettings::load(),
            data_buffer: Vec::with_capacity(512),
            state: AppState::Idle,
        }
    }

    /// Show the home screen
    pub fn show_home_screen(&self) {
        show_home(&self.settings);
    }

    /// Handle button events
    pub fn handle_button(&mut self, button: ButtonEvent) {
        // Handle button presses for navigation
        // This is mainly used for settings menu on Nano devices
        match button {
            ButtonEvent::BothButtonsRelease => {
                // Enter settings or confirm action
            }
            _ => {}
        }
    }

    /// Main APDU command dispatcher
    pub fn handle_apdu(&mut self, comm: &mut Comm, ins: u8) -> Result<(), Reply> {
        // Verify CLA byte
        let apdu = comm.get_apdu_metadata();
        if apdu.cla != CLA {
            return Err(StatusWords::BadCla.into());
        }

        // Parse instruction
        let instruction = Instruction::try_from(ins)?;

        // Dispatch to appropriate handler
        match instruction {
            Instruction::GetVersion => handle_get_version(comm),
            Instruction::GetAddress => handle_get_address(self, comm),
            Instruction::SignBlock => handle_sign_block(self, comm),
            Instruction::SignMessage => handle_sign_message(self, comm),
            Instruction::Decrypt => {
                // TODO: Implement decryption
                Err(StatusWords::BadIns.into())
            }
            Instruction::GetPublicKey => {
                // Similar to GetAddress but without formatting
                handle_get_address(self, comm)
            }
            Instruction::GetSettings => {
                // Return current settings
                let settings_byte = self.settings.to_byte();
                comm.append(&[settings_byte]);
                Ok(())
            }
            Instruction::VerifyAddress => {
                // Force display address for verification
                handle_get_address(self, comm)
            }
        }
    }

    /// Clear the data buffer and reset state
    pub fn reset(&mut self) {
        self.data_buffer.clear();
        self.state = AppState::Idle;
    }
}
