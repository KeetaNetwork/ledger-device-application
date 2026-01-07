//! Keeta Network Ledger Application
//!
//! This application provides secure key management and transaction signing
//! for the Keeta Network blockchain on Ledger hardware wallets.
//!
//! Supported devices: Nano S+, Nano X, Stax, Flex
//! Supported algorithms: secp256k1, Ed25519, secp256r1

#![no_std]
#![no_main]

extern crate alloc;

mod crypto;
mod handlers;
mod parser;

use handlers::{
    get_public_key::handler_get_public_key,
    get_version::handler_get_version,
    sign_tx::handler_sign_tx,
};
use ledger_device_sdk::io::{ApduHeader, Comm, Reply, StatusWords};

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

/// APDU Class byte for Keeta application
pub const CLA: u8 = 0xE0;

/// APDU Instructions
#[repr(u8)]
pub enum Ins {
    GetVersion = 0x01,
    GetAddress = 0x02,
    SignBlock = 0x03,
    SignMessage = 0x04,
    GetPublicKey = 0x06,
}

impl TryFrom<ApduHeader> for Ins {
    type Error = StatusWords;

    fn try_from(header: ApduHeader) -> Result<Self, Self::Error> {
        match header.ins {
            0x01 => Ok(Ins::GetVersion),
            0x02 => Ok(Ins::GetAddress),
            0x03 => Ok(Ins::SignBlock),
            0x04 => Ok(Ins::SignMessage),
            0x06 => Ok(Ins::GetPublicKey),
            _ => Err(StatusWords::BadIns),
        }
    }
}

/// Supported cryptographic algorithms
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Algorithm {
    #[default]
    Secp256k1 = 0x00,
    Ed25519 = 0x01,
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

/// Transaction signing context
pub struct TxContext {
    pub raw_tx: [u8; 512],
    pub raw_tx_len: usize,
    pub path: [u32; 5],
    pub algorithm: Algorithm,
}

impl Default for TxContext {
    fn default() -> Self {
        TxContext {
            raw_tx: [0u8; 512],
            raw_tx_len: 0,
            path: [0u32; 5],
            algorithm: Algorithm::default(),
        }
    }
}

/// Application entry point
#[no_mangle]
extern "C" fn sample_main() {
    let mut comm = Comm::new().set_expected_cla(CLA);
    let mut tx_ctx = TxContext::default();

    loop {
        let ins: Ins = comm.next_command();
        let result = handle_apdu(&mut comm, &ins, &mut tx_ctx);

        match result {
            Ok(()) => comm.reply_ok(),
            Err(sw) => comm.reply(sw),
        }
    }
}

fn handle_apdu(comm: &mut Comm, ins: &Ins, tx_ctx: &mut TxContext) -> Result<(), Reply> {
    match ins {
        Ins::GetVersion => handler_get_version(comm),
        Ins::GetAddress | Ins::GetPublicKey => {
            let header = comm.get_apdu_metadata();
            let display = header.p1 != 0;
            handler_get_public_key(comm, display, tx_ctx)
        }
        Ins::SignBlock | Ins::SignMessage => {
            handler_sign_tx(comm, tx_ctx)
        }
    }
}
