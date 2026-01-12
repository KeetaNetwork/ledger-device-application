//! Keeta Network Ledger Application
//!
//! This application provides secure key management and transaction signing
//! for the Keeta Network blockchain on Ledger hardware wallets.
//!
//! Supported devices: Nano S+, Nano X, Stax, Flex

#![no_std]
#![no_main]

mod handlers;

use handlers::get_version::handler_get_version;
use ledger_device_sdk::io::{ApduHeader, Comm, Reply, StatusWords};

// Set up the panic handler for the Ledger embedded environment
ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

/// APDU Class byte for Keeta application
pub const CLA: u8 = 0xE0;

/// App name for display (forces rodata section creation), I may remove later
#[used]
static APP_NAME: &[u8] = b"Keeta Network";

/// APDU Instructions
#[repr(u8)]
pub enum Ins {
    GetVersion = 0x01,
}

impl TryFrom<ApduHeader> for Ins {
    type Error = StatusWords;

    fn try_from(header: ApduHeader) -> Result<Self, Self::Error> {
        match header.ins {
            0x01 => Ok(Ins::GetVersion),
            _ => Err(StatusWords::BadIns),
        }
    }
}

/// Application entry point
#[unsafe(no_mangle)]
extern "C" fn sample_main() {
    let mut comm = Comm::new().set_expected_cla(CLA);

    loop {
        let ins: Ins = comm.next_command();
        let result = handle_apdu(&mut comm, &ins);

        match result {
            Ok(()) => comm.reply_ok(),
            Err(sw) => comm.reply(sw),
        }
    }
}

fn handle_apdu(comm: &mut Comm, ins: &Ins) -> Result<(), Reply> {
    match ins {
        Ins::GetVersion => handler_get_version(comm),
    }
}
