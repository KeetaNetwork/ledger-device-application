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

mod app;
mod handlers;
mod crypto;
mod ui;
mod utils;
mod settings;

use app::KeetaApp;
use ledger_device_sdk::io::{ApduHeader, Comm, Event, Reply};

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

/// Application entry point
#[no_mangle]
extern "C" fn sample_main() {
    let mut comm = Comm::new();
    let mut app = KeetaApp::new();

    // Display app home screen
    app.show_home_screen();

    loop {
        match comm.next_event() {
            Event::Button(button) => {
                app.handle_button(button);
            }
            Event::Command(ins) => {
                let result = app.handle_apdu(&mut comm, ins);
                match result {
                    Ok(()) => comm.reply_ok(),
                    Err(sw) => comm.reply(sw),
                }
            }
            _ => {}
        }
    }
}
