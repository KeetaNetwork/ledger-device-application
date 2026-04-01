//! Keeta Network Ledger Application
//!
//! This application provides secure key management and transaction signing
//! for the Keeta Network blockchain on Ledger hardware wallets.
//!
//! Supported devices: Nano S+, Nano X, Stax, Flex

#![cfg_attr(feature = "device", no_std)]
#![cfg_attr(feature = "device", no_main)]

mod constants;
mod crypto;
pub use crypto::Algorithm;

// Only include device-specific modules when building for device
#[cfg(feature = "device")]
mod handlers;

#[cfg(feature = "device")]
pub mod settings;

// ============================================================================
// Device-only code
// ============================================================================

#[cfg(feature = "device")]
mod device {
	use super::handlers::decrypt_message::handler_decrypt_message;
	use super::handlers::get_public_key::handler_get_public_key;
	use super::handlers::get_version::handler_get_version;
	use super::handlers::provide_token_info::handler_provide_token_info;
	use super::handlers::sign_block::handler_sign_block;
	use super::handlers::sign_message::handler_sign_message;
	use super::settings::get_settings;
	use ledger_device_sdk::include_gif;
	use ledger_device_sdk::io::{ApduHeader, Comm, Reply, StatusWords};
	use ledger_device_sdk::nbgl::{init_comm, NbglGlyph, NbglHomeAndSettings};

	ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

	/// APDU Class byte for Keeta application
	pub const CLA: u8 = 0xE0;

	/// APDU Instructions
	#[repr(u8)]
	pub enum Ins {
		GetVersion = 0x00,
		GetPublicKey = 0x01,
		SignBlock = 0x02,
		SignMessage = 0x03,
		ProvideToken = 0x04,
		DecryptMessage = 0x05,
	}

	impl TryFrom<ApduHeader> for Ins {
		type Error = StatusWords;

		fn try_from(header: ApduHeader) -> Result<Self, Self::Error> {
			match header.ins {
				0x00 => Ok(Ins::GetVersion),
				0x01 => Ok(Ins::GetPublicKey),
				0x02 => Ok(Ins::SignBlock),
				0x03 => Ok(Ins::SignMessage),
				0x04 => Ok(Ins::ProvideToken),
				0x05 => Ok(Ins::DecryptMessage),
				_ => Err(StatusWords::BadIns),
			}
		}
	}

	// App icon for home screen (device-specific sizes)
	#[cfg(any(target_os = "stax", target_os = "flex"))]
	const KEETA_ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("icons/keeta_64x64.png", NBGL));

	#[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
	const KEETA_ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("icons/keeta_14x14.png", NBGL));

	/// Settings strings for the settings menu
	const SETTINGS_STRINGS: [[&str; 2]; 1] = [["Blind signing", "Enable transaction blind signing"]];

	/// Application entry point
	#[unsafe(no_mangle)]
	pub extern "C" fn sample_main() {
		let mut comm = Comm::new().set_expected_cla(CLA);

		// Initialize NBGL for touch input handling
		init_comm(&mut comm);

		// Get settings storage for the home screen
		let settings = get_settings();

		// Create home screen with settings (universal NBGL API for all devices)
		let mut home = NbglHomeAndSettings::new()
			.glyph(&KEETA_ICON)
			.settings(settings.get_mut(), &SETTINGS_STRINGS)
			.infos("Keeta", env!("CARGO_PKG_VERSION"), "Keeta");

		// Show home screen initially
		home.show_and_return();

		// Main APDU loop
		loop {
			let ins: Ins = comm.next_command();
			let p1 = comm.get_apdu_metadata().p1;
			let result = handle_apdu(&mut comm, &ins, p1);

			match result {
				Ok(()) => comm.reply_ok(),
				Err(sw) => comm.reply(sw),
			}

			// Skip home screen during streaming phases (FIRST/ADD) so the app
			// stays ready for the next APDU without blocking on UX events.
			let is_streaming_phase = matches!(ins, Ins::SignBlock | Ins::SignMessage | Ins::DecryptMessage)
				&& (p1 == 0x00 || p1 == 0x01);
			if !is_streaming_phase {
				home.show_and_return();
			}
		}
	}

	fn handle_apdu(comm: &mut Comm, ins: &Ins, p1: u8) -> Result<(), Reply> {
		match ins {
			Ins::GetVersion => handler_get_version(comm),
			Ins::GetPublicKey => handler_get_public_key(comm, p1 == 0x01),
			Ins::SignBlock => handler_sign_block(comm),
			Ins::SignMessage => handler_sign_message(comm),
			Ins::ProvideToken => handler_provide_token_info(comm),
			Ins::DecryptMessage => handler_decrypt_message(comm),
		}
	}
}

// Re-export device types when building for device
#[cfg(feature = "device")]
pub use device::*;

// ============================================================================
// Host build (for testing only)
// ============================================================================

#[cfg(not(feature = "device"))]
fn main() {
	// This main is only used for `cargo test`
	// The actual Ledger app uses sample_main() above
	println!("This binary is not meant to be run directly.");
	println!("Use `cargo ledger build` to build for Ledger devices.");
}
