//! Address display for verification

use crate::app::Algorithm;

/// Display an address on screen and wait for user confirmation
///
/// Returns true if user approved, false if rejected
pub fn display_address(address: &str, algorithm: Algorithm) -> bool {
    let algo_name = match algorithm {
        Algorithm::Secp256k1 => "secp256k1",
        Algorithm::Ed25519 => "Ed25519",
        Algorithm::Secp256r1 => "secp256r1",
    };

    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    {
        use ledger_device_sdk::ui::gadgets::{MessageValidator, MessageScroller};

        // Show algorithm type first
        let algo_message = MessageScroller::new(algo_name);
        algo_message.event_loop();

        // Show address with scroll and confirm
        let validator = MessageValidator::new(
            address,
            &["Verify", "Address"],
            &["Approve", "Reject"],
        );

        validator.ask()
    }

    #[cfg(any(target_os = "stax", target_os = "flex"))]
    {
        use ledger_device_sdk::nbgl::{NbglAddressReview, NbglChoice};

        let review = NbglAddressReview::new()
            .address(address)
            .verify_title(&format!("Verify {} Address", algo_name));

        review.show() == NbglChoice::Confirm
    }

    #[cfg(not(any(
        target_os = "nanosplus",
        target_os = "nanox",
        target_os = "stax",
        target_os = "flex"
    )))]
    {
        // For testing/emulation without specific target
        true
    }
}
