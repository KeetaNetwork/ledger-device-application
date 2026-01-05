//! Message signing display

use ledger_device_sdk::io::{Reply, StatusWords};

/// Maximum message length to display in full
const MAX_DISPLAY_LENGTH: usize = 256;

/// Display a message for signing confirmation
///
/// Returns true if user approved, false if rejected
pub fn display_message_for_signing(message: &[u8]) -> Result<bool, Reply> {
    // Try to decode as UTF-8 for display
    let display_text = core::str::from_utf8(message)
        .unwrap_or("[Binary data]");

    // Truncate long messages
    let truncated = if display_text.len() > MAX_DISPLAY_LENGTH {
        &display_text[..MAX_DISPLAY_LENGTH]
    } else {
        display_text
    };

    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    {
        use ledger_device_sdk::ui::gadgets::{MessageValidator, MessageScroller};

        // Show message type
        MessageScroller::new("Sign Message").event_loop();

        // Show message content (scrollable)
        MessageScroller::new(truncated).event_loop();

        // Show length if truncated
        if display_text.len() > MAX_DISPLAY_LENGTH {
            let len_msg = alloc::format!("({} bytes total)", message.len());
            MessageScroller::new(&len_msg).event_loop();
        }

        // Final confirmation
        let validator = MessageValidator::new(
            "Sign this message?",
            &["Review", "Complete"],
            &["Sign", "Reject"],
        );

        Ok(validator.ask())
    }

    #[cfg(any(target_os = "stax", target_os = "flex"))]
    {
        use ledger_device_sdk::nbgl::{NbglGenericReview, NbglChoice};

        let mut review = NbglGenericReview::new()
            .titles("Sign", "Message", "Sign this message?");

        review = review.add_content("Message", truncated);

        if display_text.len() > MAX_DISPLAY_LENGTH {
            review = review.add_content("Total size", &alloc::format!("{} bytes", message.len()));
        }

        Ok(review.show() == NbglChoice::Confirm)
    }

    #[cfg(not(any(
        target_os = "nanosplus",
        target_os = "nanox",
        target_os = "stax",
        target_os = "flex"
    )))]
    {
        // For testing/emulation
        Ok(true)
    }
}
