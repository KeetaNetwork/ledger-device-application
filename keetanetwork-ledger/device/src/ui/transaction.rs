//! Transaction/Block display for clear signing

use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::io::{Reply, StatusWords};

use crate::app::Algorithm;

/// Parsed block information for display
pub struct ParsedBlock {
    /// Operations in the block
    pub operations: Vec<ParsedOperation>,
}

/// A single parsed operation from a block
pub enum ParsedOperation {
    /// Token transfer
    Transfer {
        amount: String,
        recipient: String,
        token: String,
    },
    /// Unknown operation (for blind signing warning)
    Unknown {
        op_type: u8,
    },
}

/// Parse a block and display it for user verification
///
/// Returns true if user approved, false if rejected
pub fn display_block_for_signing(block_data: &[u8], _algorithm: Algorithm) -> Result<bool, Reply> {
    // Parse the ASN.1 DER encoded block
    let parsed = parse_block(block_data)?;

    // Display operations for user review
    display_operations(&parsed)
}

/// Parse ASN.1 DER encoded block
///
/// TODO: Implement full ASN.1 parser based on Keeta block schema
fn parse_block(data: &[u8]) -> Result<ParsedBlock, Reply> {
    // Minimal ASN.1 parsing - to be expanded based on actual block schema
    if data.is_empty() {
        return Err(StatusWords::BadLen.into());
    }

    // For now, return a placeholder that requires blind signing
    // This will be replaced with actual parsing once we have the block schema
    Ok(ParsedBlock {
        operations: vec![ParsedOperation::Unknown { op_type: data[0] }],
    })
}

/// Display parsed operations for user confirmation
fn display_operations(parsed: &ParsedBlock) -> Result<bool, Reply> {
    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    {
        use ledger_device_sdk::ui::gadgets::{MessageValidator, MessageScroller};

        for (i, op) in parsed.operations.iter().enumerate() {
            match op {
                ParsedOperation::Transfer { amount, recipient, token } => {
                    // Show operation number
                    let op_label = alloc::format!("Operation {}", i + 1);
                    MessageScroller::new(&op_label).event_loop();

                    // Show transfer details
                    MessageScroller::new(&alloc::format!("Send {} {}", amount, token)).event_loop();
                    MessageScroller::new(&alloc::format!("To: {}", recipient)).event_loop();
                }
                ParsedOperation::Unknown { op_type } => {
                    // Warning for unknown operation
                    MessageScroller::new("WARNING").event_loop();
                    MessageScroller::new("Unknown operation").event_loop();
                    MessageScroller::new(&alloc::format!("Type: 0x{:02X}", op_type)).event_loop();
                }
            }
        }

        // Final confirmation
        let validator = MessageValidator::new(
            "Sign Transaction?",
            &["Review", "Complete"],
            &["Sign", "Reject"],
        );

        Ok(validator.ask())
    }

    #[cfg(any(target_os = "stax", target_os = "flex"))]
    {
        use ledger_device_sdk::nbgl::{NbglGenericReview, NbglChoice, Field};

        let mut review = NbglGenericReview::new()
            .titles("Review", "Transaction", "Sign Transaction?");

        for (i, op) in parsed.operations.iter().enumerate() {
            match op {
                ParsedOperation::Transfer { amount, recipient, token } => {
                    review = review
                        .add_content(&alloc::format!("Op {} Amount", i + 1), &alloc::format!("{} {}", amount, token))
                        .add_content(&alloc::format!("Op {} To", i + 1), recipient);
                }
                ParsedOperation::Unknown { op_type } => {
                    review = review
                        .add_content("Warning", "Unknown operation type")
                        .add_content("Type", &alloc::format!("0x{:02X}", op_type));
                }
            }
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
