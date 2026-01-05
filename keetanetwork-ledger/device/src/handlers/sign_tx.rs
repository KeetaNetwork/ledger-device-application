//! SIGN_BLOCK / SIGN_MESSAGE command handler (INS 0x03, 0x04)
//!
//! Signs transaction data using the derived key.
//! Implements clear signing by parsing and displaying transaction details.

use crate::parser::{DisplayFormatter, KeetaBlock};
use crate::TxContext;
use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
use ledger_device_sdk::hash::{sha3::Keccak256, HashInit};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};
use ledger_device_sdk::ui::bitmaps::{CROSSMARK, EYE, VALIDATE_14};
use ledger_device_sdk::ui::gadgets::{Field, MultiFieldReview};

/// Maximum transaction size
const MAX_TX_SIZE: usize = 510;

/// Handle SIGN_TX command
pub fn handler_sign_tx(comm: &mut Comm, tx_ctx: &mut TxContext) -> Result<(), Reply> {
    let header = comm.get_apdu_metadata();
    let p1 = header.p1;
    let data = comm.get_data()?;

    // P1 indicates chunk type:
    // 0x00 = first chunk (includes path)
    // 0x01 = continuation
    // 0x02 = final chunk

    match p1 {
        0x00 => {
            // First chunk - parse path and start accumulating data
            if data.len() < 21 {
                return Err(StatusWords::BadLen.into());
            }

            // Parse path
            let path_len = data[0] as usize;
            if path_len != 5 {
                return Err(StatusWords::BadLen.into());
            }

            for i in 0..5 {
                let offset = 1 + i * 4;
                tx_ctx.path[i] = u32::from_be_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]);
            }

            // Store transaction data after path
            let tx_data = &data[21..];
            if tx_data.len() > MAX_TX_SIZE {
                return Err(StatusWords::BadLen.into());
            }

            tx_ctx.raw_tx[..tx_data.len()].copy_from_slice(tx_data);
            tx_ctx.raw_tx_len = tx_data.len();

            Ok(())
        }
        0x01 => {
            // Continuation chunk
            let new_len = tx_ctx.raw_tx_len + data.len();
            if new_len > MAX_TX_SIZE {
                return Err(StatusWords::BadLen.into());
            }

            tx_ctx.raw_tx[tx_ctx.raw_tx_len..new_len].copy_from_slice(data);
            tx_ctx.raw_tx_len = new_len;

            Ok(())
        }
        0x02 => {
            // Final chunk - append any remaining data and sign
            if !data.is_empty() {
                let new_len = tx_ctx.raw_tx_len + data.len();
                if new_len > MAX_TX_SIZE {
                    return Err(StatusWords::BadLen.into());
                }

                tx_ctx.raw_tx[tx_ctx.raw_tx_len..new_len].copy_from_slice(data);
                tx_ctx.raw_tx_len = new_len;
            }

            // Parse and display transaction for clear signing
            let tx_data = &tx_ctx.raw_tx[..tx_ctx.raw_tx_len];

            // Try to parse as Keeta block for clear signing
            let user_approved = match KeetaBlock::parse(tx_data) {
                Ok(block) => {
                    // Clear signing: display each operation
                    show_clear_signing_review(&block)?
                }
                Err(_) => {
                    // Blind signing: show warning and raw hash
                    show_blind_signing_review(tx_data)?
                }
            };

            if !user_approved {
                tx_ctx.raw_tx_len = 0;
                return Err(StatusWords::UserCancelled.into());
            }

            // Hash the transaction data
            let mut message_hash = [0u8; 32];
            let mut keccak = Keccak256::new();
            let _ = keccak.hash(&tx_ctx.raw_tx[..tx_ctx.raw_tx_len], &mut message_hash);

            // Derive key and sign
            let key = Secp256k1::derive_from_path(&tx_ctx.path);

            let (sig, parity, sig_len): ([u8; 72], u32, u32) = match key.deterministic_sign(&message_hash) {
                Ok(result) => result,
                Err(_) => return Err(StatusWords::Unknown.into()),
            };

            // Build response: sig_len || signature || parity
            comm.append(&[sig_len as u8]);
            comm.append(&sig[..sig_len as usize]);
            comm.append(&[parity as u8]);

            // Reset context
            tx_ctx.raw_tx_len = 0;

            Ok(())
        }
        _ => Err(StatusWords::BadP1P2.into()),
    }
}

/// Show clear signing review with parsed transaction details
fn show_clear_signing_review(block: &KeetaBlock) -> Result<bool, Reply> {
    // Build review fields from parsed operations
    let mut fields_buf: [[u8; 64]; 16] = [[0u8; 64]; 16];
    let mut labels_buf: [[u8; 16]; 16] = [[0u8; 16]; 16];
    let mut field_count = 0;

    // Add operation count header
    labels_buf[field_count][..9].copy_from_slice(b"Ops Count");
    let ops_str = format_u8(block.operation_count as u8, &mut fields_buf[field_count]);
    field_count += 1;

    // Format each operation
    for op in block.iter_operations() {
        if field_count >= 14 {
            break; // Leave room for approve/reject
        }

        let display = DisplayFormatter::format_operation(op);

        for i in 0..display.screen_count {
            if field_count >= 14 {
                break;
            }

            let screen = &display.screens[i];
            labels_buf[field_count][..screen.label_len]
                .copy_from_slice(&screen.label[..screen.label_len]);
            fields_buf[field_count][..screen.value_len]
                .copy_from_slice(&screen.value[..screen.value_len]);
            field_count += 1;
        }
    }

    // Build Field array for review
    let mut fields: [Field; 16] = core::array::from_fn(|_| Field {
        name: "",
        value: "",
    });

    for i in 0..field_count {
        // Safety: we only use ASCII in display formatting
        let label_len = labels_buf[i].iter().position(|&b| b == 0).unwrap_or(16);
        let value_len = fields_buf[i].iter().position(|&b| b == 0).unwrap_or(64);

        fields[i] = Field {
            name: core::str::from_utf8(&labels_buf[i][..label_len]).unwrap_or("?"),
            value: core::str::from_utf8(&fields_buf[i][..value_len]).unwrap_or("?"),
        };
    }

    // Show multi-field review
    let review = MultiFieldReview::new(
        &fields[..field_count],
        &["Sign Transaction?"],
        Some(&EYE),
        "Approve",
        Some(&VALIDATE_14),
        "Reject",
        Some(&CROSSMARK),
    );

    Ok(review.show())
}

/// Show blind signing review with warning
fn show_blind_signing_review(tx_data: &[u8]) -> Result<bool, Reply> {
    // Hash the data for display
    let mut hash = [0u8; 32];
    let mut keccak = Keccak256::new();
    let _ = keccak.hash(tx_data, &mut hash);

    // Format hash as hex (first 8 bytes)
    let mut hash_hex = [0u8; 19]; // "0x" + 16 hex chars + "..."
    hash_hex[0] = b'0';
    hash_hex[1] = b'x';
    const HEX: &[u8] = b"0123456789abcdef";
    for i in 0..8 {
        hash_hex[2 + i * 2] = HEX[(hash[i] >> 4) as usize];
        hash_hex[2 + i * 2 + 1] = HEX[(hash[i] & 0x0F) as usize];
    }
    hash_hex[18] = b'.';

    let hash_str = core::str::from_utf8(&hash_hex).unwrap_or("?");

    let fields = [
        Field {
            name: "WARNING",
            value: "Blind Signing",
        },
        Field {
            name: "Hash",
            value: hash_str,
        },
    ];

    let review = MultiFieldReview::new(
        &fields,
        &["Blind Sign?"],
        Some(&EYE),
        "Approve",
        Some(&VALIDATE_14),
        "Reject",
        Some(&CROSSMARK),
    );

    Ok(review.show())
}

/// Format u8 as decimal string
fn format_u8(value: u8, buf: &mut [u8; 64]) -> usize {
    if value == 0 {
        buf[0] = b'0';
        return 1;
    }

    let mut temp = [0u8; 3];
    let mut len = 0;
    let mut v = value;

    while v > 0 {
        temp[len] = b'0' + (v % 10);
        v /= 10;
        len += 1;
    }

    for i in 0..len {
        buf[i] = temp[len - 1 - i];
    }

    len
}
