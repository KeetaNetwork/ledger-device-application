//! SIGN_MESSAGE command handler (INS 0x04)
//!
//! Signs an arbitrary message with a standard prefix to prevent
//! signing transaction hashes disguised as messages.
//!
//! ## Request (chunked)
//! - P1: Chunk flag
//!   - 0x00: First chunk (includes path)
//!   - 0x01: Subsequent chunk
//!   - 0x02: Final chunk
//! - P2: Signing options
//!   - Bit 0: Raw mode (skip pre-hashing)
//!   - Bit 1: Certificate mode (use SHA2-256)
//! - Data:
//!   - First chunk: Algorithm (1 byte) + BIP32 path (20 bytes) + message
//!   - Subsequent/Final: message only
//!
//! ## Response (after final chunk)
//! - Signature length (1 byte)
//! - Signature (64 bytes, raw r||s format)

use alloc::vec::Vec;
use ledger_device_sdk::io::{Comm, Reply, StatusWords};

use crate::app::{Algorithm, AppState, KeetaApp, SigningOptions};
use crate::crypto::signing::sign_data;
use crate::ui::message::display_message_for_signing;
use crate::utils::bip32::parse_bip32_path;

/// Chunk flags in P1
const CHUNK_FIRST: u8 = 0x00;
const CHUNK_CONTINUE: u8 = 0x01;
const CHUNK_FINAL: u8 = 0x02;

/// Maximum message size we can handle
const MAX_MESSAGE_SIZE: usize = 2048;

/// Message signing prefix to prevent signing transaction hashes
const MESSAGE_PREFIX: &[u8] = b"\x19Keeta Signed Message:\n";

/// Handle SIGN_MESSAGE command
pub fn handle_sign_message(app: &mut KeetaApp, comm: &mut Comm) -> Result<(), Reply> {
    let apdu = comm.get_apdu_metadata();
    let chunk_type = apdu.p1;
    let options = SigningOptions::from(apdu.p2);
    let data = comm.get_data()?;

    match chunk_type {
        CHUNK_FIRST => {
            // Reset state for new message
            app.reset();

            // Need at least algorithm + path
            if data.len() < 21 {
                return Err(StatusWords::BadLen.into());
            }

            // Parse algorithm
            let algorithm = Algorithm::try_from(data[0])?;

            // Parse BIP32 path
            let path = parse_bip32_path(&data[1..21])?;

            // Store remaining data as start of message
            if data.len() > 21 {
                app.data_buffer.extend_from_slice(&data[21..]);
            }

            // Set state for receiving more data
            app.state = AppState::ReceivingMessage {
                algorithm,
                path,
                options,
            };

            Ok(())
        }

        CHUNK_CONTINUE => {
            // Verify we're in the right state
            if !matches!(app.state, AppState::ReceivingMessage { .. }) {
                return Err(StatusWords::BadState.into());
            }

            // Check buffer size
            if app.data_buffer.len() + data.len() > MAX_MESSAGE_SIZE {
                app.reset();
                return Err(StatusWords::BadLen.into());
            }

            // Append data
            app.data_buffer.extend_from_slice(data);

            Ok(())
        }

        CHUNK_FINAL => {
            // Get state or verify we received first chunk
            let (algorithm, path, options) = match &app.state {
                AppState::ReceivingMessage {
                    algorithm,
                    path,
                    options,
                } => (*algorithm, *path, *options),
                AppState::Idle if !data.is_empty() => {
                    // Single-chunk message
                    if data.len() < 21 {
                        return Err(StatusWords::BadLen.into());
                    }
                    let algorithm = Algorithm::try_from(data[0])?;
                    let path = parse_bip32_path(&data[1..21])?;
                    let options = SigningOptions::from(apdu.p2);

                    app.data_buffer.clear();
                    if data.len() > 21 {
                        app.data_buffer.extend_from_slice(&data[21..]);
                    }

                    (algorithm, path, options)
                }
                _ => {
                    return Err(StatusWords::BadState.into());
                }
            };

            // Append any remaining data
            if !data.is_empty() && matches!(app.state, AppState::ReceivingMessage { .. }) {
                if app.data_buffer.len() + data.len() > MAX_MESSAGE_SIZE {
                    app.reset();
                    return Err(StatusWords::BadLen.into());
                }
                app.data_buffer.extend_from_slice(data);
            }

            // Display message for user verification
            if !display_message_for_signing(&app.data_buffer)? {
                app.reset();
                return Err(StatusWords::UserCancelled.into());
            }

            // Prepend message prefix and sign
            let mut prefixed_message = Vec::with_capacity(MESSAGE_PREFIX.len() + app.data_buffer.len() + 10);
            prefixed_message.extend_from_slice(MESSAGE_PREFIX);

            // Add message length as string
            let len_str = numtoa::NumToA::<usize>::numtoa(app.data_buffer.len(), 10, &mut [0u8; 20]);
            prefixed_message.extend_from_slice(len_str);
            prefixed_message.extend_from_slice(&app.data_buffer);

            // Sign the prefixed message
            let signature = sign_data(algorithm, &path, &prefixed_message, options)?;

            // Reset state
            app.reset();

            // Build response
            comm.append(&[signature.len() as u8]);
            comm.append(&signature);

            Ok(())
        }

        _ => Err(StatusWords::BadP1P2.into()),
    }
}
