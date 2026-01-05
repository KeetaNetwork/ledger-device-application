//! SIGN_BLOCK command handler (INS 0x03)
//!
//! Signs a Keeta block with clear signing - parses the block structure
//! and displays the operations for user verification before signing.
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
//!   - First chunk: Algorithm (1 byte) + BIP32 path (20 bytes) + block data
//!   - Subsequent/Final: block data only
//!
//! ## Response (after final chunk)
//! - Signature length (1 byte)
//! - Signature (64 bytes, raw r||s format)

use ledger_device_sdk::io::{Comm, Reply, StatusWords};

use crate::app::{Algorithm, AppState, KeetaApp, SigningOptions};
use crate::crypto::signing::sign_data;
use crate::ui::transaction::display_block_for_signing;
use crate::utils::bip32::parse_bip32_path;

/// Chunk flags in P1
const CHUNK_FIRST: u8 = 0x00;
const CHUNK_CONTINUE: u8 = 0x01;
const CHUNK_FINAL: u8 = 0x02;

/// Maximum block size we can handle
const MAX_BLOCK_SIZE: usize = 4096;

/// Handle SIGN_BLOCK command
pub fn handle_sign_block(app: &mut KeetaApp, comm: &mut Comm) -> Result<(), Reply> {
    let apdu = comm.get_apdu_metadata();
    let chunk_type = apdu.p1;
    let options = SigningOptions::from(apdu.p2);
    let data = comm.get_data()?;

    match chunk_type {
        CHUNK_FIRST => {
            // Reset state for new transaction
            app.reset();

            // Need at least algorithm + path
            if data.len() < 21 {
                return Err(StatusWords::BadLen.into());
            }

            // Parse algorithm
            let algorithm = Algorithm::try_from(data[0])?;

            // Parse BIP32 path
            let path = parse_bip32_path(&data[1..21])?;

            // Store remaining data as start of block
            if data.len() > 21 {
                app.data_buffer.extend_from_slice(&data[21..]);
            }

            // Set state for receiving more data
            app.state = AppState::ReceivingBlock {
                algorithm,
                path,
                options,
            };

            // If this is also the final chunk, proceed to signing
            // (for small blocks that fit in one APDU)
            Ok(())
        }

        CHUNK_CONTINUE => {
            // Verify we're in the right state
            if !matches!(app.state, AppState::ReceivingBlock { .. }) {
                return Err(StatusWords::BadState.into());
            }

            // Check buffer size
            if app.data_buffer.len() + data.len() > MAX_BLOCK_SIZE {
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
                AppState::ReceivingBlock {
                    algorithm,
                    path,
                    options,
                } => (*algorithm, *path, *options),
                AppState::Idle if !data.is_empty() => {
                    // Single-chunk transaction: need algorithm + path + data
                    if data.len() < 21 {
                        return Err(StatusWords::BadLen.into());
                    }
                    let algorithm = Algorithm::try_from(data[0])?;
                    let path = parse_bip32_path(&data[1..21])?;
                    let options = SigningOptions::from(apdu.p2);

                    // Put block data in buffer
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
            if !data.is_empty() && matches!(app.state, AppState::ReceivingBlock { .. }) {
                if app.data_buffer.len() + data.len() > MAX_BLOCK_SIZE {
                    app.reset();
                    return Err(StatusWords::BadLen.into());
                }
                app.data_buffer.extend_from_slice(data);
            }

            // Parse and display block for user verification (clear signing)
            if !app.settings.blind_signing_enabled {
                // Clear signing: parse block and show operations
                if !display_block_for_signing(&app.data_buffer, algorithm)? {
                    app.reset();
                    return Err(StatusWords::UserCancelled.into());
                }
            } else {
                // Blind signing: just show warning and hash
                // TODO: Implement blind signing warning display
            }

            // Sign the data
            let signature = sign_data(algorithm, &path, &app.data_buffer, options)?;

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
