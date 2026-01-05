//! SIGN_BLOCK / SIGN_MESSAGE command handler (INS 0x03, 0x04)
//!
//! Signs transaction data using the derived key.

use crate::TxContext;
use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
use ledger_device_sdk::hash::{sha3::Keccak256, HashInit};
use ledger_device_sdk::io::{Comm, Reply, StatusWords};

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

            // TODO: Show review screen (requires BAGL UI for Nano S+)
            // For now, skip user confirmation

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
