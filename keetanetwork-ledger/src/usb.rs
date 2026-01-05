//! USB HID transport for Ledger devices

#[cfg(feature = "usb")]
use hidapi::{HidApi, HidDevice};

use crate::apdu::{parse_bip32_path, ApduCommand, ApduResponse};
use crate::error::{LedgerError, LedgerResult};
use crate::transport::{product_ids, Transport, LEDGER_USAGE_PAGE, LEDGER_VENDOR_ID, MAX_APDU_SIZE};
use crate::types::{Algorithm, DeviceInfo, KeetaAddress, Signature, SigningOptions};

/// Ledger device connection via USB HID
#[cfg(feature = "usb")]
pub struct LedgerDevice {
    device: HidDevice,
}

#[cfg(feature = "usb")]
impl LedgerDevice {
    /// Connect to the first available Ledger device
    pub fn connect() -> LedgerResult<Self> {
        let api = HidApi::new().map_err(|e| LedgerError::ConnectionFailed {
            message: e.to_string(),
        })?;

        // Find Ledger device
        for device_info in api.device_list() {
            if device_info.vendor_id() == LEDGER_VENDOR_ID {
                // Check for known product IDs
                let pid = device_info.product_id();
                if pid == product_ids::NANO_X
                    || pid == product_ids::NANO_SP
                    || pid == product_ids::STAX
                    || pid == product_ids::FLEX
                {
                    // Check usage page (for composite HID devices)
                    if device_info.usage_page() == LEDGER_USAGE_PAGE {
                        let device = device_info.open_device(&api).map_err(|e| {
                            LedgerError::ConnectionFailed {
                                message: e.to_string(),
                            }
                        })?;

                        return Ok(LedgerDevice { device });
                    }
                }
            }
        }

        Err(LedgerError::DeviceNotFound)
    }

    /// Exchange APDU with the device
    fn exchange(&self, command: &ApduCommand) -> LedgerResult<ApduResponse> {
        let raw_command = command.serialize();

        // Wrap in HID frame
        let mut frame = vec![0x00]; // Report ID
        frame.push(((raw_command.len() >> 8) & 0xFF) as u8);
        frame.push((raw_command.len() & 0xFF) as u8);
        frame.extend(&raw_command);

        // Pad to 64 bytes
        frame.resize(65, 0);

        // Send
        self.device
            .write(&frame)
            .map_err(|e| LedgerError::CommunicationError {
                message: e.to_string(),
            })?;

        // Receive response
        let mut response_buffer = [0u8; 65];
        let mut response_data = Vec::new();
        let mut expected_len: Option<usize> = None;

        loop {
            let bytes_read = self
                .device
                .read_timeout(&mut response_buffer, 10000)
                .map_err(|e| LedgerError::CommunicationError {
                    message: e.to_string(),
                })?;

            if bytes_read == 0 {
                return Err(LedgerError::Timeout);
            }

            // Parse HID frame
            let data_start = if expected_len.is_none() {
                // First frame includes length
                let len = ((response_buffer[1] as usize) << 8) | (response_buffer[2] as usize);
                expected_len = Some(len);
                3
            } else {
                1
            };

            let remaining = expected_len.unwrap() - response_data.len();
            let chunk_len = remaining.min(bytes_read - data_start);
            response_data.extend_from_slice(&response_buffer[data_start..data_start + chunk_len]);

            if response_data.len() >= expected_len.unwrap() {
                break;
            }
        }

        ApduResponse::parse(&response_data)
    }

    /// Get application version
    pub fn get_version(&self) -> LedgerResult<DeviceInfo> {
        let response = self.exchange(&ApduCommand::get_version())?.to_result()?;

        if response.len() < 4 {
            return Err(LedgerError::InvalidResponse {
                message: "Version response too short".to_string(),
            });
        }

        Ok(DeviceInfo {
            version: (response[0], response[1], response[2]),
            flags: response[3],
        })
    }

    /// Get address for a derivation path
    pub fn get_address(
        &self,
        path: &str,
        algorithm: Algorithm,
        display: bool,
    ) -> LedgerResult<KeetaAddress> {
        let path_components = parse_bip32_path(path)?;
        let response = self
            .exchange(&ApduCommand::get_address(&path_components, algorithm, display))?
            .to_result()?;

        // Parse response: [pubkey_len][pubkey][address_len][address]
        if response.is_empty() {
            return Err(LedgerError::InvalidResponse {
                message: "Empty address response".to_string(),
            });
        }

        let pubkey_len = response[0] as usize;
        if response.len() < 1 + pubkey_len + 1 {
            return Err(LedgerError::InvalidResponse {
                message: "Address response too short".to_string(),
            });
        }

        let public_key = response[1..1 + pubkey_len].to_vec();
        let address_len = response[1 + pubkey_len] as usize;
        let address_start = 2 + pubkey_len;

        if response.len() < address_start + address_len {
            return Err(LedgerError::InvalidResponse {
                message: "Address response truncated".to_string(),
            });
        }

        let address = String::from_utf8(response[address_start..address_start + address_len].to_vec())
            .map_err(|_| LedgerError::InvalidResponse {
                message: "Invalid address encoding".to_string(),
            })?;

        Ok(KeetaAddress {
            public_key,
            address,
            algorithm,
        })
    }

    /// Sign a block
    pub fn sign_block(
        &self,
        path: &str,
        algorithm: Algorithm,
        block_data: &[u8],
        options: SigningOptions,
    ) -> LedgerResult<Signature> {
        let path_components = parse_bip32_path(path)?;

        // First chunk includes path
        let max_first_chunk = MAX_APDU_SIZE - 21; // 21 = 1 (algo) + 20 (path)
        let first_chunk_len = block_data.len().min(max_first_chunk);

        let response = if block_data.len() <= max_first_chunk {
            // Single chunk - send as final
            let mut cmd = ApduCommand::sign_block_first(
                &path_components,
                algorithm,
                options,
                &block_data[..first_chunk_len],
            );
            cmd.p1 = 0x02; // Final flag
            self.exchange(&cmd)?.to_result()?
        } else {
            // Multi-chunk
            // Send first chunk
            self.exchange(&ApduCommand::sign_block_first(
                &path_components,
                algorithm,
                options,
                &block_data[..first_chunk_len],
            ))?
            .to_result()?;

            // Send middle chunks
            let mut offset = first_chunk_len;
            while offset + MAX_APDU_SIZE < block_data.len() {
                self.exchange(&ApduCommand::sign_block_continue(
                    options,
                    &block_data[offset..offset + MAX_APDU_SIZE],
                ))?
                .to_result()?;
                offset += MAX_APDU_SIZE;
            }

            // Send final chunk
            self.exchange(&ApduCommand::sign_block_final(options, &block_data[offset..]))?
                .to_result()?
        };

        // Parse signature response: [len][signature]
        if response.len() < 2 {
            return Err(LedgerError::InvalidResponse {
                message: "Signature response too short".to_string(),
            });
        }

        let sig_len = response[0] as usize;
        if response.len() < 1 + sig_len {
            return Err(LedgerError::InvalidResponse {
                message: "Signature truncated".to_string(),
            });
        }

        Ok(Signature {
            bytes: response[1..1 + sig_len].to_vec(),
            algorithm,
        })
    }

    /// Sign a message
    pub fn sign_message(
        &self,
        path: &str,
        algorithm: Algorithm,
        message: &[u8],
        options: SigningOptions,
    ) -> LedgerResult<Signature> {
        let path_components = parse_bip32_path(path)?;

        // Similar chunking logic as sign_block
        let max_first_chunk = MAX_APDU_SIZE - 21;
        let first_chunk_len = message.len().min(max_first_chunk);

        let response = if message.len() <= max_first_chunk {
            let mut cmd = ApduCommand::sign_message_first(
                &path_components,
                algorithm,
                options,
                &message[..first_chunk_len],
            );
            cmd.p1 = 0x02;
            self.exchange(&cmd)?.to_result()?
        } else {
            // Multi-chunk handling similar to sign_block
            self.exchange(&ApduCommand::sign_message_first(
                &path_components,
                algorithm,
                options,
                &message[..first_chunk_len],
            ))?
            .to_result()?;

            let mut offset = first_chunk_len;
            while offset < message.len() {
                let chunk_len = (message.len() - offset).min(MAX_APDU_SIZE);
                let is_final = offset + chunk_len >= message.len();

                let cmd = if is_final {
                    ApduCommand::new(crate::apdu::Instruction::SignMessage)
                        .p1(0x02)
                        .p2(options.as_byte())
                        .data(message[offset..offset + chunk_len].to_vec())
                } else {
                    ApduCommand::new(crate::apdu::Instruction::SignMessage)
                        .p1(0x01)
                        .p2(options.as_byte())
                        .data(message[offset..offset + chunk_len].to_vec())
                };

                let resp = self.exchange(&cmd)?.to_result()?;
                if is_final {
                    return parse_signature_response(&resp, algorithm);
                }
                offset += chunk_len;
            }

            return Err(LedgerError::InvalidResponse {
                message: "Unexpected end of message".to_string(),
            });
        };

        parse_signature_response(&response, algorithm)
    }
}

fn parse_signature_response(response: &[u8], algorithm: Algorithm) -> LedgerResult<Signature> {
    if response.len() < 2 {
        return Err(LedgerError::InvalidResponse {
            message: "Signature response too short".to_string(),
        });
    }

    let sig_len = response[0] as usize;
    if response.len() < 1 + sig_len {
        return Err(LedgerError::InvalidResponse {
            message: "Signature truncated".to_string(),
        });
    }

    Ok(Signature {
        bytes: response[1..1 + sig_len].to_vec(),
        algorithm,
    })
}

#[cfg(feature = "usb")]
impl Drop for LedgerDevice {
    fn drop(&mut self) {
        // HidDevice is automatically closed on drop
    }
}
