//! APDU command and response handling
//!
//! APDU (Application Protocol Data Unit) is the communication protocol
//! used to exchange data with Ledger devices.

use crate::error::{LedgerError, LedgerResult};
use crate::types::{Algorithm, SigningOptions};

/// Keeta application CLA byte
pub const CLA: u8 = 0xE0;

/// APDU instruction codes
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Instruction {
    GetVersion = 0x01,
    GetAddress = 0x02,
    SignBlock = 0x03,
    SignMessage = 0x04,
    Decrypt = 0x05,
    GetPublicKey = 0x06,
    GetSettings = 0x07,
    VerifyAddress = 0x08,
}

/// Chunk flags for multi-part commands
#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub enum ChunkFlag {
    First = 0x00,
    Continue = 0x01,
    Final = 0x02,
}

/// APDU command builder
#[derive(Debug, Clone)]
pub struct ApduCommand {
    /// Class byte
    pub cla: u8,
    /// Instruction byte
    pub ins: u8,
    /// Parameter 1
    pub p1: u8,
    /// Parameter 2
    pub p2: u8,
    /// Command data
    pub data: Vec<u8>,
}

impl ApduCommand {
    /// Create a new APDU command
    pub fn new(ins: Instruction) -> Self {
        ApduCommand {
            cla: CLA,
            ins: ins as u8,
            p1: 0,
            p2: 0,
            data: Vec::new(),
        }
    }

    /// Set P1 parameter
    pub fn p1(mut self, p1: u8) -> Self {
        self.p1 = p1;
        self
    }

    /// Set P2 parameter
    pub fn p2(mut self, p2: u8) -> Self {
        self.p2 = p2;
        self
    }

    /// Set command data
    pub fn data(mut self, data: Vec<u8>) -> Self {
        self.data = data;
        self
    }

    /// Serialize to bytes for transmission
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = vec![self.cla, self.ins, self.p1, self.p2];

        if !self.data.is_empty() {
            bytes.push(self.data.len() as u8);
            bytes.extend(&self.data);
        }

        bytes
    }

    /// Build GET_VERSION command
    pub fn get_version() -> Self {
        Self::new(Instruction::GetVersion)
    }

    /// Build GET_ADDRESS command
    pub fn get_address(path: &[u32; 5], algorithm: Algorithm, display: bool) -> Self {
        let mut data = Vec::with_capacity(20);
        for &component in path {
            data.extend_from_slice(&component.to_be_bytes());
        }

        Self::new(Instruction::GetAddress)
            .p1(if display { 0x01 } else { 0x00 })
            .p2(algorithm.as_byte())
            .data(data)
    }

    /// Build SIGN_BLOCK command (first chunk)
    pub fn sign_block_first(
        path: &[u32; 5],
        algorithm: Algorithm,
        options: SigningOptions,
        data: &[u8],
    ) -> Self {
        let mut cmd_data = Vec::with_capacity(21 + data.len());
        cmd_data.push(algorithm.as_byte());
        for &component in path {
            cmd_data.extend_from_slice(&component.to_be_bytes());
        }
        cmd_data.extend_from_slice(data);

        Self::new(Instruction::SignBlock)
            .p1(ChunkFlag::First as u8)
            .p2(options.as_byte())
            .data(cmd_data)
    }

    /// Build SIGN_BLOCK command (continue chunk)
    pub fn sign_block_continue(options: SigningOptions, data: &[u8]) -> Self {
        Self::new(Instruction::SignBlock)
            .p1(ChunkFlag::Continue as u8)
            .p2(options.as_byte())
            .data(data.to_vec())
    }

    /// Build SIGN_BLOCK command (final chunk)
    pub fn sign_block_final(options: SigningOptions, data: &[u8]) -> Self {
        Self::new(Instruction::SignBlock)
            .p1(ChunkFlag::Final as u8)
            .p2(options.as_byte())
            .data(data.to_vec())
    }

    /// Build SIGN_MESSAGE command (first chunk)
    pub fn sign_message_first(
        path: &[u32; 5],
        algorithm: Algorithm,
        options: SigningOptions,
        data: &[u8],
    ) -> Self {
        let mut cmd_data = Vec::with_capacity(21 + data.len());
        cmd_data.push(algorithm.as_byte());
        for &component in path {
            cmd_data.extend_from_slice(&component.to_be_bytes());
        }
        cmd_data.extend_from_slice(data);

        Self::new(Instruction::SignMessage)
            .p1(ChunkFlag::First as u8)
            .p2(options.as_byte())
            .data(cmd_data)
    }
}

/// APDU response parser
#[derive(Debug, Clone)]
pub struct ApduResponse {
    /// Response data
    pub data: Vec<u8>,
    /// Status word (last 2 bytes)
    pub sw: u16,
}

impl ApduResponse {
    /// Parse response from raw bytes
    pub fn parse(bytes: &[u8]) -> LedgerResult<Self> {
        if bytes.len() < 2 {
            return Err(LedgerError::InvalidResponse {
                message: "Response too short".to_string(),
            });
        }

        let sw = u16::from_be_bytes([bytes[bytes.len() - 2], bytes[bytes.len() - 1]]);
        let data = bytes[..bytes.len() - 2].to_vec();

        Ok(ApduResponse { data, sw })
    }

    /// Check if response indicates success
    pub fn is_success(&self) -> bool {
        self.sw == 0x9000
    }

    /// Convert to result, returning error if not success
    pub fn to_result(self) -> LedgerResult<Vec<u8>> {
        if self.is_success() {
            Ok(self.data)
        } else {
            Err(LedgerError::from_status(self.sw))
        }
    }
}

/// Parse BIP32 path from string
///
/// Format: "m/44'/9999'/0'/0/0"
pub fn parse_bip32_path(path: &str) -> LedgerResult<[u32; 5]> {
    let path = path.trim_start_matches("m/");
    let components: Vec<&str> = path.split('/').collect();

    if components.len() != 5 {
        return Err(LedgerError::InvalidPath {
            path: path.to_string(),
        });
    }

    let mut result = [0u32; 5];
    for (i, component) in components.iter().enumerate() {
        let (value, hardened) = if component.ends_with('\'') || component.ends_with('h') {
            let num_str = &component[..component.len() - 1];
            (num_str, true)
        } else {
            (*component, false)
        };

        let num: u32 = value.parse().map_err(|_| LedgerError::InvalidPath {
            path: path.to_string(),
        })?;

        result[i] = if hardened { num | 0x80000000 } else { num };
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bip32_path() {
        let path = parse_bip32_path("m/44'/9999'/0'/0/0").unwrap();
        assert_eq!(path[0], 44 | 0x80000000);
        assert_eq!(path[1], 9999 | 0x80000000);
        assert_eq!(path[2], 0 | 0x80000000);
        assert_eq!(path[3], 0);
        assert_eq!(path[4], 0);
    }

    #[test]
    fn test_apdu_serialize() {
        let cmd = ApduCommand::get_version();
        let bytes = cmd.serialize();
        assert_eq!(bytes, vec![0xE0, 0x01, 0x00, 0x00]);
    }
}
