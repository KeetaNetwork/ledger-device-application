//! Keeta Network Block Parser
//!
//! Parses Keeta blockchain blocks encoded in ASN.1 DER format.
//! Designed for clear signing - extracts human-readable transaction details.

use super::der::{DerError, DerParser};

/// Maximum number of operations in a single block
const MAX_OPERATIONS: usize = 8;

/// Maximum address length in bytes
const MAX_ADDRESS_LEN: usize = 64;

/// Maximum token name length
const MAX_TOKEN_NAME_LEN: usize = 32;

/// Parsed Keeta block
#[derive(Debug)]
pub struct KeetaBlock<'a> {
    pub header: BlockHeader<'a>,
    pub operations: [Option<Operation<'a>>; MAX_OPERATIONS],
    pub operation_count: usize,
}

/// Block header information
#[derive(Debug, Clone)]
pub struct BlockHeader<'a> {
    /// Previous block hash (32 bytes)
    pub previous_hash: &'a [u8],
    /// Account public key (33 or 65 bytes)
    pub account_key: &'a [u8],
    /// Block timestamp (Unix epoch)
    pub timestamp: u64,
    /// Number of operations in block
    pub operation_count: u64,
}

/// Operation types in a Keeta block
#[derive(Debug, Clone)]
pub enum Operation<'a> {
    /// Token transfer
    Transfer(TransferOp<'a>),
    /// Token creation
    CreateToken(CreateTokenOp<'a>),
    /// Permission change
    Permission(PermissionOp<'a>),
    /// Delegation/voting
    Delegate(DelegateOp<'a>),
    /// Unknown operation (for forward compatibility)
    Unknown(u32),
}

/// Token transfer operation
#[derive(Debug, Clone)]
pub struct TransferOp<'a> {
    /// Recipient address (raw bytes, will be formatted as keeta_...)
    pub recipient: &'a [u8],
    /// Amount to transfer (raw integer bytes)
    pub amount: u64,
    /// Token ID (None = native token)
    pub token_id: Option<&'a [u8]>,
    /// Decimals for display formatting
    pub decimals: u8,
}

/// Token creation operation
#[derive(Debug, Clone)]
pub struct CreateTokenOp<'a> {
    /// Token name
    pub name: &'a [u8],
    /// Initial supply
    pub initial_supply: u64,
    /// Decimal places
    pub decimals: u8,
    /// Is mintable
    pub mintable: bool,
}

/// Permission change operation
#[derive(Debug, Clone)]
pub struct PermissionOp<'a> {
    /// Target account
    pub target: &'a [u8],
    /// Permission type
    pub permission_type: PermissionType,
    /// New value
    pub value: bool,
}

/// Permission types
#[derive(Debug, Clone, Copy)]
pub enum PermissionType {
    Send,
    Receive,
    Mint,
    Burn,
    Admin,
    Unknown(u8),
}

impl From<u8> for PermissionType {
    fn from(value: u8) -> Self {
        match value {
            0 => PermissionType::Send,
            1 => PermissionType::Receive,
            2 => PermissionType::Mint,
            3 => PermissionType::Burn,
            4 => PermissionType::Admin,
            n => PermissionType::Unknown(n),
        }
    }
}

/// Delegation operation
#[derive(Debug, Clone)]
pub struct DelegateOp<'a> {
    /// Representative address
    pub representative: &'a [u8],
    /// Voting power (0 = remove delegation)
    pub voting_power: u64,
}

/// Parse error with context
#[derive(Debug, Clone, Copy)]
pub enum ParseError {
    /// DER decoding error
    Der(DerError),
    /// Invalid block structure
    InvalidBlock,
    /// Invalid header
    InvalidHeader,
    /// Invalid operation
    InvalidOperation,
    /// Too many operations
    TooManyOperations,
    /// Unknown operation type (not an error, just unrecognized)
    UnknownOperationType(u32),
}

impl From<DerError> for ParseError {
    fn from(e: DerError) -> Self {
        ParseError::Der(e)
    }
}

impl<'a> KeetaBlock<'a> {
    /// Parse a Keeta block from DER-encoded data
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let mut parser = DerParser::new(data);

        // Block is a SEQUENCE
        let mut block_parser = parser.parse_sequence()?;

        // Parse header
        let header = BlockHeader::parse(&mut block_parser)?;

        // Parse operations SEQUENCE
        let mut ops_parser = block_parser.parse_sequence()?;

        const NONE_OP: Option<Operation> = None;
        let mut operations = [NONE_OP; MAX_OPERATIONS];
        let mut operation_count = 0;

        while !ops_parser.is_empty() {
            if operation_count >= MAX_OPERATIONS {
                return Err(ParseError::TooManyOperations);
            }

            let op = Operation::parse(&mut ops_parser)?;
            operations[operation_count] = Some(op);
            operation_count += 1;
        }

        Ok(KeetaBlock {
            header,
            operations,
            operation_count,
        })
    }

    /// Get an iterator over operations
    pub fn iter_operations(&self) -> impl Iterator<Item = &Operation<'a>> {
        self.operations[..self.operation_count]
            .iter()
            .filter_map(|o| o.as_ref())
    }
}

impl<'a> BlockHeader<'a> {
    /// Parse block header from DER parser
    fn parse(parser: &mut DerParser<'a>) -> Result<Self, ParseError> {
        // Header is a SEQUENCE
        let mut header_parser = parser.parse_sequence()?;

        // Previous hash - OCTET STRING (32 bytes)
        let previous_hash = header_parser.parse_octet_string()?;
        if previous_hash.len() != 32 {
            return Err(ParseError::InvalidHeader);
        }

        // Account public key - OCTET STRING (33 or 65 bytes)
        let account_key = header_parser.parse_octet_string()?;
        if account_key.len() != 33 && account_key.len() != 65 {
            return Err(ParseError::InvalidHeader);
        }

        // Timestamp - INTEGER
        let timestamp = header_parser.parse_integer_u64()?;

        // Operation count - INTEGER
        let operation_count = header_parser.parse_integer_u64()?;

        Ok(BlockHeader {
            previous_hash,
            account_key,
            timestamp,
            operation_count,
        })
    }
}

impl<'a> Operation<'a> {
    /// Parse an operation from DER parser
    fn parse(parser: &mut DerParser<'a>) -> Result<Self, ParseError> {
        // Operations use context-specific tags for CHOICE
        let tag = parser.peek_tag()?;

        match tag.number {
            0 => {
                // [0] Transfer
                let value = parser.parse_context_specific(0)?;
                let mut op_parser = DerParser::new(value);
                let transfer = TransferOp::parse(&mut op_parser)?;
                Ok(Operation::Transfer(transfer))
            }
            1 => {
                // [1] CreateToken
                let value = parser.parse_context_specific(1)?;
                let mut op_parser = DerParser::new(value);
                let create = CreateTokenOp::parse(&mut op_parser)?;
                Ok(Operation::CreateToken(create))
            }
            2 => {
                // [2] Permission
                let value = parser.parse_context_specific(2)?;
                let mut op_parser = DerParser::new(value);
                let perm = PermissionOp::parse(&mut op_parser)?;
                Ok(Operation::Permission(perm))
            }
            3 => {
                // [3] Delegate
                let value = parser.parse_context_specific(3)?;
                let mut op_parser = DerParser::new(value);
                let delegate = DelegateOp::parse(&mut op_parser)?;
                Ok(Operation::Delegate(delegate))
            }
            n => {
                // Unknown operation - skip but record
                parser.skip_tlv()?;
                Ok(Operation::Unknown(n))
            }
        }
    }
}

impl<'a> TransferOp<'a> {
    /// Parse transfer operation
    fn parse(parser: &mut DerParser<'a>) -> Result<Self, ParseError> {
        // TransferOp is a SEQUENCE (implicit from context tag)

        // Recipient - OCTET STRING
        let recipient = parser.parse_octet_string()?;
        if recipient.len() > MAX_ADDRESS_LEN {
            return Err(ParseError::InvalidOperation);
        }

        // Amount - INTEGER
        let amount = parser.parse_integer_u64()?;

        // Token ID - OCTET STRING OPTIONAL
        let token_id = if !parser.is_empty() {
            // Check if next is context tag [0] for token_id
            let tag = parser.peek_tag()?;
            if tag.is_context(0) {
                Some(parser.parse_context_specific(0)?)
            } else {
                None
            }
        } else {
            None
        };

        // Decimals - INTEGER with context tag [1], default to 8
        let decimals = if !parser.is_empty() {
            let tag = parser.peek_tag()?;
            if tag.is_context(1) {
                let dec_bytes = parser.parse_context_specific(1)?;
                if dec_bytes.is_empty() {
                    8
                } else {
                    dec_bytes[0]
                }
            } else {
                8
            }
        } else {
            8
        };

        Ok(TransferOp {
            recipient,
            amount,
            token_id,
            decimals,
        })
    }
}

impl<'a> CreateTokenOp<'a> {
    /// Parse token creation operation
    fn parse(parser: &mut DerParser<'a>) -> Result<Self, ParseError> {
        // Name - UTF8String
        let name = parser.parse_utf8_string()?;
        if name.len() > MAX_TOKEN_NAME_LEN {
            return Err(ParseError::InvalidOperation);
        }

        // Initial supply - INTEGER
        let initial_supply = parser.parse_integer_u64()?;

        // Decimals - INTEGER
        let decimals_val = parser.parse_integer_u64()?;
        let decimals = if decimals_val > 18 { 18 } else { decimals_val as u8 };

        // Mintable - BOOLEAN
        let mintable = parser.parse_boolean()?;

        Ok(CreateTokenOp {
            name,
            initial_supply,
            decimals,
            mintable,
        })
    }
}

impl<'a> PermissionOp<'a> {
    /// Parse permission operation
    fn parse(parser: &mut DerParser<'a>) -> Result<Self, ParseError> {
        // Target - OCTET STRING
        let target = parser.parse_octet_string()?;
        if target.len() > MAX_ADDRESS_LEN {
            return Err(ParseError::InvalidOperation);
        }

        // Permission type - INTEGER
        let perm_type_val = parser.parse_integer_u64()?;
        let permission_type = PermissionType::from(perm_type_val as u8);

        // Value - BOOLEAN
        let value = parser.parse_boolean()?;

        Ok(PermissionOp {
            target,
            permission_type,
            value,
        })
    }
}

impl<'a> DelegateOp<'a> {
    /// Parse delegation operation
    fn parse(parser: &mut DerParser<'a>) -> Result<Self, ParseError> {
        // Representative - OCTET STRING
        let representative = parser.parse_octet_string()?;
        if representative.len() > MAX_ADDRESS_LEN {
            return Err(ParseError::InvalidOperation);
        }

        // Voting power - INTEGER
        let voting_power = parser.parse_integer_u64()?;

        Ok(DelegateOp {
            representative,
            voting_power,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_transfer_op() {
        // Minimal transfer operation
        // OCTET STRING (recipient) + INTEGER (amount)
        let data = [
            0x04, 0x04, 0x01, 0x02, 0x03, 0x04, // recipient: 4 bytes
            0x02, 0x02, 0x03, 0xE8, // amount: 1000
        ];

        let mut parser = DerParser::new(&data);
        let transfer = TransferOp::parse(&mut parser).unwrap();

        assert_eq!(transfer.recipient, &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(transfer.amount, 1000);
        assert!(transfer.token_id.is_none());
    }
}
