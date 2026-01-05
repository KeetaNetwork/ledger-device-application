//! Display Formatter for Keeta Operations
//!
//! Formats parsed operations into human-readable strings for Ledger display.
//! Uses fixed-size buffers to avoid heap allocation.

use super::keeta_block::{
    CreateTokenOp, DelegateOp, Operation, PermissionOp, PermissionType, TransferOp,
};

/// Maximum display string length
const MAX_DISPLAY_LEN: usize = 64;

/// Display formatter for Keeta operations
pub struct DisplayFormatter;

/// Formatted display line
#[derive(Debug, Clone)]
pub struct DisplayLine {
    pub label: [u8; 16],
    pub label_len: usize,
    pub value: [u8; MAX_DISPLAY_LEN],
    pub value_len: usize,
}

impl Default for DisplayLine {
    fn default() -> Self {
        DisplayLine {
            label: [0u8; 16],
            label_len: 0,
            value: [0u8; MAX_DISPLAY_LEN],
            value_len: 0,
        }
    }
}

impl DisplayLine {
    /// Create a new display line with label and value
    pub fn new(label: &[u8], value: &[u8]) -> Self {
        let mut line = DisplayLine::default();

        let label_len = label.len().min(16);
        line.label[..label_len].copy_from_slice(&label[..label_len]);
        line.label_len = label_len;

        let value_len = value.len().min(MAX_DISPLAY_LEN);
        line.value[..value_len].copy_from_slice(&value[..value_len]);
        line.value_len = value_len;

        line
    }

    /// Get label as str slice (assumes ASCII)
    pub fn label_str(&self) -> &[u8] {
        &self.label[..self.label_len]
    }

    /// Get value as str slice (assumes ASCII)
    pub fn value_str(&self) -> &[u8] {
        &self.value[..self.value_len]
    }
}

/// Display screens for a single operation
#[derive(Debug)]
pub struct OperationDisplay {
    pub screens: [DisplayLine; 4],
    pub screen_count: usize,
}

impl Default for OperationDisplay {
    fn default() -> Self {
        OperationDisplay {
            screens: [
                DisplayLine::default(),
                DisplayLine::default(),
                DisplayLine::default(),
                DisplayLine::default(),
            ],
            screen_count: 0,
        }
    }
}

impl DisplayFormatter {
    /// Format an operation for display
    pub fn format_operation(op: &Operation) -> OperationDisplay {
        match op {
            Operation::Transfer(transfer) => Self::format_transfer(transfer),
            Operation::CreateToken(create) => Self::format_create_token(create),
            Operation::Permission(perm) => Self::format_permission(perm),
            Operation::Delegate(delegate) => Self::format_delegate(delegate),
            Operation::Unknown(tag) => Self::format_unknown(*tag),
        }
    }

    /// Format a transfer operation
    fn format_transfer(transfer: &TransferOp) -> OperationDisplay {
        let mut display = OperationDisplay::default();

        // Screen 1: Operation type
        display.screens[0] = DisplayLine::new(b"Operation", b"Send");
        display.screen_count = 1;

        // Screen 2: Amount
        let mut amount_buf = [0u8; 32];
        let amount_len = Self::format_amount(transfer.amount, transfer.decimals, &mut amount_buf);
        display.screens[1] = DisplayLine::new(b"Amount", &amount_buf[..amount_len]);
        display.screen_count = 2;

        // Screen 3: Recipient (truncated address)
        let mut addr_buf = [0u8; MAX_DISPLAY_LEN];
        let addr_len = Self::format_address(transfer.recipient, &mut addr_buf);
        display.screens[2] = DisplayLine::new(b"To", &addr_buf[..addr_len]);
        display.screen_count = 3;

        // Screen 4: Token (if not native)
        if let Some(token_id) = transfer.token_id {
            let mut token_buf = [0u8; 32];
            let token_len = Self::format_hex_truncated(token_id, &mut token_buf, 8);
            display.screens[3] = DisplayLine::new(b"Token", &token_buf[..token_len]);
            display.screen_count = 4;
        }

        display
    }

    /// Format a token creation operation
    fn format_create_token(create: &CreateTokenOp) -> OperationDisplay {
        let mut display = OperationDisplay::default();

        // Screen 1: Operation type
        display.screens[0] = DisplayLine::new(b"Operation", b"Create Token");
        display.screen_count = 1;

        // Screen 2: Token name
        let name_len = create.name.len().min(MAX_DISPLAY_LEN);
        display.screens[1] = DisplayLine::new(b"Name", &create.name[..name_len]);
        display.screen_count = 2;

        // Screen 3: Initial supply
        let mut supply_buf = [0u8; 32];
        let supply_len = Self::format_amount(create.initial_supply, create.decimals, &mut supply_buf);
        display.screens[2] = DisplayLine::new(b"Supply", &supply_buf[..supply_len]);
        display.screen_count = 3;

        // Screen 4: Mintable
        let mintable_str = if create.mintable { b"Yes" as &[u8] } else { b"No" };
        display.screens[3] = DisplayLine::new(b"Mintable", mintable_str);
        display.screen_count = 4;

        display
    }

    /// Format a permission operation
    fn format_permission(perm: &PermissionOp) -> OperationDisplay {
        let mut display = OperationDisplay::default();

        // Screen 1: Operation type
        let op_name = if perm.value {
            b"Grant Permission" as &[u8]
        } else {
            b"Revoke Permission"
        };
        display.screens[0] = DisplayLine::new(b"Operation", op_name);
        display.screen_count = 1;

        // Screen 2: Permission type
        let perm_str = match perm.permission_type {
            PermissionType::Send => b"Send" as &[u8],
            PermissionType::Receive => b"Receive",
            PermissionType::Mint => b"Mint",
            PermissionType::Burn => b"Burn",
            PermissionType::Admin => b"Admin",
            PermissionType::Unknown(_) => b"Unknown",
        };
        display.screens[1] = DisplayLine::new(b"Permission", perm_str);
        display.screen_count = 2;

        // Screen 3: Target address
        let mut addr_buf = [0u8; MAX_DISPLAY_LEN];
        let addr_len = Self::format_address(perm.target, &mut addr_buf);
        display.screens[2] = DisplayLine::new(b"Target", &addr_buf[..addr_len]);
        display.screen_count = 3;

        display
    }

    /// Format a delegation operation
    fn format_delegate(delegate: &DelegateOp) -> OperationDisplay {
        let mut display = OperationDisplay::default();

        // Screen 1: Operation type
        let op_name = if delegate.voting_power > 0 {
            b"Delegate" as &[u8]
        } else {
            b"Remove Delegation"
        };
        display.screens[0] = DisplayLine::new(b"Operation", op_name);
        display.screen_count = 1;

        // Screen 2: Representative
        let mut addr_buf = [0u8; MAX_DISPLAY_LEN];
        let addr_len = Self::format_address(delegate.representative, &mut addr_buf);
        display.screens[1] = DisplayLine::new(b"Rep", &addr_buf[..addr_len]);
        display.screen_count = 2;

        // Screen 3: Voting power (if > 0)
        if delegate.voting_power > 0 {
            let mut power_buf = [0u8; 24];
            let power_len = Self::format_u64(delegate.voting_power, &mut power_buf);
            display.screens[2] = DisplayLine::new(b"Power", &power_buf[..power_len]);
            display.screen_count = 3;
        }

        display
    }

    /// Format an unknown operation
    fn format_unknown(tag: u32) -> OperationDisplay {
        let mut display = OperationDisplay::default();

        display.screens[0] = DisplayLine::new(b"Operation", b"Unknown");
        display.screen_count = 1;

        let mut tag_buf = [0u8; 16];
        let tag_len = Self::format_u64(tag as u64, &mut tag_buf);
        display.screens[1] = DisplayLine::new(b"Type", &tag_buf[..tag_len]);
        display.screen_count = 2;

        display
    }

    /// Format an amount with decimal places
    /// Returns number of bytes written
    fn format_amount(amount: u64, decimals: u8, buf: &mut [u8]) -> usize {
        if decimals == 0 {
            return Self::format_u64(amount, buf);
        }

        // Calculate divisor for decimal places
        let divisor = 10u64.pow(decimals as u32);

        let integer_part = amount / divisor;
        let fractional_part = amount % divisor;

        // Format integer part
        let int_len = Self::format_u64(integer_part, buf);

        // Add decimal point and fractional part
        if int_len < buf.len() - 1 && fractional_part > 0 {
            buf[int_len] = b'.';
            let mut frac_buf = [0u8; 18];
            let frac_len = Self::format_u64(fractional_part, &mut frac_buf);

            // Pad with leading zeros if needed
            let padding = (decimals as usize).saturating_sub(frac_len);
            let mut pos = int_len + 1;

            for _ in 0..padding {
                if pos >= buf.len() {
                    break;
                }
                buf[pos] = b'0';
                pos += 1;
            }

            // Copy fractional digits
            for i in 0..frac_len {
                if pos >= buf.len() {
                    break;
                }
                buf[pos] = frac_buf[i];
                pos += 1;
            }

            // Trim trailing zeros
            while pos > int_len + 2 && buf[pos - 1] == b'0' {
                pos -= 1;
            }

            return pos;
        }

        int_len
    }

    /// Format a u64 as decimal string
    fn format_u64(mut value: u64, buf: &mut [u8]) -> usize {
        if value == 0 {
            if !buf.is_empty() {
                buf[0] = b'0';
                return 1;
            }
            return 0;
        }

        // Write digits in reverse
        let mut temp = [0u8; 20];
        let mut len = 0;

        while value > 0 && len < 20 {
            temp[len] = b'0' + (value % 10) as u8;
            value /= 10;
            len += 1;
        }

        // Reverse into output buffer
        let copy_len = len.min(buf.len());
        for i in 0..copy_len {
            buf[i] = temp[len - 1 - i];
        }

        copy_len
    }

    /// Format a Keeta address (keeta_...)
    /// Truncates middle if too long: keeta_abc...xyz
    fn format_address(addr_bytes: &[u8], buf: &mut [u8]) -> usize {
        // First, encode to base32
        let mut b32_buf = [0u8; 64];
        let b32_len = Self::base32_encode(addr_bytes, &mut b32_buf);

        // Build address: keeta_ + base32
        let prefix = b"keeta_";
        let prefix_len = prefix.len();

        if prefix_len + b32_len <= buf.len() {
            // Fits entirely
            buf[..prefix_len].copy_from_slice(prefix);
            buf[prefix_len..prefix_len + b32_len].copy_from_slice(&b32_buf[..b32_len]);
            return prefix_len + b32_len;
        }

        // Need to truncate with ...
        let available = buf.len().saturating_sub(prefix_len + 3); // "..."
        let half = available / 2;

        if half < 4 {
            // Too small, just use hex
            return Self::format_hex_truncated(addr_bytes, buf, 8);
        }

        buf[..prefix_len].copy_from_slice(prefix);
        buf[prefix_len..prefix_len + half].copy_from_slice(&b32_buf[..half]);
        buf[prefix_len + half..prefix_len + half + 3].copy_from_slice(b"...");
        let end_start = b32_len.saturating_sub(half);
        buf[prefix_len + half + 3..prefix_len + half + 3 + half]
            .copy_from_slice(&b32_buf[end_start..end_start + half]);

        prefix_len + half + 3 + half
    }

    /// Base32 encode (Crockford variant, lowercase)
    fn base32_encode(input: &[u8], output: &mut [u8]) -> usize {
        const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";

        let mut bit_buffer: u32 = 0;
        let mut bits_in_buffer = 0;
        let mut out_pos = 0;

        for &byte in input {
            bit_buffer = (bit_buffer << 8) | (byte as u32);
            bits_in_buffer += 8;

            while bits_in_buffer >= 5 {
                bits_in_buffer -= 5;
                let index = ((bit_buffer >> bits_in_buffer) & 0x1F) as usize;
                if out_pos < output.len() {
                    output[out_pos] = ALPHABET[index];
                    out_pos += 1;
                }
            }
        }

        // Handle remaining bits
        if bits_in_buffer > 0 {
            let index = ((bit_buffer << (5 - bits_in_buffer)) & 0x1F) as usize;
            if out_pos < output.len() {
                output[out_pos] = ALPHABET[index];
                out_pos += 1;
            }
        }

        out_pos
    }

    /// Format bytes as hex, truncated with ...
    fn format_hex_truncated(bytes: &[u8], buf: &mut [u8], max_bytes: usize) -> usize {
        const HEX: &[u8] = b"0123456789abcdef";

        let show_bytes = bytes.len().min(max_bytes);
        let need_ellipsis = bytes.len() > max_bytes;
        let mut pos = 0;

        for i in 0..show_bytes {
            if pos + 2 > buf.len() {
                break;
            }
            buf[pos] = HEX[(bytes[i] >> 4) as usize];
            buf[pos + 1] = HEX[(bytes[i] & 0x0F) as usize];
            pos += 2;
        }

        if need_ellipsis && pos + 3 <= buf.len() {
            buf[pos..pos + 3].copy_from_slice(b"...");
            pos += 3;
        }

        pos
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_u64() {
        let mut buf = [0u8; 20];

        let len = DisplayFormatter::format_u64(0, &mut buf);
        assert_eq!(&buf[..len], b"0");

        let len = DisplayFormatter::format_u64(12345, &mut buf);
        assert_eq!(&buf[..len], b"12345");

        let len = DisplayFormatter::format_u64(u64::MAX, &mut buf);
        assert_eq!(&buf[..len], b"18446744073709551615");
    }

    #[test]
    fn test_format_amount() {
        let mut buf = [0u8; 32];

        // 1000 with 2 decimals = 10.00
        let len = DisplayFormatter::format_amount(1000, 2, &mut buf);
        assert_eq!(&buf[..len], b"10");

        // 1234 with 2 decimals = 12.34
        let len = DisplayFormatter::format_amount(1234, 2, &mut buf);
        assert_eq!(&buf[..len], b"12.34");

        // 100000000 with 8 decimals = 1.0
        let len = DisplayFormatter::format_amount(100000000, 8, &mut buf);
        assert_eq!(&buf[..len], b"1");
    }
}
