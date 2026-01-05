//! Base32 encoding/decoding (RFC 4648, lowercase)

use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::io::{Reply, StatusWords};

/// Base32 alphabet (RFC 4648, lowercase)
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Reverse lookup table for decoding
const DECODE_TABLE: [i8; 128] = {
    let mut table = [-1i8; 128];
    let mut i = 0;
    while i < 32 {
        table[ALPHABET[i] as usize] = i as i8;
        // Also support uppercase
        if ALPHABET[i] >= b'a' && ALPHABET[i] <= b'z' {
            table[(ALPHABET[i] - 32) as usize] = i as i8;
        }
        i += 1;
    }
    table
};

/// Encode bytes to base32 string
pub fn encode_base32(data: &[u8]) -> String {
    let mut result = String::with_capacity((data.len() * 8 + 4) / 5);

    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;

    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits_in_buffer += 8;

        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let index = ((buffer >> bits_in_buffer) & 0x1F) as usize;
            result.push(ALPHABET[index] as char);
        }
    }

    // Handle remaining bits
    if bits_in_buffer > 0 {
        let index = ((buffer << (5 - bits_in_buffer)) & 0x1F) as usize;
        result.push(ALPHABET[index] as char);
    }

    result
}

/// Decode base32 string to bytes
pub fn decode_base32(encoded: &str) -> Result<Vec<u8>, Reply> {
    let mut result = Vec::with_capacity((encoded.len() * 5) / 8);

    let mut buffer: u64 = 0;
    let mut bits_in_buffer = 0;

    for c in encoded.chars() {
        // Skip padding
        if c == '=' {
            continue;
        }

        let byte = c as usize;
        if byte >= 128 {
            return Err(StatusWords::BadData.into());
        }

        let value = DECODE_TABLE[byte];
        if value < 0 {
            return Err(StatusWords::BadData.into());
        }

        buffer = (buffer << 5) | value as u64;
        bits_in_buffer += 5;

        if bits_in_buffer >= 8 {
            bits_in_buffer -= 8;
            result.push((buffer >> bits_in_buffer) as u8);
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        let original = b"Hello, World!";
        let encoded = encode_base32(original);
        let decoded = decode_base32(&encoded).unwrap();
        assert_eq!(original.as_slice(), decoded.as_slice());
    }

    #[test]
    fn test_known_vectors() {
        // RFC 4648 test vectors
        assert_eq!(encode_base32(b""), "");
        assert_eq!(encode_base32(b"f"), "my");
        assert_eq!(encode_base32(b"fo"), "mzxq");
        assert_eq!(encode_base32(b"foo"), "mzxw6");
        assert_eq!(encode_base32(b"foob"), "mzxw6yq");
        assert_eq!(encode_base32(b"fooba"), "mzxw6ytb");
        assert_eq!(encode_base32(b"foobar"), "mzxw6ytboi");
    }
}
