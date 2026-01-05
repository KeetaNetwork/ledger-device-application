//! Core ASN.1 DER decoder
//!
//! Implements tag, length, and value parsing for DER-encoded data.
//! Zero-copy design - all parsing returns slices into the original buffer.

/// DER parsing errors
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DerError {
    /// Unexpected end of input
    UnexpectedEof,
    /// Invalid tag encoding
    InvalidTag,
    /// Invalid length encoding
    InvalidLength,
    /// Length exceeds available data
    LengthOverflow,
    /// Indefinite length not allowed in DER
    IndefiniteLength,
    /// Non-canonical encoding (DER violation)
    NonCanonical,
    /// Unsupported tag type
    UnsupportedTag,
    /// Invalid primitive value encoding
    InvalidValue,
    /// Nesting too deep
    NestingTooDeep,
}

/// ASN.1 tag class
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum TagClass {
    Universal = 0,
    Application = 1,
    ContextSpecific = 2,
    Private = 3,
}

impl From<u8> for TagClass {
    fn from(value: u8) -> Self {
        match (value >> 6) & 0x03 {
            0 => TagClass::Universal,
            1 => TagClass::Application,
            2 => TagClass::ContextSpecific,
            3 => TagClass::Private,
            _ => unreachable!(),
        }
    }
}

/// Universal tag numbers
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum UniversalTag {
    Boolean = 0x01,
    Integer = 0x02,
    BitString = 0x03,
    OctetString = 0x04,
    Null = 0x05,
    ObjectIdentifier = 0x06,
    Utf8String = 0x0C,
    Sequence = 0x10,
    Set = 0x11,
    PrintableString = 0x13,
    Ia5String = 0x16,
    UtcTime = 0x17,
    GeneralizedTime = 0x18,
}

/// Parsed ASN.1 tag
#[derive(Debug, Clone, Copy)]
pub struct Tag {
    pub class: TagClass,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    /// Check if this is a SEQUENCE tag
    pub fn is_sequence(&self) -> bool {
        self.class == TagClass::Universal && self.number == UniversalTag::Sequence as u32
    }

    /// Check if this is a context-specific tag with given number
    pub fn is_context(&self, n: u32) -> bool {
        self.class == TagClass::ContextSpecific && self.number == n
    }

    /// Check if this is a specific universal tag
    pub fn is_universal(&self, tag: UniversalTag) -> bool {
        self.class == TagClass::Universal && self.number == tag as u32
    }
}

/// Zero-copy DER parser
///
/// Parses DER-encoded data without allocating memory.
/// All returned values are slices into the original input buffer.
pub struct DerParser<'a> {
    data: &'a [u8],
    pos: usize,
    max_depth: usize,
    current_depth: usize,
}

impl<'a> DerParser<'a> {
    /// Create a new parser for the given data
    pub fn new(data: &'a [u8]) -> Self {
        DerParser {
            data,
            pos: 0,
            max_depth: 16, // Prevent stack overflow from deeply nested structures
            current_depth: 0,
        }
    }

    /// Returns true if all data has been consumed
    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Returns remaining unparsed data
    pub fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    /// Returns current position in the buffer
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Parse a tag byte (or multi-byte tag)
    pub fn parse_tag(&mut self) -> Result<Tag, DerError> {
        if self.pos >= self.data.len() {
            return Err(DerError::UnexpectedEof);
        }

        let first_byte = self.data[self.pos];
        self.pos += 1;

        let class = TagClass::from(first_byte);
        let constructed = (first_byte & 0x20) != 0;
        let tag_number = first_byte & 0x1F;

        let number = if tag_number == 0x1F {
            // Multi-byte tag number
            self.parse_long_tag_number()?
        } else {
            tag_number as u32
        };

        Ok(Tag {
            class,
            constructed,
            number,
        })
    }

    /// Parse a long-form tag number (tag >= 31)
    fn parse_long_tag_number(&mut self) -> Result<u32, DerError> {
        let mut number: u32 = 0;
        let mut count = 0;

        loop {
            if self.pos >= self.data.len() {
                return Err(DerError::UnexpectedEof);
            }

            let byte = self.data[self.pos];
            self.pos += 1;
            count += 1;

            // Prevent overflow - limit to 4 continuation bytes
            if count > 4 {
                return Err(DerError::InvalidTag);
            }

            number = number
                .checked_shl(7)
                .ok_or(DerError::InvalidTag)?
                .checked_add((byte & 0x7F) as u32)
                .ok_or(DerError::InvalidTag)?;

            // Last byte has high bit clear
            if (byte & 0x80) == 0 {
                break;
            }
        }

        // DER: first continuation byte must not be 0 (non-canonical)
        if number < 31 {
            return Err(DerError::NonCanonical);
        }

        Ok(number)
    }

    /// Parse length field
    pub fn parse_length(&mut self) -> Result<usize, DerError> {
        if self.pos >= self.data.len() {
            return Err(DerError::UnexpectedEof);
        }

        let first_byte = self.data[self.pos];
        self.pos += 1;

        if first_byte == 0x80 {
            // Indefinite length - not allowed in DER
            return Err(DerError::IndefiniteLength);
        }

        if (first_byte & 0x80) == 0 {
            // Short form: length is in the low 7 bits
            Ok(first_byte as usize)
        } else {
            // Long form: first byte indicates number of length bytes
            let num_bytes = (first_byte & 0x7F) as usize;

            if num_bytes == 0 {
                return Err(DerError::IndefiniteLength);
            }

            if num_bytes > 4 {
                // We don't support lengths > 4 bytes (4GB)
                return Err(DerError::LengthOverflow);
            }

            if self.pos + num_bytes > self.data.len() {
                return Err(DerError::UnexpectedEof);
            }

            let mut length: usize = 0;
            for i in 0..num_bytes {
                length = length
                    .checked_shl(8)
                    .ok_or(DerError::LengthOverflow)?
                    .checked_add(self.data[self.pos + i] as usize)
                    .ok_or(DerError::LengthOverflow)?;
            }

            self.pos += num_bytes;

            // DER: length must use minimum number of bytes
            if num_bytes > 1 && self.data[self.pos - num_bytes] == 0 {
                return Err(DerError::NonCanonical);
            }
            if length < 128 {
                return Err(DerError::NonCanonical);
            }

            Ok(length)
        }
    }

    /// Parse tag and length, return the value slice
    pub fn parse_tlv(&mut self) -> Result<(Tag, &'a [u8]), DerError> {
        let tag = self.parse_tag()?;
        let length = self.parse_length()?;

        if self.pos + length > self.data.len() {
            return Err(DerError::LengthOverflow);
        }

        let value = &self.data[self.pos..self.pos + length];
        self.pos += length;

        Ok((tag, value))
    }

    /// Parse an INTEGER, returning the raw bytes (big-endian, signed)
    pub fn parse_integer(&mut self) -> Result<&'a [u8], DerError> {
        let (tag, value) = self.parse_tlv()?;

        if !tag.is_universal(UniversalTag::Integer) {
            return Err(DerError::InvalidTag);
        }

        if tag.constructed {
            return Err(DerError::InvalidTag);
        }

        // DER: INTEGER must have minimal encoding
        if value.len() > 1 {
            let first = value[0];
            let second = value[1];
            // Leading 0x00 only allowed if next byte has high bit set (to keep positive)
            if first == 0x00 && (second & 0x80) == 0 {
                return Err(DerError::NonCanonical);
            }
            // Leading 0xFF only allowed if next byte has high bit clear (to keep negative)
            if first == 0xFF && (second & 0x80) != 0 {
                return Err(DerError::NonCanonical);
            }
        }

        Ok(value)
    }

    /// Parse an INTEGER as u64 (unsigned)
    pub fn parse_integer_u64(&mut self) -> Result<u64, DerError> {
        let bytes = self.parse_integer()?;

        // Check if negative
        if !bytes.is_empty() && (bytes[0] & 0x80) != 0 {
            return Err(DerError::InvalidValue);
        }

        // Skip leading zero if present
        let bytes = if !bytes.is_empty() && bytes[0] == 0 {
            &bytes[1..]
        } else {
            bytes
        };

        if bytes.len() > 8 {
            return Err(DerError::InvalidValue);
        }

        let mut result: u64 = 0;
        for &byte in bytes {
            result = (result << 8) | (byte as u64);
        }

        Ok(result)
    }

    /// Parse an OCTET STRING
    pub fn parse_octet_string(&mut self) -> Result<&'a [u8], DerError> {
        let (tag, value) = self.parse_tlv()?;

        if !tag.is_universal(UniversalTag::OctetString) {
            return Err(DerError::InvalidTag);
        }

        if tag.constructed {
            // DER doesn't allow constructed OCTET STRING
            return Err(DerError::NonCanonical);
        }

        Ok(value)
    }

    /// Parse a BIT STRING, returning (unused_bits, data)
    pub fn parse_bit_string(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let (tag, value) = self.parse_tlv()?;

        if !tag.is_universal(UniversalTag::BitString) {
            return Err(DerError::InvalidTag);
        }

        if tag.constructed {
            return Err(DerError::NonCanonical);
        }

        if value.is_empty() {
            return Err(DerError::InvalidValue);
        }

        let unused_bits = value[0];

        if unused_bits > 7 {
            return Err(DerError::InvalidValue);
        }

        // DER: unused bits must be zero
        if value.len() > 1 && unused_bits > 0 {
            let last_byte = value[value.len() - 1];
            let mask = (1u8 << unused_bits) - 1;
            if (last_byte & mask) != 0 {
                return Err(DerError::NonCanonical);
            }
        }

        Ok((unused_bits, &value[1..]))
    }

    /// Parse a BOOLEAN
    pub fn parse_boolean(&mut self) -> Result<bool, DerError> {
        let (tag, value) = self.parse_tlv()?;

        if !tag.is_universal(UniversalTag::Boolean) {
            return Err(DerError::InvalidTag);
        }

        if value.len() != 1 {
            return Err(DerError::InvalidValue);
        }

        // DER: BOOLEAN must be 0x00 or 0xFF
        match value[0] {
            0x00 => Ok(false),
            0xFF => Ok(true),
            _ => Err(DerError::NonCanonical),
        }
    }

    /// Parse a UTF8String
    pub fn parse_utf8_string(&mut self) -> Result<&'a [u8], DerError> {
        let (tag, value) = self.parse_tlv()?;

        if !tag.is_universal(UniversalTag::Utf8String) {
            return Err(DerError::InvalidTag);
        }

        // Note: We don't validate UTF-8 here to save code space
        // The display layer will handle any invalid sequences

        Ok(value)
    }

    /// Enter a SEQUENCE, returning a sub-parser for its contents
    pub fn parse_sequence(&mut self) -> Result<DerParser<'a>, DerError> {
        if self.current_depth >= self.max_depth {
            return Err(DerError::NestingTooDeep);
        }

        let (tag, value) = self.parse_tlv()?;

        if !tag.is_sequence() {
            return Err(DerError::InvalidTag);
        }

        let mut sub_parser = DerParser::new(value);
        sub_parser.max_depth = self.max_depth;
        sub_parser.current_depth = self.current_depth + 1;

        Ok(sub_parser)
    }

    /// Parse a context-specific tagged value [n]
    pub fn parse_context_specific(&mut self, expected_tag: u32) -> Result<&'a [u8], DerError> {
        let (tag, value) = self.parse_tlv()?;

        if !tag.is_context(expected_tag) {
            return Err(DerError::InvalidTag);
        }

        Ok(value)
    }

    /// Peek at the next tag without consuming it
    pub fn peek_tag(&self) -> Result<Tag, DerError> {
        if self.pos >= self.data.len() {
            return Err(DerError::UnexpectedEof);
        }

        let first_byte = self.data[self.pos];
        let class = TagClass::from(first_byte);
        let constructed = (first_byte & 0x20) != 0;
        let tag_number = first_byte & 0x1F;

        // For peeking, we don't handle multi-byte tags fully
        // Just return the short form tag
        Ok(Tag {
            class,
            constructed,
            number: if tag_number == 0x1F { 0xFF } else { tag_number as u32 },
        })
    }

    /// Skip the next TLV without parsing the value
    pub fn skip_tlv(&mut self) -> Result<(), DerError> {
        let _tag = self.parse_tag()?;
        let length = self.parse_length()?;

        if self.pos + length > self.data.len() {
            return Err(DerError::LengthOverflow);
        }

        self.pos += length;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_short_length() {
        let data = [0x30, 0x03, 0x01, 0x02, 0x03];
        let mut parser = DerParser::new(&data);
        let tag = parser.parse_tag().unwrap();
        assert!(tag.is_sequence());
        let len = parser.parse_length().unwrap();
        assert_eq!(len, 3);
    }

    #[test]
    fn test_parse_integer() {
        // INTEGER 42
        let data = [0x02, 0x01, 0x2A];
        let mut parser = DerParser::new(&data);
        let value = parser.parse_integer_u64().unwrap();
        assert_eq!(value, 42);
    }

    #[test]
    fn test_parse_octet_string() {
        let data = [0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF];
        let mut parser = DerParser::new(&data);
        let value = parser.parse_octet_string().unwrap();
        assert_eq!(value, &[0xDE, 0xAD, 0xBE, 0xEF]);
    }
}
