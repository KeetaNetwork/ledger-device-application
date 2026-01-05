//! Core ASN.1 DER decoder
//!
//! Thin wrapper around the `der` crate from RustCrypto.
//! Provides a consistent API for Keeta block parsing.

use der::{Decode, Encode, Reader, SliceReader, Tag as DerTag};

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

impl From<der::Error> for DerError {
    fn from(e: der::Error) -> Self {
        match e.kind() {
            der::ErrorKind::Incomplete { .. } => DerError::UnexpectedEof,
            der::ErrorKind::TagUnexpected { .. } => DerError::InvalidTag,
            der::ErrorKind::Length { .. } => DerError::InvalidLength,
            der::ErrorKind::Overflow => DerError::LengthOverflow,
            der::ErrorKind::Noncanonical { .. } => DerError::NonCanonical,
            _ => DerError::InvalidValue,
        }
    }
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
        self.class == TagClass::Universal && self.number == 0x10
    }

    /// Check if this is a context-specific tag with given number
    pub fn is_context(&self, n: u32) -> bool {
        self.class == TagClass::ContextSpecific && self.number == n
    }
}

/// Zero-copy DER parser wrapping the `der` crate
pub struct DerParser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerParser<'a> {
    /// Create a new parser for the given data
    pub fn new(data: &'a [u8]) -> Self {
        DerParser { data, pos: 0 }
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

    /// Create a SliceReader for the remaining data
    fn make_reader(&self) -> Result<SliceReader<'a>, DerError> {
        SliceReader::new(self.remaining()).map_err(|e| e.into())
    }

    /// Update position after reading
    fn advance_to(&mut self, reader: &SliceReader<'_>) {
        // Convert Length to usize (safe since we're dealing with small buffers)
        let consumed: usize = reader.position().try_into().unwrap_or(0);
        self.pos += consumed;
    }

    /// Parse an INTEGER as u64 (unsigned)
    pub fn parse_integer_u64(&mut self) -> Result<u64, DerError> {
        let mut reader = self.make_reader()?;
        let value: u64 = reader.decode()?;
        self.advance_to(&reader);
        Ok(value)
    }

    /// Parse an OCTET STRING
    pub fn parse_octet_string(&mut self) -> Result<&'a [u8], DerError> {
        let mut reader = self.make_reader()?;
        let bytes: der::asn1::OctetStringRef<'a> = reader.decode()?;
        self.advance_to(&reader);
        Ok(bytes.as_bytes())
    }

    /// Parse a BIT STRING, returning (unused_bits, data)
    pub fn parse_bit_string(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let mut reader = self.make_reader()?;
        let bits: der::asn1::BitStringRef<'a> = reader.decode()?;
        self.advance_to(&reader);
        Ok((bits.unused_bits(), bits.raw_bytes()))
    }

    /// Parse a BOOLEAN
    pub fn parse_boolean(&mut self) -> Result<bool, DerError> {
        let mut reader = self.make_reader()?;
        let value: bool = reader.decode()?;
        self.advance_to(&reader);
        Ok(value)
    }

    /// Parse a UTF8String
    pub fn parse_utf8_string(&mut self) -> Result<&'a [u8], DerError> {
        let mut reader = self.make_reader()?;
        let s: der::asn1::Utf8StringRef<'a> = reader.decode()?;
        self.advance_to(&reader);
        Ok(s.as_bytes())
    }

    /// Enter a SEQUENCE, returning a sub-parser for its contents
    pub fn parse_sequence(&mut self) -> Result<DerParser<'a>, DerError> {
        let reader = self.make_reader()?;

        // Peek at header to check it's a SEQUENCE
        let header = reader.peek_header()?;
        if header.tag != DerTag::Sequence {
            return Err(DerError::InvalidTag);
        }

        // Calculate header size and content length
        let header_len: usize = header.encoded_len()?.try_into()?;
        let content_len: usize = header.length.try_into()?;
        let total_len = header_len + content_len;

        // Ensure we have enough data
        if self.pos + total_len > self.data.len() {
            return Err(DerError::LengthOverflow);
        }

        // Extract the sequence content (skip the header)
        let content_start = self.pos + header_len;
        let content_end = content_start + content_len;
        let seq_data = &self.data[content_start..content_end];

        // Advance past the entire SEQUENCE
        self.pos += total_len;

        Ok(DerParser::new(seq_data))
    }

    /// Parse a context-specific tagged value [n]
    pub fn parse_context_specific(&mut self, expected_tag: u32) -> Result<&'a [u8], DerError> {
        let reader = self.make_reader()?;

        // Peek at header
        let header = reader.peek_header()?;

        // Verify it's context-specific with expected tag number
        if !header.tag.is_context_specific() {
            return Err(DerError::InvalidTag);
        }
        if header.tag.number().value() as u32 != expected_tag {
            return Err(DerError::InvalidTag);
        }

        // Calculate sizes
        let header_len: usize = header.encoded_len()?.try_into()?;
        let content_len: usize = header.length.try_into()?;
        let total_len = header_len + content_len;

        // Ensure we have enough data
        if self.pos + total_len > self.data.len() {
            return Err(DerError::LengthOverflow);
        }

        // Extract content (skip header)
        let content_start = self.pos + header_len;
        let content_end = content_start + content_len;
        let content = &self.data[content_start..content_end];

        // Advance
        self.pos += total_len;

        Ok(content)
    }

    /// Peek at the next tag without consuming it
    pub fn peek_tag(&self) -> Result<Tag, DerError> {
        let reader = self.make_reader()?;
        let header = reader.peek_header()?;
        let tag = header.tag;

        let class = if tag.is_context_specific() {
            TagClass::ContextSpecific
        } else if tag.is_universal() {
            TagClass::Universal
        } else if tag.is_application() {
            TagClass::Application
        } else {
            TagClass::Private
        };

        Ok(Tag {
            class,
            constructed: tag.is_constructed(),
            number: tag.number().value() as u32,
        })
    }

    /// Skip the next TLV without parsing the value
    pub fn skip_tlv(&mut self) -> Result<(), DerError> {
        let reader = self.make_reader()?;
        let header = reader.peek_header()?;

        let header_len: usize = header.encoded_len()?.try_into()?;
        let content_len: usize = header.length.try_into()?;
        let total_len = header_len + content_len;

        if self.pos + total_len > self.data.len() {
            return Err(DerError::LengthOverflow);
        }

        self.pos += total_len;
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
        let tag = parser.peek_tag().unwrap();
        assert!(tag.is_sequence());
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

    #[test]
    fn test_parse_boolean() {
        // BOOLEAN TRUE
        let data = [0x01, 0x01, 0xFF];
        let mut parser = DerParser::new(&data);
        assert!(parser.parse_boolean().unwrap());

        // BOOLEAN FALSE
        let data = [0x01, 0x01, 0x00];
        let mut parser = DerParser::new(&data);
        assert!(!parser.parse_boolean().unwrap());
    }

    #[test]
    fn test_parse_sequence() {
        // SEQUENCE { INTEGER 42 }
        let data = [0x30, 0x03, 0x02, 0x01, 0x2A];
        let mut parser = DerParser::new(&data);
        let mut seq = parser.parse_sequence().unwrap();
        let value = seq.parse_integer_u64().unwrap();
        assert_eq!(value, 42);
        assert!(seq.is_empty());
        assert!(parser.is_empty());
    }
}
