//! Metadata parsing for clear signing.
//! Decodes base64 JSON metadata and extracts asset_id/authority for device display.

use base64ct::{Base64, Encoding};

const MAX_FIELD_LEN: usize = 64;

pub struct DecodedMetadata {
	pub asset_id: [u8; MAX_FIELD_LEN],
	pub asset_id_len: usize,
	pub authority: [u8; MAX_FIELD_LEN],
	pub authority_len: usize,
	pub symbol: [u8; MAX_FIELD_LEN],
	pub symbol_len: usize,
}

impl DecodedMetadata {
	pub fn new() -> Self {
		Self {
			asset_id: [0u8; MAX_FIELD_LEN],
			asset_id_len: 0,
			authority: [0u8; MAX_FIELD_LEN],
			authority_len: 0,
			symbol: [0u8; MAX_FIELD_LEN],
			symbol_len: 0,
		}
	}

	pub fn asset_id_str(&self) -> Option<&str> {
		if self.asset_id_len > 0 {
			core::str::from_utf8(&self.asset_id[..self.asset_id_len]).ok()
		} else {
			None
		}
	}

	pub fn authority_str(&self) -> Option<&str> {
		if self.authority_len > 0 {
			core::str::from_utf8(&self.authority[..self.authority_len]).ok()
		} else {
			None
		}
	}

	pub fn symbol_str(&self) -> Option<&str> {
		if self.symbol_len > 0 {
			core::str::from_utf8(&self.symbol[..self.symbol_len]).ok()
		} else {
			None
		}
	}
}

pub enum MetadataDisplay {
	Decoded(DecodedMetadata),
	Unknown,  // valid JSON but no known fields -> blind sign
	Invalid,  // bad base64 or not JSON
	Empty,
}

/// Decode base64 metadata and extract known fields. `decode_buf` must be >= input.len() * 3/4.
pub fn decode_metadata(base64_input: &str, decode_buf: &mut [u8]) -> MetadataDisplay {
	if base64_input.is_empty() {
		return MetadataDisplay::Empty;
	}

	let decoded = match base64_decode(base64_input.as_bytes(), decode_buf) {
		Some(bytes) => bytes,
		None => return MetadataDisplay::Invalid,
	};

	if decoded.first() != Some(&b'{') {
		return MetadataDisplay::Invalid;
	}

	let mut result = DecodedMetadata::new();
	let mut found_any = false;

	if let Some(value) = extract_json_string_field(decoded, b"asset_id") {
		let copy_len = value.len().min(MAX_FIELD_LEN);
		result.asset_id[..copy_len].copy_from_slice(&value[..copy_len]);
		result.asset_id_len = copy_len;
		found_any = true;
	}

	if let Some(value) = extract_json_string_field(decoded, b"authority") {
		let copy_len = value.len().min(MAX_FIELD_LEN);
		result.authority[..copy_len].copy_from_slice(&value[..copy_len]);
		result.authority_len = copy_len;
		found_any = true;
	}

	if let Some(value) = extract_json_string_field(decoded, b"symbol") {
		let copy_len = value.len().min(MAX_FIELD_LEN);
		result.symbol[..copy_len].copy_from_slice(&value[..copy_len]);
		result.symbol_len = copy_len;
		found_any = true;
	}

	if found_any {
		MetadataDisplay::Decoded(result)
	} else {
		MetadataDisplay::Unknown
	}
}

fn base64_decode<'a>(input: &[u8], output: &'a mut [u8]) -> Option<&'a [u8]> {
	Base64::decode(input, output).ok()
}

/// Extract string value for a given field name from JSON bytes.
/// Looks for `"field":"value"` pattern without full parsing.
fn extract_json_string_field<'a>(json: &'a [u8], field: &[u8]) -> Option<&'a [u8]> {
	let mut pattern = [0u8; 66];
	if field.len() > 64 {
		return None;
	}

	pattern[0] = b'"';
	pattern[1..1 + field.len()].copy_from_slice(field);
	pattern[1 + field.len()] = b'"';
	let pattern_len = field.len() + 2;
	let pattern = &pattern[..pattern_len];

	let pos = find_subsequence(json, pattern)?;

	let after_key = &json[pos + pattern_len..];
	let colon_pos = after_key.iter().position(|&b| b == b':')?;

	let after_colon = &after_key[colon_pos + 1..];
	let quote_pos = after_colon.iter().position(|&b| b == b'"')?;

	let value_start = &after_colon[quote_pos + 1..];
	let mut end_pos = 0;
	let mut escaped = false;

	for (i, &b) in value_start.iter().enumerate() {
		if escaped {
			escaped = false;
			continue;
		}
		if b == b'\\' {
			escaped = true;
			continue;
		}
		if b == b'"' {
			end_pos = i;
			break;
		}
	}

	if end_pos == 0 && !value_start.is_empty() && value_start[0] != b'"' {
		return None;
	}

	Some(&value_start[..end_pos])
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
	haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_base64_decode_simple() {
		let mut buf = [0u8; 100];

		let decoded = base64_decode(b"SGVsbG8=", &mut buf).unwrap();
		assert_eq!(decoded, b"Hello");

		let decoded = base64_decode(b"", &mut buf).unwrap();
		assert_eq!(decoded.len(), 0);
	}

	#[test]
	fn test_base64_decode_json() {
		let mut buf = [0u8; 200];

		let b64 = "eyJ0ZXN0IjoidmFsdWUifQ=="; // {"test":"value"}
		let decoded = base64_decode(b64.as_bytes(), &mut buf).unwrap();
		assert_eq!(decoded, b"{\"test\":\"value\"}");
	}

	#[test]
	fn test_extract_json_field() {
		let json = br#"{"asset_id":"asset://123","authority":"keeta_abc","signature":"sig123"}"#;

		let asset_id = extract_json_string_field(json, b"asset_id").unwrap();
		assert_eq!(asset_id, b"asset://123");

		let authority = extract_json_string_field(json, b"authority").unwrap();
		assert_eq!(authority, b"keeta_abc");

		let signature = extract_json_string_field(json, b"signature").unwrap();
		assert_eq!(signature, b"sig123");

		let missing = extract_json_string_field(json, b"nonexistent");
		assert!(missing.is_none());
	}

	#[test]
	fn test_decode_metadata_full() {
		let mut buf = [0u8; 512];

		let json = r#"{"asset_id":"asset://1f0ccae9-5666/1","authority":"keeta_abc123def456","signature":"c2lnbmF0dXJl"}"#;
		let b64 = base64_encode_for_test(json.as_bytes());

		match decode_metadata(&b64, &mut buf) {
			MetadataDisplay::Decoded(meta) => {
				assert_eq!(meta.asset_id_str(), Some("asset://1f0ccae9-5666/1"));
				assert_eq!(meta.authority_str(), Some("keeta_abc123def456"));
			}
			_ => panic!("Expected Decoded variant"),
		}
	}

	#[test]
	fn test_decode_metadata_empty() {
		let mut buf = [0u8; 100];
		match decode_metadata("", &mut buf) {
			MetadataDisplay::Empty => {}
			_ => panic!("Expected Empty variant"),
		}
	}

	fn base64_encode_for_test(input: &[u8]) -> String {
		const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
		let mut result = String::new();

		for chunk in input.chunks(3) {
			let b0 = chunk[0] as u32;
			let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
			let b2 = chunk.get(2).copied().unwrap_or(0) as u32;

			let n = (b0 << 16) | (b1 << 8) | b2;

			result.push(CHARS[((n >> 18) & 0x3F) as usize] as char);
			result.push(CHARS[((n >> 12) & 0x3F) as usize] as char);

			if chunk.len() > 1 {
				result.push(CHARS[((n >> 6) & 0x3F) as usize] as char);
			} else {
				result.push('=');
			}

			if chunk.len() > 2 {
				result.push(CHARS[(n & 0x3F) as usize] as char);
			} else {
				result.push('=');
			}
		}

		result
	}
}
