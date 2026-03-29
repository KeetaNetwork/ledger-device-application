"""Tests for PROVIDE_TOKEN (INS 0x04): token metadata with DER-encoded signature verification."""

import pytest
from conftest import CLA, INS_PROVIDE_TOKEN, SW_OK

TOKEN_ADDRESS_LEN = 33
CHAIN_ID = 21378  # 0x5382


def _der_tag_len(tag: int, content: bytes) -> bytes:
    """Encode a single DER TLV."""
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    elif length < 0x100:
        return bytes([tag, 0x81, length]) + content
    else:
        return bytes([tag, 0x82, length >> 8, length & 0xFF]) + content


def _der_utf8string(s: bytes) -> bytes:
    return _der_tag_len(0x0C, s)


def _der_octet_string(data: bytes) -> bytes:
    return _der_tag_len(0x04, data)


def _der_integer(value: int) -> bytes:
    if value == 0:
        return bytes([0x02, 0x01, 0x00])
    result = []
    v = value
    while v > 0:
        result.insert(0, v & 0xFF)
        v >>= 8
    if result[0] & 0x80:
        result.insert(0, 0x00)
    return bytes([0x02, len(result)] + result)


def _build_token_data_inner(
    symbol: bytes = b"TEST",
    token_address: bytes = None,
    decimals: int = 6,
    chain_id: int = CHAIN_ID,
) -> bytes:
    """Build DER-encoded TokenData SEQUENCE."""
    if token_address is None:
        token_address = bytes(TOKEN_ADDRESS_LEN)
    return _der_tag_len(
        0x30,
        (
            _der_utf8string(symbol)
            + _der_octet_string(token_address)
            + _der_integer(decimals)
            + _der_integer(chain_id)
        ),
    )


def _build_token_data(
    symbol: bytes = b"TEST",
    token_address: bytes = None,
    decimals: int = 6,
    chain_id: int = CHAIN_ID,
    signature: bytes = None,
) -> bytes:
    """Build DER-encoded SignedTokenInfo: SEQUENCE { TokenData, signature }."""
    if signature is None:
        # Minimal valid-looking DER signature (will fail verification but passes format check)
        signature = bytes([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])

    token_data = _build_token_data_inner(symbol, token_address, decimals, chain_id)
    return _der_tag_len(0x30, token_data + _der_octet_string(signature))


def test_provide_token_empty_data(client):
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, b"")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_too_short(client):
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, b"\x30\x03\x0c\x01X")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_not_a_sequence(client):
    # Send an OCTET STRING instead of SEQUENCE
    data = _der_octet_string(b"not a sequence" + bytes(50))
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_symbol_too_long(client):
    data = _build_token_data(symbol=b"TOOLONGSYM")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_symbol_empty(client):
    data = _build_token_data(symbol=b"")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_invalid_signature(client):
    data = _build_token_data(symbol=b"FAKE")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_non_der_signature(client):
    data = _build_token_data(symbol=b"BAD", signature=b"\x00" * 10)
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_signature_too_short(client):
    data = _build_token_data(symbol=b"SIG", signature=b"\x30\x03\x02\x01\x01")
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_wrong_address_length(client):
    data = _build_token_data(token_address=bytes(20))  # 20 instead of 33
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


@pytest.mark.parametrize("symbol_len", [1, 4, 8])
def test_provide_token_valid_symbol_lengths_rejected_by_sig(client, symbol_len):
    symbol = b"ABCDEFGH"[:symbol_len]
    data = _build_token_data(symbol=symbol)
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error for {symbol_len}-char symbol"
