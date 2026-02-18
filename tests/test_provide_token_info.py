"""Tests for PROVIDE_TOKEN (INS 0x04): token metadata with signature verification."""
import pytest
from conftest import CLA, INS_PROVIDE_TOKEN, SW_OK

TOKEN_ADDRESS_LEN = 33
CHAIN_ID = (21378).to_bytes(4, "big")  # 0x5382


def _build_token_data(
    symbol: bytes = b"TEST",
    token_address: bytes = None,
    decimals: int = 6,
    chain_id: bytes = CHAIN_ID,
    signature: bytes = None,
) -> bytes:
    """Build PROVIDE_TOKEN payload: [sym_len][sym][addr][dec][chain][sig]."""
    if token_address is None:
        token_address = bytes(TOKEN_ADDRESS_LEN)
    if signature is None:
        signature = bytes([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])

    return (
        bytes([len(symbol)])
        + symbol
        + token_address
        + bytes([decimals])
        + chain_id
        + signature
    )


def test_provide_token_empty_data(client):
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, b"")
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_too_short(client):
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, b"\x04TEST" + bytes(30))
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_symbol_len_zero(client):
    data = bytes([0]) + b"X" * 47
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


def test_provide_token_symbol_too_long(client):
    data = bytes([9]) + b"TOOLONGSYM" + bytes(TOKEN_ADDRESS_LEN + 5 + 8)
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


def test_provide_token_truncated_address(client):
    symbol = b"TRUNC"
    data = bytes([len(symbol)]) + symbol + bytes(20)
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error, got 0x{sw:04X}"


@pytest.mark.parametrize("symbol_len", [1, 4, 8])
def test_provide_token_valid_symbol_lengths_rejected_by_sig(client, symbol_len):
    symbol = b"ABCDEFGH"[:symbol_len]
    data = _build_token_data(symbol=symbol)
    _, sw = client.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)
    assert sw != SW_OK, f"Expected error for {symbol_len}-char symbol"
