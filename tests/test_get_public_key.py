"""Tests for GET_PUBLIC_KEY command (INS 0x01)."""
import pytest
from conftest import CLA, SW_OK, SW_BAD_P1P2, SW_SDK_ERROR, INS_GET_PUBLIC_KEY

ALG_SECP256K1 = 0x00
ALG_ED25519 = 0x01
ALG_SECP256R1 = 0x06


@pytest.mark.parametrize("algorithm,expected_len,has_prefix", [
    (ALG_SECP256K1, 33, True),
    (ALG_ED25519, 32, False),
    (ALG_SECP256R1, 33, True),
])
def test_get_public_key(client, algorithm, expected_len, has_prefix):
    """Test GET_PUBLIC_KEY returns valid public key and address for each algorithm."""
    index = (0).to_bytes(4, "big")
    response, sw = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, algorithm, index)

    assert sw == SW_OK, f"Expected 0x9000, got 0x{sw:04X}"

    pubkey_len = response[0]
    assert pubkey_len == expected_len

    pubkey = response[1:1 + pubkey_len]
    if has_prefix:
        assert pubkey[0] in (0x02, 0x03), f"Invalid compressed pubkey prefix: 0x{pubkey[0]:02X}"

    address_len = response[1 + pubkey_len]
    address = response[2 + pubkey_len:2 + pubkey_len + address_len]
    address_str = address.decode("utf-8")

    assert address_str.startswith("keeta_")
    # Verify base32 charset
    valid_chars = set("abcdefghijklmnopqrstuvwxyz234567")
    assert all(c in valid_chars for c in address_str[6:])


def test_deterministic_derivation(client):
    """Same index always returns same public key."""
    index = (42).to_bytes(4, "big")
    response1, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index)
    response2, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index)
    assert response1 == response2


def test_different_inputs_different_keys(client):
    """Different indices and algorithms produce different keys."""
    index0 = (0).to_bytes(4, "big")
    index1 = (1).to_bytes(4, "big")

    r0, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index0)
    r1, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index1)
    r_ed, _ = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_ED25519, index0)

    assert r0 != r1, "Different indices should differ"
    assert r0 != r_ed, "Different algorithms should differ"


def test_invalid_algorithm(client):
    """Invalid algorithm P2 returns error."""
    index = (0).to_bytes(4, "big")
    _, sw = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, 0xFF, index)
    assert sw in (SW_BAD_P1P2, SW_SDK_ERROR)


def test_high_index(client):
    """Derivation works with max u32 index."""
    index = (0xFFFFFFFF).to_bytes(4, "big")
    response, sw = client.send_apdu(CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index)
    assert sw == SW_OK
    assert response[0] == 33
