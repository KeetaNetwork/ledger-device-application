"""
Tests for GET_PUBLIC_KEY command.
"""
import pytest


def test_get_public_key_secp256k1(speculos_client, keeta_apdu, bip44_path):
    """GET_PUBLIC_KEY with secp256k1 should return valid EC pubkey."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,  # No display
        data=path_data,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK, got 0x{sw:04X}"

    # Response format: [pubkey_len (1 byte)] [pubkey (33 or 65 bytes)]
    assert len(data) >= 2, f"Response too short: {len(data)} bytes"

    pubkey_len = data[0]
    # Accept either compressed (33) or uncompressed (65) format
    assert pubkey_len in (33, 65), f"Expected 33 or 65-byte pubkey, got {pubkey_len}"

    pubkey = data[1:1+pubkey_len]

    if pubkey_len == 33:
        # Compressed pubkey should start with 0x02 or 0x03
        assert pubkey[0] in (0x02, 0x03), f"Invalid compressed pubkey prefix: 0x{pubkey[0]:02X}"
    else:
        # Uncompressed pubkey should start with 0x04
        assert pubkey[0] == 0x04, f"Invalid uncompressed pubkey prefix: 0x{pubkey[0]:02X}"

    print(f"secp256k1 public key ({pubkey_len} bytes): {pubkey.hex()}")


def test_get_public_key_secp256k1_different_paths(speculos_client, keeta_apdu, bip44_path):
    """Different derivation paths should produce different public keys."""
    pubkeys = []

    for index in range(3):
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=index)
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256K1,
            p2=0x00,
            data=path_data,
        )
        assert sw == keeta_apdu.SW_OK
        pubkey_len = data[0]
        pubkeys.append(data[1:1+pubkey_len])

    # All pubkeys should be different
    assert pubkeys[0] != pubkeys[1], "Path index 0 and 1 produced same pubkey"
    assert pubkeys[1] != pubkeys[2], "Path index 1 and 2 produced same pubkey"
    assert pubkeys[0] != pubkeys[2], "Path index 0 and 2 produced same pubkey"


def test_get_public_key_same_path_deterministic(speculos_client, keeta_apdu, bip44_path):
    """Same path should always produce the same public key."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=42)

    # Request twice
    data1, sw1 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=path_data,
    )

    data2, sw2 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=path_data,
    )

    assert sw1 == keeta_apdu.SW_OK
    assert sw2 == keeta_apdu.SW_OK
    assert data1 == data2, "Same path produced different pubkeys"


def test_get_public_key_invalid_path_length(speculos_client, keeta_apdu):
    """Invalid path length should be rejected."""
    # Path with only 4 components (should be 5)
    invalid_path = bytes([4, 0x80, 0x00, 0x00, 0x2C, 0x80, 0x00, 0x00, 0x00,
                          0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=invalid_path,
    )

    # Should return error (bad length or bad data)
    assert sw != keeta_apdu.SW_OK, f"Invalid path should be rejected, got SW_OK"


def test_get_public_key_empty_data(speculos_client, keeta_apdu):
    """Empty data should be rejected."""
    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256K1,
        p2=0x00,
        data=b"",
    )

    assert sw != keeta_apdu.SW_OK, f"Empty data should be rejected"


# Ed25519 tests
def test_get_public_key_ed25519(speculos_client, keeta_apdu, bip44_path):
    """GET_PUBLIC_KEY with Ed25519 should return 32-byte pubkey."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_ED25519,
        p2=0x00,
        data=path_data,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK, got 0x{sw:04X}"

    # Response format: [pubkey_len (1 byte)] [pubkey (32 bytes)] [address_len] [address]
    assert len(data) >= 33, f"Response too short: {len(data)} bytes"

    pubkey_len = data[0]
    assert pubkey_len == 32, f"Ed25519 pubkey should be 32 bytes, got {pubkey_len}"

    pubkey = data[1:33]
    print(f"Ed25519 public key (32 bytes): {pubkey.hex()}")


def test_get_public_key_ed25519_different_paths(speculos_client, keeta_apdu, bip44_path):
    """Different derivation paths should produce different Ed25519 public keys."""
    pubkeys = []

    for index in range(3):
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=index)
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_ED25519,
            p2=0x00,
            data=path_data,
        )
        assert sw == keeta_apdu.SW_OK, f"Path index {index} failed: 0x{sw:04X}"
        pubkey_len = data[0]
        assert pubkey_len == 32
        pubkeys.append(data[1:33])

    # All pubkeys should be different
    assert pubkeys[0] != pubkeys[1], "Ed25519 path index 0 and 1 produced same pubkey"
    assert pubkeys[1] != pubkeys[2], "Ed25519 path index 1 and 2 produced same pubkey"
    assert pubkeys[0] != pubkeys[2], "Ed25519 path index 0 and 2 produced same pubkey"


def test_get_public_key_ed25519_deterministic(speculos_client, keeta_apdu, bip44_path):
    """Same path should always produce the same Ed25519 public key."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=42)

    # Request twice
    data1, sw1 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_ED25519,
        p2=0x00,
        data=path_data,
    )

    data2, sw2 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_ED25519,
        p2=0x00,
        data=path_data,
    )

    assert sw1 == keeta_apdu.SW_OK
    assert sw2 == keeta_apdu.SW_OK
    assert data1 == data2, "Same Ed25519 path produced different pubkeys"


# Secp256r1 tests
def test_get_public_key_secp256r1(speculos_client, keeta_apdu, bip44_path):
    """GET_PUBLIC_KEY with secp256r1 should return 33-byte compressed pubkey."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=0)

    data, sw = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256R1,
        p2=0x00,
        data=path_data,
    )

    assert sw == keeta_apdu.SW_OK, f"Expected SW_OK, got 0x{sw:04X}"

    # Response format: [pubkey_len (1 byte)] [pubkey (33 or 65 bytes)] [address_len] [address]
    assert len(data) >= 34, f"Response too short: {len(data)} bytes"

    pubkey_len = data[0]
    # Accept either compressed (33) or uncompressed (65) format
    assert pubkey_len in (33, 65), f"Expected 33 or 65-byte pubkey, got {pubkey_len}"

    pubkey = data[1:1+pubkey_len]

    if pubkey_len == 33:
        # Compressed pubkey should start with 0x02 or 0x03
        assert pubkey[0] in (0x02, 0x03), f"Invalid compressed pubkey prefix: 0x{pubkey[0]:02X}"
    else:
        # Uncompressed pubkey should start with 0x04
        assert pubkey[0] == 0x04, f"Invalid uncompressed pubkey prefix: 0x{pubkey[0]:02X}"

    print(f"secp256r1 public key ({pubkey_len} bytes): {pubkey.hex()}")


def test_get_public_key_secp256r1_different_paths(speculos_client, keeta_apdu, bip44_path):
    """Different derivation paths should produce different secp256r1 public keys."""
    pubkeys = []

    for index in range(3):
        path_data = bip44_path(coin_type=12345, account=0, change=0, index=index)
        data, sw = speculos_client.send_apdu(
            cla=keeta_apdu.CLA,
            ins=keeta_apdu.INS_GET_PUBLIC_KEY,
            p1=keeta_apdu.ALG_SECP256R1,
            p2=0x00,
            data=path_data,
        )
        assert sw == keeta_apdu.SW_OK, f"Path index {index} failed: 0x{sw:04X}"
        pubkey_len = data[0]
        pubkeys.append(data[1:1+pubkey_len])

    # All pubkeys should be different
    assert pubkeys[0] != pubkeys[1], "secp256r1 path index 0 and 1 produced same pubkey"
    assert pubkeys[1] != pubkeys[2], "secp256r1 path index 1 and 2 produced same pubkey"
    assert pubkeys[0] != pubkeys[2], "secp256r1 path index 0 and 2 produced same pubkey"


def test_get_public_key_secp256r1_deterministic(speculos_client, keeta_apdu, bip44_path):
    """Same path should always produce the same secp256r1 public key."""
    path_data = bip44_path(coin_type=12345, account=0, change=0, index=42)

    # Request twice
    data1, sw1 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256R1,
        p2=0x00,
        data=path_data,
    )

    data2, sw2 = speculos_client.send_apdu(
        cla=keeta_apdu.CLA,
        ins=keeta_apdu.INS_GET_PUBLIC_KEY,
        p1=keeta_apdu.ALG_SECP256R1,
        p2=0x00,
        data=path_data,
    )

    assert sw1 == keeta_apdu.SW_OK
    assert sw2 == keeta_apdu.SW_OK
    assert data1 == data2, "Same secp256r1 path produced different pubkeys"
