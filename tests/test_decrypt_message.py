"""Tests for DECRYPT_MESSAGE (INS 0x05): ECIES-secp256k1 decryption via streaming protocol."""

import os
import hashlib
import hmac as hmac_mod

from conftest import (
    CLA,
    INS_DECRYPT_MESSAGE,
    INS_GET_PUBLIC_KEY,
    SW_OK,
    P1_FIRST,
    P1_ADD,
    P1_LAST,
    ALG_SECP256K1,
)

ECIES_OVERHEAD = 113  # 65 (ephemeral pk) + 16 (iv) + 32 (hmac)


def ecies_encrypt(recipient_pubkey_uncompressed: bytes, plaintext: bytes) -> bytes:
    """ECIES-secp256k1 encryption (ecies-geth compatible).

    Wire format: [ephemeral_pk (65)] [iv (16)] [ciphertext] [hmac (32)]
    """
    from coincurve import PrivateKey, PublicKey
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    ephemeral_key = PrivateKey()
    ephemeral_pubkey = ephemeral_key.public_key.format(compressed=False)

    recipient_pk = PublicKey(recipient_pubkey_uncompressed)
    shared_point = recipient_pk.multiply(ephemeral_key.secret)
    shared_secret = shared_point.format(compressed=True)[1:]  # x-coordinate (32 bytes)

    kdf_input = b"\x00\x00\x00\x01" + shared_secret
    kdf_output = hashlib.sha256(kdf_input).digest()

    encryption_key = kdf_output[:16]
    mac_key = hashlib.sha256(kdf_output[16:32]).digest()

    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(encryption_key), modes.CTR(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    tag = hmac_mod.new(mac_key, iv + ciphertext, hashlib.sha256).digest()

    return ephemeral_pubkey + iv + ciphertext + tag


def get_uncompressed_pubkey(client, index=0):
    """Get the uncompressed public key from the device for ECIES."""
    from coincurve import PublicKey

    index_bytes = index.to_bytes(4, "big")
    response, sw = client.send_apdu(
        CLA, INS_GET_PUBLIC_KEY, 0x00, ALG_SECP256K1, index_bytes
    )
    assert sw == SW_OK

    pubkey_len = response[0]
    compressed_pubkey = response[1 : 1 + pubkey_len]

    pk = PublicKey(compressed_pubkey)
    return pk.format(compressed=False)


def send_decrypt(client, index, ciphertext):
    """Send ciphertext via streaming APDU protocol, return (response, sw)."""
    index_bytes = index.to_bytes(4, "big")
    first_data = (
        index_bytes + ciphertext[:251]
    )  # max APDU data is 255, minus 4 for index
    remaining = ciphertext[251:]

    _, sw = client.send_apdu(
        CLA, INS_DECRYPT_MESSAGE, P1_FIRST, ALG_SECP256K1, first_data
    )
    if sw != SW_OK:
        return b"", sw

    while len(remaining) > 255:
        chunk = remaining[:255]
        remaining = remaining[255:]
        _, sw = client.send_apdu(
            CLA, INS_DECRYPT_MESSAGE, P1_ADD, ALG_SECP256K1, chunk
        )
        if sw != SW_OK:
            return b"", sw

    response, sw = client.send_apdu(
        CLA, INS_DECRYPT_MESSAGE, P1_LAST, ALG_SECP256K1, remaining
    )
    return response, sw


def test_decrypt_normal(client, auto_approve):
    """Encrypt and decrypt a short message."""
    pubkey = get_uncompressed_pubkey(client, index=0)
    plaintext = b"Hello, Ledger!"

    ciphertext = ecies_encrypt(pubkey, plaintext)
    response, sw = send_decrypt(client, 0, ciphertext)
    assert sw == SW_OK, f"Decrypt failed: 0x{sw:04X}"
    assert response == plaintext


def test_decrypt_multi_apdu(client, auto_approve):
    """Decrypt a message that requires multiple APDU chunks."""
    pubkey = get_uncompressed_pubkey(client, index=0)
    plaintext = b"A" * 200  # 200 + 113 = 313 bytes, needs streaming

    ciphertext = ecies_encrypt(pubkey, plaintext)
    response, sw = send_decrypt(client, 0, ciphertext)
    assert sw == SW_OK, f"Decrypt failed: 0x{sw:04X}"
    assert response == plaintext


def test_decrypt_wrong_key(client, auto_approve):
    """Message encrypted for index 0 cannot be decrypted with index 1."""
    pubkey_0 = get_uncompressed_pubkey(client, index=0)
    ciphertext = ecies_encrypt(pubkey_0, b"test message")

    _, sw = send_decrypt(client, 1, ciphertext)
    assert sw != SW_OK


def test_decrypt_tampered_ciphertext(client, auto_approve):
    """Flipping a byte in the ciphertext should fail HMAC check."""
    pubkey = get_uncompressed_pubkey(client, index=0)
    ciphertext = bytearray(ecies_encrypt(pubkey, b"test message"))
    ciphertext[65 + 16 + 5] ^= 0xFF

    _, sw = send_decrypt(client, 0, bytes(ciphertext))
    assert sw != SW_OK


def test_decrypt_tampered_hmac(client, auto_approve):
    """Flipping a byte in the HMAC should fail."""
    pubkey = get_uncompressed_pubkey(client, index=0)
    ciphertext = bytearray(ecies_encrypt(pubkey, b"test message"))
    ciphertext[-1] ^= 0xFF

    _, sw = send_decrypt(client, 0, bytes(ciphertext))
    assert sw != SW_OK
