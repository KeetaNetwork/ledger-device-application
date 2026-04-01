"""Snapshot tests for main application flows."""
import time
import pytest
from ragger.error import ExceptionRAPDU

CLA = 0xE0
INS_GET_PUBLIC_KEY = 0x01
INS_SIGN_BLOCK = 0x02
INS_SIGN_MESSAGE = 0x03
INS_DECRYPT_MESSAGE = 0x05


P1_FIRST = 0x00
P1_LAST = 0x02
ALG_SECP256K1 = 0x00

# V1 block with a single SetRep operation (212 bytes)
SET_REP_BLOCK = bytes.fromhex(
    "3081d2020100020253820500181332303236303131363139343334372e373430"
    "5a04220002b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbf"
    "be6653eb3d05000420614a2f8d130983c1811e8e88482f915e0455cdbb0f2c67"
    "e8eb5f13f10f2ffcb23028a126302404220003565af39d790ef8c12d48831ec5"
    "b3f78aa26b88cb2009020d895017d7022e527d8c02015f300e300c04220002b6"
    "164ed249d17be9e805a342669b3888883b4f2b7e758612804dbfbe6653eb3d04"
    "20ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)


def _review_approve_tolerant(backend, scenario_navigator, ins, p1, p2, data):
    """Send APDU async and navigate review, tolerating early async completion."""
    from requests.exceptions import ChunkedEncodingError

    try:
        with backend.exchange_async(cla=CLA, ins=ins, p1=p1, p2=p2, data=data):
            scenario_navigator.review_approve()
    except ChunkedEncodingError:
        pass  # Screenshots already captured; signing completed early


def test_get_public_key_review(backend, scenario_navigator):
    """Snapshot: address review screen for GetPublicKey."""
    index = (0).to_bytes(4, "big")
    with backend.exchange_async(
        cla=CLA, ins=INS_GET_PUBLIC_KEY, p1=0x01, p2=0x00, data=index
    ):
        scenario_navigator.address_review_approve()


def test_sign_block_review(backend, scenario_navigator):
    """Snapshot: clear signing review for SignBlock."""
    index = (0).to_bytes(4, "big")
    # Send only the index in FIRST (returns immediately), then block data in LAST
    backend.exchange(
        cla=CLA, ins=INS_SIGN_BLOCK, p1=P1_FIRST, p2=ALG_SECP256K1,
        data=index,
    )
    _review_approve_tolerant(
        backend, scenario_navigator,
        INS_SIGN_BLOCK, P1_LAST, ALG_SECP256K1, SET_REP_BLOCK,
    )


def test_sign_message_blind_signing_required(backend):
    """Snapshot: SignMessage is rejected when blind signing is disabled."""
    index = (0).to_bytes(4, "big")
    message = b"test"
    backend.exchange(
        cla=CLA, ins=INS_SIGN_MESSAGE, p1=P1_FIRST, p2=ALG_SECP256K1,
        data=index + message,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        with backend.exchange_async(
            cla=CLA, ins=INS_SIGN_MESSAGE, p1=P1_LAST, p2=ALG_SECP256K1,
            data=b"",
        ):
            time.sleep(2)
    assert exc_info.value.status == 0x6985


def _ecies_encrypt(recipient_compressed_pubkey, plaintext):
    """ECIES-secp256k1 encryption (ecies-geth compatible)."""
    import os
    import hashlib
    import hmac as hmac_mod
    from coincurve import PrivateKey, PublicKey

    ephemeral_key = PrivateKey()
    ephemeral_pubkey = ephemeral_key.public_key.format(compressed=False)

    recipient_pk = PublicKey(recipient_compressed_pubkey)
    uncompressed = recipient_pk.format(compressed=False)
    recipient_full = PublicKey(uncompressed)
    shared_point = recipient_full.multiply(ephemeral_key.secret)
    shared_secret = shared_point.format(compressed=True)[1:]

    kdf_output = hashlib.sha256(b"\x00\x00\x00\x01" + shared_secret).digest()
    enc_key, mac_seed = kdf_output[:16], kdf_output[16:]
    mac_key = hashlib.sha256(mac_seed).digest()

    iv = os.urandom(16)
    from Cryptodome.Cipher import AES
    cipher = AES.new(enc_key, AES.MODE_CTR, nonce=b"", initial_value=iv)
    ciphertext = cipher.encrypt(plaintext)

    tag = hmac_mod.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    return ephemeral_pubkey + iv + ciphertext + tag


def test_decrypt_message_review(backend, scenario_navigator):
    """Snapshot: review screen for DecryptMessage."""
    index = (0).to_bytes(4, "big")
    # Get the device's public key to construct valid ECIES ciphertext
    rapdu = backend.exchange(
        cla=CLA, ins=INS_GET_PUBLIC_KEY, p1=0x00, p2=ALG_SECP256K1, data=index
    )
    pubkey_len = rapdu.data[0]
    compressed_pubkey = rapdu.data[1:1 + pubkey_len]

    ciphertext = _ecies_encrypt(compressed_pubkey, b"test")
    # Split ciphertext across FIRST + LAST to keep APDU size under 255
    first_data = index + ciphertext[:251]
    remaining = ciphertext[251:]
    backend.exchange(
        cla=CLA, ins=INS_DECRYPT_MESSAGE, p1=P1_FIRST, p2=ALG_SECP256K1,
        data=first_data,
    )
    _review_approve_tolerant(
        backend, scenario_navigator,
        INS_DECRYPT_MESSAGE, P1_LAST, ALG_SECP256K1, remaining,
    )
