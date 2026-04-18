"""Speculos fixtures and APDU constants."""

import os
import socket
import threading
import pytest
import requests

CLA = 0xE0
INS_GET_VERSION = 0x00
INS_GET_PUBLIC_KEY = 0x01
INS_SIGN_BLOCK = 0x02
INS_SIGN_MESSAGE = 0x03
INS_PROVIDE_TOKEN = 0x04
INS_DECRYPT_MESSAGE = 0x05
SW_OK = 0x9000
SW_BAD_P1P2 = 0x6B00
SW_SDK_ERROR = 0x6E02
SW_USER_CANCELLED = 0x6985
SW_INCORRECT_DATA = 0x6A80

P1_FIRST = 0x00
P1_ADD = 0x01
P1_LAST = 0x02

ALG_SECP256K1 = 0x00
ALG_ED25519 = 0x01
ALG_SECP256R1 = 0x06


class SpeculosClient:
    """APDU client over raw TCP socket."""

    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.sock = None

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))

    def disconnect(self):
        if self.sock:
            self.sock.close()
            self.sock = None

    def _recv_exact(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Socket closed")
            data += chunk
        return data

    def send_apdu(
        self, cla: int, ins: int, p1: int, p2: int, data: bytes = b""
    ) -> tuple[bytes, int]:
        """Send APDU, return (response_data, status_word)."""
        if data:
            apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        else:
            apdu = bytes([cla, ins, p1, p2, 0])

        self.sock.sendall(len(apdu).to_bytes(4, "big") + apdu)

        resp_len = int.from_bytes(self._recv_exact(4), "big")
        response = self._recv_exact(resp_len)
        sw = int.from_bytes(self._recv_exact(2), "big")
        return response, sw


@pytest.fixture(scope="session")
def client():
    host = os.environ.get("SPECULOS_HOST", "127.0.0.1")
    port = int(os.environ.get("SPECULOS_PORT", "9999"))
    c = SpeculosClient(host, port)
    c.connect()
    yield c
    c.disconnect()


@pytest.fixture(scope="session")
def api_url():
    host = os.environ.get("SPECULOS_HOST", "127.0.0.1")
    port = int(os.environ.get("SPECULOS_API_PORT", "5000"))
    return f"http://{host}:{port}"


class _ButtonApprover:
    """Polls Speculos screen and presses buttons to navigate review screens."""

    def __init__(self, api_url: str):
        self._api_url = api_url
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def _get_current_text(self) -> str:
        try:
            r = requests.get(
                f"{self._api_url}/events?currentscreenonly=true", timeout=2
            )
            r.raise_for_status()
            events = r.json().get("events", [])
            return " ".join(e.get("text", "") for e in events if e.get("text"))
        except Exception:
            return ""

    def _press_button(self, button: str):
        try:
            requests.post(
                f"{self._api_url}/button/{button}",
                json={"action": "press-and-release"},
                timeout=2,
            )
        except Exception:
            pass

    def _run(self):
        import time

        while not self._stop.is_set():
            text = self._get_current_text()

            if not text:
                time.sleep(0.2)
                continue

            text_lower = text.lower()

            if (
                "app is ready" in text_lower
                or "quit app" in text_lower
                or "settings" in text_lower
            ):
                time.sleep(0.2)
                continue

            # Accept blind signing warning (both buttons to acknowledge risk)
            if "blind signing" in text_lower or "accept risk" in text_lower:
                self._press_button("both")
                time.sleep(0.5)
                continue

            if "confirm" in text_lower or "approve" in text_lower:
                self._press_button("both")
                time.sleep(0.5)
            else:
                self._press_button("right")
                time.sleep(0.3)


def _enable_blind_signing(api_url):
    """Toggle blind signing on via settings menu (nanox NBGL).

    Home → right(App settings) → both(enter) → both(toggle on) →
    right(Back) → both(App settings) → left(Home).
    """
    import time

    def press(button):
        requests.post(
            f"{api_url}/button/{button}",
            json={"action": "press-and-release"},
            timeout=2,
        )

    # right(App settings) → both(enter) → both(toggle) → right(Back) → both(exit) → left(home)
    for button in ["right", "both", "both", "right", "both", "left"]:
        press(button)
        time.sleep(0.3)


_blind_signing_enabled = False


@pytest.fixture
def enable_blind_signing(api_url):
    """Enable blind signing in app settings (once per session)."""
    global _blind_signing_enabled
    if not _blind_signing_enabled:
        _enable_blind_signing(api_url)
        _blind_signing_enabled = True


@pytest.fixture
def auto_approve(client, api_url):
    """Navigate and confirm review screens in background."""
    try:
        requests.get(f"{api_url}/events", timeout=2)
    except Exception as e:
        pytest.skip(f"Speculos API unavailable: {e}")

    approver = _ButtonApprover(api_url)
    approver.start()

    old_timeout = client.sock.gettimeout()
    client.sock.settimeout(30)

    yield

    approver.stop()
    client.sock.settimeout(old_timeout)


def get_pubkey(client, index: int = 0, algorithm: int = ALG_SECP256K1) -> bytes:
    """Return the device's compressed public key at `index` for `algorithm`."""
    response, sw = client.send_apdu(
        CLA, INS_GET_PUBLIC_KEY, 0x00, algorithm, index.to_bytes(4, "big")
    )
    assert sw == SW_OK
    return response[1 : 1 + response[0]]


def sign_block(
    client, block_data: bytes, index: int = 0, algorithm: int = ALG_SECP256K1
) -> bytes:
    """Sign `block_data` in a single FIRST + empty LAST exchange. Returns 64-byte raw sig."""
    payload = index.to_bytes(4, "big") + block_data
    _, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, algorithm, payload)
    assert sw == SW_OK
    raw_sig, sw = client.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, algorithm, b"")
    assert sw == SW_OK
    assert len(raw_sig) == 64
    return raw_sig


def raw_sig_to_der(raw_sig: bytes) -> bytes:
    """Convert a raw (r || s) 64-byte signature to ASN.1 DER."""

    def int_to_der_int(b: bytes) -> bytes:
        v = b.lstrip(b"\x00") or b"\x00"
        if v[0] & 0x80:
            v = b"\x00" + v
        return bytes([0x02, len(v)]) + v

    r_der = int_to_der_int(raw_sig[:32])
    s_der = int_to_der_int(raw_sig[32:])
    return bytes([0x30, len(r_der) + len(s_der)]) + r_der + s_der


def verify_secp256k1_digest(pubkey: bytes, digest: bytes, raw_sig: bytes) -> bool:
    """Verify a raw secp256k1 signature against a precomputed digest."""
    from coincurve import PublicKey

    return PublicKey(pubkey).verify(raw_sig_to_der(raw_sig), digest, hasher=None)
