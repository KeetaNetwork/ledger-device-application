"""
Pytest fixtures for Ledger Speculos functional tests.

Supports two modes:
1. External Speculos: Connect to a running Speculos instance (Podman/Docker)
2. Ragger auto-start: Let Ragger start Speculos automatically

Set SPECULOS_HOST/SPECULOS_PORT for external mode, otherwise Ragger is used.
"""
import os
import pytest
import struct
import time
from pathlib import Path

# Check if we're connecting to external Speculos
EXTERNAL_SPECULOS = os.environ.get("SPECULOS_HOST") or os.environ.get("SPECULOS_PORT")

if EXTERNAL_SPECULOS:
    # Use ledgercomm for external Speculos
    from ledgercomm import Transport
else:
    # Use Ragger for auto-start mode
    from ragger.backend import SpeculosBackend
    from ragger.firmware import Firmware
    from ragger.navigator import Navigator, NavInsID


# APDU constants for Keeta Ledger App
class KeetaAPDU:
    """APDU constants for Keeta Network Ledger app."""
    CLA = 0xE0

    # Instructions
    INS_GET_VERSION = 0x01
    INS_GET_PUBLIC_KEY = 0x02
    INS_SIGN_BLOCK = 0x03
    INS_SIGN_MESSAGE = 0x04

    # Status words
    SW_OK = 0x9000
    SW_USER_REJECTED = 0x6985
    SW_BAD_CLA = 0x6E00
    SW_BAD_INS = 0x6D00
    SW_BAD_LEN = 0x6700
    SW_BAD_DATA = 0x6A80

    # Algorithms (P1 for GET_PUBLIC_KEY)
    ALG_SECP256K1 = 0x00
    ALG_ED25519 = 0x01
    ALG_SECP256R1 = 0x02

    # Hash modes (P2 for SIGN)
    HASH_SHA3_256 = 0x00  # Keccak256
    HASH_RAW = 0x01       # Pre-hashed (32 bytes)
    HASH_SHA2_256 = 0x02  # SHA-256


class ExternalSpeculosClient:
    """APDU client for external Speculos instance using ledgercomm."""

    def __init__(self, host: str = None, port: int = None):
        self.host = host or os.environ.get("SPECULOS_HOST", "127.0.0.1")
        self.port = port or int(os.environ.get("SPECULOS_PORT", "9999"))
        self.transport = None

    def connect(self, retries: int = 10, delay: float = 1.0):
        """Connect to Speculos APDU port with retries."""
        for i in range(retries):
            try:
                self.transport = Transport(
                    interface="tcp",
                    server=self.host,
                    port=self.port,
                    debug=False
                )
                return
            except Exception as e:
                if i < retries - 1:
                    time.sleep(delay)
                else:
                    raise ConnectionError(f"Failed to connect to Speculos after {retries} attempts: {e}")

    def disconnect(self):
        """Close the connection."""
        if self.transport:
            self.transport.close()
            self.transport = None

    def send_apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"") -> tuple[bytes, int]:
        """
        Send an APDU command and return (response_data, status_word).
        """
        sw, response = self.transport.exchange(
            cla=cla,
            ins=ins,
            p1=p1,
            p2=p2,
            cdata=data
        )
        return response, sw


class ExternalSpeculosAutomation:
    """Button automation via Speculos REST API."""

    def __init__(self, host: str = None, port: int = None):
        import requests
        self.requests = requests
        self.host = host or os.environ.get("SPECULOS_HOST", "127.0.0.1")
        self.api_port = port or int(os.environ.get("SPECULOS_API_PORT", "5000"))
        self.base_url = f"http://{self.host}:{self.api_port}"

    def press_button(self, button: str, action: str = "press-and-release"):
        """Press a button on the emulated device."""
        url = f"{self.base_url}/button/{button}"
        try:
            resp = self.requests.post(url, json={"action": action}, timeout=5)
            resp.raise_for_status()
        except self.requests.RequestException as e:
            raise RuntimeError(f"Failed to press button {button}: {e}")

    def press_right(self):
        self.press_button("right")

    def press_left(self):
        self.press_button("left")

    def press_both(self):
        self.press_button("both")

    def approve_transaction(self, num_screens: int = 5, delay: float = 0.3):
        """Navigate through screens and approve."""
        for _ in range(num_screens):
            time.sleep(delay)
            self.press_right()
        time.sleep(delay)
        self.press_both()

    def reject_transaction(self, delay: float = 0.3):
        """Navigate to reject and press both."""
        time.sleep(delay)
        self.press_left()
        time.sleep(delay)
        self.press_both()


# Ragger-based classes (only imported when not using external Speculos)
if not EXTERNAL_SPECULOS:
    def get_app_path():
        """Get the path to the compiled Ledger app binary."""
        app_path = os.environ.get("LEDGER_APP_PATH")
        if app_path:
            return Path(app_path)

        tests_dir = Path(__file__).parent
        device_dir = tests_dir.parent

        candidates = [
            device_dir / "target" / "nanosplus" / "release" / "keeta-ledger-app",
            device_dir / "target" / "nanos2" / "release" / "keeta-ledger",
            device_dir / "target" / "nanosplus" / "release" / "keeta-ledger",
            device_dir / "pkg" / "keeta_nanosp.elf",
            device_dir / "bin" / "app.elf",
        ]

        for candidate in candidates:
            if candidate.exists():
                return candidate

        return device_dir / "target" / "nanosplus" / "release" / "keeta-ledger-app"

    def get_firmware():
        """Get the firmware/device model to test."""
        model = os.environ.get("LEDGER_MODEL", "nanosp").lower()
        firmware_map = {
            "nanos": Firmware.NANOS,
            "nanosp": Firmware.NANOSP,
            "nanos+": Firmware.NANOSP,
            "nanos2": Firmware.NANOSP,
            "nanox": Firmware.NANOX,
            "stax": Firmware.STAX,
            "flex": Firmware.FLEX,
        }
        return firmware_map.get(model, Firmware.NANOSP)

    class KeetaSpeculosBackend(SpeculosBackend):
        """
        Custom SpeculosBackend that skips waiting for screen content on startup.

        The Keeta app doesn't display a home screen - it goes straight into
        the APDU loop. This causes the default SpeculosBackend to timeout.
        """

        def __enter__(self):
            """Start the backend without waiting for screen content."""
            self.logger.info(f"Starting {self.__class__.__name__} stream")
            self._client.__enter__()
            # Skip the screen content wait - our app doesn't show a home screen
            # Just give Speculos a moment to initialize
            time.sleep(1.0)
            return self

    from ragger.error import ExceptionRAPDU

    class RaggerClient:
        """Wrapper around Ragger's SpeculosBackend."""

        def __init__(self, backend: SpeculosBackend):
            self.backend = backend

        def send_apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"") -> tuple[bytes, int]:
            if data:
                apdu = bytes([cla, ins, p1, p2, len(data)]) + data
            else:
                apdu = bytes([cla, ins, p1, p2])

            try:
                rapdu = self.backend.exchange_raw(apdu)
                # RAPDU has .status and .data attributes
                return rapdu.data, rapdu.status
            except ExceptionRAPDU as e:
                # Ragger raises on error status codes - return them instead
                return e.data, e.status

    class RaggerNavigator:
        """Button automation using Ragger's backend directly.

        Uses the backend's button methods for simple, synchronized navigation.
        """

        def __init__(self, backend: SpeculosBackend, firmware: Firmware):
            self.backend = backend
            self.firmware = firmware

        def approve_transaction(self, num_screens: int = 5):
            """Navigate through screens and approve."""
            # Wait for UI to appear
            time.sleep(0.5)

            # Navigate through info screens
            for _ in range(num_screens):
                if self.firmware in (Firmware.STAX, Firmware.FLEX):
                    # Touch devices - use finger touch
                    self.backend.finger_touch(200, 400)
                else:
                    # Nano devices - right button to navigate
                    self.backend.right_click()
                time.sleep(0.2)  # Small delay between screens

            # Confirm
            if self.firmware in (Firmware.STAX, Firmware.FLEX):
                self.backend.finger_touch(200, 400)  # Tap confirm
            else:
                self.backend.both_click()

        def reject_transaction(self):
            """Navigate to reject and reject."""
            if self.firmware in (Firmware.STAX, Firmware.FLEX):
                self.backend.finger_touch(200, 100)  # Tap reject area
            else:
                self.backend.left_click()
                self.backend.both_click()


# Fixtures
@pytest.fixture(scope="session")
def firmware():
    """Fixture providing the firmware/device model."""
    if EXTERNAL_SPECULOS:
        return None
    return get_firmware()


@pytest.fixture(scope="session")
def backend(firmware):
    """Pytest fixture for Ragger backend."""
    if EXTERNAL_SPECULOS:
        yield None
    else:
        app_path = get_app_path()
        with KeetaSpeculosBackend(app_path, firmware) as backend:
            yield backend


@pytest.fixture(scope="session")
def speculos_client(backend):
    """Pytest fixture providing a Speculos client."""
    if EXTERNAL_SPECULOS:
        client = ExternalSpeculosClient()
        client.connect()
        yield client
        client.disconnect()
    else:
        yield RaggerClient(backend)


@pytest.fixture(scope="session")
def speculos_automation(backend, firmware):
    """Pytest fixture providing button automation."""
    if EXTERNAL_SPECULOS:
        return ExternalSpeculosAutomation()
    else:
        return RaggerNavigator(backend, firmware)


@pytest.fixture
def keeta_apdu():
    """Fixture providing APDU constants."""
    return KeetaAPDU


def build_bip44_path(coin_type: int = 12345, account: int = 0, change: int = 0, index: int = 0) -> bytes:
    """
    Build BIP44 path bytes: m/44'/coin_type'/account'/change/index
    """
    purpose = 44 | 0x80000000
    coin = coin_type | 0x80000000
    acct = account | 0x80000000

    path = struct.pack(">IIIII", purpose, coin, acct, change, index)
    return bytes([5]) + path


@pytest.fixture
def bip44_path():
    """Fixture providing BIP44 path builder."""
    return build_bip44_path
