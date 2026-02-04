"""
Tests for SIGN_BLOCK with multiple operations in a single block.
Tests token symbol display and operation pagination.
"""
import sys
import os
from pathlib import Path

# Load environment variables from .env file
def load_env_file():
    env_path = Path(__file__).parent.parent / '.env'
    if env_path.exists():
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    key, value = line.split('=', 1)
                    os.environ[key.strip()] = value.strip()

load_env_file()

# APDU constants
CLA = 0xE0
INS_SIGN_BLOCK = 0x02
INS_PROVIDE_TOKEN = 0x04
SW_OK = 0x9000

# P1 values for SIGN_BLOCK
P1_FIRST = 0x00
P1_MORE = 0x01
P1_LAST = 0x02


def encode_der_length(length: int) -> bytes:
    """Encode a length in DER format."""
    if length < 0x80:
        return bytes([length])
    elif length < 0x100:
        return bytes([0x81, length])
    elif length < 0x10000:
        return bytes([0x82, (length >> 8) & 0xff, length & 0xff])
    else:
        return bytes([0x83, (length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff])


def parse_der_element(data: bytes, offset: int) -> tuple:
    """Parse a DER element and return (tag, content, next_offset)."""
    if offset >= len(data):
        return None, None, offset

    tag = data[offset]
    offset += 1

    if offset >= len(data):
        return tag, b"", offset

    length_byte = data[offset]
    offset += 1

    if length_byte < 0x80:
        length = length_byte
    elif length_byte == 0x81:
        length = data[offset]
        offset += 1
    elif length_byte == 0x82:
        length = (data[offset] << 8) | data[offset + 1]
        offset += 2
    elif length_byte == 0x83:
        length = (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]
        offset += 3
    else:
        length = 0

    content = data[offset:offset + length]
    return tag, content, offset + length


def extract_v1_operations(block: bytes) -> bytes:
    """Extract the operations content from a V1 block."""
    # V1 block is SEQUENCE containing 9 elements, operations is at index 7
    if block[0] != 0x30:
        return None

    tag, seq_content, _ = parse_der_element(block, 0)

    # Parse through the sequence to find operations (8th element, index 7)
    offset = 0
    for i in range(8):
        if offset >= len(seq_content):
            return None
        tag, content, offset = parse_der_element(seq_content, offset)
        if i == 7:
            # This is the operations SEQUENCE - return just the content (list of ops)
            return content

    return None


def extract_v2_operations(block: bytes) -> bytes:
    """Extract the operations content from a V2 block."""
    # V2 block starts with context tag [1]
    if block[0] != 0xa1:
        return None

    # Parse outer [1] wrapper
    tag, outer_content, _ = parse_der_element(block, 0)

    # Parse inner SEQUENCE
    tag, seq_content, _ = parse_der_element(outer_content, 0)

    # Parse through to find operations (7th element, index 6)
    offset = 0
    for i in range(7):
        if offset >= len(seq_content):
            return None
        tag, content, offset = parse_der_element(seq_content, offset)
        if i == 6:
            # This is the operations SEQUENCE - return just the content
            return content

    return None


def get_single_operation(ops_content: bytes) -> bytes:
    """Get the first operation from operations content as raw DER."""
    if not ops_content:
        return None
    tag, content, end = parse_der_element(ops_content, 0)
    # Return the full DER-encoded operation (tag + length + content)
    return ops_content[:end]


def get_all_operations(ops_content: bytes) -> list:
    """Get all operations from operations content as list of raw DER bytes."""
    if not ops_content:
        return []

    operations = []
    offset = 0
    while offset < len(ops_content):
        tag, content, end = parse_der_element(ops_content, offset)
        if tag is None:
            break
        # Get the full DER-encoded operation
        operations.append(ops_content[offset:end])
        offset = end

    return operations


def build_v1_multi_op_block(operations: list) -> bytes:
    """Build a V1 block with multiple operations.

    V1 Block structure:
    SEQUENCE {
        version INTEGER(0),
        network INTEGER(21378 = 0x5382),
        subnet NULL,
        date GeneralizedTime,
        account OCTET STRING (34 bytes),
        signer NULL,
        previous OCTET STRING (32 bytes),
        operations SEQUENCE { op1, op2, ... },
        signature OCTET STRING (64 bytes, dummy)
    }
    """
    # Fixed header fields (from SET_REP_BLOCK)
    version = bytes([0x02, 0x01, 0x00])  # INTEGER 0
    network = bytes([0x02, 0x02, 0x53, 0x82])  # INTEGER 21378
    subnet = bytes([0x05, 0x00])  # NULL
    date = bytes([0x18, 0x13]) + b"20260127120000.000Z"  # GeneralizedTime

    # Account: 34-byte public key (use a test key)
    account_key = bytes.fromhex("0002b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbfbe6653eb3d")
    account = bytes([0x04, len(account_key)]) + account_key

    signer = bytes([0x05, 0x00])  # NULL

    # Previous block hash (32 bytes)
    prev_hash = bytes.fromhex("614a2f8d130983c1811e8e88482f915e0455cdbb0f2c67e8eb5f13f10f2ffcb2")
    previous = bytes([0x04, 0x20]) + prev_hash

    # Combine all operations
    ops_content = b"".join(operations)
    ops_seq = bytes([0x30]) + encode_der_length(len(ops_content)) + ops_content

    # Dummy signature (64 bytes)
    sig = bytes([0x04, 0x40]) + bytes(64)

    # Build inner sequence content
    inner = version + network + subnet + date + account + signer + previous + ops_seq + sig

    # Build outer SEQUENCE
    block = bytes([0x30]) + encode_der_length(len(inner)) + inner

    return block


# Real mainnet block samples - extract operations from these
SET_REP_BLOCK = bytes.fromhex(
    "3081d2020100020253820500181332303236303131363139343334372e373430"
    "5a04220002b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbf"
    "be6653eb3d05000420614a2f8d130983c1811e8e88482f915e0455cdbb0f2c67"
    "e8eb5f13f10f2ffcb23028a126302404220003565af39d790ef8c12d48831ec5"
    "b3f78aa26b88cb200902d895017d7022e527d504407fb9b96926e341bd4ed778"
    "df4e836f9797bd6840451b1308649b90121e665d6e22cec3c0fed918652389cc"
    "fc9a0726333e31ad9de91ee94d0cb93dd0ff6510c8"
)

SET_INFO_BLOCK = bytes.fromhex(
    "3082013e020100020253820500181332303236303131363231323530392e3039"
    "345a042200036e2c89c42b41859f1386f4384cde7ec515ec201c84702f49f491"
    "f9130754805a042103b1dd74a8e92843a6b74dbf7afbb0983fa57c5994d921b0"
    "b0079703560adb325e04203fe7a9f50684cfdeaece79285c8d1578f76b346eec"
    "9cac6f658a9908d2c4ebc53073a260305e0c075445535454574f0c0574657374"
    "320c4465794a6b5a574e7062574673637949364f5377695a47566a6157316862"
    "46427359574e6c637949364f53776963336c74596d3973496a6f695645565456"
    "46525854794a393006020101020100a50f300d02080de0b6b3a7640000020100"
    "0440b6d93c88db24a34387c58ec3d219e89124a75aab7e2b260be7ce1d14c7a0"
    "e4a458d7d56049726526d666a76dc6f1ab8fd69989ec11d4412db4fcd8d7de27"
    "2eb3"
)

CREATE_IDENTIFIER_BLOCK = bytes.fromhex(
    "3081d1020100020253820500181332303236303131363231323530372e343032"
    "5a042200036e2c89c42b41859f1386f4384cde7ec515ec201c84702f49f491f9"
    "130754805a05000420231ee41fb259e22daab123593683b9cfa9c8a3e014ec14"
    "70cdda90cea002aec23027a4253023042103b1dd74a8e92843a6b74dbf7afbb0"
    "983fa57c5994d921b0b0079703560adb325e0440ce1a7b115f10d2ff2f5aa6e1"
    "36654b33bf1e8d82d810d4073aa2ced26d0277535df4c8e2ee5625846709783a"
    "152d2781942581efdab3dbcff2a68e549d1c5ea2"
)

TOKEN_ADMIN_SUPPLY_BLOCK = bytes.fromhex(
    "a182022b3082022702025382181332303236303131363232333935352e383133"
    "5a02010004210360342de0c8c8a1d38015bdd2a7f262e627ebd60c50b1aa1396"
    "615a922b4becf2308191042107f7b2db86355f93f9dc5d27e94a7e74632ed987"
    "8581603103253c00788b074d26306c042200039f4cf0896341a71c016a39826a"
    "45f7dc1016cea1e1aa1d34295b6a1c3f7b4cb0042200035d779b71c36fa7120f"
    "73b4a3f70b5abf03db277ab6d489e2b66357eee3b97e3d042200025bdd5f4ff5"
    "195f24b76733b0dbe94b71176affaf88f4b5ac3ec51bcb2716cba0042028e270"
    "466961540fd09f1304d9c4b5881a7c2ff0e98c26271d5182570f15b79b3067a5"
    "10300e020910d942ab903b064c00020100a05330510421041731817c8c8f3563"
    "a821c7ff771b60d2a13154e8f945bba5339b9846f45d88f6020910d942ab903b"
    "064c0004210360342de0c8c8a1d38015bdd2a7f262e627ebd60c50b1aa139661"
    "5a922b4becf23081c6044069b5f243e359f8c7153445cfc92c964a194e018587"
    "c6561631380deb6b84a6c70b0290babfc1a91888bd29d2147f64098774b9a1b3"
    "93431b9bbfe53b4b63e982044099300795f999e89b2bc6cd499d925bd5073a2d"
    "84b4f85d228729317f1972b9db7b8d21b07c36852a0cd34a33d83cf6fa457731"
    "1a26e0cf60c9d10a0046af4380044059008a5072a4f266edfe2cbd2e6626806e"
    "4ffe04bd818d2873173c7f9fec50355be972447601515d609611228ce2d87f7c"
    "f8276a39ea5ecf218a45568e37e4b2"
)

SEND_BLOCK = bytes.fromhex(
    "a1820201308201fd02025382181332303236303131363231353135392e313738"
    "5a02010004220002925bb66095636ab410ab4e1f4652163c45fa6ad8370881b1"
    "447bb0e7fdc3e37b0500042043e4aa9ad6398fd1d42532b39ee2917faee20bf6"
    "6b6934c6e12680c87f28c64c30820153a054305204220002afe7f6f95f62cff0"
    "bd728265069219ddb3f97647f028ab330bcae77c1448f1c402095dae70d23e7d"
    "87d659042103bbd871ca4d787885dfcff2bd9d15897dc71b657b9547f4f59eac"
    "52250ceb2f9ba0523050042103bbd871ca4d787885dfcff2bd9d15897dc71b65"
    "7b9547f4f59eac52250ceb2f9b020804cfa5d7c4187972042103bbd871ca4d78"
    "7885dfcff2bd9d15897dc71b657b9547f4f59eac52250ceb2f9ba05230500422"
    "00025f18c47c939ec74bc368aabcfae28ca2581e8b3975125a54d304b5782e52"
    "f42b0207426f8d094cc00004210360342de0c8c8a1d38015bdd2a7f262e627eb"
    "d60c50b1aa1396615a922b4becf2a0533051042200025f18c47c939ec74bc368"
    "aabcfae28ca2581e8b3975125a54d304b5782e52f42b020800b1a2bc2ec50000"
    "04210360342de0c8c8a1d38015bdd2a7f262e627ebd60c50b1aa1396615a922b"
    "4becf204408649d74f02569672dee5f8b7290773e8b084bf01893361863c2bf7"
    "a586f56ec64297f198407a9ca3e1545093d0c5a0a8a98463d17c5832ee1a18f1"
    "a704a66685"
)

# MatchSwap operation (V1 block)
# Source: keetanetwork-block/tests/samples.rs
MATCH_SWAP_BLOCK = bytes.fromhex(
    "3082014d020100020253820500181332303236303131383132303030302e3030"
    "305a04220002eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    "eeeeeeeeeeee0500042000000000000000000000000000000000000000000000"
    "000000000000000000003081a2a9819f30819c04220002aaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa04220002bbbbbbbbbb"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb3027042200"
    "02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    "cc020164302704220002dddddddddddddddddddddddddddddddddddddddddddd"
    "dddddddddddddddddddd020132050004405a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
)

# CreateIdentifier with SwapArgs (V1 block)
# Source: keetanetwork-block/tests/samples.rs
CREATE_SWAP_BLOCK = bytes.fromhex(
    "3082012f020100020253820500181332303236303131383132303030302e3030"
    "305a04220002eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    "eeeeeeeeeeee0500042000000000000000000000000000000000000000000000"
    "00000000000000000000308184a48181307f04220002aaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa8593057302704220002"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "020164302704220002cccccccccccccccccccccccccccccccccccccccccccccc"
    "cccccccccccccccccc020132050002010a04405a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
)


def build_combined_block() -> bytes:
    """Build a block with all operations combined."""
    operations = []

    # Extract operations from V1 blocks
    v1_blocks = [
        ("SetRep", SET_REP_BLOCK),
        ("SetInfo", SET_INFO_BLOCK),
        ("CreateIdentifier", CREATE_IDENTIFIER_BLOCK),
        ("MatchSwap", MATCH_SWAP_BLOCK),
        ("CreateSwap", CREATE_SWAP_BLOCK),
    ]

    for name, block in v1_blocks:
        ops_content = extract_v1_operations(block)
        if ops_content:
            op = get_single_operation(ops_content)
            if op:
                print(f"  Extracted {name}: {len(op)} bytes")
                operations.append(op)

    # Extract TokenAdminSupply from V2 block
    ops_content = extract_v2_operations(TOKEN_ADMIN_SUPPLY_BLOCK)
    if ops_content:
        op = get_single_operation(ops_content)
        if op:
            print(f"  Extracted TokenAdminSupply: {len(op)} bytes")
            operations.append(op)

    # Extract Send operations from SEND_BLOCK (exclude last 2)
    ops_content = extract_v2_operations(SEND_BLOCK)
    if ops_content:
        all_ops = get_all_operations(ops_content)
        # Remove last 2 Send operations
        send_ops = all_ops[:-2] if len(all_ops) > 2 else all_ops
        for i, op in enumerate(send_ops):
            print(f"  Extracted Send ({i+1}): {len(op)} bytes")
            operations.append(op)

    print(f"\nTotal operations: {len(operations)}")

    # Build combined V1 block
    combined = build_v1_multi_op_block(operations)
    print(f"Combined block size: {len(combined)} bytes")

    return combined


class HIDTransport:
    """HID transport for physical Ledger devices using ledgercomm."""

    def __init__(self):
        try:
            from ledgercomm import Transport
            self.transport = Transport(interface="hid")
        except ImportError:
            print("ledgercomm not installed")
            sys.exit(1)
        except Exception as e:
            print(f"Connection failed: {e}")
            sys.exit(1)

    def send_apdu(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"") -> tuple:
        """Send APDU and return (response_data, status_word)."""
        try:
            sw, response = self.transport.exchange(cla, ins, p1, p2, cdata=data)
            return response, sw
        except Exception as e:
            print(f"APDU error: {e}")
            raise

    def close(self):
        """Close the transport."""
        if self.transport:
            self.transport.close()


def send_sign_block_chunked(transport, block_data: bytes, key_index: int = 0, chunk_size: int = 250) -> tuple:
    """Send block data in chunks for signing."""
    index_bytes = key_index.to_bytes(4, "big")
    first_data = index_bytes + block_data

    chunks = []
    for i in range(0, len(first_data), chunk_size):
        chunks.append(first_data[i:i + chunk_size])

    if len(chunks) == 0:
        return b"", 0

    response = b""
    sw = 0

    if len(chunks) == 1:
        print(f"  Sending FIRST ({len(chunks[0])} bytes)...")
        response, sw = transport.send_apdu(CLA, INS_SIGN_BLOCK, P1_FIRST, 0x00, chunks[0])
        print(f"  FIRST: SW=0x{sw:04X}")
        if sw != SW_OK:
            return response, sw

        print(f"  Sending LAST (empty)...")
        response, sw = transport.send_apdu(CLA, INS_SIGN_BLOCK, P1_LAST, 0x00, b"")
        print(f"  LAST: SW=0x{sw:04X}")
        return response, sw

    for i, chunk in enumerate(chunks):
        if i == 0:
            p1 = P1_FIRST
            p1_name = "FIRST"
        elif i == len(chunks) - 1:
            p1 = P1_LAST
            p1_name = "LAST"
        else:
            p1 = P1_MORE
            p1_name = "ADD"

        print(f"  Chunk {i+1}/{len(chunks)} ({p1_name}, {len(chunk)} bytes)...")
        response, sw = transport.send_apdu(CLA, INS_SIGN_BLOCK, p1, 0x00, chunk)
        print(f"  {p1_name}: SW=0x{sw:04X}")

        if i < len(chunks) - 1:
            if sw != SW_OK:
                return response, sw

    return response, sw


INS_GET_VERSION = 0x00


def check_app_running(transport):
    """Check if the Keeta app is running by sending GET_VERSION."""
    try:
        response, sw = transport.send_apdu(CLA, INS_GET_VERSION, 0x00, 0x00)
        return sw == SW_OK
    except Exception as e:
        print(f"Check failed: {e}")
        return False


def build_large_block(target_ops: int = 25) -> bytes:
    """Build a V1 block with many operations (exceeds 2KB)."""
    # Extract ALL Send operations from SEND_BLOCK for variation
    ops_content = extract_v2_operations(SEND_BLOCK)
    all_sends = get_all_operations(ops_content) if ops_content else []

    if not all_sends:
        print("Failed to extract Send operations")
        return None

    # Cycle through all available Send operations to create variation
    # This prevents the UI from looking like an infinite loop
    operations = []
    for i in range(target_ops):
        operations.append(all_sends[i % len(all_sends)])

    print(f"  Using {len(all_sends)} different Send operations (cycled)")
    print(f"  Operations count: {target_ops}")
    print(f"  Total ops content: {sum(len(op) for op in operations)} bytes")

    block = build_v1_multi_op_block(operations)
    print(f"  Total block size: {len(block)} bytes")
    print(f"  Exceeds old 2KB limit: {'YES' if len(block) > 2048 else 'NO'}")

    return block


def provide_token_info(transport, symbol: str, token_address: bytes, decimals: int) -> bool:
    """Send PROVIDE_TOKEN command to cache token metadata on device."""
    chain_id = 21378
    symbol_bytes = symbol.encode('utf-8')

    # Hardcoded signatures for test tokens (pre-signed with test key)
    # Note: Token addresses are 33 bytes (compressed public key format)
    # To regenerate: python3 -c "from nacl.signing import SigningKey; import hashlib; ..."
    HARDCODED_SIGNATURES = {
        # USDC: symbol="USDC", token=0x0360342d... (33 bytes), decimals=6, chain_id=21378
        # Signature needs to be regenerated with correct 33-byte address format
        # Temporarily disabled - will use dynamic signing
        # ("USDC", "0360342de0c8c8a1d38015bdd2a7f262e627ebd60c50b1aa1396615a922b4becf2", 6):
        #     "6706071b0c258f18f5b60cbb80abdb626765e2820e67ebc372cea2b2b3d1a6bb"
        #     "dc4a2a008623f6740659454b84266fc2a6b31b4637d326d374a678801d093504",
    }

    # Try to use hardcoded signature first
    token_key = (symbol, token_address.hex(), decimals)
    if token_key in HARDCODED_SIGNATURES:
        signature = bytes.fromhex(HARDCODED_SIGNATURES[token_key])
        print(f"  Using pre-signed token data for {symbol}")
    else:
        # Try to sign dynamically if private key is available
        try:
            from ecdsa import SigningKey, SECP256k1
            from hashlib import sha256, sha3_256
        except ImportError:
            print(f"  ecdsa library not installed for {symbol}")
            return False

        private_key_hex = os.getenv('TOKEN_SIGNING_KEY')
        if not private_key_hex:
            print(f"  TOKEN_SIGNING_KEY not set for {symbol}")
            return False

        # Build message: symbol || token_address || decimals || chain_id
        message = symbol_bytes + token_address + bytes([decimals]) + chain_id.to_bytes(4, 'big')

        # Hash with SHA3-256 and sign with secp256k1 ECDSA
        msg_hash = sha3_256(message).digest()

        # Create secp256k1 signing key
        signing_key = SigningKey.from_string(bytes.fromhex(private_key_hex), curve=SECP256k1)

        # Sign the hash (DER-encoded - matches Ledger SDK format)
        from ecdsa.util import sigencode_der
        signature = signing_key.sign_digest(msg_hash, sigencode=sigencode_der)

    # Build APDU data: [symbol_len:1][symbol:1-8][token_address:33][decimals:1][chain_id:4][signature:DER]
    data = (
        bytes([len(symbol_bytes)]) +
        symbol_bytes +
        token_address +
        bytes([decimals]) +
        chain_id.to_bytes(4, 'big') +
        signature
    )

    response, sw = transport.send_apdu(CLA, INS_PROVIDE_TOKEN, 0x00, 0x00, data)

    if sw == SW_OK:
        print(f"  Token '{symbol}' cached (decimals={decimals})")
        return True
    else:
        print(f"  Failed to cache '{symbol}': SW=0x{sw:04X}")
        return False


def run_device_tests():
    """Run tests on physical Ledger device."""
    print("Building combined block...")
    combined_block = build_combined_block()

    print(f"\nConnecting to device...")
    transport = HIDTransport()

    if not check_app_running(transport):
        print("Error: Keeta app not running on device")
        transport.close()
        return

    try:
        print("\nCaching token metadata...")
        # Provide token info for all operations that can display symbols

        # USDC from SEND_BLOCK operations #3 and #4
        usdc_address = bytes.fromhex("0360342de0c8c8a1d38015bdd2a7f262e627ebd60c50b1aa1396615a922b4becf2")
        provide_token_info(transport, "USDC", usdc_address, 6)

        # Token for TOKEN_ADMIN_SUPPLY - uses COMBINED BLOCK's account field!
        # Combined block account (from build_v1_multi_op_block line 176):
        # 0002b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbfbe6653eb3d
        # Strip first byte (algo) to get 33-byte token address
        supply_token = bytes.fromhex("02b6164ed249d17be9e805a342669b3888883b4f2b7e758612804dbfbe6653eb3d")
        provide_token_info(transport, "SUPPLY", supply_token, 8)

        # ETH token from Send operations #1 and #2
        eth_token = bytes.fromhex("03bbd871ca4d787885dfcff2bd9d15897dc71b657b9547f4f59eac52250ceb2f9b")
        provide_token_info(transport, "ETH", eth_token, 18)

        # CreateSwap tokens (for Sell/Buy Token display)
        # Note: aaaa is the swap identifier, not a token!
        # Sell token = bbbb, Buy token = cccc
        sell_token_address = bytes.fromhex("02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        provide_token_info(transport, "TOKA", sell_token_address, 8)

        buy_token_address = bytes.fromhex("02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        provide_token_info(transport, "TOKB", buy_token_address, 6)

        # MatchSwap tokens (for Sell/Buy amounts display)
        # Sell token = cccc, Buy token = dddd
        tokenc_address = bytes.fromhex("02cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        provide_token_info(transport, "TOKC", tokenc_address, 4)  # cccc -> TOKC (sell amount)

        tokend_address = bytes.fromhex("02dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
        provide_token_info(transport, "TOKD", tokend_address, 2)  # dddd -> TOKD (buy amount and fee)

        # Count operations for display
        ops_content = extract_v1_operations(combined_block)
        num_ops = len(get_all_operations(ops_content)) if ops_content else 0

        print(f"\nSigning block ({num_ops} operations, {len(combined_block)} bytes)...")
        print("Approve operations on device")

        response, sw = send_sign_block_chunked(transport, combined_block)

        if sw == SW_OK:
            print(f"Signed ({len(response)} bytes)")
        elif sw == 0x6985:
            print("Rejected by user")
        else:
            print(f"Error: 0x{sw:04X}")

    finally:
        transport.close()


def run_sanity_tests():
    """Run sanity tests without device connection."""
    print("Building combined block...")
    combined_block = build_combined_block()

    print(f"\nCombined block structure:")
    print(f"  Total size: {len(combined_block)} bytes")
    print(f"  First byte: 0x{combined_block[0]:02x} ({'V1 SEQUENCE' if combined_block[0] == 0x30 else 'Unknown'})")
    print(f"  First 32 bytes: {combined_block[:32].hex()}")

    # Verify it's a valid SEQUENCE
    tag, content, _ = parse_der_element(combined_block, 0)
    print(f"  Outer tag: 0x{tag:02x}")
    print(f"  Content length: {len(content)} bytes")

    # Verify large block
    print(f"\n{'='*60}")
    print("Building large block (25 Send operations)...")
    large_block = build_large_block(25)
    if large_block:
        print(f"  Large block size: {len(large_block)} bytes")
        print(f"  Exceeds old 2KB limit: {'YES' if len(large_block) > 2048 else 'NO'}")

        # Verify operations are extractable
        large_ops = extract_v1_operations(large_block)
        if large_ops:
            all_ops = get_all_operations(large_ops)
            print(f"  Operations extracted: {len(all_ops)}")
            assert len(all_ops) == 25, f"Expected 25 ops, got {len(all_ops)}"

    print(f"\n{'='*60}")
    print("All sanity tests passed!")
    print("=" * 60)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--sanity":
        run_sanity_tests()
    else:
        run_device_tests()
