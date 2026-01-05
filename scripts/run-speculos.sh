#!/bin/bash
# Run Speculos emulator with Podman/Docker for functional testing
#
# Usage:
#   ./scripts/run-speculos.sh [--model MODEL] [--headless] [--test]
#
# Options:
#   --model MODEL   Device model: nanosp (default), nanox, stax, flex
#   --headless      Run without display (for CI)
#   --test          Run pytest after starting Speculos

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Auto-detect container runtime
if command -v podman &>/dev/null; then
    CONTAINER_CMD="podman"
elif command -v docker &>/dev/null; then
    CONTAINER_CMD="docker"
else
    echo "Error: Neither podman nor docker found"
    echo "Install one of them to run Speculos emulator"
    exit 1
fi

# Default values
MODEL="nanosp"
HEADLESS=""
RUN_TESTS=false
APDU_PORT=9999
API_PORT=5000

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --model)
            MODEL="$2"
            shift 2
            ;;
        --headless)
            HEADLESS="--display headless"
            shift
            ;;
        --test)
            RUN_TESTS=true
            shift
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Map cargo-ledger target names to Speculos model names
case "$MODEL" in
    nanosp|nanosplus)
        CARGO_TARGET="nanosplus"
        SPECULOS_MODEL="nanosp"
        ;;
    nanox)
        CARGO_TARGET="nanox"
        SPECULOS_MODEL="nanox"
        ;;
    stax)
        CARGO_TARGET="stax"
        SPECULOS_MODEL="stax"
        ;;
    flex)
        CARGO_TARGET="flex"
        SPECULOS_MODEL="flex"
        ;;
    *)
        echo "Unknown model: $MODEL"
        echo "Supported: nanosp, nanox, stax, flex"
        exit 1
        ;;
esac

APP_PATH="target/${CARGO_TARGET}/release/keeta-ledger-app"

# Check if app binary exists
if [[ ! -f "$PROJECT_DIR/$APP_PATH" ]]; then
    echo "App binary not found: $PROJECT_DIR/$APP_PATH"
    echo ""
    echo "Build it first with:"
    echo "  $CONTAINER_CMD run --rm -v \"\$(pwd)\":/app -w /app \\"
    echo "    ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \\"
    echo "    bash -c 'cargo ledger setup && cargo ledger build $CARGO_TARGET'"
    exit 1
fi

echo "Starting Speculos emulator..."
echo "  Runtime: $CONTAINER_CMD"
echo "  Model: $SPECULOS_MODEL"
echo "  App: $APP_PATH"
echo "  APDU port: $APDU_PORT"
echo "  API port: $API_PORT"
echo ""

if $RUN_TESTS; then
    # Run Speculos in background, run tests, then stop
    echo "Running tests..."

    $CONTAINER_CMD run --rm -d \
        --name keeta-speculos \
        -v "$PROJECT_DIR":/app:ro \
        -p $API_PORT:$API_PORT \
        -p $APDU_PORT:$APDU_PORT \
        ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
        speculos --model "$SPECULOS_MODEL" \
            $HEADLESS \
            --api-port $API_PORT \
            --apdu-port $APDU_PORT \
            "/app/$APP_PATH"

    echo "Waiting for Speculos to start..."
    sleep 5

    # Run tests
    echo "Running pytest..."
    cd "$PROJECT_DIR"
    pip install -q -r tests/requirements.txt 2>/dev/null || true
    pytest tests/ -v --tb=short || TEST_RESULT=$?

    # Cleanup
    echo "Stopping Speculos..."
    $CONTAINER_CMD stop keeta-speculos 2>/dev/null || true

    exit ${TEST_RESULT:-0}
else
    # Run Speculos interactively
    echo "Press Ctrl+C to stop"
    echo ""

    $CONTAINER_CMD run --rm -it \
        --name keeta-speculos \
        -v "$PROJECT_DIR":/app:ro \
        -p $API_PORT:$API_PORT \
        -p $APDU_PORT:$APDU_PORT \
        ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
        speculos --model "$SPECULOS_MODEL" \
            $HEADLESS \
            --api-port $API_PORT \
            --apdu-port $APDU_PORT \
            "/app/$APP_PATH"
fi
