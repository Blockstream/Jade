#!/bin/bash

set -e

usage() {
    echo "Usage: $0 [--inprocess | --daemon] [--nvs-file PATH] [--log-level DEBUG|INFO|WARNING|ERROR|CRITICAL] [--display v1|v2] [--zoom 1-10] [--bridge-port PORT] [Debug|Release|RelWithDebInfo|MinSizeRel|Sanitize]"
    echo "  --inprocess    Load libjade.so directly in the GUI process (default)"
    echo "  --daemon       Run libjade as a separate daemon process"
    echo "  --nvs-file     NVS flash storage file (default: nvs_flash.bin)"
    echo "  --log-level    Set log verbosity (default: CRITICAL)"
    echo "  --display      Emulated display: v1 (240x135) or v2 (320x170) (default: v2)"
    echo "  --zoom         Framebuffer pixel zoom from 1 to 10 (default: 1)"
    echo "  --bridge-port  Also listen on this TCP port, bridging CBOR to the same"
    echo "                 instance so clients can connect (eg. device tcp:localhost:PORT)"
    exit 1
}

MODE="inprocess"
BUILD_TYPE="Debug"
NVS_FILE="nvs_flash.bin"
LOG_LEVEL="CRITICAL"
JADE_DISPLAY="v2"
SOCK_DIR="${XDG_RUNTIME_DIR:-}"
if [ ! -d "$SOCK_DIR" ] || [ ! -O "$SOCK_DIR" ]; then
    SOCK_DIR="${TMPDIR:-/tmp}"
fi
CBOR_SOCKET="$SOCK_DIR/jade_cbor.sock"
BRIDGE_PORT=""
ZOOM="1"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --help) usage ;;
        --inprocess) MODE="inprocess"; shift ;;
        --daemon)    MODE="daemon"; shift ;;
        --nvs-file)
            shift
            NVS_FILE="$1"
            shift ;;
        --log-level)
            shift
            case "$1" in
                DEBUG|INFO|WARNING|ERROR|CRITICAL) LOG_LEVEL="$1" ;;
                *) echo "Invalid log level: $1"; usage ;;
            esac
            shift ;;
        --display)
            shift
            case "$1" in
                v1|v2) JADE_DISPLAY="$1" ;;
                *) echo "Invalid display: $1"; usage ;;
            esac
            shift ;;
        --zoom)
            shift
            if [[ "$1" =~ ^([1-9]|10)$ ]]; then
                ZOOM="$1"
            else
                echo "Invalid zoom: $1"
                usage
            fi
            shift ;;
        --bridge-port)
            shift
            BRIDGE_PORT="$1"
            shift ;;
        Debug|Release|RelWithDebInfo|MinSizeRel|Sanitize) BUILD_TYPE="$1"; shift ;;
        *) echo "Unknown argument: $1"; usage ;;
    esac
done

BRIDGE_ARGS=()
if [ -n "$BRIDGE_PORT" ]; then
    BRIDGE_ARGS=(--bridge-port "$BRIDGE_PORT")
fi

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
JADE_PATH=$(realpath $SCRIPT_DIR/..)
if [ ! -d "$JADE_PATH" ]; then
    echo "Error: Jade directory not found at $JADE_PATH"
    exit 1
fi

export PYTHONPATH=$JADE_PATH${PYTHONPATH:+:$PYTHONPATH}

echo "--------------------------------"
echo "Building libjade ($MODE mode, $BUILD_TYPE)..."
echo "--------------------------------"
$JADE_PATH/libjade/make_libjade.sh $BUILD_TYPE --log --camera --no-ci --display "$JADE_DISPLAY"

if [ "$BUILD_TYPE" == "Sanitize" ]; then
    export ASAN_OPTIONS=symbolize=1:detect_leaks=0
    export LD_PRELOAD=$(ls /usr/lib/gcc/x86_64-linux-gnu/*/libasan.so | tail -n1)
    export UBSAN_OPTIONS=print_stacktrace=1
fi

if [ "$MODE" == "daemon" ]; then
    DAEMON_BIN=$JADE_PATH/build_linux/libjade/libjade_daemon
    echo "--------------------------------"
    echo "Starting libjade daemon..."
    echo "  CBOR socket : $CBOR_SOCKET"
    echo "--------------------------------"

    if [ -e "$CBOR_SOCKET" ] && [ ! -O "$CBOR_SOCKET" ]; then
        echo "Error: $CBOR_SOCKET exists and is not owned by you" >&2
        exit 1
    fi

    "$DAEMON_BIN" --socketfile "$CBOR_SOCKET" --log-level "$LOG_LEVEL" &
    DAEMON_PID=$!

    cleanup() {
        echo "Stopping libjade daemon (pid $DAEMON_PID)..."
        kill "$DAEMON_PID" 2>/dev/null || true
        rm -f "$CBOR_SOCKET" 2>/dev/null || true
    }
    trap cleanup EXIT INT TERM

    # wait for daemon to create its socket file (up to 10s)
    echo "Waiting for daemon sockets..."
    for i in $(seq 1 100); do
        if [ -S "$CBOR_SOCKET" ] && [ -O "$CBOR_SOCKET" ]; then
            echo "Daemon socket ready."
            break
        fi
        if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
            echo "Error: daemon exited without creating its own $CBOR_SOCKET" >&2
            exit 1
        fi
        if [ "$i" -eq 100 ]; then
            echo "Error: daemon socket did not appear after 10s" >&2
            exit 1
        fi
        sleep 0.1
    done

    echo "--------------------------------"
    echo "Running Jade GUI (daemon mode)..."
    echo "--------------------------------"
    python $JADE_PATH/libjade/gui.py --device "tcp:$CBOR_SOCKET" --nvs-file "$NVS_FILE" --log-level "$LOG_LEVEL" --zoom "$ZOOM" "${BRIDGE_ARGS[@]}"
else
    export LD_LIBRARY_PATH=$JADE_PATH/build_linux/libjade:$LD_LIBRARY_PATH
    if [ "$(uname)" = "Darwin" ]; then
        export DYLD_LIBRARY_PATH=$JADE_PATH/build_linux/libjade:$DYLD_LIBRARY_PATH
    fi
    echo "--------------------------------"
    echo "Running Jade GUI (in-process mode)..."
    echo "--------------------------------"
    python $JADE_PATH/libjade/gui.py --nvs-file "$NVS_FILE" --log-level "$LOG_LEVEL" --zoom "$ZOOM" "${BRIDGE_ARGS[@]}"
fi
