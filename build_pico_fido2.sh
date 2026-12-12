#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load local overrides (e.g. PICO_SDK_PATH, SECURE_BOOT_PKEY) from .env if present
if [[ -f "${SCRIPT_DIR}/.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${SCRIPT_DIR}/.env"
    set +a
fi

PICO_BOARD="${PICO_BOARD:-pico2}"
PICO_SDK_PATH="${PICO_SDK_PATH:-${SCRIPT_DIR}/../pico-sdk}"
BUILD_DIR="${BUILD_DIR:-${SCRIPT_DIR}/build}"
CMAKE_BUILD_TYPE="${CMAKE_BUILD_TYPE:-MinSizeRel}"
ENABLE_EDDSA="${ENABLE_EDDSA:-1}"

CMAKE_ARGS=(
    -B "${BUILD_DIR}"
    -S "${SCRIPT_DIR}"
    -DPICO_BOARD="${PICO_BOARD}"
    -DPICO_SDK_PATH="${PICO_SDK_PATH}"
    -DENABLE_EDDSA="${ENABLE_EDDSA}"
    -DCMAKE_BUILD_TYPE="${CMAKE_BUILD_TYPE}"
    -DPICOTOOL_FORCE_FETCH_FROM_GIT=ON
)

if [[ -n "${SECURE_BOOT_PKEY:-}" ]]; then
    if [[ ! -f "${SECURE_BOOT_PKEY}" ]]; then
        echo "Error: SECURE_BOOT_PKEY file not found: ${SECURE_BOOT_PKEY}" >&2
        exit 1
    fi
    CMAKE_ARGS+=(-DSECURE_BOOT_PKEY="${SECURE_BOOT_PKEY}")
    echo "Building signed firmware (board=${PICO_BOARD}, type=${CMAKE_BUILD_TYPE})"
else
    CMAKE_ARGS+=(-U SECURE_BOOT_PKEY)
    echo "Building unsigned firmware (board=${PICO_BOARD}, type=${CMAKE_BUILD_TYPE}; set SECURE_BOOT_PKEY in .env to sign)"
fi

cmake "${CMAKE_ARGS[@]}"
cmake --build "${BUILD_DIR}" -j"$(nproc)"

echo ""
echo "Built: ${BUILD_DIR}/pico_fido2.uf2"
if [[ -x "${BUILD_DIR}/_deps/picotool/picotool" ]]; then
    "${BUILD_DIR}/_deps/picotool/picotool" info "${BUILD_DIR}/pico_fido2.uf2"
fi
