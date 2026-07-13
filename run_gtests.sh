#!/bin/bash
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${BUILD_DIR:-${SOURCE_DIR}/build}"

echo "Creating build directory..."
mkdir -p "${BUILD_DIR}"

echo "Configuring project with CMake..."
cmake -B "${BUILD_DIR}" -S "${SOURCE_DIR}" "$@"

echo "Building target binaries..."
cmake --build "${BUILD_DIR}"

if [[ -n "${FEC_DIR:-}" ]]; then
    export PATH="${FEC_DIR}:${PATH}"
fi

# Run tests
echo "Running GTests linked against C version..."
(cd "${BUILD_DIR}" && ./run_gtests_c)

echo "Running GTests linked against Rust version..."
(cd "${BUILD_DIR}" && ./run_gtests_rust)

echo "SUCCESS! Both C and Rust test binaries passed successfully!"
