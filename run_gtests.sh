#!/bin/bash
set -e

echo "Creating build directory..."
mkdir -p build

echo "Configuring project with CMake..."
cmake -B build -S .

echo "Building target binaries..."
cmake --build build

# Add fec path to PATH for test runners
export PATH="/usr/local/google/home/zhangkelvin/uefi-gbl-mainline/prebuilts/kernel-build-tools/linux_musl-x86/bin:$PATH"

# Run tests
echo "Running GTests linked against C version..."
(cd build && ./run_gtests_c)

echo "Running GTests linked against Rust version..."
(cd build && ./run_gtests_rust)

echo "SUCCESS! Both C and Rust test binaries passed successfully!"
