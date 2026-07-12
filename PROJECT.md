# Project: libavb Rust Rewrite

## Architecture
We are rewriting `libavb` (Android Verified Boot core library) in Rust. The Rust port must preserve the exact C ABI to act as a drop-in binary replacement for the original C library (`libavb.a`).

To achieve this:
1. We will create a Rust crate `libavb_rs` compiling to a staticlib (`libavb.a`).
2. The Rust library will expose `#[no_mangle] pub extern "C"` functions matching the original C function signatures in `libavb/*.h`.
3. The C++ unit tests will link against the compiled Rust static library instead of the original C object files.

The project is structured as a Dual-Track Project:
1. **E2E Testing Track**: Sets up the Cargo test runner `libavb_test_runner`, compiles the existing C++ unit tests in `test/`, provides mocks for `android-base` and `libchrome` helpers, and links `libavb_ab`/`libavb_cert` (in C).
2. **Implementation Track**: Progressively rewrites C modules in Rust (`libavb_rs`), ensures exact layout/symbol matching, and validates correctness against the E2E test runner.

## Milestones

| # | Name | Scope | Dependencies | Status |
|---|---|---|---|---|
| 1 | E2E Test Runner Setup | Set up `libavb_test_runner` to compile C++ unit tests using the C reference implementation, verifying the test harness works. | None | DONE (Conv ID: 43ffee4c-81d9-4ea6-b927-b1d0982cd7bf, Output: TEST_READY.md) |
| 2 | Core Types & Sysdeps | Implement basic types, utility functions (`avb_crc32`, `avb_version`), and POSIX sysdeps in Rust. | M1 | DONE |
| 3 | Crypto & Descriptors | Implement crypto verify operations (SHA256, SHA512, RSA) and VBMeta descriptor parsing in Rust. | M2 | DONE |
| 4 | Slot Verification Core | Implement the main slot verification and image verification APIs (`avb_slot_verify`, `avb_vbmeta_image_verify`) in Rust, passing 100% of unit tests. | M3 | DONE |
| 5 | Phase 2 Coverage Hardening | Run the test coverage audit and add adversarial unit tests (Tier 5) to secure the Rust port. | M4 | DONE |

## Interface Contracts
The Rust port must expose the C ABI defined in:
- `libavb/avb_ops.h` (the platform operations interface)
- `libavb/libavb.h` (global public header including all sub-headers)
- Structure layouts must match exactly (e.g. `AvbVBMetaImageHeader`, `AvbDescriptor`). We must use `#[repr(C, packed)]` or `#[repr(C)]` where appropriate.

## Code Layout
- `/usr/local/google/home/zhangkelvin/Downloads/libavb_rust/` (Project Root)
  - `libavb/` (Original C headers to be preserved, C source files to be phased out)
  - `libavb_rs/` (Rust core library crate)
    - `Cargo.toml`
    - `src/lib.rs` (C ABI entry point)
  - `libavb_test_runner/` (Cargo test crate for C++ unit tests)
    - `Cargo.toml`
    - `build.rs` (compiles C++ tests, stubs, links libavb_rs and libavb_ab/libavb_cert)
    - `src/main.rs` (runs the compiled gtest binary)
  - `test/` (Original C++ unit test source code)
  - `libavb_ab/` (C implementation of A/B helper library)
  - `libavb_cert/` (C implementation of certificate helper library)
  - `examples/` (C examples, e.g. `avb_cert_slot_verify.c`)

## Verification Path for Googletest
We will use the Googletest/Googlemock sources located at:
`/usr/local/google/home/zhangkelvin/uefi-gbl-mainline/external/googletest`
Our `libavb_test_runner`'s `build.rs` will include and compile GTest/GMock from this path.
