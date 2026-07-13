// Copyright 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let avb_dir = env::var_os("AVB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.parent().unwrap().to_path_buf());
    let gtest_dir = env::var_os("GTEST_DIR")
        .map(PathBuf::from)
        .expect("GTEST_DIR must point to a googletest source tree");

    println!("cargo:rerun-if-env-changed=AVB_DIR");
    println!("cargo:rerun-if-env-changed=GTEST_DIR");
    println!("cargo:rustc-env=AVB_SOURCE_DIR={}", avb_dir.display());

    // 1. Compile C Reference Implementation Libraries
    // Exclude avb_crc32.c, avb_util.c, and avb_version.c, since they are replaced by our Rust implementation.
    let mut c_builder = cc::Build::new();
    c_builder
        .warnings(false)
        .define("AVB_COMPILATION", None)
        .define("AVB_AB_I_UNDERSTAND_LIBAVB_AB_IS_DEPRECATED", None)
        .define("AVB_DISABLE_MLDSA", None)
        .include(&avb_dir)
        .include(avb_dir.join("libavb/crypto"))
        .files([
            avb_dir.join("libavb_ab/avb_ab_flow.c"),
            avb_dir.join("libavb_cert/avb_cert_validate.c"),
            avb_dir.join("examples/cert/avb_cert_slot_verify.c"),
        ]);
    c_builder.compile("avb_c");

    // 2. Compile C++ Stubs, Googletest, and Unit Tests
    let mut cpp_builder = cc::Build::new();
    cpp_builder
        .cpp(true)
        .std("c++17")
        .warnings(false)
        .define("AVB_COMPILATION", None)
        .define("AVB_AB_I_UNDERSTAND_LIBAVB_AB_IS_DEPRECATED", None)
        .define("AVB_DISABLE_MLDSA", None)
        .include(&avb_dir)
        .include(avb_dir.join("libavb/crypto"))
        .include(avb_dir.join("test"))
        .include("stubs")
        .include(gtest_dir.join("googletest/include"))
        .include(gtest_dir.join("googlemock/include"))
        .include(gtest_dir.join("googletest"))
        .include(gtest_dir.join("googlemock"))
        .files([
            PathBuf::from("stubs/stubs.cc"),
            gtest_dir.join("googletest/src/gtest-all.cc"),
            gtest_dir.join("googlemock/src/gmock-all.cc"),
            avb_dir.join("test/avb_ab_flow_unittest.cc"),
            avb_dir.join("test/avb_cert_validate_unittest.cc"),
            avb_dir.join("test/avb_cert_slot_verify_unittest.cc"),
            avb_dir.join("test/avb_crypto_ops_unittest.cc"),
            avb_dir.join("test/avb_slot_verify_unittest.cc"),
            avb_dir.join("test/avb_unittest_util.cc"),
            avb_dir.join("test/avb_util_unittest.cc"),
            avb_dir.join("test/avb_vbmeta_image_unittest.cc"),
            avb_dir.join("test/avbtool_unittest.cc"),
            avb_dir.join("test/fake_avb_ops.cc"),
            avb_dir.join("test/avb_sysdeps_posix_testing.cc"),
        ]);
    cpp_builder.cargo_metadata(false);
    cpp_builder.compile("avb_test_cpp");

    // Link system crypto and whole archive for test suite registration
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rustc-link-lib=stdc++");
    println!("cargo:rustc-link-lib=static:+whole-archive=avb_test_cpp");

    println!("cargo:rustc-link-arg=-Wl,-z,muldefs");
}
