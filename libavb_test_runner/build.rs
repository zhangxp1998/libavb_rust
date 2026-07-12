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

fn main() {
    let avb_dir = "/usr/local/google/home/zhangkelvin/Downloads/avb";
    let gtest_dir = "/usr/local/google/home/zhangkelvin/uefi-gbl-mainline/external/googletest";

    // 1. Compile C Reference Implementation Libraries
    // Exclude avb_crc32.c, avb_util.c, and avb_version.c, since they are replaced by our Rust implementation.
    let mut c_builder = cc::Build::new();
    c_builder
        .warnings(false)
        .define("AVB_COMPILATION", None)
        .define("AVB_AB_I_UNDERSTAND_LIBAVB_AB_IS_DEPRECATED", None)
        .define("AVB_DISABLE_MLDSA", None)
        .include(avb_dir)
        .include(format!("{}/libavb/crypto", avb_dir))
        .files([
            format!("{}/libavb_ab/avb_ab_flow.c", avb_dir),
            format!("{}/libavb_cert/avb_cert_validate.c", avb_dir),
            format!("{}/examples/cert/avb_cert_slot_verify.c", avb_dir),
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
        .include(avb_dir)
        .include(format!("{}/libavb/crypto", avb_dir))
        .include(format!("{}/test", avb_dir))
        .include("stubs")
        .include(format!("{}/googletest/include", gtest_dir))
        .include(format!("{}/googlemock/include", gtest_dir))
        .include(format!("{}/googletest", gtest_dir))
        .include(format!("{}/googlemock", gtest_dir))
        .files([
            "stubs/stubs.cc".to_string(),
            format!("{}/googletest/src/gtest-all.cc", gtest_dir),
            format!("{}/googlemock/src/gmock-all.cc", gtest_dir),
            format!("{}/test/avb_ab_flow_unittest.cc", avb_dir),
            format!("{}/test/avb_cert_validate_unittest.cc", avb_dir),
            format!("{}/test/avb_cert_slot_verify_unittest.cc", avb_dir),
            format!("{}/test/avb_crypto_ops_unittest.cc", avb_dir),
            format!("{}/test/avb_slot_verify_unittest.cc", avb_dir),
            format!("{}/test/avb_unittest_util.cc", avb_dir),
            format!("{}/test/avb_util_unittest.cc", avb_dir),
            format!("{}/test/avb_vbmeta_image_unittest.cc", avb_dir),
            format!("{}/test/avbtool_unittest.cc", avb_dir),
            format!("{}/test/fake_avb_ops.cc", avb_dir),
            format!("{}/test/avb_sysdeps_posix_testing.cc", avb_dir),
        ]);
    cpp_builder.cargo_metadata(false);
    cpp_builder.compile("avb_test_cpp");

    // Link system crypto and whole archive for test suite registration
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rustc-link-lib=stdc++");
    println!("cargo:rustc-link-lib=static:+whole-archive=avb_test_cpp");



    println!("cargo:rustc-link-arg=-Wl,-z,muldefs");
}
