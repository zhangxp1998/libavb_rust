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
    println!("cargo:rerun-if-changed=src/avb_sysdeps_rust_compat.c");
    println!("cargo:rerun-if-changed=src/c_crypto_wrapper.c");

    cc::Build::new()
        .file("src/avb_sysdeps_rust_compat.c")
        .compile("avb_sysdeps_rust_compat");

    cc::Build::new()
        .define("AVB_COMPILATION", None)
        .define("AVB_DISABLE_MLDSA", None)
        .include("../")
        .include("../libavb/crypto")
        .file("src/c_crypto_wrapper.c")
        .compile("c_crypto_reference");
}
