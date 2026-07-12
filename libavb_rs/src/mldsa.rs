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

//! ML-DSA stub verification functions matching C reference stubs.

use crate::crypto::{AvbMLDSAPrehashCtx, AvbMLDSAPublicKeyHeader};

#[no_mangle]
pub unsafe extern "C" fn avb_mldsa_public_key_header_validate_and_byteswap(
    src: *const AvbMLDSAPublicKeyHeader,
    dest: *mut AvbMLDSAPublicKeyHeader,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let key_num_bytes = u32::from_be((*src).key_num_bytes);
    (*dest).key_num_bytes = key_num_bytes;
    true
}

#[no_mangle]
pub unsafe extern "C" fn avb_mldsa_prehash_init(
    _ctx: *mut AvbMLDSAPrehashCtx,
    _algorithm: u32,
    _key: *const u8,
    _key_num_bytes: usize,
    _context: *const u8,
    _context_len: usize,
) -> bool {
    avb_error!("ML-DSA prehashing not implemented.\n");
    false
}

#[no_mangle]
pub unsafe extern "C" fn avb_mldsa_prehash_update(
    _ctx: *mut AvbMLDSAPrehashCtx,
    _data: *const u8,
    _data_len: usize,
) {
}

#[no_mangle]
pub unsafe extern "C" fn avb_mldsa_prehash_finalize(
    _ctx: *mut AvbMLDSAPrehashCtx,
    _out_msg_rep: *mut u8,
) -> bool {
    avb_error!("ML-DSA prehashing not implemented.\n");
    false
}

#[no_mangle]
pub unsafe extern "C" fn avb_mldsa_verify_message_representative(
    _algorithm: u32,
    _key: *const u8,
    _key_num_bytes: usize,
    _sig: *const u8,
    _sig_num_bytes: usize,
    _msg_rep: *const u8,
) -> bool {
    avb_error!("ML-DSA verification not implemented.\n");
    false
}
