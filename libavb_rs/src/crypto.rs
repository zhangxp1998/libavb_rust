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

//! Shared cryptographic types and enums for AVB.

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvbDigestType {
    Sha256 = 0,
    Sha512 = 1,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvbAlgorithmType {
    None = 0,
    Sha256Rsa2048 = 1,
    Sha256Rsa4096 = 2,
    Sha256Rsa8192 = 3,
    Sha512Rsa2048 = 4,
    Sha512Rsa4096 = 5,
    Sha512Rsa8192 = 6,
    Mldsa65 = 7,
    Mldsa87 = 8,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct AvbRSAPublicKeyHeader {
    pub key_num_bits: u32,
    pub n0inv: u32,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct AvbMLDSAPublicKeyHeader {
    pub key_num_bytes: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AvbSHA256ImplCtx {
    pub h: [u32; 8],
    pub tot_len: u64,
    pub len: usize,
    pub block: [u8; 128],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AvbSHA256Ctx {
    pub r#impl: AvbSHA256ImplCtx,
    pub buf: [u8; 32],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AvbSHA512ImplCtx {
    pub h: [u64; 8],
    pub tot_len: u64,
    pub len: usize,
    pub block: [u8; 256],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AvbSHA512Ctx {
    pub r#impl: AvbSHA512ImplCtx,
    pub buf: [u8; 64],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AvbMLDSA65PrehashImplCtx {
    pub dummy: core::ffi::c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AvbMLDSA87PrehashImplCtx {
    pub dummy: core::ffi::c_int,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union AvbMLDSAPrehashCtxUnion {
    pub mldsa65: AvbMLDSA65PrehashImplCtx,
    pub mldsa87: AvbMLDSA87PrehashImplCtx,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AvbMLDSAPrehashCtx {
    pub algorithm: AvbAlgorithmType,
    pub ctx: AvbMLDSAPrehashCtxUnion,
}

impl core::fmt::Debug for AvbMLDSAPrehashCtxUnion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Since it's a dummy context union, printing the raw bits is fine.
        unsafe { write!(f, "CtxUnion {{ mldsa65: {:?} }}", self.mldsa65) }
    }
}

impl core::fmt::Debug for AvbMLDSAPrehashCtx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AvbMLDSAPrehashCtx")
            .field("algorithm", &self.algorithm)
            .field("ctx", &self.ctx)
            .finish()
    }
}

#[no_mangle]
pub unsafe extern "C" fn avb_get_algorithm_hash_size(algorithm: u32) -> usize {
    match algorithm {
        0 => 0,      // AvbAlgorithmType::None
        1..=3 => 32, // SHA256 RSA
        4..=6 => 64, // SHA512 RSA
        7 | 8 => 0,  // ML-DSA
        _ => usize::MAX,
    }
}
