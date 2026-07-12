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

//! Safe Rust implementation of SHA-256 and SHA-512 FFI.

use crate::crypto::{AvbSHA256Ctx, AvbSHA512Ctx};

const K32: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H32_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K64: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const H64_INIT: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

fn sha256_transform(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes(chunk.try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K32[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha512_transform(state: &mut [u64; 8], block: &[u8]) {
    let mut w = [0u64; 80];
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        w[i] = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K64[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[no_mangle]
pub unsafe extern "C" fn avb_sha256_init(ctx: *mut AvbSHA256Ctx) {
    if ctx.is_null() {
        return;
    }
    let impl_ctx = &mut (*ctx).r#impl;
    impl_ctx.h = H32_INIT;
    impl_ctx.len = 0;
    impl_ctx.tot_len = 0;
}

#[no_mangle]
pub unsafe extern "C" fn avb_sha256_update(ctx: *mut AvbSHA256Ctx, data: *const u8, len: usize) {
    if ctx.is_null() || data.is_null() || len == 0 {
        return;
    }
    let impl_ctx = &mut (*ctx).r#impl;
    let mut data_slice = core::slice::from_raw_parts(data, len);

    // If there is data in the buffer, fill it and process if full
    if impl_ctx.len > 0 {
        let want = 64 - impl_ctx.len;
        let take = core::cmp::min(want, data_slice.len());
        impl_ctx.block[impl_ctx.len..impl_ctx.len + take].copy_from_slice(&data_slice[..take]);
        impl_ctx.len += take;
        data_slice = &data_slice[take..];

        if impl_ctx.len == 64 {
            sha256_transform(&mut impl_ctx.h, &impl_ctx.block[..64]);
            impl_ctx.tot_len = impl_ctx.tot_len.wrapping_add(64);
            impl_ctx.len = 0;
        }
    }

    // Process blocks directly from input
    while data_slice.len() >= 64 {
        sha256_transform(&mut impl_ctx.h, &data_slice[..64]);
        impl_ctx.tot_len = impl_ctx.tot_len.wrapping_add(64);
        data_slice = &data_slice[64..];
    }

    // Buffer any remaining data
    if !data_slice.is_empty() {
        impl_ctx.block[..data_slice.len()].copy_from_slice(data_slice);
        impl_ctx.len = data_slice.len();
    }
}

#[no_mangle]
pub unsafe extern "C" fn avb_sha256_final(ctx: *mut AvbSHA256Ctx) -> *mut u8 {
    if ctx.is_null() {
        return core::ptr::null_mut();
    }
    let impl_ctx = &mut (*ctx).r#impl;
    let block_nb = if (64 - 9) < (impl_ctx.len % 64) { 2 } else { 1 };

    let len_b = (impl_ctx.tot_len + impl_ctx.len as u64) << 3;
    let pm_len = block_nb << 6;

    // Fill with zeros from current len to pm_len
    impl_ctx.block[impl_ctx.len..pm_len].fill(0);
    impl_ctx.block[impl_ctx.len] = 0x80;
    impl_ctx.block[pm_len - 8..pm_len].copy_from_slice(&len_b.to_be_bytes());

    // transform the padding block(s)
    for i in 0..block_nb {
        sha256_transform(&mut impl_ctx.h, &impl_ctx.block[i * 64..(i + 1) * 64]);
    }

    // Convert state to big endian in the output buffer
    let buf = &mut (*ctx).buf;
    for i in 0..8 {
        buf[i * 4..(i + 1) * 4].copy_from_slice(&impl_ctx.h[i].to_be_bytes());
    }

    buf.as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn avb_sha512_init(ctx: *mut AvbSHA512Ctx) {
    if ctx.is_null() {
        return;
    }
    let impl_ctx = &mut (*ctx).r#impl;
    impl_ctx.h = H64_INIT;
    impl_ctx.len = 0;
    impl_ctx.tot_len = 0;
}

#[no_mangle]
pub unsafe extern "C" fn avb_sha512_update(ctx: *mut AvbSHA512Ctx, data: *const u8, len: usize) {
    if ctx.is_null() || data.is_null() || len == 0 {
        return;
    }
    let impl_ctx = &mut (*ctx).r#impl;
    let mut data_slice = core::slice::from_raw_parts(data, len);

    // If there is data in the buffer, fill it and process if full
    if impl_ctx.len > 0 {
        let want = 128 - impl_ctx.len;
        let take = core::cmp::min(want, data_slice.len());
        impl_ctx.block[impl_ctx.len..impl_ctx.len + take].copy_from_slice(&data_slice[..take]);
        impl_ctx.len += take;
        data_slice = &data_slice[take..];

        if impl_ctx.len == 128 {
            sha512_transform(&mut impl_ctx.h, &impl_ctx.block[..128]);
            impl_ctx.tot_len = impl_ctx.tot_len.wrapping_add(128);
            impl_ctx.len = 0;
        }
    }

    // Process blocks directly from input
    while data_slice.len() >= 128 {
        sha512_transform(&mut impl_ctx.h, &data_slice[..128]);
        impl_ctx.tot_len = impl_ctx.tot_len.wrapping_add(128);
        data_slice = &data_slice[128..];
    }

    // Buffer any remaining data
    if !data_slice.is_empty() {
        impl_ctx.block[..data_slice.len()].copy_from_slice(data_slice);
        impl_ctx.len = data_slice.len();
    }
}

#[no_mangle]
pub unsafe extern "C" fn avb_sha512_final(ctx: *mut AvbSHA512Ctx) -> *mut u8 {
    if ctx.is_null() {
        return core::ptr::null_mut();
    }
    let impl_ctx = &mut (*ctx).r#impl;
    let block_nb = if (128 - 17) < (impl_ctx.len % 128) {
        2
    } else {
        1
    };

    let len_b = (impl_ctx.tot_len + impl_ctx.len as u64) << 3;
    let pm_len = block_nb << 7;

    // Fill with zeros from current len to pm_len
    impl_ctx.block[impl_ctx.len..pm_len].fill(0);
    impl_ctx.block[impl_ctx.len] = 0x80;
    impl_ctx.block[pm_len - 8..pm_len].copy_from_slice(&len_b.to_be_bytes());

    // transform the padding block(s)
    for i in 0..block_nb {
        sha512_transform(&mut impl_ctx.h, &impl_ctx.block[i * 128..(i + 1) * 128]);
    }

    // Convert state to big endian in the output buffer
    let buf = &mut (*ctx).buf;
    for i in 0..8 {
        buf[i * 8..(i + 1) * 8].copy_from_slice(&impl_ctx.h[i].to_be_bytes());
    }

    buf.as_mut_ptr()
}

impl AvbSHA256Ctx {
    /// Safe initialization of SHA256 context.
    pub fn new() -> Self {
        let mut ctx = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: avb_sha256_init initializes the memory.
        unsafe {
            avb_sha256_init(ctx.as_mut_ptr());
            ctx.assume_init()
        }
    }

    /// Safe update of SHA256 context.
    pub fn update(&mut self, data: &[u8]) {
        // SAFETY: self is valid and we pass correct slice pointer and length.
        unsafe {
            avb_sha256_update(self, data.as_ptr(), data.len());
        }
    }

    /// Safe finalization of SHA256 context.
    pub fn finalize(mut self) -> [u8; 32] {
        // SAFETY: self is valid. We copy the result buffer immediately.
        unsafe {
            let ptr = avb_sha256_final(&mut self);
            let mut out = [0u8; 32];
            core::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), 32);
            out
        }
    }
}

impl AvbSHA512Ctx {
    /// Safe initialization of SHA512 context.
    pub fn new() -> Self {
        let mut ctx = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: avb_sha512_init initializes the memory.
        unsafe {
            avb_sha512_init(ctx.as_mut_ptr());
            ctx.assume_init()
        }
    }

    /// Safe update of SHA512 context.
    pub fn update(&mut self, data: &[u8]) {
        // SAFETY: self is valid and we pass correct slice pointer and length.
        unsafe {
            avb_sha512_update(self, data.as_ptr(), data.len());
        }
    }

    /// Safe finalization of SHA512 context.
    pub fn finalize(mut self) -> [u8; 64] {
        // SAFETY: self is valid. We copy the result buffer immediately.
        unsafe {
            let ptr = avb_sha512_final(&mut self);
            let mut out = [0u8; 64];
            core::ptr::copy_nonoverlapping(ptr, out.as_mut_ptr(), 64);
            out
        }
    }
}
