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

//! Zero-allocation RSA signature verification.

use crate::crypto::AvbRSAPublicKeyHeader;

fn sub_m(len: usize, n: &[u32; 256], a: &mut [u32; 256]) {
    let mut carry: i64 = 0;
    for i in 0..len {
        let temp = (a[i] as i64) - (n[i] as i64) + carry;
        a[i] = temp as u32;
        carry = temp >> 32;
    }
}

fn ge_m(len: usize, n: &[u32; 256], a: &[u32; 256]) -> bool {
    for i in (0..len).rev() {
        if a[i] < n[i] {
            return false;
        }
        if a[i] > n[i] {
            return true;
        }
    }
    true // equal
}

fn mont_mul_add(
    len: usize,
    n0inv: u32,
    n: &[u32; 256],
    c: &mut [u32; 256],
    a: u32,
    b: &[u32; 256],
) {
    let mut sum_a = (a as u64)
        .wrapping_mul(b[0] as u64)
        .wrapping_add(c[0] as u64);
    let d0 = (sum_a as u32).wrapping_mul(n0inv);
    let mut sum_b = (d0 as u64)
        .wrapping_mul(n[0] as u64)
        .wrapping_add(sum_a as u32 as u64);

    for i in 1..len {
        sum_a = (sum_a >> 32)
            .wrapping_add((a as u64).wrapping_mul(b[i] as u64))
            .wrapping_add(c[i] as u64);
        sum_b = (sum_b >> 32)
            .wrapping_add((d0 as u64).wrapping_mul(n[i] as u64))
            .wrapping_add(sum_a as u32 as u64);
        c[i - 1] = sum_b as u32;
    }

    let final_carry = (sum_a >> 32).wrapping_add(sum_b >> 32);
    c[len - 1] = final_carry as u32;

    if (final_carry >> 32) != 0 {
        sub_m(len, n, c);
    }
}

fn mont_mul(
    len: usize,
    n0inv: u32,
    n: &[u32; 256],
    c: &mut [u32; 256],
    a: &[u32; 256],
    b: &[u32; 256],
) {
    c[..len].fill(0);
    for &a_val in a.iter().take(len) {
        mont_mul_add(len, n0inv, n, c, a_val, b);
    }
}

fn modpow_f4(len: usize, n0inv: u32, n: &[u32; 256], rr: &[u32; 256], inout: &mut [u8]) {
    let mut a = [0u32; 256];
    let mut a_r = [0u32; 256];
    let mut aa_r = [0u32; 256];

    for (i, a_val) in a.iter_mut().enumerate().take(len) {
        let offset = (len - 1 - i) * 4;
        let tmp = ((inout[offset] as u32) << 24)
            | ((inout[offset + 1] as u32) << 16)
            | ((inout[offset + 2] as u32) << 8)
            | (inout[offset + 3] as u32);
        *a_val = tmp;
    }

    mont_mul(len, n0inv, n, &mut a_r, &a, rr);
    for _ in 0..8 {
        let mut next_aa_r = [0u32; 256];
        mont_mul(len, n0inv, n, &mut next_aa_r, &a_r, &a_r);
        mont_mul(len, n0inv, n, &mut a_r, &next_aa_r, &next_aa_r);
    }
    mont_mul(len, n0inv, n, &mut aa_r, &a_r, &a);

    if ge_m(len, n, &aa_r) {
        sub_m(len, n, &mut aa_r);
    }

    let mut out_idx = 0;
    for i in (0..len).rev() {
        let tmp = aa_r[i];
        inout[out_idx] = (tmp >> 24) as u8;
        inout[out_idx + 1] = (tmp >> 16) as u8;
        inout[out_idx + 2] = (tmp >> 8) as u8;
        inout[out_idx + 3] = tmp as u8;
        out_idx += 4;
    }
}

fn check_padding(algorithm: u32, buf: &[u8], hash_num_bytes: usize) -> bool {
    let sig_num_bytes = buf.len();
    if sig_num_bytes < hash_num_bytes + 3 {
        return false;
    }
    let padding_num_bytes = sig_num_bytes - hash_num_bytes;

    // Check first two bytes
    if buf[0] != 0x00 || buf[1] != 0x01 {
        return false;
    }

    // Determine DER prefix
    let der_prefix: &[u8] = match algorithm {
        1..=3 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        4..=6 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        _ => return false,
    };

    if padding_num_bytes < der_prefix.len() + 1 {
        return false;
    }
    let der_start = padding_num_bytes - der_prefix.len();

    // Check PS (0xff bytes)
    for &b in &buf[2..der_start - 1] {
        if b != 0xff {
            return false;
        }
    }

    // Check 0x00 separator
    if buf[der_start - 1] != 0x00 {
        return false;
    }

    // Check DER prefix
    if &buf[der_start..padding_num_bytes] != der_prefix {
        return false;
    }

    true
}

// Constant-time comparison for cryptographic safety (similar to avb_safe_memcmp)
fn safe_memcmp(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0;
    for i in 0..a.len() {
        result |= a[i] ^ b[i];
    }
    result == 0
}

#[no_mangle]
pub unsafe extern "C" fn avb_rsa_public_key_header_validate_and_byteswap(
    src: *const AvbRSAPublicKeyHeader,
    dest: *mut AvbRSAPublicKeyHeader,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let key_num_bits = u32::from_be((*src).key_num_bits);
    let n0inv = u32::from_be((*src).n0inv);
    (*dest).key_num_bits = key_num_bits;
    (*dest).n0inv = n0inv;
    true
}

#[no_mangle]
pub unsafe extern "C" fn avb_rsa_verify(
    algorithm: u32,
    key: *const u8,
    key_num_bytes: usize,
    sig: *const u8,
    sig_num_bytes: usize,
    hash: *const u8,
    hash_num_bytes: usize,
) -> bool {
    if key.is_null() || sig.is_null() || hash.is_null() {
        avb_error!("Invalid input.\n");
        return false;
    }

    if key_num_bytes < core::mem::size_of::<AvbRSAPublicKeyHeader>() {
        avb_error!("Invalid key length.\n");
        return false;
    }

    let mut h = core::mem::zeroed::<AvbRSAPublicKeyHeader>();
    if !avb_rsa_public_key_header_validate_and_byteswap(
        key as *const AvbRSAPublicKeyHeader,
        &mut h as *mut AvbRSAPublicKeyHeader,
    ) {
        avb_error!("Invalid key.\n");
        return false;
    }

    let expected_key_num_bits = match algorithm {
        1 | 4 => 2048, // Sha256Rsa2048, Sha512Rsa2048
        2 | 5 => 4096, // Sha256Rsa4096, Sha512Rsa4096
        3 | 6 => 8192, // Sha256Rsa8192, Sha512Rsa8192
        _ => {
            avb_error!("Unexpected algorithm.\n");
            return false;
        }
    };

    if h.key_num_bits != expected_key_num_bits {
        avb_error!("Unexpected key length.\n");
        return false;
    }

    let expected_length =
        core::mem::size_of::<AvbRSAPublicKeyHeader>() + 2 * (h.key_num_bits as usize) / 8;
    if key_num_bytes != expected_length {
        avb_error!("Key does not match expected length.\n");
        return false;
    }

    let key_len_words = (h.key_num_bits / 32) as usize;
    if key_len_words > 256 {
        avb_error!("Key length exceeds maximum supported size (8192 bits).\n");
        return false;
    }

    if sig_num_bytes != key_len_words * 4 {
        avb_error!("Signature length does not match key length.\n");
        return false;
    }

    let expected_hash_size = match algorithm {
        1..=3 => 32, // SHA-256
        4..=6 => 64, // SHA-512
        _ => return false,
    };

    if hash_num_bytes != expected_hash_size {
        avb_error!("Hash has wrong size for algorithm.\n");
        return false;
    }

    // Zero-allocation buffer on the stack for signature decryption
    let mut buf = [0u8; 1024]; // Max RSA-8192 signature size is 1024 bytes
    let sig_slice = core::slice::from_raw_parts(sig, sig_num_bytes);
    buf[..sig_num_bytes].copy_from_slice(sig_slice);

    // Extract n and rr from the key buffer
    let mut n = [0u32; 256];
    let mut rr = [0u32; 256];

    let n_offset = core::mem::size_of::<AvbRSAPublicKeyHeader>();
    let rr_offset = n_offset + (h.key_num_bits as usize) / 8;

    let key_slice = core::slice::from_raw_parts(key, key_num_bytes);

    for i in 0..key_len_words {
        let n_word_offset = n_offset + (key_len_words - 1 - i) * 4;
        let rr_word_offset = rr_offset + (key_len_words - 1 - i) * 4;
        n[i] = u32::from_be_bytes(
            key_slice[n_word_offset..n_word_offset + 4]
                .try_into()
                .unwrap(),
        );
        rr[i] = u32::from_be_bytes(
            key_slice[rr_word_offset..rr_word_offset + 4]
                .try_into()
                .unwrap(),
        );
    }

    modpow_f4(key_len_words, h.n0inv, &n, &rr, &mut buf[..sig_num_bytes]);

    let decrypted = &buf[..sig_num_bytes];

    if !check_padding(algorithm, decrypted, hash_num_bytes) {
        avb_error!("Padding check failed.\n");
        return false;
    }

    let padding_num_bytes = sig_num_bytes - hash_num_bytes;
    let expected_hash = core::slice::from_raw_parts(hash, hash_num_bytes);

    if !safe_memcmp(&decrypted[padding_num_bytes..], expected_hash) {
        avb_error!("Hash check failed.\n");
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_padding() {
        // Algorithm 1 is Sha256Rsa2048. Hash size is 32. Signature size is 256.
        let algo = 1;
        let hash_len = 32;
        let sig_len = 256;
        let der_prefix = &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];

        // 1. Valid padding structure
        let mut buf = vec![0xff; sig_len];
        buf[0] = 0x00;
        buf[1] = 0x01;
        let der_start = sig_len - hash_len - der_prefix.len();
        buf[der_start - 1] = 0x00;
        buf[der_start..sig_len - hash_len].copy_from_slice(der_prefix);
        // Fill hash part with dummy values
        buf[sig_len - hash_len..].fill(0xAA);

        assert!(check_padding(algo, &buf, hash_len));

        // 2. Invalid prefix (byte 0 not 0x00)
        let mut bad_buf = buf.clone();
        bad_buf[0] = 0x01;
        assert!(!check_padding(algo, &bad_buf, hash_len));

        // 3. Invalid prefix (byte 1 not 0x01)
        let mut bad_buf = buf.clone();
        bad_buf[1] = 0x02;
        assert!(!check_padding(algo, &bad_buf, hash_len));

        // 4. Invalid PS byte (contains non-0xff)
        let mut bad_buf = buf.clone();
        bad_buf[5] = 0xee;
        assert!(!check_padding(algo, &bad_buf, hash_len));

        // 5. Invalid separator (separator not 0x00)
        let mut bad_buf = buf.clone();
        bad_buf[der_start - 1] = 0x01;
        assert!(!check_padding(algo, &bad_buf, hash_len));

        // 6. Invalid DER prefix
        let mut bad_buf = buf.clone();
        bad_buf[der_start] ^= 1;
        assert!(!check_padding(algo, &bad_buf, hash_len));

        // 7. Buffer too small
        assert!(!check_padding(algo, &buf[..hash_len + 2], hash_len));

        // 8. PS too small
        let small_buf = vec![0u8; hash_len + der_prefix.len()];
        assert!(!check_padding(algo, &small_buf, hash_len));
    }
}
