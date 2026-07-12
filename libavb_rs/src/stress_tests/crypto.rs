// Crypto differential and parameter validation tests.

use super::*;

#[test]
fn test_avb_crc32_differential() {
    // 1. Known Test Vectors
    unsafe {
        assert_eq!(avb_crc32(core::ptr::null(), 0), 0);
        let empty = b"";
        assert_eq!(avb_crc32(empty.as_ptr(), empty.len()), 0);

        let data1 = b"a";
        assert_eq!(avb_crc32(data1.as_ptr(), data1.len()), 0xe8b7be43);

        let data2 = b"123456789";
        assert_eq!(avb_crc32(data2.as_ptr(), data2.len()), 0xcbf43926);

        let data3 = b"abc";
        assert_eq!(avb_crc32(data3.as_ptr(), data3.len()), 0x352441c2);
    }

    // 2. Differential Testing
    // We will generate 2000 random inputs and verify that avb_crc32 matches the oracle.
    // Use a simple LCG random number generator to be deterministic and self-contained.
    let mut seed: u64 = 42;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    for i in 0..2000 {
        let size = (lcg_rand() % 2000) as usize;
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        let expected = crc32_oracle(&buf);
        let actual = unsafe { avb_crc32(buf.as_ptr(), buf.len()) };

        assert_eq!(
            actual, expected,
            "Mismatch at iteration {} for size {}: actual 0x{:08x}, expected 0x{:08x}",
            i, size, actual, expected
        );
    }

    // 3. Extremes
    let all_zeros = vec![0u8; 100_000];
    let expected_zeros = crc32_oracle(&all_zeros);
    let actual_zeros = unsafe { avb_crc32(all_zeros.as_ptr(), all_zeros.len()) };
    assert_eq!(actual_zeros, expected_zeros);

    let all_ones = vec![0xFFu8; 100_000];
    let expected_ones = crc32_oracle(&all_ones);
    let actual_ones = unsafe { avb_crc32(all_ones.as_ptr(), all_ones.len()) };
    assert_eq!(actual_ones, expected_ones);
}

// =============================================================================
// Task 6: SHA-256, SHA-512, and RSA Differential testing against C Reference
// =============================================================================
extern "C" {
    fn c_avb_sha256_init(ctx: *mut crate::AvbSHA256Ctx);
    fn c_avb_sha256_update(ctx: *mut crate::AvbSHA256Ctx, data: *const u8, len: usize);
    fn c_avb_sha256_final(ctx: *mut crate::AvbSHA256Ctx) -> *mut u8;

    fn c_avb_sha512_init(ctx: *mut crate::AvbSHA512Ctx);
    fn c_avb_sha512_update(ctx: *mut crate::AvbSHA512Ctx, data: *const u8, len: usize);
    fn c_avb_sha512_final(ctx: *mut crate::AvbSHA512Ctx) -> *mut u8;

    fn c_avb_rsa_verify(
        algorithm: crate::crypto::AvbAlgorithmType,
        key: *const u8,
        key_num_bytes: usize,
        sig: *const u8,
        sig_num_bytes: usize,
        hash: *const u8,
        hash_num_bytes: usize,
    ) -> bool;
}

#[test]
fn test_sha256_differential() {
    let mut seed: u64 = 1337;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    let edge_sizes = [0, 1, 63, 64, 65, 127, 128, 129, 54, 55, 56, 110, 111, 112];
    let mut sizes = edge_sizes.to_vec();
    for _ in 0..1000 {
        sizes.push((lcg_rand() % 5000) as usize);
    }
    for (i, size) in sizes.into_iter().enumerate() {
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        // Test single shot
        let mut rust_ctx = unsafe { core::mem::zeroed::<crate::AvbSHA256Ctx>() };
        let mut c_ctx = unsafe { core::mem::zeroed::<crate::AvbSHA256Ctx>() };

        unsafe {
            crate::avb_sha256_init(&mut rust_ctx);
            c_avb_sha256_init(&mut c_ctx);

            crate::avb_sha256_update(&mut rust_ctx, buf.as_ptr(), buf.len());
            c_avb_sha256_update(&mut c_ctx, buf.as_ptr(), buf.len());

            let rust_digest = crate::avb_sha256_final(&mut rust_ctx);
            let c_digest = c_avb_sha256_final(&mut c_ctx);

            let rust_slice = core::slice::from_raw_parts(rust_digest, 32);
            let c_slice = core::slice::from_raw_parts(c_digest, 32);

            assert_eq!(
                rust_slice, c_slice,
                "SHA-256 mismatch at single shot iteration {} (size {})",
                i, size
            );
        }

        // Test incremental updates with random chunk sizes
        let mut rust_ctx2 = unsafe { core::mem::zeroed::<crate::AvbSHA256Ctx>() };
        let mut c_ctx2 = unsafe { core::mem::zeroed::<crate::AvbSHA256Ctx>() };

        unsafe {
            crate::avb_sha256_init(&mut rust_ctx2);
            c_avb_sha256_init(&mut c_ctx2);

            let mut offset = 0;
            while offset < buf.len() {
                let chunk_size = core::cmp::min((lcg_rand() % 150) as usize, buf.len() - offset);
                if chunk_size > 0 {
                    crate::avb_sha256_update(&mut rust_ctx2, buf[offset..].as_ptr(), chunk_size);
                    c_avb_sha256_update(&mut c_ctx2, buf[offset..].as_ptr(), chunk_size);
                    offset += chunk_size;
                }
            }

            let rust_digest2 = crate::avb_sha256_final(&mut rust_ctx2);
            let c_digest2 = c_avb_sha256_final(&mut c_ctx2);

            let rust_slice2 = core::slice::from_raw_parts(rust_digest2, 32);
            let c_slice2 = core::slice::from_raw_parts(c_digest2, 32);

            assert_eq!(
                rust_slice2, c_slice2,
                "SHA-256 mismatch at incremental iteration {} (size {})",
                i, size
            );
        }
    }
}

#[test]
fn test_sha512_differential() {
    let mut seed: u64 = 7331;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    let edge_sizes = [0, 1, 63, 64, 65, 127, 128, 129, 54, 55, 56, 110, 111, 112];
    let mut sizes = edge_sizes.to_vec();
    for _ in 0..1000 {
        sizes.push((lcg_rand() % 10000) as usize);
    }
    for (i, size) in sizes.into_iter().enumerate() {
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        // Test single shot
        let mut rust_ctx = unsafe { core::mem::zeroed::<crate::AvbSHA512Ctx>() };
        let mut c_ctx = unsafe { core::mem::zeroed::<crate::AvbSHA512Ctx>() };

        unsafe {
            crate::avb_sha512_init(&mut rust_ctx);
            c_avb_sha512_init(&mut c_ctx);

            crate::avb_sha512_update(&mut rust_ctx, buf.as_ptr(), buf.len());
            c_avb_sha512_update(&mut c_ctx, buf.as_ptr(), buf.len());

            let rust_digest = crate::avb_sha512_final(&mut rust_ctx);
            let c_digest = c_avb_sha512_final(&mut c_ctx);

            let rust_slice = core::slice::from_raw_parts(rust_digest, 64);
            let c_slice = core::slice::from_raw_parts(c_digest, 64);

            assert_eq!(
                rust_slice, c_slice,
                "SHA-512 mismatch at single shot iteration {} (size {})",
                i, size
            );
        }

        // Test incremental updates with random chunk sizes
        let mut rust_ctx2 = unsafe { core::mem::zeroed::<crate::AvbSHA512Ctx>() };
        let mut c_ctx2 = unsafe { core::mem::zeroed::<crate::AvbSHA512Ctx>() };

        unsafe {
            crate::avb_sha512_init(&mut rust_ctx2);
            c_avb_sha512_init(&mut c_ctx2);

            let mut offset = 0;
            while offset < buf.len() {
                let chunk_size = core::cmp::min((lcg_rand() % 300) as usize, buf.len() - offset);
                if chunk_size > 0 {
                    crate::avb_sha512_update(&mut rust_ctx2, buf[offset..].as_ptr(), chunk_size);
                    c_avb_sha512_update(&mut c_ctx2, buf[offset..].as_ptr(), chunk_size);
                    offset += chunk_size;
                }
            }

            let rust_digest2 = crate::avb_sha512_final(&mut rust_ctx2);
            let c_digest2 = c_avb_sha512_final(&mut c_ctx2);

            let rust_slice2 = core::slice::from_raw_parts(rust_digest2, 64);
            let c_slice2 = core::slice::from_raw_parts(c_digest2, 64);

            assert_eq!(
                rust_slice2, c_slice2,
                "SHA-512 mismatch at incremental iteration {} (size {})",
                i, size
            );
        }
    }
}

#[repr(C, packed)]
struct VBMetaHeader {
    magic: [u8; 4],
    required_libavb_version_major: u32,
    required_libavb_version_minor: u32,
    authentication_data_block_size: u64,
    auxiliary_data_block_size: u64,
    algorithm_type: u32,
    hash_offset: u64,
    hash_size: u64,
    signature_offset: u64,
    signature_size: u64,
    public_key_offset: u64,
    public_key_size: u64,
    public_key_metadata_offset: u64,
    public_key_metadata_size: u64,
    descriptors_offset: u64,
    descriptors_size: u64,
    rollback_index: u64,
    flags: u32,
    rollback_index_location: u32,
    release_string: [u8; 48],
    reserved: [u8; 80],
}

#[test]
fn test_rsa_differential() {
    let test_cases = [
        ("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", 1),
        ("SHA256_RSA4096", "../test/data/testkey_rsa4096.pem", 2),
        ("SHA256_RSA8192", "../test/data/testkey_rsa8192.pem", 3),
        ("SHA512_RSA2048", "../test/data/testkey_rsa2048.pem", 4),
        ("SHA512_RSA4096", "../test/data/testkey_rsa4096.pem", 5),
        ("SHA512_RSA8192", "../test/data/testkey_rsa8192.pem", 6),
    ];

    for (algo_name, key_path, algo_type_val) in test_cases {
        let output_path = format!("test_vbmeta_{}.img", algo_name);
        let vbmeta_data = run_avbtool_make_vbmeta(algo_name, key_path, &output_path);

        assert!(vbmeta_data.len() >= 256);
        let header = unsafe { &*(vbmeta_data.as_ptr() as *const VBMetaHeader) };

        let auth_block_size = u64::from_be(header.authentication_data_block_size) as usize;
        let aux_block_size = u64::from_be(header.auxiliary_data_block_size) as usize;
        let hash_offset = u64::from_be(header.hash_offset) as usize;
        let hash_size = u64::from_be(header.hash_size) as usize;
        let sig_offset = u64::from_be(header.signature_offset) as usize;
        let sig_size = u64::from_be(header.signature_size) as usize;
        let pubkey_offset = u64::from_be(header.public_key_offset) as usize;
        let pubkey_size = u64::from_be(header.public_key_size) as usize;

        let auth_block = &vbmeta_data[256..256 + auth_block_size];
        let aux_block = &vbmeta_data[256 + auth_block_size..256 + auth_block_size + aux_block_size];

        let key = &aux_block[pubkey_offset..pubkey_offset + pubkey_size];
        let sig = &auth_block[sig_offset..sig_offset + sig_size];
        let hash = &auth_block[hash_offset..hash_offset + hash_size];

        let algo_type = match algo_type_val {
            1 => crate::crypto::AvbAlgorithmType::Sha256Rsa2048,
            2 => crate::crypto::AvbAlgorithmType::Sha256Rsa4096,
            3 => crate::crypto::AvbAlgorithmType::Sha256Rsa8192,
            4 => crate::crypto::AvbAlgorithmType::Sha512Rsa2048,
            5 => crate::crypto::AvbAlgorithmType::Sha512Rsa4096,
            6 => crate::crypto::AvbAlgorithmType::Sha512Rsa8192,
            _ => panic!("invalid algo type"),
        };

        // 1. Positive case: both must verify
        let rust_res = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                key.as_ptr(),
                key.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };

        let c_res = unsafe {
            c_avb_rsa_verify(
                algo_type,
                key.as_ptr(),
                key.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };

        assert!(rust_res, "Rust RSA verification failed for {}", algo_name);
        assert!(c_res, "C RSA verification failed for {}", algo_name);

        // 2. Corrupt signature: both must reject
        let mut corrupted_sig = sig.to_vec();
        corrupted_sig[0] ^= 1;
        let rust_reject_sig = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                key.as_ptr(),
                key.len(),
                corrupted_sig.as_ptr(),
                corrupted_sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        let c_reject_sig = unsafe {
            c_avb_rsa_verify(
                algo_type,
                key.as_ptr(),
                key.len(),
                corrupted_sig.as_ptr(),
                corrupted_sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        assert!(
            !rust_reject_sig,
            "Rust failed to reject corrupted signature for {}",
            algo_name
        );
        assert!(
            !c_reject_sig,
            "C failed to reject corrupted signature for {}",
            algo_name
        );

        // 3. Corrupt hash: both must reject
        let mut corrupted_hash = hash.to_vec();
        let last_idx = corrupted_hash.len() - 1;
        corrupted_hash[last_idx] ^= 1;
        let rust_reject_hash = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                key.as_ptr(),
                key.len(),
                sig.as_ptr(),
                sig.len(),
                corrupted_hash.as_ptr(),
                corrupted_hash.len(),
            )
        };
        let c_reject_hash = unsafe {
            c_avb_rsa_verify(
                algo_type,
                key.as_ptr(),
                key.len(),
                sig.as_ptr(),
                sig.len(),
                corrupted_hash.as_ptr(),
                corrupted_hash.len(),
            )
        };
        assert!(
            !rust_reject_hash,
            "Rust failed to reject corrupted hash for {}",
            algo_name
        );
        assert!(
            !c_reject_hash,
            "C failed to reject corrupted hash for {}",
            algo_name
        );

        // 4. Corrupt public key - n0inv
        let mut corrupted_key_n0inv = key.to_vec();
        corrupted_key_n0inv[4] ^= 1; // Mutate n0inv byte
        let rust_reject_key_n0inv = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                corrupted_key_n0inv.as_ptr(),
                corrupted_key_n0inv.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        let c_reject_key_n0inv = unsafe {
            c_avb_rsa_verify(
                algo_type,
                corrupted_key_n0inv.as_ptr(),
                corrupted_key_n0inv.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        assert!(
            !rust_reject_key_n0inv,
            "Rust failed to reject corrupted n0inv for {}",
            algo_name
        );
        assert!(
            !c_reject_key_n0inv,
            "C failed to reject corrupted n0inv for {}",
            algo_name
        );

        // 5. Corrupt public key - modulus (n)
        let mut corrupted_key_n = key.to_vec();
        let n_offset = core::mem::size_of::<crate::crypto::AvbRSAPublicKeyHeader>();
        corrupted_key_n[n_offset] ^= 1; // Mutate first byte of modulus n
        let rust_reject_key_n = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                corrupted_key_n.as_ptr(),
                corrupted_key_n.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        let c_reject_key_n = unsafe {
            c_avb_rsa_verify(
                algo_type,
                corrupted_key_n.as_ptr(),
                corrupted_key_n.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        assert!(
            !rust_reject_key_n,
            "Rust failed to reject corrupted modulus n for {}",
            algo_name
        );
        assert!(
            !c_reject_key_n,
            "C failed to reject corrupted modulus n for {}",
            algo_name
        );

        // 6. Corrupt public key - rr
        let mut corrupted_key_rr = key.to_vec();
        let rr_offset = n_offset + (pubkey_size - n_offset) / 2;
        corrupted_key_rr[rr_offset] ^= 1; // Mutate first byte of rr
        let rust_reject_key_rr = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                corrupted_key_rr.as_ptr(),
                corrupted_key_rr.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        let c_reject_key_rr = unsafe {
            c_avb_rsa_verify(
                algo_type,
                corrupted_key_rr.as_ptr(),
                corrupted_key_rr.len(),
                sig.as_ptr(),
                sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        assert!(
            !rust_reject_key_rr,
            "Rust failed to reject corrupted rr for {}",
            algo_name
        );
        assert!(
            !c_reject_key_rr,
            "C failed to reject corrupted rr for {}",
            algo_name
        );

        // 7. Invalid signatures: all zeros, all 0xFF, random garbage
        let zero_sig = vec![0u8; sig.len()];
        let rust_reject_zero = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                key.as_ptr(),
                key.len(),
                zero_sig.as_ptr(),
                zero_sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        let c_reject_zero = unsafe {
            c_avb_rsa_verify(
                algo_type,
                key.as_ptr(),
                key.len(),
                zero_sig.as_ptr(),
                zero_sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        assert!(
            !rust_reject_zero,
            "Rust failed to reject all-zero signature for {}",
            algo_name
        );
        assert!(
            !c_reject_zero,
            "C failed to reject all-zero signature for {}",
            algo_name
        );

        let ones_sig = vec![0xffu8; sig.len()];
        let rust_reject_ones = unsafe {
            crate::avb_rsa_verify(
                algo_type_val,
                key.as_ptr(),
                key.len(),
                ones_sig.as_ptr(),
                ones_sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        let c_reject_ones = unsafe {
            c_avb_rsa_verify(
                algo_type,
                key.as_ptr(),
                key.len(),
                ones_sig.as_ptr(),
                ones_sig.len(),
                hash.as_ptr(),
                hash.len(),
            )
        };
        assert!(
            !rust_reject_ones,
            "Rust failed to reject all-ones signature for {}",
            algo_name
        );
        assert!(
            !c_reject_ones,
            "C failed to reject all-ones signature for {}",
            algo_name
        );
    }
}

#[test]
fn test_rsa_verify_parameter_validation() {
    let valid_algo = 1; // Sha256Rsa2048
    let key_num_bits = 2048;
    let key_num_bytes = 8 + 2 * (key_num_bits / 8) as usize; // header (8) + n (256) + rr (256) = 520
    let sig_num_bytes = 256;
    let hash_num_bytes = 32;

    // Create a dummy but structurally valid public key header
    let mut key = vec![0u8; key_num_bytes];
    // Write key_num_bits = 2048 in big endian at offset 0
    key[0..4].copy_from_slice(&2048u32.to_be_bytes());
    // Write n0inv at offset 4
    key[4..8].copy_from_slice(&0x12345678u32.to_be_bytes());

    let sig = vec![0u8; sig_num_bytes];
    let hash = vec![0u8; hash_num_bytes];

    unsafe {
        // 1. Null pointers
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            core::ptr::null(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes,
            core::ptr::null(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes,
            core::ptr::null(),
            hash_num_bytes
        ));

        // 2. Key too small (less than header size)
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            7,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));

        // 3. Algorithm mismatch with key_num_bits (e.g. key has 2048, but algo asks for RSA4096)
        assert!(!crate::avb_rsa_verify(
            2,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));

        // 4. Invalid algorithm type
        assert!(!crate::avb_rsa_verify(
            99,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));

        // 5. Key size mismatch (key_num_bytes does not match header + 2*key_size)
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes - 1,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes + 1,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes
        ));

        // 6. Signature size mismatch
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes - 1,
            hash.as_ptr(),
            hash_num_bytes
        ));
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes + 1,
            hash.as_ptr(),
            hash_num_bytes
        ));

        // 7. Hash size mismatch
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes - 1
        ));
        assert!(!crate::avb_rsa_verify(
            valid_algo,
            key.as_ptr(),
            key_num_bytes,
            sig.as_ptr(),
            sig_num_bytes,
            hash.as_ptr(),
            hash_num_bytes + 1
        ));
    }
}

#[test]
fn test_mldsa_stub_verification() {
    let algo = 7; // Mldsa65
    let key = [0u8; 32];
    let sig = vec![0u8; 3309];
    let msg = [0u8; 100];
    let header = crate::crypto::AvbMLDSAPublicKeyHeader {
        key_num_bytes: 32u32.to_be(),
    };
    let mut header_dest = crate::crypto::AvbMLDSAPublicKeyHeader { key_num_bytes: 0 };

    unsafe {
        // avb_mldsa_public_key_header_validate_and_byteswap
        assert!(
            crate::mldsa::avb_mldsa_public_key_header_validate_and_byteswap(
                &header,
                &mut header_dest
            )
        );
        let dest_bytes = header_dest.key_num_bytes;
        assert_eq!(dest_bytes, 32);

        assert!(
            !crate::mldsa::avb_mldsa_public_key_header_validate_and_byteswap(
                core::ptr::null(),
                &mut header_dest
            )
        );
        assert!(
            !crate::mldsa::avb_mldsa_public_key_header_validate_and_byteswap(
                &header,
                core::ptr::null_mut()
            )
        );

        // avb_mldsa_prehash_init
        let mut prehash_ctx = core::mem::zeroed::<crate::crypto::AvbMLDSAPrehashCtx>();
        assert!(!crate::mldsa::avb_mldsa_prehash_init(
            &mut prehash_ctx,
            algo,
            key.as_ptr(),
            key.len(),
            msg.as_ptr(),
            msg.len()
        ));

        // avb_mldsa_prehash_update - should do nothing and not crash
        crate::mldsa::avb_mldsa_prehash_update(&mut prehash_ctx, msg.as_ptr(), msg.len());

        // avb_mldsa_prehash_finalize
        let mut out_msg_rep = vec![0u8; 64];
        assert!(!crate::mldsa::avb_mldsa_prehash_finalize(
            &mut prehash_ctx,
            out_msg_rep.as_mut_ptr()
        ));

        // avb_mldsa_verify_message_representative
        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(
            algo,
            key.as_ptr(),
            key.len(),
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr()
        ));

        // Test null pointers with other ML-DSA stubs
        assert!(!crate::mldsa::avb_mldsa_prehash_init(
            core::ptr::null_mut(),
            algo,
            key.as_ptr(),
            key.len(),
            msg.as_ptr(),
            msg.len()
        ));
        assert!(!crate::mldsa::avb_mldsa_prehash_init(
            &mut prehash_ctx,
            algo,
            core::ptr::null(),
            key.len(),
            msg.as_ptr(),
            msg.len()
        ));
        assert!(!crate::mldsa::avb_mldsa_prehash_init(
            &mut prehash_ctx,
            algo,
            key.as_ptr(),
            key.len(),
            core::ptr::null(),
            msg.len()
        ));

        crate::mldsa::avb_mldsa_prehash_update(core::ptr::null_mut(), msg.as_ptr(), msg.len());
        crate::mldsa::avb_mldsa_prehash_update(&mut prehash_ctx, core::ptr::null(), msg.len());

        assert!(!crate::mldsa::avb_mldsa_prehash_finalize(
            core::ptr::null_mut(),
            out_msg_rep.as_mut_ptr()
        ));
        assert!(!crate::mldsa::avb_mldsa_prehash_finalize(
            &mut prehash_ctx,
            core::ptr::null_mut()
        ));

        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(
            algo,
            core::ptr::null(),
            key.len(),
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr()
        ));
        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(
            algo,
            key.as_ptr(),
            key.len(),
            core::ptr::null(),
            sig.len(),
            msg.as_ptr()
        ));
        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(
            algo,
            key.as_ptr(),
            key.len(),
            sig.as_ptr(),
            sig.len(),
            core::ptr::null()
        ));
    }
}

#[test]
fn adv_slot_verify_invalid_parameters_differential() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_invalid_params.img",
    );
    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    // 1. Sweep hashtree_error_mode values from 6 to 256, and some high values
    let test_modes = (6..=256).chain([1000, 9999, u32::MAX]);
    for invalid_mode in test_modes {
        let res = unsafe {
            avb_slot_verify_raw(
                &mut ops,
                requested.as_ptr(),
                suffix,
                AVB_SLOT_VERIFY_FLAGS_NONE,
                invalid_mode,
                &mut out_data,
            )
        };
        assert_eq!(
            res,
            AvbSlotVerifyResult::InvalidArgument,
            "Failed for mode {}",
            invalid_mode
        );
        assert!(out_data.is_null());
    }

    // 2. Test NULL ops pointer
    let res = unsafe {
        avb_slot_verify_raw(
            std::ptr::null_mut(),
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            0, // valid mode
            &mut out_data,
        )
    };
    assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);
    assert!(out_data.is_null());

    // 3. Test invalid UTF-8 in requested_partitions
    let invalid_utf8_part = [0xffu8, 0xffu8, 0u8];
    let requested_invalid = [
        invalid_utf8_part.as_ptr() as *const c_char,
        std::ptr::null(),
    ];
    let res = unsafe {
        avb_slot_verify_raw(
            &mut ops,
            requested_invalid.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            0, // valid mode
            &mut out_data,
        )
    };
    assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);
    assert!(out_data.is_null());
}

#[test]
fn adv_slot_verify_more_invalid_parameters_differential() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_more_invalid.img",
    );
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    let mut ops = create_avb_ops(&mut mock_data);
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    // 1. Test flags with invalid/undefined bits set (e.g., 0xffffffff)
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let res = unsafe {
        avb_slot_verify_raw(
            &mut ops,
            requested.as_ptr(),
            suffix,
            0xffff_ffff, // all flags set
            0,           // valid mode (RestartAndInvalidate)
            &mut out_data,
        )
    };
    println!("slot_verify with flags 0xffffffff returned: {:?}", res);
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
        out_data = std::ptr::null_mut();
    }

    // 2. Test requested_partitions containing invalid UTF-8 bytes (e.g., \xff\xfe)
    let invalid_part_bytes = [0xff, 0xfe, 0];
    let requested_invalid = [
        invalid_part_bytes.as_ptr() as *const c_char,
        std::ptr::null(),
    ];
    let res = unsafe {
        avb_slot_verify_raw(
            &mut ops,
            requested_invalid.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            0,
            &mut out_data,
        )
    };
    println!(
        "slot_verify with invalid UTF-8 partition returned: {:?}",
        res
    );
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}
