// Basic correctness tests.

use super::*;

// =============================================================================
// Task 1: Correctness Verification of Core Modules
// =============================================================================
#[test]
fn test_version_correctness() {
    unsafe {
        let version_ptr = avb_version_string();
        assert!(!version_ptr.is_null());
        let c_str = CStr::from_ptr(version_ptr);
        assert_eq!(c_str.to_bytes(), b"1.4.0");
    }
}

#[test]
fn test_sysdeps_correctness() {
    // avb_div_by_10
    unsafe {
        let mut dividend: u64 = 12345;
        let rem = avb_div_by_10(&mut dividend);
        assert_eq!(rem, 5);
        assert_eq!(dividend, 1234);

        dividend = 0;
        let rem = avb_div_by_10(&mut dividend);
        assert_eq!(rem, 0);
        assert_eq!(dividend, 0);

        dividend = u64::MAX;
        let rem = avb_div_by_10(&mut dividend);
        assert_eq!(rem, (u64::MAX % 10) as u32);
        assert_eq!(dividend, u64::MAX / 10);
    }
}

#[test]
fn test_math_correctness() {
    // avb_safe_add
    unsafe {
        let mut res: u64 = 0;
        assert!(avb_safe_add(&mut res, 0, 0));
        assert_eq!(res, 0);

        assert!(avb_safe_add(&mut res, 100, 200));
        assert_eq!(res, 300);

        assert!(avb_safe_add(&mut res, u64::MAX - 10, 10));
        assert_eq!(res, u64::MAX);

        // Overflow case
        assert!(!avb_safe_add(&mut res, u64::MAX - 10, 11));
        assert_eq!(res, 0); // wrapping add makes it 0

        // NULL out_result just checks overflow
        assert!(avb_safe_add(core::ptr::null_mut(), 50, 50));
        assert!(!avb_safe_add(core::ptr::null_mut(), u64::MAX, 1));
    }

    // avb_safe_add_to
    unsafe {
        let mut val: u64 = 50;
        assert!(avb_safe_add_to(&mut val, 50));
        assert_eq!(val, 100);

        assert!(!avb_safe_add_to(&mut val, u64::MAX));
        assert_eq!(val, 99); // wrapped

        // NULL pointer
        assert!(!avb_safe_add_to(core::ptr::null_mut(), 10));
    }

    // Endianness
    assert_eq!(avb_be16toh(avb_htobe16(0x1234)), 0x1234);
    assert_eq!(avb_be32toh(avb_htobe32(0x12345678)), 0x12345678);
    assert_eq!(
        avb_be64toh(avb_htobe64(0x123456789ABCDEF0)),
        0x123456789ABCDEF0
    );
}

#[test]
fn test_utilities_correctness() {
    unsafe {
        // avb_strlen
        assert_eq!(avb_strlen(core::ptr::null()), 0);
        assert_eq!(avb_strlen(b"\0".as_ptr() as *const core::ffi::c_char), 0);
        assert_eq!(avb_strlen(b"abc\0".as_ptr() as *const core::ffi::c_char), 3);

        // avb_strdup
        assert!(avb_strdup(core::ptr::null()).is_null());
        let dup = avb_strdup(b"test_strdup\0".as_ptr() as *const core::ffi::c_char);
        assert!(!dup.is_null());
        assert_eq!(CStr::from_ptr(dup).to_bytes(), b"test_strdup");
        avb_free(dup as *mut core::ffi::c_void);

        // avb_strstr
        let haystack = b"hello world\0".as_ptr() as *const core::ffi::c_char;
        let needle = b"world\0".as_ptr() as *const core::ffi::c_char;
        let res = avb_strstr(haystack, needle);
        assert!(!res.is_null());
        assert_eq!(CStr::from_ptr(res).to_bytes(), b"world");

        let not_found = b"rust\0".as_ptr() as *const core::ffi::c_char;
        assert!(avb_strstr(haystack, not_found).is_null());

        // avb_str_concat
        let mut buf = [0 as core::ffi::c_char; 16];
        let s1 = b"abc\0".as_ptr() as *const core::ffi::c_char;
        let s2 = b"def\0".as_ptr() as *const core::ffi::c_char;
        assert!(avb_str_concat(buf.as_mut_ptr(), 16, s1, 3, s2, 3));
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"abcdef");

        // Insufficient buffer space (needs 7 bytes including NUL)
        assert!(!avb_str_concat(buf.as_mut_ptr(), 6, s1, 3, s2, 3));

        // avb_basename
        let path = b"/path/to/file.txt\0".as_ptr() as *const core::ffi::c_char;
        assert_eq!(CStr::from_ptr(avb_basename(path)).to_bytes(), b"file.txt");

        // avb_uppercase
        let mut str_data = *b"abcXYZ123\0";
        avb_uppercase(str_data.as_mut_ptr() as *mut core::ffi::c_char);
        assert_eq!(
            CStr::from_ptr(str_data.as_ptr() as *const core::ffi::c_char).to_bytes(),
            b"ABCXYZ123"
        );

        // avb_safe_memcmp
        let b1 = b"hello";
        let b2 = b"hello";
        let b3 = b"world";
        assert_eq!(
            avb_safe_memcmp(
                b1.as_ptr() as *const core::ffi::c_void,
                b2.as_ptr() as *const core::ffi::c_void,
                5
            ),
            0
        );
        assert_eq!(
            avb_safe_memcmp(
                b1.as_ptr() as *const core::ffi::c_void,
                b3.as_ptr() as *const core::ffi::c_void,
                5
            ),
            1
        );

        // avb_validate_utf8
        let utf8_valid = b"valid utf8 string";
        assert!(avb_validate_utf8(utf8_valid.as_ptr(), utf8_valid.len()));
        let utf8_invalid = b"invalid \xff\xfe utf8";
        assert!(!avb_validate_utf8(
            utf8_invalid.as_ptr(),
            utf8_invalid.len()
        ));
    }
}

// =============================================================================
// Task 2: Aligned Allocator Stress Testing
// =============================================================================
#[test]
fn test_aligned_allocator_stress() {
    let sizes = [0, 1, 4, 8, 15, 16, 31, 32, 100, 4096, 1024 * 1024];
    let alignments = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 4096, 65536];

    for &size in &sizes {
        for &align in &alignments {
            let layout = match Layout::from_size_align(size, align) {
                Ok(l) => l,
                Err(_) => continue, // skip invalid std layouts
            };
            unsafe {
                let ptr = AvbAllocator.alloc(layout);
                assert!(
                    !ptr.is_null(),
                    "Failed to allocate size {} with align {}",
                    size,
                    align
                );
                assert_eq!(
                    ptr as usize % align,
                    0,
                    "Pointer {:p} not aligned to {} for size {}",
                    ptr,
                    align,
                    size
                );

                // Verify we can write to and read from the memory if size > 0
                if size > 0 {
                    core::ptr::write_bytes(ptr, 0xAA, size);
                    assert_eq!(*ptr, 0xAA);
                    assert_eq!(*ptr.add(size - 1), 0xAA);
                }

                AvbAllocator.dealloc(ptr, layout);
            }
        }
    }
}

#[test]
fn test_aligned_allocator_extreme_layouts() {
    #[allow(dead_code)]
    struct LayoutRepr {
        size: usize,
        align: core::num::NonZeroUsize,
    }

    // Extreme layout 1: size = isize::MAX as usize, align = 8
    let repr1 = LayoutRepr {
        size: std::hint::black_box(isize::MAX as usize),
        align: core::num::NonZeroUsize::new(std::hint::black_box(8)).unwrap(),
    };
    let layout1: Layout = unsafe { core::mem::transmute(repr1) };
    let ptr1 = unsafe { AvbAllocator.alloc(layout1) };
    assert!(ptr1.is_null());

    // Extreme layout 2: size = usize::MAX - 32, align = 32
    let repr2 = LayoutRepr {
        size: std::hint::black_box(usize::MAX - 32),
        align: core::num::NonZeroUsize::new(std::hint::black_box(32)).unwrap(),
    };
    let layout2: Layout = unsafe { core::mem::transmute(repr2) };
    let ptr2 = unsafe { AvbAllocator.alloc(layout2) };
    assert!(ptr2.is_null());

    // Extreme layout 3: size = 16, align = 1 << 62
    let repr3 = LayoutRepr {
        size: std::hint::black_box(16),
        align: core::num::NonZeroUsize::new(std::hint::black_box(1 << 62)).unwrap(),
    };
    let layout3: Layout = unsafe { core::mem::transmute(repr3) };
    let ptr3 = unsafe { AvbAllocator.alloc(layout3) };
    assert!(ptr3.is_null());
}

// =============================================================================
// Task 3: avb_replace Stress Testing
// =============================================================================
#[test]
fn test_avb_replace_stress() {
    unsafe {
        // 1. Empty strings
        let empty = b"\0".as_ptr() as *const core::ffi::c_char;
        let normal = b"hello\0".as_ptr() as *const core::ffi::c_char;

        // empty search
        let res = avb_replace(normal, empty, normal);
        assert!(!res.is_null());
        assert_eq!(CStr::from_ptr(res).to_bytes(), b"hello");
        avb_free(res as *mut core::ffi::c_void);

        // empty str
        let res = avb_replace(empty, normal, normal);
        assert!(!res.is_null());
        assert_eq!(CStr::from_ptr(res).to_bytes(), b"");
        avb_free(res as *mut core::ffi::c_void);

        // empty replace (acts as delete)
        let str_val = b"hello world\0".as_ptr() as *const core::ffi::c_char;
        let search = b"l\0".as_ptr() as *const core::ffi::c_char;
        let res = avb_replace(str_val, search, empty);
        assert!(!res.is_null());
        assert_eq!(CStr::from_ptr(res).to_bytes(), b"heo word");
        avb_free(res as *mut core::ffi::c_void);

        // 2. Non-UTF-8 characters
        let str_non_utf8 = b"hello \xff\xfe world\0".as_ptr() as *const core::ffi::c_char;
        let search_non_utf8 = b"\xff\xfe\0".as_ptr() as *const core::ffi::c_char;
        let replace_non_utf8 = b"\x01\x02\0".as_ptr() as *const core::ffi::c_char;
        let res = avb_replace(str_non_utf8, search_non_utf8, replace_non_utf8);
        assert!(!res.is_null());
        assert_eq!(CStr::from_ptr(res).to_bytes(), b"hello \x01\x02 world");
        avb_free(res as *mut core::ffi::c_void);

        // 3. Huge search and replacement strings
        // Build 10KB search string
        let search_vec = vec![b'A'; 10000];
        let mut search_c = search_vec.clone();
        search_c.push(0);
        let search_ptr = search_c.as_ptr() as *const core::ffi::c_char;

        // Build 100KB input string containing the search string
        let mut input_vec = vec![b'B'; 40000];
        input_vec.extend_from_slice(&search_vec);
        input_vec.extend_from_slice(&vec![b'B'; 50000]);
        input_vec.push(0);
        let input_ptr = input_vec.as_ptr() as *const core::ffi::c_char;

        // Build 20KB replacement string
        let replace_vec = vec![b'C'; 20000];
        let mut replace_c = replace_vec.clone();
        replace_c.push(0);
        let replace_ptr = replace_c.as_ptr() as *const core::ffi::c_char;

        let res = avb_replace(input_ptr, search_ptr, replace_ptr);
        assert!(!res.is_null());
        let res_bytes = CStr::from_ptr(res).to_bytes();
        assert_eq!(res_bytes.len(), 40000 + 20000 + 50000);
        assert_eq!(&res_bytes[..40000], &vec![b'B'; 40000][..]);
        assert_eq!(&res_bytes[40000..60000], &replace_vec[..]);
        assert_eq!(&res_bytes[60000..], &vec![b'B'; 50000][..]);
        avb_free(res as *mut core::ffi::c_void);
    }
}

// =============================================================================
// Task 4: avb_bin2hex Stress Testing
// =============================================================================
#[test]
fn test_avb_bin2hex_stress() {
    unsafe {
        // Huge buffer
        let size = 10 * 1024 * 1024; // 10MB
        let input = vec![0xAB; size];
        let hex = avb_bin2hex(input.as_ptr(), size);
        assert!(!hex.is_null());
        let hex_bytes = CStr::from_ptr(hex).to_bytes();
        assert_eq!(hex_bytes.len(), size * 2);
        assert_eq!(&hex_bytes[..4], b"abab");
        assert_eq!(&hex_bytes[hex_bytes.len() - 4..], b"abab");
        avb_free(hex as *mut core::ffi::c_void);

        // Zero buffers
        let zero_hex = avb_bin2hex(input.as_ptr(), 0);
        assert!(!zero_hex.is_null());
        assert_eq!(CStr::from_ptr(zero_hex).to_bytes(), b"");
        avb_free(zero_hex as *mut core::ffi::c_void);

        // Null buffers with zero length
        let null_zero = avb_bin2hex(core::ptr::null(), 0);
        assert!(!null_zero.is_null());
        assert_eq!(CStr::from_ptr(null_zero).to_bytes(), b"");
        avb_free(null_zero as *mut core::ffi::c_void);

        // Null buffers with non-zero length
        let null_nonzero = avb_bin2hex(core::ptr::null(), 10);
        assert!(null_nonzero.is_null());

        // Integer overflow in checked_mul
        let overflow_hex = avb_bin2hex(input.as_ptr(), usize::MAX / 2 + 1);
        assert!(overflow_hex.is_null());
    }
}

// Challenger Milestone 3 stress and verification tests
#[test]
fn test_vbmeta_header_validation_targeted() {
    // Generate a valid vbmeta image first using avbtool.
    let algo_name = "SHA256_RSA2048";
    let key_path = "../test/data/testkey_rsa2048.pem";
    let output_path = "test_vbmeta_header_validation.img";
    let vbmeta = run_avbtool_make_vbmeta(algo_name, key_path, output_path);
    assert!(vbmeta.len() >= 256);

    unsafe {
        // 1. Positive case: must verify successfully
        let mut pubkey_data = core::ptr::null();
        let mut pubkey_len = 0;
        let res = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta.as_ptr(),
            vbmeta.len(),
            &mut pubkey_data,
            &mut pubkey_len,
        );
        assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::Ok);

        // 2. Invalid Magic
        let mut vbmeta_bad_magic = vbmeta.clone();
        vbmeta_bad_magic[0] = b'X';
        let res = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_magic.as_ptr(),
            vbmeta_bad_magic.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 3. Invalid required major version
        let mut vbmeta_bad_version = vbmeta.clone();
        // required_libavb_version_major is at offset 4
        vbmeta_bad_version[4..8].copy_from_slice(&2u32.to_be_bytes());
        let res = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_version.as_ptr(),
            vbmeta_bad_version.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res,
            crate::vbmeta::AvbVBMetaVerifyResult::UnsupportedVersion
        );

        // 4. Block size not multiple of 64
        let mut vbmeta_bad_auth = vbmeta.clone();
        // authentication_data_block_size is at offset 12..20. Mutate the last byte.
        vbmeta_bad_auth[19] ^= 1;
        let res = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_auth.as_ptr(),
            vbmeta_bad_auth.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 5. Total block sizes exceeds length
        let mut vbmeta_huge_auth = vbmeta.clone();
        // Mutate first byte of authentication_data_block_size to make it huge
        vbmeta_huge_auth[12] = 0xFF;
        let res = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_huge_auth.as_ptr(),
            vbmeta_huge_auth.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 6. Hash mismatch (checksum)
        let mut vbmeta_bad_hash = vbmeta.clone();
        // Find hash offset in authentication data block (offset 32..40)
        let hash_offset = u64::from_be_bytes(vbmeta[32..40].try_into().unwrap()) as usize;
        let auth_block_offset = 256;
        vbmeta_bad_hash[auth_block_offset + hash_offset] ^= 1; // Corrupt hash byte
        let res = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_hash.as_ptr(),
            vbmeta_bad_hash.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::HashMismatch);

        // 7. avb_vbmeta_image_header_to_host_byte_order null check
        crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order(
            core::ptr::null(),
            core::ptr::null_mut(),
        );
        let dummy_header = core::mem::zeroed::<crate::vbmeta::AvbVBMetaImageHeader>();
        crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order(
            &dummy_header,
            core::ptr::null_mut(),
        );

        // 8. length > isize::MAX
        let res_huge_len = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta.as_ptr(),
            usize::MAX,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_huge_len,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 9. required_libavb_version_minor > AVB_VERSION_MINOR (which is 4)
        let mut vbmeta_bad_minor = vbmeta.clone();
        vbmeta_bad_minor[8..12].copy_from_slice(&5u32.to_be_bytes());
        let res_bad_minor = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_minor.as_ptr(),
            vbmeta_bad_minor.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_bad_minor,
            crate::vbmeta::AvbVBMetaVerifyResult::UnsupportedVersion
        );

        // 10. Un-aligned auxiliary data block size (must be divisible by 64)
        let mut vbmeta_unaligned_aux = vbmeta.clone();
        let aux_size = u64::from_be_bytes(vbmeta[20..28].try_into().unwrap());
        vbmeta_unaligned_aux[20..28].copy_from_slice(&(aux_size + 1).to_be_bytes());
        let res_unaligned_aux = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_unaligned_aux.as_ptr(),
            vbmeta_unaligned_aux.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_unaligned_aux,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 11. Hash not entirely in authentication block
        let mut vbmeta_hash_oob = vbmeta.clone();
        vbmeta_hash_oob[32..40].copy_from_slice(&1000000u64.to_be_bytes());
        let res_hash_oob = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_hash_oob.as_ptr(),
            vbmeta_hash_oob.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_hash_oob,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 12. Signature not entirely in authentication block
        let mut vbmeta_sig_oob = vbmeta.clone();
        vbmeta_sig_oob[48..56].copy_from_slice(&1000000u64.to_be_bytes());
        let res_sig_oob = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_sig_oob.as_ptr(),
            vbmeta_sig_oob.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_sig_oob,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 13. Public key not entirely in auxiliary block
        let mut vbmeta_pubkey_oob = vbmeta.clone();
        vbmeta_pubkey_oob[64..72].copy_from_slice(&1000000u64.to_be_bytes());
        let res_pubkey_oob = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_pubkey_oob.as_ptr(),
            vbmeta_pubkey_oob.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_pubkey_oob,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 14. Public key metadata size overflow and within-bounds metadata verify
        let mut vbmeta_valid_md = vbmeta.clone();
        let aux_size = u64::from_be_bytes(vbmeta[20..28].try_into().unwrap());
        vbmeta_valid_md[20..28].copy_from_slice(&(aux_size + 64).to_be_bytes());
        vbmeta_valid_md[88..96].copy_from_slice(&8u64.to_be_bytes());
        vbmeta_valid_md.extend(vec![0u8; 64]);
        let res_valid_md = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_valid_md.as_ptr(),
            vbmeta_valid_md.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        // Should not fail with header validation error
        assert_ne!(
            res_valid_md,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 15. Unknown algorithm
        let mut vbmeta_bad_alg = vbmeta.clone();
        vbmeta_bad_alg[28..32].copy_from_slice(&9999u32.to_be_bytes());
        let res_bad_alg = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_alg.as_ptr(),
            vbmeta_bad_alg.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_bad_alg,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 16. Signature mismatch
        let mut vbmeta_bad_sig = vbmeta.clone();
        // Signature size is offset 56..64, signature offset is 48..56
        let sig_offset = u64::from_be_bytes(vbmeta[48..56].try_into().unwrap()) as usize;
        let auth_block_offset = 256;
        vbmeta_bad_sig[auth_block_offset + sig_offset] ^= 1; // Corrupt signature byte
        let res_bad_sig = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_sig.as_ptr(),
            vbmeta_bad_sig.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_bad_sig,
            crate::vbmeta::AvbVBMetaVerifyResult::SignatureMismatch
        );

        // 17. Default header
        let default_header = crate::vbmeta::AvbVBMetaImageHeader::default();
        let default_alg_type = default_header.algorithm_type;
        assert_eq!(default_alg_type, 0);

        // 18. avb_vbmeta_image_verify with null data pointer
        let res_null_data = crate::vbmeta::avb_vbmeta_image_verify(
            core::ptr::null(),
            100,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_null_data,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );

        // 19. Public key metadata size overflow
        let mut vbmeta_md_overflow = vbmeta.clone();
        vbmeta_md_overflow[80..88].copy_from_slice(&u64::MAX.to_be_bytes());
        vbmeta_md_overflow[88..96].copy_from_slice(&1u64.to_be_bytes());
        let res_md_overflow = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_md_overflow.as_ptr(),
            vbmeta_md_overflow.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(
            res_md_overflow,
            crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
        );
    }
}

#[test]
fn test_descriptor_iterator_infinite_loop_repro() {
    // Truncated buffer of size 8 (less than AvbDescriptor size 16)
    let buf = [0u8; 8];
    let mut iter = crate::descriptor::DescriptorIterator::new(&buf);

    // Call next() once. It should return Err
    let res1 = iter.next();
    assert!(res1.is_some());
    assert!(res1.unwrap().is_err());

    // Call next() again. The iterator should have cleared its data on error, returning None.
    let res2 = iter.next();
    assert!(res2.is_none());
}

#[test]
fn test_ffi_foreach_error_propagation() {
    let algo_name = "SHA256_RSA2048";
    let key_path = "../test/data/testkey_rsa2048.pem";
    let output_path = "test_vbmeta_foreach_err.img";
    let vbmeta = run_avbtool_make_vbmeta_with_prop(algo_name, key_path, output_path, "foo", "bar");
    assert!(vbmeta.len() >= 256);

    unsafe {
        // Callback that always returns false
        unsafe extern "C" fn failing_callback(
            _descriptor: *const crate::descriptor::AvbDescriptor,
            _user_data: *mut core::ffi::c_void,
        ) -> bool {
            false
        }

        // Callback that always returns true
        unsafe extern "C" fn succeeding_callback(
            _descriptor: *const crate::descriptor::AvbDescriptor,
            _user_data: *mut core::ffi::c_void,
        ) -> bool {
            true
        }

        // Since vbmeta has a property descriptor, it should call the callback.
        // 1. With failing callback, avb_descriptor_foreach must return false.
        let res_fail = crate::descriptor::avb_descriptor_foreach(
            vbmeta.as_ptr(),
            vbmeta.len(),
            Some(failing_callback),
            core::ptr::null_mut(),
        );
        assert!(
            !res_fail,
            "avb_descriptor_foreach succeeded despite failing callback"
        );

        // 2. With succeeding callback, avb_descriptor_foreach must return true.
        let res_success = crate::descriptor::avb_descriptor_foreach(
            vbmeta.as_ptr(),
            vbmeta.len(),
            Some(succeeding_callback),
            core::ptr::null_mut(),
        );
        assert!(
            res_success,
            "avb_descriptor_foreach failed despite succeeding callback"
        );
    }
}

#[test]
fn test_avb_slot_verify_basic() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_basic.img",
    );
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        assert_eq!(CStr::from_ptr(d.ab_suffix).to_bytes(), b"_a");
        assert_eq!(d.num_vbmeta_images, 1);
        let img = &*d.vbmeta_images;
        assert_eq!(CStr::from_ptr(img.partition_name).to_bytes(), b"vbmeta");
        assert_eq!(img.vbmeta_size, vbmeta_bytes.len());
        assert_eq!(img.verify_result, AvbVBMetaVerifyResult::Ok);

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_ffi_ops_adapter_read_failure() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_read_fail.img",
    );
    // Inject IO error on read
    mock_data.read_failure = Some(AvbIOResult::Io);

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Io);
    assert!(out_data.is_null());
}

#[test]
fn test_ffi_ops_adapter_get_size_failure() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_get_size_fail.img",
    );
    // Inject NoSuchPartition error on get_size
    mock_data.get_size_failure = Some(AvbIOResult::NoSuchPartition);

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    // Since the vbmeta partition itself size check failed with NoSuchPartition, it should fail verify
    assert_eq!(res, AvbSlotVerifyResult::Io);
    assert!(out_data.is_null());
}

#[test]
fn test_ffi_ops_adapter_overflow_read() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_overflow.img",
    );
    // Override the bytes read to be larger than requested, mock behavior
    mock_data.read_from_partition_override_num_read = Some(99999);

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert!(res == AvbSlotVerifyResult::Ok || res == AvbSlotVerifyResult::Io);
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}

#[test]
fn test_ffi_ops_adapter_preloaded_null_pointer() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_preload_null.img",
    );
    let mut ops = create_avb_ops(&mut mock_data);

    // Set preload callback to return NULL pointer with Ok result
    ops.get_preloaded_partition = Some(mock_get_preloaded_partition_null);

    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert!(res == AvbSlotVerifyResult::Ok || res == AvbSlotVerifyResult::Io);
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}

#[test]
fn test_cmdline_formatting_long_partition() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_long_part.img",
    );

    // Let's create an extremely long partition name (e.g. 500 characters)
    let long_part_name = "p".repeat(500);
    let long_part_name_a = format!("{}_a", long_part_name);

    // Insert into mock
    mock_data
        .partitions
        .insert(long_part_name_a.clone(), vbmeta_bytes);
    mock_data.guids.insert(
        long_part_name_a.clone(),
        "12345678-1234-1234-1234-123456789fff".to_string(),
    );

    let mut ops = create_avb_ops(&mut mock_data);

    let long_part_name_cstr = std::ffi::CString::new(long_part_name.as_bytes()).unwrap();
    let requested = [long_part_name_cstr.as_ptr(), std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert!(res == AvbSlotVerifyResult::Ok || res == AvbSlotVerifyResult::Io);
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}

#[test]
fn test_cmdline_formatting_missing_uuid() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_missing_uuid.img",
    );

    // Remove vbmeta_a UUID from the mock
    mock_data.guids.remove("vbmeta_a");

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    // Missing UUID for vbmeta_a should fail verification with Io error during placeholder resolution
    assert_eq!(res, AvbSlotVerifyResult::Io);
    assert!(out_data.is_null());
}

// =============================================================================
// Adversarial Tests (Milestone 5 Phase 2)
// =============================================================================
#[test]
#[should_panic(expected = "avb_abort was called")]
fn adv_invalid_digest_type_calculate_vbmeta_digest() {
    let data = unsafe { core::mem::zeroed::<crate::AvbSlotVerifyData>() };
    let mut out_digest = [0u8; 64];
    unsafe {
        crate::avb_slot_verify_data_calculate_vbmeta_digest(&data, 2, out_digest.as_mut_ptr());
    }
}

#[test]
#[should_panic(expected = "avb_abort was called")]
fn adv_invalid_digest_type_calculate_vbmeta_digest_overflow() {
    let data = unsafe { core::mem::zeroed::<crate::AvbSlotVerifyData>() };
    let mut out_digest = [0u8; 32]; // Only 32 bytes allocated for output
    unsafe {
        crate::avb_slot_verify_data_calculate_vbmeta_digest(&data, 2, out_digest.as_mut_ptr());
    }
}

#[test]
fn adv_invalid_verify_result_to_string() {
    let res = crate::avb_vbmeta_verify_result_to_string(99);
    let s = unsafe { CStr::from_ptr(res) }.to_str().unwrap();
    assert_eq!(s, "(unknown)");
}

#[test]
fn adv_invalid_slot_verify_result_to_string() {
    unsafe {
        let res = crate::avb_slot_verify_result_to_string(99);
        let s = CStr::from_ptr(res).to_str().unwrap();
        assert_eq!(s, "(unknown)");
    }
}

#[test]
fn adv_safe_memcmp_null_pointers() {
    // If we pass NULL with n = 0, it should return 0 safely.
    assert_eq!(
        unsafe { avb_safe_memcmp(core::ptr::null(), core::ptr::null(), 0) },
        0
    );
}

#[test]
fn adv_hash_descriptor_non_nul_algorithm() {
    let algo = "SHA256_RSA2048";
    let key_path = "../test/data/testkey_rsa2048.pem";
    let output_path = "temp_adv_hash_non_nul.img";
    let boot_image_path = "temp_boot_adv.img";

    let vbmeta_bytes =
        run_avbtool_make_vbmeta_with_hash(algo, key_path, output_path, boot_image_path);

    let tag = [0u8, 0, 0, 0, 0, 0, 0, 2];
    let mut bad_vbmeta = vbmeta_bytes.clone();
    let mut found = false;
    println!("DEBUG MATCH start");
    for i in 0..bad_vbmeta.len() - 8 {
        if bad_vbmeta[i..i + 8] == tag {
            let alg_offset = i + 24;
            println!(
                "DEBUG: Hash tag found at offset {}, alg_offset = {}",
                i, alg_offset
            );
            for j in 0..32 {
                bad_vbmeta[alg_offset + j] = b'A';
            }
            found = true;
            break;
        }
    }
    assert!(found, "Hash descriptor not found in vbmeta image");

    let mut mock_data = MockOpsData::new();
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), bad_vbmeta);
    mock_data
        .partitions
        .insert("boot_a".to_string(), vec![0u8; 512 * 1024]);
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            crate::AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    println!("DEBUG: Hash test slot verify result: {:?}", res);
    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn adv_hashtree_descriptor_non_nul_algorithm() {
    let algo = "SHA256_RSA2048";
    let key_path = "../test/data/testkey_rsa2048.pem";
    let output_path = "temp_adv_hashtree_non_nul.img";
    let system_image_path = "temp_system_adv.img";

    let vbmeta_bytes =
        run_avbtool_make_vbmeta_with_hashtree(algo, key_path, output_path, system_image_path);

    let tag = [0u8, 0, 0, 0, 0, 0, 0, 1];
    let mut bad_vbmeta = vbmeta_bytes.clone();
    let mut found = false;
    for i in 0..bad_vbmeta.len() - 8 {
        if bad_vbmeta[i..i + 8] == tag {
            let alg_offset = i + 72;
            for j in 0..32 {
                bad_vbmeta[alg_offset + j] = b'A';
            }
            found = true;
            break;
        }
    }
    assert!(found, "Hashtree descriptor not found in vbmeta image");

    let mut mock_data = MockOpsData::new();
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), bad_vbmeta);
    mock_data
        .partitions
        .insert("system_a".to_string(), vec![0u8; 1024 * 1024]);
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"system\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            crate::AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn adv_slot_verify_invalid_hashtree_mode() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_invalid_mode.img",
    );
    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let invalid_mode: u32 = 99;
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

    println!("slot_verify with invalid hashtree mode returned: {:?}", res);
    assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);
    assert!(out_data.is_null());
}

#[test]
fn test_ops_cops_and_enums() {
    use crate::ops::{
        io_enum_to_result, result_to_io_enum, AvbIOResult, AvbOps, Cops, IoError, IoResult, Ops,
        PublicKeyForPartitionInfo,
    };
    use core::ffi::CStr;
    use core::ptr;

    // 1. Test io_enum_to_result
    assert_eq!(io_enum_to_result(AvbIOResult::Ok), Ok(()));
    assert_eq!(io_enum_to_result(AvbIOResult::Oom), Err(IoError::Oom));
    assert_eq!(io_enum_to_result(AvbIOResult::Io), Err(IoError::Io));
    assert_eq!(
        io_enum_to_result(AvbIOResult::NoSuchPartition),
        Err(IoError::NoSuchPartition)
    );
    assert_eq!(
        io_enum_to_result(AvbIOResult::RangeOutsidePartition),
        Err(IoError::RangeOutsidePartition)
    );
    assert_eq!(
        io_enum_to_result(AvbIOResult::NoSuchValue),
        Err(IoError::NoSuchValue)
    );
    assert_eq!(
        io_enum_to_result(AvbIOResult::InvalidValueSize),
        Err(IoError::InvalidValueSize)
    );
    assert_eq!(
        io_enum_to_result(AvbIOResult::InsufficientSpace),
        Err(IoError::InsufficientSpace(0))
    );

    // 2. Test result_to_io_enum
    assert_eq!(result_to_io_enum(Ok(())), AvbIOResult::Ok);
    assert_eq!(result_to_io_enum(Err(IoError::Oom)), AvbIOResult::Oom);
    assert_eq!(result_to_io_enum(Err(IoError::Io)), AvbIOResult::Io);
    assert_eq!(
        result_to_io_enum(Err(IoError::NoSuchPartition)),
        AvbIOResult::NoSuchPartition
    );
    assert_eq!(
        result_to_io_enum(Err(IoError::RangeOutsidePartition)),
        AvbIOResult::RangeOutsidePartition
    );
    assert_eq!(
        result_to_io_enum(Err(IoError::NoSuchValue)),
        AvbIOResult::NoSuchValue
    );
    assert_eq!(
        result_to_io_enum(Err(IoError::InvalidValueSize)),
        AvbIOResult::InvalidValueSize
    );
    assert_eq!(
        result_to_io_enum(Err(IoError::InsufficientSpace(5))),
        AvbIOResult::InsufficientSpace
    );
    assert_eq!(
        result_to_io_enum(Err(IoError::NotImplemented)),
        AvbIOResult::Io
    );

    // 3. Test default trait implementation of get_preloaded_partition
    struct MinOps;
    impl<'a> Ops<'a> for MinOps {
        fn read_from_partition(
            &mut self,
            _p: &CStr,
            _offset: i64,
            _buf: &mut [u8],
        ) -> IoResult<usize> {
            Err(IoError::NotImplemented)
        }
        fn validate_vbmeta_public_key(
            &mut self,
            _pk: &[u8],
            _pkm: Option<&[u8]>,
        ) -> IoResult<bool> {
            Err(IoError::NotImplemented)
        }
        fn read_rollback_index(&mut self, _loc: usize) -> IoResult<u64> {
            Err(IoError::NotImplemented)
        }
        fn write_rollback_index(&mut self, _loc: usize, _idx: u64) -> IoResult<()> {
            Err(IoError::NotImplemented)
        }
        fn read_is_device_unlocked(&mut self) -> IoResult<bool> {
            Err(IoError::NotImplemented)
        }
        fn get_unique_guid_for_partition<'b>(
            &mut self,
            _p: &CStr,
            _buf: &'b mut [u8],
        ) -> IoResult<&'b str> {
            Err(IoError::NotImplemented)
        }
        fn get_size_of_partition(&mut self, _p: &CStr) -> IoResult<u64> {
            Err(IoError::NotImplemented)
        }
        fn read_persistent_value(&mut self, _n: &CStr, _val: &mut [u8]) -> IoResult<usize> {
            Err(IoError::NotImplemented)
        }
        fn write_persistent_value(&mut self, _n: &CStr, _val: &[u8]) -> IoResult<()> {
            Err(IoError::NotImplemented)
        }
        fn validate_public_key_for_partition(
            &mut self,
            _p: &CStr,
            _pk: &[u8],
            _pkm: Option<&[u8]>,
        ) -> IoResult<PublicKeyForPartitionInfo> {
            Err(IoError::NotImplemented)
        }
    }
    let mut min_ops = MinOps;
    assert_eq!(
        min_ops.get_preloaded_partition(CStr::from_bytes_with_nul(b"boot\0").unwrap(), 100),
        Err(IoError::NotImplemented)
    );

    // 4. Test Cops wrappers
    static mut PRELOAD_DATA: [u8; 10] = [0xAA; 10];

    unsafe extern "C" fn mock_get_preloaded_partition(
        _ops: *mut AvbOps,
        _partition: *const core::ffi::c_char,
        num_bytes: usize,
        out_pointer: *mut *mut u8,
        out_num_bytes_preloaded: *mut usize,
    ) -> AvbIOResult {
        *out_pointer = core::ptr::addr_of_mut!(PRELOAD_DATA) as *mut u8;
        *out_num_bytes_preloaded = core::cmp::min(10, num_bytes);
        AvbIOResult::Ok
    }

    unsafe extern "C" fn mock_write_rollback_index(
        _ops: *mut AvbOps,
        _location: usize,
        _index: u64,
    ) -> AvbIOResult {
        AvbIOResult::Ok
    }

    unsafe extern "C" fn mock_read_persistent_value(
        _ops: *mut AvbOps,
        _name: *const core::ffi::c_char,
        _buffer_size: usize,
        out_buffer: *mut u8,
        out_num_bytes_read: *mut usize,
    ) -> AvbIOResult {
        if out_buffer.is_null() {
            return AvbIOResult::Io;
        }
        ptr::write(out_buffer, 0x55);
        *out_num_bytes_read = 1;
        AvbIOResult::Ok
    }

    unsafe extern "C" fn mock_write_persistent_value(
        _ops: *mut AvbOps,
        _name: *const core::ffi::c_char,
        _value_size: usize,
        _value: *const u8,
    ) -> AvbIOResult {
        AvbIOResult::Ok
    }

    unsafe extern "C" fn mock_validate_public_key_for_partition(
        _ops: *mut AvbOps,
        _partition: *const core::ffi::c_char,
        _public_key_data: *const u8,
        _public_key_length: usize,
        _public_key_metadata: *const u8,
        _public_key_metadata_length: usize,
        out_is_trusted: *mut bool,
        out_rollback_index_location: *mut u32,
    ) -> AvbIOResult {
        *out_is_trusted = true;
        *out_rollback_index_location = 7;
        AvbIOResult::Ok
    }

    let mut avb_ops = AvbOps {
        user_data: ptr::null_mut(),
        ab_ops: ptr::null_mut(),
        cert_ops: ptr::null_mut(),
        read_from_partition: None,
        get_preloaded_partition: Some(mock_get_preloaded_partition),
        write_to_partition: None,
        validate_vbmeta_public_key: None,
        read_rollback_index: None,
        write_rollback_index: Some(mock_write_rollback_index),
        read_is_device_unlocked: None,
        get_unique_guid_for_partition: None,
        get_size_of_partition: None,
        read_persistent_value: Some(mock_read_persistent_value),
        write_persistent_value: Some(mock_write_persistent_value),
        validate_public_key_for_partition: Some(mock_validate_public_key_for_partition),
    };

    let mut cops = Cops::new(&mut avb_ops);
    let part_name = CStr::from_bytes_with_nul(b"boot\0").unwrap();

    // get_preloaded_partition
    let preloaded = cops.get_preloaded_partition(part_name, 5).unwrap();
    assert_eq!(preloaded, unsafe { &PRELOAD_DATA[..5] });

    // write_rollback_index
    assert_eq!(cops.write_rollback_index(1, 100), Ok(()));

    // read_persistent_value
    let mut persistent_buf = [0u8; 10];
    let bytes_read = cops
        .read_persistent_value(part_name, &mut persistent_buf)
        .unwrap();
    assert_eq!(bytes_read, 1);
    assert_eq!(persistent_buf[0], 0x55);

    // write_persistent_value
    assert_eq!(cops.write_persistent_value(part_name, &[1, 2, 3]), Ok(()));

    // validate_public_key_for_partition
    let pk_info = cops
        .validate_public_key_for_partition(part_name, &[1, 2], None)
        .unwrap();
    assert!(pk_info.trusted);
    assert_eq!(pk_info.rollback_index_location, 7);
}

#[test]
fn test_vbmeta_result_to_string_and_mldsa() {
    use crate::vbmeta::{
        avb_vbmeta_image_verify, avb_vbmeta_verify_result_to_string, AvbVBMetaImageHeader,
        AvbVBMetaVerifyResult,
    };
    use core::ptr;
    use std::ffi::CStr;

    unsafe {
        let s0 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(
            AvbVBMetaVerifyResult::Ok as u32,
        ))
        .to_str()
        .unwrap();
        assert_eq!(s0, "OK");
        let s1 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(
            AvbVBMetaVerifyResult::OkNotSigned as u32,
        ))
        .to_str()
        .unwrap();
        assert_eq!(s1, "OK_NOT_SIGNED");
        let s2 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(
            AvbVBMetaVerifyResult::InvalidVbmetaHeader as u32,
        ))
        .to_str()
        .unwrap();
        assert_eq!(s2, "INVALID_VBMETA_HEADER");
        let s3 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(
            AvbVBMetaVerifyResult::UnsupportedVersion as u32,
        ))
        .to_str()
        .unwrap();
        assert_eq!(s3, "UNSUPPORTED_VERSION");
        let s4 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(
            AvbVBMetaVerifyResult::HashMismatch as u32,
        ))
        .to_str()
        .unwrap();
        assert_eq!(s4, "HASH_MISMATCH");
        let s5 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(
            AvbVBMetaVerifyResult::SignatureMismatch as u32,
        ))
        .to_str()
        .unwrap();
        assert_eq!(s5, "SIGNATURE_MISMATCH");
        let s_other = CStr::from_ptr(avb_vbmeta_verify_result_to_string(999))
            .to_str()
            .unwrap();
        assert_eq!(s_other, "(unknown)");
    }

    let (_mock_data, mut vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_mldsa.img",
    );

    unsafe {
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).algorithm_type = 7u32.to_be(); // ML-DSA
        (*header_ptr).hash_size = 0u64.to_be();
    }

    let res = unsafe {
        avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(res, AvbVBMetaVerifyResult::SignatureMismatch);

    unsafe {
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).algorithm_type = 999u32.to_be(); // Unknown algorithm
    }

    let res_unknown = unsafe {
        avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(res_unknown, AvbVBMetaVerifyResult::InvalidVbmetaHeader);
}

#[test]
fn test_descriptor_validation_failures() {
    use crate::descriptor::{
        avb_chain_partition_descriptor_validate_and_byteswap, avb_descriptor_get_all,
        avb_hashtree_descriptor_validate_and_byteswap,
        avb_kernel_cmdline_descriptor_validate_and_byteswap,
        avb_property_descriptor_validate_and_byteswap, avb_property_lookup,
        avb_property_lookup_uint64, AvbChainPartitionDescriptor, AvbHashtreeDescriptor,
        AvbKernelCmdlineDescriptor, AvbPropertyDescriptor,
    };
    use crate::vbmeta::AvbVBMetaImageHeader;
    use core::ffi::CStr;
    use core::ptr;

    unsafe {
        // 1. avb_hashtree_descriptor_validate_and_byteswap failures
        let mut hashtree = core::mem::zeroed::<AvbHashtreeDescriptor>();
        hashtree.parent_descriptor.tag = 0u64.to_be();
        let mut dest_hashtree = core::mem::zeroed::<AvbHashtreeDescriptor>();
        assert!(!avb_hashtree_descriptor_validate_and_byteswap(
            &hashtree,
            &mut dest_hashtree
        ));

        hashtree.parent_descriptor.tag = 3u64.to_be(); // AVB_DESCRIPTOR_TAG_HASHTREE
        hashtree.partition_name_len = 0xffff_ffffu32.to_be();
        assert!(!avb_hashtree_descriptor_validate_and_byteswap(
            &hashtree,
            &mut dest_hashtree
        ));

        // 2. avb_chain_partition_descriptor_validate_and_byteswap failures
        let mut chain = core::mem::zeroed::<AvbChainPartitionDescriptor>();
        chain.parent_descriptor.tag = 0u64.to_be();
        let mut dest_chain = core::mem::zeroed::<AvbChainPartitionDescriptor>();
        assert!(!avb_chain_partition_descriptor_validate_and_byteswap(
            &chain,
            &mut dest_chain
        ));

        chain.parent_descriptor.tag = 4u64.to_be(); // AVB_DESCRIPTOR_TAG_CHAIN_PARTITION
        chain.rollback_index_location = 0u32.to_be();
        assert!(!avb_chain_partition_descriptor_validate_and_byteswap(
            &chain,
            &mut dest_chain
        ));

        chain.rollback_index_location = 1u32.to_be();
        chain.partition_name_len = 0xffff_ffffu32.to_be();
        assert!(!avb_chain_partition_descriptor_validate_and_byteswap(
            &chain,
            &mut dest_chain
        ));

        // 3. avb_kernel_cmdline_descriptor_validate_and_byteswap failures
        let mut cmdline = core::mem::zeroed::<AvbKernelCmdlineDescriptor>();
        cmdline.parent_descriptor.tag = 0u64.to_be();
        let mut dest_cmdline = core::mem::zeroed::<AvbKernelCmdlineDescriptor>();
        assert!(!avb_kernel_cmdline_descriptor_validate_and_byteswap(
            &cmdline,
            &mut dest_cmdline
        ));

        cmdline.parent_descriptor.tag = 5u64.to_be(); // AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE
        cmdline.kernel_cmdline_length = 0xffff_ffffu32.to_be();
        assert!(!avb_kernel_cmdline_descriptor_validate_and_byteswap(
            &cmdline,
            &mut dest_cmdline
        ));

        // 3.5. Descriptor validation success paths
        // A. Hashtree success
        hashtree.parent_descriptor.tag = 1u64.to_be(); // AVB_DESCRIPTOR_TAG_HASHTREE (1)
        hashtree.parent_descriptor.num_bytes_following = 512u64.to_be();
        hashtree.partition_name_len = 10u32.to_be();
        hashtree.salt_len = 10u32.to_be();
        hashtree.root_digest_len = 10u32.to_be();
        assert!(avb_hashtree_descriptor_validate_and_byteswap(
            &hashtree,
            &mut dest_hashtree
        ));
        let dest_hashtree_tag = dest_hashtree.parent_descriptor.tag;
        let dest_hashtree_part_len = dest_hashtree.partition_name_len;
        assert_eq!(dest_hashtree_tag, 1);
        assert_eq!(dest_hashtree_part_len, 10);

        // B. Property success & failure
        let mut prop = core::mem::zeroed::<AvbPropertyDescriptor>();
        let mut dest_prop = core::mem::zeroed::<AvbPropertyDescriptor>();
        prop.parent_descriptor.tag = 9u64.to_be(); // invalid tag
        assert!(!avb_property_descriptor_validate_and_byteswap(
            &prop,
            &mut dest_prop
        ));
        prop.parent_descriptor.tag = 0u64.to_be(); // tag for PROPERTY is 0
        prop.parent_descriptor.num_bytes_following = 512u64.to_be();
        prop.key_num_bytes = 10u64.to_be();
        prop.value_num_bytes = 10u64.to_be();
        assert!(avb_property_descriptor_validate_and_byteswap(
            &prop,
            &mut dest_prop
        ));
        let dest_prop_tag = dest_prop.parent_descriptor.tag;
        assert_eq!(dest_prop_tag, 0);

        // C. Chain Partition success
        chain.parent_descriptor.tag = 4u64.to_be(); // tag for CHAIN_PARTITION is 4
        chain.parent_descriptor.num_bytes_following = 512u64.to_be();
        chain.rollback_index_location = 1u32.to_be();
        chain.partition_name_len = 10u32.to_be();
        chain.public_key_len = 10u32.to_be();
        assert!(avb_chain_partition_descriptor_validate_and_byteswap(
            &chain,
            &mut dest_chain
        ));
        let dest_chain_tag = dest_chain.parent_descriptor.tag;
        assert_eq!(dest_chain_tag, 4);

        // D. Kernel Cmdline success
        cmdline.parent_descriptor.tag = 3u64.to_be(); // tag for KERNEL_CMDLINE is 3
        cmdline.parent_descriptor.num_bytes_following = 512u64.to_be();
        cmdline.kernel_cmdline_length = 10u32.to_be();
        assert!(avb_kernel_cmdline_descriptor_validate_and_byteswap(
            &cmdline,
            &mut dest_cmdline
        ));
        let dest_cmdline_tag = dest_cmdline.parent_descriptor.tag;
        assert_eq!(dest_cmdline_tag, 3);

        // 5. avb_property_lookup / avb_property_lookup_uint64 failures
        let (_mock_data, vbmeta_bytes) = setup_basic_verify_test(
            "SHA256_RSA2048",
            "../test/data/testkey_rsa2048.pem",
            "temp_vbmeta_prop.img",
        );

        // 4. avb_descriptor_get_all null checks and success paths
        let mut out_num = 0;
        let res = avb_descriptor_get_all(ptr::null(), 0, &mut out_num);
        assert!(res.is_null());
        assert_eq!(out_num, 0);

        // Success path on empty vbmeta
        let mut out_num = 0;
        let res_empty =
            avb_descriptor_get_all(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), &mut out_num);
        assert!(!res_empty.is_null());
        assert_eq!(out_num, 0);
        crate::sysdeps::avb_free(res_empty as *mut core::ffi::c_void);
        let header_ptr = vbmeta_bytes.as_ptr() as *const AvbVBMetaImageHeader;
        let mut header = core::mem::zeroed::<AvbVBMetaImageHeader>();
        crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order(header_ptr, &mut header);

        let mut val_size = 0;
        let val_ptr = avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            CStr::from_bytes_with_nul(b"nonexistent\0")
                .unwrap()
                .as_ptr(),
            0,
            &mut val_size,
        );
        assert!(val_ptr.is_null());

        // Setup a property descriptor with invalid hex
        let vbmeta_invalid_prop_bytes = run_avbtool_make_vbmeta_with_prop(
            "SHA256_RSA2048",
            "../test/data/testkey_rsa2048.pem",
            "temp_vbmeta_invalid_prop.img",
            "my_hex_prop",
            "0xZZ",
        );

        // Success path on vbmeta with 1 descriptor
        let mut out_num = 0;
        let res_prop = avb_descriptor_get_all(
            vbmeta_invalid_prop_bytes.as_ptr(),
            vbmeta_invalid_prop_bytes.len(),
            &mut out_num,
        );
        assert!(!res_prop.is_null());
        assert_eq!(out_num, 1);
        // Verify it points to non-null descriptor
        assert!(!(*res_prop).is_null());
        crate::sysdeps::avb_free(res_prop as *mut core::ffi::c_void);

        let mut out_val = 0u64;
        let prop_ok = avb_property_lookup_uint64(
            vbmeta_invalid_prop_bytes.as_ptr(),
            vbmeta_invalid_prop_bytes.len(),
            CStr::from_bytes_with_nul(b"my_hex_prop\0")
                .unwrap()
                .as_ptr(),
            0,
            &mut out_val,
        );
        assert!(!prop_ok);
    }
}

#[test]
fn test_verify_error_modes_and_digests() {
    use crate::crypto::AvbDigestType;
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_calculate_vbmeta_digest, avb_slot_verify_data_free,
        AvbSlotVerifyData, AvbSlotVerifyResult,
    };
    use crate::{
        AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE,
        AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION,
    };
    unsafe {
        let (mut mock_data, _vbmeta_bytes) = setup_basic_verify_test(
            "SHA256_RSA2048",
            "../test/data/testkey_rsa2048.pem",
            "temp_vbmeta_digest.img",
        );
        let mut ops = create_avb_ops(&mut mock_data);
        let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
        let suffix = b"_a\0".as_ptr() as *const c_char;
        let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

        let res = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        );
        assert_eq!(res, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());

        let mut digest_sha256 = [0u8; 32];
        avb_slot_verify_data_calculate_vbmeta_digest(
            out_data,
            AvbDigestType::Sha256 as u32,
            digest_sha256.as_mut_ptr(),
        );
        assert_ne!(digest_sha256, [0u8; 32]);

        let mut digest_sha512 = [0u8; 64];
        avb_slot_verify_data_calculate_vbmeta_digest(
            out_data,
            AvbDigestType::Sha512 as u32,
            digest_sha512.as_mut_ptr(),
        );
        assert_ne!(digest_sha512, [0u8; 64]);

        avb_slot_verify_data_free(out_data);
        out_data = std::ptr::null_mut();

        // 2. Test manage_hashtree_error_mode
        // A. Without AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION (0)
        let res = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data,
        );
        assert_eq!(res, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());
        assert_eq!(
            (*out_data).resolved_hashtree_error_mode,
            AvbHashtreeErrorMode::Restart
        );
        avb_slot_verify_data_free(out_data);
        out_data = std::ptr::null_mut();

        // B. With AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION
        let res_corruption = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data,
        );
        assert_eq!(res_corruption, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());
        assert_eq!(
            (*out_data).resolved_hashtree_error_mode,
            AvbHashtreeErrorMode::Eio
        );
        avb_slot_verify_data_free(out_data);
        out_data = std::ptr::null_mut();

        // C. Call again without corruption flag. Since persistent value has the digest, it resolved to Eio!
        let res_again = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data,
        );
        assert_eq!(res_again, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());
        assert_eq!(
            (*out_data).resolved_hashtree_error_mode,
            AvbHashtreeErrorMode::Eio
        );
        avb_slot_verify_data_free(out_data);

        // D. Call with a DIFFERENT vbmeta image. It should reset and resolve to Restart
        let (mut mock_data2, _vbmeta_bytes2) = setup_basic_verify_test(
            "SHA256_RSA4096",
            "../test/data/testkey_rsa4096.pem",
            "temp_vbmeta_digest2.img",
        );
        // Copy persistent values from previous mock_data to mock_data2
        mock_data2.persistent_values = mock_data.persistent_values.clone();
        let mut ops2 = create_avb_ops(&mut mock_data2);
        let mut out_data2: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res_diff = avb_slot_verify(
            &mut ops2,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data2,
        );
        assert_eq!(res_diff, AvbSlotVerifyResult::Ok);
        assert!(!out_data2.is_null());
        assert_eq!(
            (*out_data2).resolved_hashtree_error_mode,
            AvbHashtreeErrorMode::Restart
        );
        avb_slot_verify_data_free(out_data2);

        // E. Call with read persistent value failure
        mock_data.read_persistent_failure = Some(AvbIOResult::Io);
        let mut out_data3: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res_fail = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data3,
        );
        assert_eq!(res_fail, AvbSlotVerifyResult::Io);
        assert!(out_data3.is_null());
        mock_data.read_persistent_failure = None; // Reset it
    }
}

#[test]
fn test_verification_disabled_and_requested_partitions() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
    use crate::{
        AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE,
        AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED,
    };
    use core::ffi::CStr;

    let vbmeta_bytes = run_avbtool_make_vbmeta_with_flags(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_disabled.img",
        AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED,
    );

    let header_ptr = vbmeta_bytes.as_ptr() as *const crate::vbmeta::AvbVBMetaImageHeader;
    let mut header = unsafe { core::mem::zeroed::<crate::vbmeta::AvbVBMetaImageHeader>() };
    unsafe {
        crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order(header_ptr, &mut header);
    }
    let flags_val = header.flags;
    println!("DEBUG: vbmeta header flags = {}", flags_val);

    let mut mock_data = MockOpsData::new();
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );

    let boot_bytes = vec![0x33u8; 1024];
    mock_data
        .partitions
        .insert("boot_a".to_string(), boot_bytes.clone());

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        assert_eq!((*out_data).num_loaded_partitions, 1);
        let part = &*(*out_data).loaded_partitions;
        assert_eq!(CStr::from_ptr(part.partition_name).to_bytes(), b"boot");
        assert_eq!(part.data_size, 1024);
        assert_eq!(
            core::slice::from_raw_parts(part.data, 1024),
            boot_bytes.as_slice()
        );
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_vbmeta_header_validation_errors() {
    use crate::vbmeta::{avb_vbmeta_image_verify, AvbVBMetaImageHeader, AvbVBMetaVerifyResult};
    use core::ptr;

    let (_mock_data, vbmeta_bytes_orig) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_errors.img",
    );

    unsafe {
        // 1. Release string not NUL terminated
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).release_string = [0x41; 48];
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 2. Hash not entirely in auxiliary block (out of bounds)
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).hash_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 3. Signature not entirely in auth block
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).signature_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 4. Public key not entirely in aux block
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).public_key_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 5. Embedded hash has wrong size
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        // Algorithm is SHA256 (32 bytes), set hash_size to 10
        (*header_ptr).hash_size = 10u64.to_be();
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 6. Boot image size overflow
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        // Must be a multiple of 64 (0xffff_ffff_ffff_ffc0)
        (*header_ptr).authentication_data_block_size = 0xffff_ffff_ffff_ffc0u64.to_be();
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 7. Boot image size mismatch with length
        let vbmeta_bytes = vbmeta_bytes_orig.clone();
        let res = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len() - 10,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 7.5. Address space wrap-around overflow check
        let res_wrap = avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            usize::MAX,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(res_wrap, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 8. avb_vbmeta_image_header_to_host_byte_order null check
        use crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order;
        let mut dest_header = core::mem::zeroed::<AvbVBMetaImageHeader>();
        avb_vbmeta_image_header_to_host_byte_order(ptr::null(), &mut dest_header);
    }
}

#[test]
fn test_unsigned_vbmeta() {
    use crate::vbmeta::{avb_vbmeta_image_verify, AvbVBMetaVerifyResult};
    use core::ptr;

    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            "temp_unsigned.img",
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success());

    let vbmeta_bytes = std::fs::read("temp_unsigned.img").unwrap();
    let _ = std::fs::remove_file("temp_unsigned.img");

    let res = unsafe {
        avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(res, AvbVBMetaVerifyResult::OkNotSigned);
}

#[test]
fn test_sha512_rsa_vbmeta_verification() {
    use crate::vbmeta::{avb_vbmeta_image_verify, AvbVBMetaVerifyResult};
    use core::ptr;

    let (_mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA512_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_sha512.img",
    );

    let res = unsafe {
        avb_vbmeta_image_verify(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(res, AvbVBMetaVerifyResult::Ok);
}

#[test]
fn test_descriptor_properties() {
    use crate::descriptor::{avb_property_lookup, avb_property_lookup_uint64};
    use std::ffi::CStr;

    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            "temp_prop_test.img",
            "--prop",
            "my_key:my_val",
            "--prop",
            "lowercase_hex:0xabcdef12",
            "--prop",
            "uppercase_hex:0xABCDEF12",
            "--prop",
            "decimal_val:12345678",
            "--prop",
            "empty_val:",
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success());

    let mut vbmeta_bytes = std::fs::read("temp_prop_test.img").unwrap();
    let _ = std::fs::remove_file("temp_prop_test.img");

    unsafe {
        // 1. Success lookup my_key
        let mut val_size = 0;
        let val_ptr = avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"my_key\0".as_ptr() as *const core::ffi::c_char,
            6,
            &mut val_size,
        );
        assert!(!val_ptr.is_null());
        assert_eq!(val_size, 6);
        assert_eq!(CStr::from_ptr(val_ptr).to_str().unwrap(), "my_val");

        // 2. Lookup nonexistent key
        let mut val_size = 0;
        let val_ptr = avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"nonexistent\0".as_ptr() as *const core::ffi::c_char,
            11,
            &mut val_size,
        );
        assert!(val_ptr.is_null());
        assert_eq!(val_size, 0);

        // 3. avb_property_lookup_uint64 tests
        let mut out_val = 0;
        let ok = avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"lowercase_hex\0".as_ptr() as *const core::ffi::c_char,
            13,
            &mut out_val,
        );
        assert!(ok);
        assert_eq!(out_val, 0xabcdef12);

        let ok = avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"uppercase_hex\0".as_ptr() as *const core::ffi::c_char,
            13,
            &mut out_val,
        );
        assert!(ok);
        assert_eq!(out_val, 0xABCDEF12);

        let ok = avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"decimal_val\0".as_ptr() as *const core::ffi::c_char,
            11,
            &mut out_val,
        );
        assert!(ok);
        assert_eq!(out_val, 12345678);

        // 4. Trigger "No terminating NUL byte in key"
        // Let's find the property descriptor in the bytes and corrupt it.
        let key_bytes = b"my_key\0";
        let mut key_offset = 0;
        for i in 0..(vbmeta_bytes.len() - key_bytes.len()) {
            if &vbmeta_bytes[i..(i + key_bytes.len())] == key_bytes {
                key_offset = i;
                break;
            }
        }
        assert!(key_offset > 0);

        // The property descriptor struct starts 16 bytes before the key in the auxiliary block?
        // Wait, in AvbPropertyDescriptor structure:
        // parent_descriptor (tag: 8, num_bytes_following: 8) = 16 bytes.
        // key_num_bytes: 8 bytes.
        // value_num_bytes: 8 bytes.
        // So the struct has size 32 bytes.
        // And key starts immediately after the struct (at offset 32).
        // So the struct starts exactly 32 bytes before the key!
        let desc_offset = key_offset - 32;
        // Let's modify key_num_bytes (which is at offset 16 of the struct, so desc_offset + 16).
        // Let's read it first:
        let original_key_len = u64::from_be_bytes(
            vbmeta_bytes[desc_offset + 16..desc_offset + 24]
                .try_into()
                .unwrap(),
        );
        assert_eq!(original_key_len, 6);
        // Let's corrupt it to 7! Since the 7th byte after key start is 'm' of "my_val" (not NUL),
        // it will fail the terminating NUL byte check!
        let corrupted_key_len = 7u64.to_be_bytes();
        vbmeta_bytes[desc_offset + 16..desc_offset + 24].copy_from_slice(&corrupted_key_len);

        // Now lookup should fail/warn and return null
        let mut val_size = 0;
        let val_ptr = avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"my_key\0".as_ptr() as *const core::ffi::c_char,
            6,
            &mut val_size,
        );
        assert!(val_ptr.is_null());
    }
}

#[test]
fn test_descriptor_iterator_validation_failures() {
    use crate::descriptor::{
        AvbChainPartitionDescriptor, AvbHashDescriptor, AvbHashtreeDescriptor,
        AvbKernelCmdlineDescriptor, AvbPropertyDescriptor, DescriptorIterator,
    };
    use crate::descriptor::{
        AVB_DESCRIPTOR_TAG_CHAIN_PARTITION, AVB_DESCRIPTOR_TAG_HASH, AVB_DESCRIPTOR_TAG_HASHTREE,
        AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE, AVB_DESCRIPTOR_TAG_PROPERTY,
    };

    // 1. Property key/value not NUL-terminated
    {
        // 40 bytes total (32 bytes AvbPropertyDescriptor, 8 bytes key/val)
        let mut buf = vec![0u8; 40];
        // tag
        buf[0..8].copy_from_slice(&AVB_DESCRIPTOR_TAG_PROPERTY.to_be_bytes());
        // num_bytes_following = 24
        buf[8..15].copy_from_slice(&24u64.to_be_bytes()[0..7]);
        buf[15] = 24;

        unsafe {
            let prop = buf.as_mut_ptr() as *mut AvbPropertyDescriptor;
            (*prop).key_num_bytes = 3u64.to_be();
            (*prop).value_num_bytes = 3u64.to_be();
        }
        // Key at 32: b"abc\0" (ends at 35)
        buf[32..36].copy_from_slice(b"abc\0");
        // Value at 36: b"def\0" (ends at 39)
        buf[36..40].copy_from_slice(b"def\0");

        // Key not NUL-terminated
        buf[35] = b'x';
        let mut iter = DescriptorIterator::new(&buf);
        assert_eq!(
            iter.next().unwrap().unwrap_err(),
            "Key is not NUL-terminated"
        );
    }

    // 2. Hashtree descriptor contents overflow
    {
        // 184 bytes total (16 desc header, 168 bytes payload size)
        let mut buf = vec![0u8; 184];
        buf[0..8].copy_from_slice(&AVB_DESCRIPTOR_TAG_HASHTREE.to_be_bytes());
        // num_bytes_following = 168
        buf[8..15].copy_from_slice(&168u64.to_be_bytes()[0..7]);
        buf[15] = 168;

        unsafe {
            let tree = buf.as_mut_ptr() as *mut AvbHashtreeDescriptor;
            (*tree).partition_name_len = 10u32.to_be();
            (*tree).salt_len = 10u32.to_be();
            (*tree).root_digest_len = 10u32.to_be();
        }
        let mut iter = DescriptorIterator::new(&buf);
        assert_eq!(
            iter.next().unwrap().unwrap_err(),
            "Hashtree descriptor contents overflow"
        );
    }

    // 3. Hash descriptor contents overflow
    {
        // 136 bytes total (16 desc header, 120 bytes payload size)
        let mut buf = vec![0u8; 136];
        buf[0..8].copy_from_slice(&AVB_DESCRIPTOR_TAG_HASH.to_be_bytes());
        // num_bytes_following = 120
        buf[8..15].copy_from_slice(&120u64.to_be_bytes()[0..7]);
        buf[15] = 120;

        unsafe {
            let hash = buf.as_mut_ptr() as *mut AvbHashDescriptor;
            (*hash).partition_name_len = 10u32.to_be();
            (*hash).salt_len = 10u32.to_be();
            (*hash).digest_len = 10u32.to_be();
        }
        let mut iter = DescriptorIterator::new(&buf);
        assert_eq!(
            iter.next().unwrap().unwrap_err(),
            "Hash descriptor contents overflow"
        );
    }

    // 4. Kernel cmdline descriptor contents overflow
    {
        // 24 bytes total (16 desc header, 8 bytes payload size)
        let mut buf = vec![0u8; 24];
        buf[0..8].copy_from_slice(&AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be_bytes());
        // num_bytes_following = 8
        buf[8..15].copy_from_slice(&8u64.to_be_bytes()[0..7]);
        buf[15] = 8;

        unsafe {
            let cmd = buf.as_mut_ptr() as *mut AvbKernelCmdlineDescriptor;
            (*cmd).kernel_cmdline_length = 20u32.to_be();
        }
        let mut iter = DescriptorIterator::new(&buf);
        assert_eq!(
            iter.next().unwrap().unwrap_err(),
            "Kernel cmdline descriptor contents overflow"
        );
    }

    // 5. Chain partition descriptor contents overflow
    {
        // 96 bytes total (16 desc header, 80 bytes payload size)
        let mut buf = vec![0u8; 96];
        buf[0..8].copy_from_slice(&AVB_DESCRIPTOR_TAG_CHAIN_PARTITION.to_be_bytes());
        // num_bytes_following = 80
        buf[8..15].copy_from_slice(&80u64.to_be_bytes()[0..7]);
        buf[15] = 80;

        unsafe {
            let chain = buf.as_mut_ptr() as *mut AvbChainPartitionDescriptor;
            (*chain).partition_name_len = 10u32.to_be();
            (*chain).public_key_len = 20u32.to_be();
        }
        let mut iter = DescriptorIterator::new(&buf);
        assert_eq!(
            iter.next().unwrap().unwrap_err(),
            "Chain partition descriptor contents overflow"
        );
    }
}

#[test]
fn test_extreme_partition_size_oom_or_invalid_metadata() {
    let vbmeta_bytes = run_avbtool_make_vbmeta_with_flags(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_oom.img",
        2, // AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED
    );
    let mut mock_data = MockOpsData::new();
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
    mock_data.is_key_trusted = true;
    // Override boot partition size to a massive value (100 Petabytes) to force OOM or InvalidMetadata.
    mock_data
        .partition_size_overrides
        .insert("boot_a".to_string(), 100 * 1024 * 1024 * 1024 * 1024 * 1024);

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    // It must return Oom or InvalidMetadata, and must NOT panic.
    assert!(res == AvbSlotVerifyResult::Oom || res == AvbSlotVerifyResult::InvalidMetadata);
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}

#[test]
fn test_requested_partition_not_in_vbmeta_missing() {
    let (mut mock_data, _vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_missing.img",
    );
    // Request a partition "missing" that does not exist in mock_data.partitions.
    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"missing\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    // The C version returns OK because "missing" has no descriptor, so it is ignored.
    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        assert_eq!(d.num_loaded_partitions, 0);
        avb_slot_verify_data_free(out_data);
    }
}
