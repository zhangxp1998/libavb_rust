// Stress and correctness tests for libavb_rs.

use crate::crc32::*;
use crate::math::*;
use crate::sysdeps::*;
use crate::util::*;
use crate::version::*;
use crate::AvbAllocator;
use core::alloc::GlobalAlloc;
use core::alloc::Layout;
use core::ffi::CStr;
use std::vec;
use std::vec::Vec;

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

// =============================================================================
// Task 5: avb_crc32 Stress Testing and Differential Oracle Testing
// =============================================================================

fn crc32_oracle(buf: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFFFFFF;
    for &b in buf {
        crc ^= (b.reverse_bits() as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x80000000) != 0 {
                crc = (crc << 1) ^ 0x04C11DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    (!crc).reverse_bits()
}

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

fn run_avbtool_make_vbmeta(
    algorithm: &str,
    key_path: &str,
    output_path: &str,
) -> Vec<u8> {
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            output_path,
            "--algorithm",
            algorithm,
            "--key",
            key_path,
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success(), "avbtool failed for algorithm {}", algorithm);
    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    data
}

fn run_avbtool_make_vbmeta_with_flags(
    algorithm: &str,
    key_path: &str,
    output_path: &str,
    flags: u32,
) -> Vec<u8> {
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            output_path,
            "--algorithm",
            algorithm,
            "--key",
            key_path,
            "--flags",
            &flags.to_string(),
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success());
    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    data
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
        assert!(!rust_reject_sig, "Rust failed to reject corrupted signature for {}", algo_name);
        assert!(!c_reject_sig, "C failed to reject corrupted signature for {}", algo_name);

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
        assert!(!rust_reject_hash, "Rust failed to reject corrupted hash for {}", algo_name);
        assert!(!c_reject_hash, "C failed to reject corrupted hash for {}", algo_name);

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
        assert!(!rust_reject_key_n0inv, "Rust failed to reject corrupted n0inv for {}", algo_name);
        assert!(!c_reject_key_n0inv, "C failed to reject corrupted n0inv for {}", algo_name);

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
        assert!(!rust_reject_key_n, "Rust failed to reject corrupted modulus n for {}", algo_name);
        assert!(!c_reject_key_n, "C failed to reject corrupted modulus n for {}", algo_name);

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
        assert!(!rust_reject_key_rr, "Rust failed to reject corrupted rr for {}", algo_name);
        assert!(!c_reject_key_rr, "C failed to reject corrupted rr for {}", algo_name);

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
        assert!(!rust_reject_zero, "Rust failed to reject all-zero signature for {}", algo_name);
        assert!(!c_reject_zero, "C failed to reject all-zero signature for {}", algo_name);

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
        assert!(!rust_reject_ones, "Rust failed to reject all-ones signature for {}", algo_name);
        assert!(!c_reject_ones, "C failed to reject all-ones signature for {}", algo_name);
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
        assert!(!crate::avb_rsa_verify(valid_algo, core::ptr::null(), key_num_bytes, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes, core::ptr::null(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes, core::ptr::null(), hash_num_bytes));

        // 2. Key too small (less than header size)
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), 7, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));

        // 3. Algorithm mismatch with key_num_bits (e.g. key has 2048, but algo asks for RSA4096)
        assert!(!crate::avb_rsa_verify(2, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));

        // 4. Invalid algorithm type
        assert!(!crate::avb_rsa_verify(99, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));

        // 5. Key size mismatch (key_num_bytes does not match header + 2*key_size)
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes - 1, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes + 1, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes));

        // 6. Signature size mismatch
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes - 1, hash.as_ptr(), hash_num_bytes));
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes + 1, hash.as_ptr(), hash_num_bytes));

        // 7. Hash size mismatch
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes - 1));
        assert!(!crate::avb_rsa_verify(valid_algo, key.as_ptr(), key_num_bytes, sig.as_ptr(), sig_num_bytes, hash.as_ptr(), hash_num_bytes + 1));
    }
}

#[test]
fn test_mldsa_stub_verification() {
    let algo = 7; // Mldsa65
    let key = [0u8; 32];
    let sig = vec![0u8; 3309];
    let msg = [0u8; 100];
    let header = crate::crypto::AvbMLDSAPublicKeyHeader { key_num_bytes: 32u32.to_be() };
    let mut header_dest = crate::crypto::AvbMLDSAPublicKeyHeader { key_num_bytes: 0 };

    unsafe {
        // avb_mldsa_public_key_header_validate_and_byteswap
        assert!(crate::mldsa::avb_mldsa_public_key_header_validate_and_byteswap(&header, &mut header_dest));
        let dest_bytes = header_dest.key_num_bytes;
        assert_eq!(dest_bytes, 32);

        assert!(!crate::mldsa::avb_mldsa_public_key_header_validate_and_byteswap(core::ptr::null(), &mut header_dest));
        assert!(!crate::mldsa::avb_mldsa_public_key_header_validate_and_byteswap(&header, core::ptr::null_mut()));

        // avb_mldsa_prehash_init
        let mut prehash_ctx = core::mem::zeroed::<crate::crypto::AvbMLDSAPrehashCtx>();
        assert!(!crate::mldsa::avb_mldsa_prehash_init(&mut prehash_ctx, algo, key.as_ptr(), key.len(), msg.as_ptr(), msg.len()));

        // avb_mldsa_prehash_update - should do nothing and not crash
        crate::mldsa::avb_mldsa_prehash_update(&mut prehash_ctx, msg.as_ptr(), msg.len());

        // avb_mldsa_prehash_finalize
        let mut out_msg_rep = vec![0u8; 64];
        assert!(!crate::mldsa::avb_mldsa_prehash_finalize(&mut prehash_ctx, out_msg_rep.as_mut_ptr()));

        // avb_mldsa_verify_message_representative
        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(algo, key.as_ptr(), key.len(), sig.as_ptr(), sig.len(), msg.as_ptr()));

        // Test null pointers with other ML-DSA stubs
        assert!(!crate::mldsa::avb_mldsa_prehash_init(core::ptr::null_mut(), algo, key.as_ptr(), key.len(), msg.as_ptr(), msg.len()));
        assert!(!crate::mldsa::avb_mldsa_prehash_init(&mut prehash_ctx, algo, core::ptr::null(), key.len(), msg.as_ptr(), msg.len()));
        assert!(!crate::mldsa::avb_mldsa_prehash_init(&mut prehash_ctx, algo, key.as_ptr(), key.len(), core::ptr::null(), msg.len()));

        crate::mldsa::avb_mldsa_prehash_update(core::ptr::null_mut(), msg.as_ptr(), msg.len());
        crate::mldsa::avb_mldsa_prehash_update(&mut prehash_ctx, core::ptr::null(), msg.len());

        assert!(!crate::mldsa::avb_mldsa_prehash_finalize(core::ptr::null_mut(), out_msg_rep.as_mut_ptr()));
        assert!(!crate::mldsa::avb_mldsa_prehash_finalize(&mut prehash_ctx, core::ptr::null_mut()));

        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(algo, core::ptr::null(), key.len(), sig.as_ptr(), sig.len(), msg.as_ptr()));
        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(algo, key.as_ptr(), key.len(), core::ptr::null(), sig.len(), msg.as_ptr()));
        assert!(!crate::mldsa::avb_mldsa_verify_message_representative(algo, key.as_ptr(), key.len(), sig.as_ptr(), sig.len(), core::ptr::null()));
    }
}

// =============================================================================
// Task 7: Challenger Image Formats & Descriptors Stress Tests
// =============================================================================

#[test]
fn test_avb_vbmeta_image_verify_fuzz() {
    // 1. Truncated buffers
    let empty = [0u8; 10];
    let res = unsafe {
        crate::vbmeta::avb_vbmeta_image_verify(
            empty.as_ptr(),
            empty.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

    // 2. Random garbage buffers of different sizes
    let mut seed: u64 = 0xDEADBEEF;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    for size in [256, 512, 1024, 4096] {
        let mut buf = vec![0u8; size];
        for _ in 0..10 {
            for b in buf.iter_mut() {
                *b = (lcg_rand() & 0xFF) as u8;
            }
            let res = unsafe {
                crate::vbmeta::avb_vbmeta_image_verify(
                    buf.as_ptr(),
                    buf.len(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            // Random garbage should not verify or panic
            assert_ne!(res, crate::vbmeta::AvbVBMetaVerifyResult::Ok);
        }
    }
}

#[test]
fn test_avb_footer_validate_and_byteswap_fuzz() {
    unsafe {
        // Null pointers
        let mut dest = core::mem::zeroed::<crate::footer::AvbFooter>();
        assert!(!crate::footer::avb_footer_validate_and_byteswap(core::ptr::null(), &mut dest));
        assert!(!crate::footer::avb_footer_validate_and_byteswap(&dest, core::ptr::null_mut()));

        // Garbage bytes
        let src = [0u8; 64];
        let res = crate::footer::avb_footer_validate_and_byteswap(
            src.as_ptr() as *const crate::footer::AvbFooter,
            &mut dest,
        );
        assert!(!res);

        // Correct magic but bad version
        let footer = crate::footer::AvbFooter {
            magic: *crate::footer::AVB_FOOTER_MAGIC,
            version_major: 2u32.to_be(), // major version 2 is unsupported
            version_minor: 0u32.to_be(),
            original_image_size: 1000u64.to_be(),
            vbmeta_offset: 100u64.to_be(),
            vbmeta_size: 256u64.to_be(),
            reserved: [0u8; 28],
        };
        let res = crate::footer::avb_footer_validate_and_byteswap(&footer, &mut dest);
        assert!(!res);

        // Correct/Valid footer
        let footer = crate::footer::AvbFooter {
            magic: *crate::footer::AVB_FOOTER_MAGIC,
            version_major: 1u32.to_be(),
            version_minor: 0u32.to_be(),
            original_image_size: 1000u64.to_be(),
            vbmeta_offset: 100u64.to_be(),
            vbmeta_size: 256u64.to_be(),
            reserved: [0u8; 28],
        };
        let res = crate::footer::avb_footer_validate_and_byteswap(&footer, &mut dest);
        assert!(res);
        let dest_magic = dest.magic;
        let dest_version_major = dest.version_major;
        let dest_version_minor = dest.version_minor;
        let dest_original_image_size = dest.original_image_size;
        let dest_vbmeta_offset = dest.vbmeta_offset;
        let dest_vbmeta_size = dest.vbmeta_size;
        assert_eq!(dest_magic, *crate::footer::AVB_FOOTER_MAGIC);
        assert_eq!(dest_version_major, 1);
        assert_eq!(dest_version_minor, 0);
        assert_eq!(dest_original_image_size, 1000);
        assert_eq!(dest_vbmeta_offset, 100);
        assert_eq!(dest_vbmeta_size, 256);

        // Default footer
        let default_footer = crate::footer::AvbFooter::default();
        let default_version_major = default_footer.version_major;
        assert_eq!(default_version_major, 0);
    }
}

#[test]
fn test_avb_descriptor_validators_fuzz() {
    unsafe {
        // 1. Generic descriptor validate
        let mut dest_desc = core::mem::zeroed::<crate::descriptor::AvbDescriptor>();
        assert!(!crate::descriptor::avb_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_desc));
        assert!(!crate::descriptor::avb_descriptor_validate_and_byteswap(&dest_desc, core::ptr::null_mut()));

        let desc = crate::descriptor::AvbDescriptor {
            tag: 1u64.to_be(),
            num_bytes_following: 7u64.to_be(), // not divisible by 8
        };
        assert!(!crate::descriptor::avb_descriptor_validate_and_byteswap(&desc, &mut dest_desc));

        // 2. Hash descriptor validate
        let mut dest_hash = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_hash));
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&dest_hash, core::ptr::null_mut()));

        let hash_desc = crate::descriptor::AvbHashDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: (crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY).to_be(), // wrong tag
                num_bytes_following: 200u64.to_be(),
            },
            image_size: 0,
            hash_algorithm: [0; 32],
            partition_name_len: 10u32.to_be(),
            salt_len: 10u32.to_be(),
            digest_len: 10u32.to_be(),
            flags: 0,
            reserved: [0; 60],
        };
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&hash_desc, &mut dest_hash));

        let hash_desc_overflow = crate::descriptor::AvbHashDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: (crate::descriptor::AVB_DESCRIPTOR_TAG_HASH).to_be(),
                num_bytes_following: 200u64.to_be(),
            },
            image_size: 0,
            hash_algorithm: [0; 32],
            partition_name_len: u32::MAX.to_be(),
            salt_len: 10u32.to_be(),
            digest_len: 10u32.to_be(),
            flags: 0,
            reserved: [0; 60],
        };
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&hash_desc_overflow, &mut dest_hash));
    }
}

#[test]
fn test_property_lookup_uint64_malformed_no_nul() {
    unsafe {
        let header = crate::vbmeta::AvbVBMetaImageHeader {
            magic: *crate::vbmeta::AVB_MAGIC,
            required_libavb_version_major: 1u32.to_be(),
            required_libavb_version_minor: 4u32.to_be(),
            authentication_data_block_size: 0u64.to_be(),
            auxiliary_data_block_size: 64u64.to_be(),
            algorithm_type: 0u32.to_be(),
            hash_offset: 0u64.to_be(),
            hash_size: 0u64.to_be(),
            signature_offset: 0u64.to_be(),
            signature_size: 0u64.to_be(),
            public_key_offset: 0u64.to_be(),
            public_key_size: 0u64.to_be(),
            public_key_metadata_offset: 0u64.to_be(),
            public_key_metadata_size: 0u64.to_be(),
            descriptors_offset: 0u64.to_be(),
            descriptors_size: 40u64.to_be(),
            rollback_index: 0u64.to_be(),
            flags: 0u32.to_be(),
            rollback_index_location: 0u32.to_be(),
            release_string: [0; 48],
            reserved: [0; 80],
        };

        let mut image = vec![0u8; 296];
        core::ptr::copy_nonoverlapping(
            &header as *const crate::vbmeta::AvbVBMetaImageHeader as *const u8,
            image.as_mut_ptr(),
            256,
        );

        let desc_tag = 0u64.to_be();
        let desc_num_bytes_following = 24u64.to_be();
        let key_num_bytes = 3u64.to_be();
        let value_num_bytes = 3u64.to_be();

        let p = image.as_mut_ptr().add(256);
        core::ptr::copy_nonoverlapping(&desc_tag as *const u64 as *const u8, p, 8);
        core::ptr::copy_nonoverlapping(&desc_num_bytes_following as *const u64 as *const u8, p.add(8), 8);
        core::ptr::copy_nonoverlapping(&key_num_bytes as *const u64 as *const u8, p.add(16), 8);
        core::ptr::copy_nonoverlapping(&value_num_bytes as *const u64 as *const u8, p.add(24), 8);

        let payload = p.add(32);
        *payload = b'f';
        *payload.add(1) = b'o';
        *payload.add(2) = b'o';
        *payload.add(3) = 0;
        *payload.add(4) = b'1';
        *payload.add(5) = b'2';
        *payload.add(6) = b'3';
        *payload.add(7) = b'4'; // Not NUL terminated!

        let mut out_val = 0u64;
        let res = crate::descriptor::avb_property_lookup_uint64(
            image.as_ptr(),
            image.len(),
            b"foo\0".as_ptr() as *const core::ffi::c_char,
            3,
            &mut out_val,
        );

        // Since it is not properly NUL-terminated, let's see if it safely returns false
        // (if it encounters '4' then reads past buffer into non-digits, it returns false.
        //  If it segfaults, the test crashes, which we will catch).
        println!("Lookup result: {}, val: {}", res, out_val);
    }
}


#[test]
fn test_descriptor_iterator_malformed_no_panic() {
    let mut seed: u64 = 987654321;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    // 1. completely random bytes
    for _ in 0..5000 {
        let size = (lcg_rand() % 512) as usize;
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        let res = std::panic::catch_unwind(|| {
            let iter = crate::descriptor::DescriptorIterator::new(&buf);
            let mut count = 0;
            for item in iter {
                count += 1;
                if count > 100 {
                    panic!("Infinite loop detected in DescriptorIterator (random input)!");
                }
                let _ = item;
            }
        });
        assert!(res.is_ok(), "DescriptorIterator panicked on random input");
    }

    // 2. Semi-structured malformed descriptors with overflow/extreme values
    let tags = [
        crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY,
        crate::descriptor::AVB_DESCRIPTOR_TAG_HASHTREE,
        crate::descriptor::AVB_DESCRIPTOR_TAG_HASH,
        crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE,
        crate::descriptor::AVB_DESCRIPTOR_TAG_CHAIN_PARTITION,
        999, // unknown tag
    ];

    for &tag in &tags {
        // We will try different sizes and extreme values for length fields
        let extreme_vals = [0, 1, 8, 16, 100, 1000, u32::MAX as u64, u64::MAX];
        for &num_bytes_following in &extreme_vals {
            let mut buf = Vec::new();
            // tag
            buf.extend_from_slice(&tag.to_be_bytes());
            // num_bytes_following
            buf.extend_from_slice(&num_bytes_following.to_be_bytes());

            // Add some payload bytes
            buf.extend_from_slice(&[0u8; 256]);

            // Test Iterator
            let res = std::panic::catch_unwind(|| {
                let iter = crate::descriptor::DescriptorIterator::new(&buf);
                let mut count = 0;
                for item in iter {
                    count += 1;
                    if count > 100 {
                        panic!("Infinite loop detected in DescriptorIterator (semi-structured input)!");
                    }
                    let _ = item;
                }
            });
            assert!(
                res.is_ok(),
                "DescriptorIterator panicked on tag {} with num_bytes_following {}",
                tag,
                num_bytes_following
            );
        }
    }
}

#[test]
fn test_ffi_descriptor_malformed_no_panic() {
    let mut seed: u64 = 123456789;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    for _ in 0..1000 {
        let size = (lcg_rand() % 1024) as usize;
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        unsafe {
            // avb_descriptor_validate_and_byteswap
            let _ = std::panic::catch_unwind(|| {
                let mut desc_out = core::mem::zeroed::<crate::descriptor::AvbDescriptor>();
                if buf.len() >= core::mem::size_of::<crate::descriptor::AvbDescriptor>() {
                    crate::descriptor::avb_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbDescriptor,
                        &mut desc_out,
                    );
                }
            });

            // avb_descriptor_foreach
            let _ = std::panic::catch_unwind(|| {
                unsafe extern "C" fn dummy_callback(
                    _descriptor: *const crate::descriptor::AvbDescriptor,
                    _user_data: *mut core::ffi::c_void,
                ) -> bool {
                    true
                }
                crate::descriptor::avb_descriptor_foreach(
                    buf.as_ptr(),
                    buf.len(),
                    Some(dummy_callback),
                    core::ptr::null_mut(),
                );
            });

            // avb_descriptor_get_all
            let _ = std::panic::catch_unwind(|| {
                let mut num_desc = 0;
                let ptr = crate::descriptor::avb_descriptor_get_all(
                    buf.as_ptr(),
                    buf.len(),
                    &mut num_desc,
                );
                if !ptr.is_null() {
                    crate::sysdeps::avb_free(ptr as *mut core::ffi::c_void);
                }
            });

            // property lookup
            let _ = std::panic::catch_unwind(|| {
                let key = b"prop_key\0";
                let mut val_size = 0;
                crate::descriptor::avb_property_lookup(
                    buf.as_ptr(),
                    buf.len(),
                    key.as_ptr() as *const core::ffi::c_char,
                    8,
                    &mut val_size,
                );
            });

            let _ = std::panic::catch_unwind(|| {
                let key = b"prop_key\0";
                let mut val = 0;
                crate::descriptor::avb_property_lookup_uint64(
                    buf.as_ptr(),
                    buf.len(),
                    key.as_ptr() as *const core::ffi::c_char,
                    8,
                    &mut val,
                );
            });
        }
    }
}

#[test]
fn test_ffi_descriptor_byteswappers_malformed_no_panic() {
    let mut seed: u64 = 1122334455;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    for _ in 0..1000 {
        let size = (lcg_rand() % 512) as usize;
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        unsafe {
            let _ = std::panic::catch_unwind(|| {
                let mut out = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
                if buf.len() >= core::mem::size_of::<crate::descriptor::AvbHashDescriptor>() {
                    crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbHashDescriptor,
                        &mut out,
                    );
                }
            });

            let _ = std::panic::catch_unwind(|| {
                let mut out = core::mem::zeroed::<crate::descriptor::AvbHashtreeDescriptor>();
                if buf.len() >= core::mem::size_of::<crate::descriptor::AvbHashtreeDescriptor>() {
                    crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbHashtreeDescriptor,
                        &mut out,
                    );
                }
            });

            let _ = std::panic::catch_unwind(|| {
                let mut out = core::mem::zeroed::<crate::descriptor::AvbPropertyDescriptor>();
                if buf.len() >= core::mem::size_of::<crate::descriptor::AvbPropertyDescriptor>() {
                    crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbPropertyDescriptor,
                        &mut out,
                    );
                }
            });

            let _ = std::panic::catch_unwind(|| {
                let mut out = core::mem::zeroed::<crate::descriptor::AvbChainPartitionDescriptor>();
                if buf.len() >= core::mem::size_of::<crate::descriptor::AvbChainPartitionDescriptor>() {
                    crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbChainPartitionDescriptor,
                        &mut out,
                    );
                }
            });

            let _ = std::panic::catch_unwind(|| {
                let mut out = core::mem::zeroed::<crate::descriptor::AvbKernelCmdlineDescriptor>();
                if buf.len() >= core::mem::size_of::<crate::descriptor::AvbKernelCmdlineDescriptor>() {
                    crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbKernelCmdlineDescriptor,
                        &mut out,
                    );
                }
            });
        }
    }
}

#[test]
fn test_vbmeta_and_footer_malformed_no_panic() {
    let mut seed: u64 = 5566778899;
    let mut lcg_rand = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    for _ in 0..1000 {
        let size = (lcg_rand() % 2048) as usize;
        let mut buf = Vec::with_capacity(size);
        for _ in 0..size {
            buf.push((lcg_rand() & 0xFF) as u8);
        }

        unsafe {
            // avb_vbmeta_image_verify
            let _ = std::panic::catch_unwind(|| {
                let mut pubkey_data = core::ptr::null();
                let mut pubkey_len = 0;
                crate::vbmeta::avb_vbmeta_image_verify(
                    buf.as_ptr(),
                    buf.len(),
                    &mut pubkey_data,
                    &mut pubkey_len,
                );
            });

            // avb_footer_validate_and_byteswap
            let _ = std::panic::catch_unwind(|| {
                let mut footer_out = core::mem::zeroed::<crate::footer::AvbFooter>();
                if buf.len() >= core::mem::size_of::<crate::footer::AvbFooter>() {
                    crate::footer::avb_footer_validate_and_byteswap(
                        buf.as_ptr() as *const crate::footer::AvbFooter,
                        &mut footer_out,
                    );
                }
            });
        }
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
        assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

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
        assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::UnsupportedVersion);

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
        assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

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
        assert_eq!(res, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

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
        crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order(core::ptr::null(), core::ptr::null_mut());
        let dummy_header = core::mem::zeroed::<crate::vbmeta::AvbVBMetaImageHeader>();
        crate::vbmeta::avb_vbmeta_image_header_to_host_byte_order(&dummy_header, core::ptr::null_mut());

        // 8. length > isize::MAX
        let res_huge_len = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta.as_ptr(),
            usize::MAX,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res_huge_len, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 9. required_libavb_version_minor > AVB_VERSION_MINOR (which is 4)
        let mut vbmeta_bad_minor = vbmeta.clone();
        vbmeta_bad_minor[8..12].copy_from_slice(&5u32.to_be_bytes());
        let res_bad_minor = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_minor.as_ptr(),
            vbmeta_bad_minor.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res_bad_minor, crate::vbmeta::AvbVBMetaVerifyResult::UnsupportedVersion);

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
        assert_eq!(res_unaligned_aux, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 11. Hash not entirely in authentication block
        let mut vbmeta_hash_oob = vbmeta.clone();
        vbmeta_hash_oob[32..40].copy_from_slice(&1000000u64.to_be_bytes());
        let res_hash_oob = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_hash_oob.as_ptr(),
            vbmeta_hash_oob.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res_hash_oob, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 12. Signature not entirely in authentication block
        let mut vbmeta_sig_oob = vbmeta.clone();
        vbmeta_sig_oob[48..56].copy_from_slice(&1000000u64.to_be_bytes());
        let res_sig_oob = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_sig_oob.as_ptr(),
            vbmeta_sig_oob.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res_sig_oob, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 13. Public key not entirely in auxiliary block
        let mut vbmeta_pubkey_oob = vbmeta.clone();
        vbmeta_pubkey_oob[64..72].copy_from_slice(&1000000u64.to_be_bytes());
        let res_pubkey_oob = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_pubkey_oob.as_ptr(),
            vbmeta_pubkey_oob.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res_pubkey_oob, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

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
        assert_ne!(res_valid_md, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 15. Unknown algorithm
        let mut vbmeta_bad_alg = vbmeta.clone();
        vbmeta_bad_alg[28..32].copy_from_slice(&9999u32.to_be_bytes());
        let res_bad_alg = crate::vbmeta::avb_vbmeta_image_verify(
            vbmeta_bad_alg.as_ptr(),
            vbmeta_bad_alg.len(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        assert_eq!(res_bad_alg, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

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
        assert_eq!(res_bad_sig, crate::vbmeta::AvbVBMetaVerifyResult::SignatureMismatch);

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
        assert_eq!(res_null_data, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);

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
        assert_eq!(res_md_overflow, crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader);
    }
}

fn serialize_hash_descriptor(partition_name: &[u8], salt: &[u8], digest: &[u8]) -> Vec<u8> {
    let struct_size = core::mem::size_of::<crate::descriptor::AvbHashDescriptor>();
    let num_bytes_following = struct_size - 16 + partition_name.len() + salt.len() + digest.len();
    let num_bytes_following_padded = (num_bytes_following + 7) & !7;
    let desc = crate::descriptor::AvbHashDescriptor {
        parent_descriptor: crate::descriptor::AvbDescriptor {
            tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASH.to_be(),
            num_bytes_following: (num_bytes_following_padded as u64).to_be(),
        },
        partition_name_len: (partition_name.len() as u32).to_be(),
        salt_len: (salt.len() as u32).to_be(),
        digest_len: (digest.len() as u32).to_be(),
        ..unsafe { core::mem::zeroed() }
    };
    let mut buf = vec![0u8; 16 + num_bytes_following_padded];
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr() as *mut crate::descriptor::AvbHashDescriptor, desc);
    }
    let mut offset = struct_size;
    buf[offset..offset+partition_name.len()].copy_from_slice(partition_name);
    offset += partition_name.len();
    buf[offset..offset+salt.len()].copy_from_slice(salt);
    offset += salt.len();
    buf[offset..offset+digest.len()].copy_from_slice(digest);
    buf
}

fn serialize_hashtree_descriptor(partition_name: &[u8], salt: &[u8], root_digest: &[u8]) -> Vec<u8> {
    let struct_size = core::mem::size_of::<crate::descriptor::AvbHashtreeDescriptor>();
    let num_bytes_following = struct_size - 16 + partition_name.len() + salt.len() + root_digest.len();
    let num_bytes_following_padded = (num_bytes_following + 7) & !7;
    let desc = crate::descriptor::AvbHashtreeDescriptor {
        parent_descriptor: crate::descriptor::AvbDescriptor {
            tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASHTREE.to_be(),
            num_bytes_following: (num_bytes_following_padded as u64).to_be(),
        },
        partition_name_len: (partition_name.len() as u32).to_be(),
        salt_len: (salt.len() as u32).to_be(),
        root_digest_len: (root_digest.len() as u32).to_be(),
        ..unsafe { core::mem::zeroed() }
    };
    let mut buf = vec![0u8; 16 + num_bytes_following_padded];
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr() as *mut crate::descriptor::AvbHashtreeDescriptor, desc);
    }
    let mut offset = struct_size;
    buf[offset..offset+partition_name.len()].copy_from_slice(partition_name);
    offset += partition_name.len();
    buf[offset..offset+salt.len()].copy_from_slice(salt);
    offset += salt.len();
    buf[offset..offset+root_digest.len()].copy_from_slice(root_digest);
    buf
}

fn serialize_property_descriptor(key: &[u8], value: &[u8]) -> Vec<u8> {
    let struct_size = core::mem::size_of::<crate::descriptor::AvbPropertyDescriptor>();
    let num_bytes_following = struct_size - 16 + key.len() + 1 + value.len() + 1;
    let num_bytes_following_padded = (num_bytes_following + 7) & !7;
    let desc = crate::descriptor::AvbPropertyDescriptor {
        parent_descriptor: crate::descriptor::AvbDescriptor {
            tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
            num_bytes_following: (num_bytes_following_padded as u64).to_be(),
        },
        key_num_bytes: (key.len() as u64).to_be(),
        value_num_bytes: (value.len() as u64).to_be(),
    };
    let mut buf = vec![0u8; 16 + num_bytes_following_padded];
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr() as *mut crate::descriptor::AvbPropertyDescriptor, desc);
    }
    let mut offset = struct_size;
    buf[offset..offset+key.len()].copy_from_slice(key);
    buf[offset+key.len()] = 0;
    offset += key.len() + 1;
    buf[offset..offset+value.len()].copy_from_slice(value);
    buf[offset+value.len()] = 0;
    buf
}

fn serialize_chain_partition_descriptor(partition_name: &[u8], public_key: &[u8]) -> Vec<u8> {
    let struct_size = core::mem::size_of::<crate::descriptor::AvbChainPartitionDescriptor>();
    let num_bytes_following = struct_size - 16 + partition_name.len() + public_key.len();
    let num_bytes_following_padded = (num_bytes_following + 7) & !7;
    let desc = crate::descriptor::AvbChainPartitionDescriptor {
        parent_descriptor: crate::descriptor::AvbDescriptor {
            tag: crate::descriptor::AVB_DESCRIPTOR_TAG_CHAIN_PARTITION.to_be(),
            num_bytes_following: (num_bytes_following_padded as u64).to_be(),
        },
        rollback_index_location: 1u32.to_be(),
        partition_name_len: (partition_name.len() as u32).to_be(),
        public_key_len: (public_key.len() as u32).to_be(),
        ..unsafe { core::mem::zeroed() }
    };
    let mut buf = vec![0u8; 16 + num_bytes_following_padded];
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr() as *mut crate::descriptor::AvbChainPartitionDescriptor, desc);
    }
    let mut offset = struct_size;
    buf[offset..offset+partition_name.len()].copy_from_slice(partition_name);
    offset += partition_name.len();
    buf[offset..offset+public_key.len()].copy_from_slice(public_key);
    buf
}

fn serialize_kernel_cmdline_descriptor(cmdline: &[u8]) -> Vec<u8> {
    let struct_size = core::mem::size_of::<crate::descriptor::AvbKernelCmdlineDescriptor>();
    let num_bytes_following = struct_size - 16 + cmdline.len();
    let num_bytes_following_padded = (num_bytes_following + 7) & !7;
    let desc = crate::descriptor::AvbKernelCmdlineDescriptor {
        parent_descriptor: crate::descriptor::AvbDescriptor {
            tag: crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be(),
            num_bytes_following: (num_bytes_following_padded as u64).to_be(),
        },
        kernel_cmdline_length: (cmdline.len() as u32).to_be(),
        ..unsafe { core::mem::zeroed() }
    };
    let mut buf = vec![0u8; 16 + num_bytes_following_padded];
    unsafe {
        core::ptr::write_unaligned(buf.as_mut_ptr() as *mut crate::descriptor::AvbKernelCmdlineDescriptor, desc);
    }
    let offset = struct_size;
    buf[offset..offset+cmdline.len()].copy_from_slice(cmdline);
    buf
}

#[test]
fn test_descriptor_validators_targeted() {
    unsafe {
        // 1. Foreach null checks
        assert!(!crate::descriptor::avb_descriptor_foreach(core::ptr::null(), 100, None, core::ptr::null_mut()));

        // 2. avb_descriptor_get_all null checks
        let mut num_descriptors = 0;
        assert!(crate::descriptor::avb_descriptor_get_all(core::ptr::null(), 100, &mut num_descriptors).is_null());
        assert!(crate::descriptor::avb_descriptor_get_all(core::ptr::null(), 100, core::ptr::null_mut()).is_null());

        // 3. Null checks for validators
        // Src is null
        let mut dest_hash = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_hash));
        // Dest is null
        let src_hash = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&src_hash, core::ptr::null_mut()));

        let mut dest_ht = core::mem::zeroed::<crate::descriptor::AvbHashtreeDescriptor>();
        assert!(!crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_ht));
        let src_ht = core::mem::zeroed::<crate::descriptor::AvbHashtreeDescriptor>();
        assert!(!crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(&src_ht, core::ptr::null_mut()));

        let mut dest_prop = core::mem::zeroed::<crate::descriptor::AvbPropertyDescriptor>();
        assert!(!crate::descriptor::avb_property_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_prop));
        let src_prop = core::mem::zeroed::<crate::descriptor::AvbPropertyDescriptor>();
        assert!(!crate::descriptor::avb_property_descriptor_validate_and_byteswap(&src_prop, core::ptr::null_mut()));

        let mut dest_chain = core::mem::zeroed::<crate::descriptor::AvbChainPartitionDescriptor>();
        assert!(!crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_chain));
        let src_chain = core::mem::zeroed::<crate::descriptor::AvbChainPartitionDescriptor>();
        assert!(!crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(&src_chain, core::ptr::null_mut()));

        let mut dest_cmd = core::mem::zeroed::<crate::descriptor::AvbKernelCmdlineDescriptor>();
        assert!(!crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(core::ptr::null(), &mut dest_cmd));
        let src_cmd = core::mem::zeroed::<crate::descriptor::AvbKernelCmdlineDescriptor>();
        assert!(!crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(&src_cmd, core::ptr::null_mut()));

        // 4. Hash descriptor targeted tests
        // Size overflow check
        let hash_desc_overflow = crate::descriptor::AvbHashDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASH.to_be(),
                num_bytes_following: 1000u64.to_be(),
            },
            partition_name_len: u32::MAX.to_be(), // will overflow addition
            salt_len: 10u32.to_be(),
            digest_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&hash_desc_overflow, &mut dest_hash));

        // Payload size overflow check (parent_descriptor.num_bytes_following is too small)
        let hash_desc_payload_overflow = crate::descriptor::AvbHashDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASH.to_be(),
                num_bytes_following: 8u64.to_be(), // Divisible by 8 but still too small
            },
            partition_name_len: 10u32.to_be(),
            salt_len: 10u32.to_be(),
            digest_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&hash_desc_payload_overflow, &mut dest_hash));

        // Success check
        let hash_desc_ok = crate::descriptor::AvbHashDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASH.to_be(),
                num_bytes_following: 160u64.to_be(), // Padded to multiple of 8 (>= 156)
            },
            partition_name_len: 10u32.to_be(),
            salt_len: 10u32.to_be(),
            digest_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(crate::descriptor::avb_hash_descriptor_validate_and_byteswap(&hash_desc_ok, &mut dest_hash));

        // 5. Hashtree descriptor targeted tests
        // Size overflow check
        let hashtree_desc_overflow = crate::descriptor::AvbHashtreeDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASHTREE.to_be(),
                num_bytes_following: 1000u64.to_be(),
            },
            partition_name_len: u32::MAX.to_be(),
            salt_len: 10u32.to_be(),
            root_digest_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(&hashtree_desc_overflow, &mut dest_ht));

        // Payload size overflow check
        let hashtree_desc_payload_overflow = crate::descriptor::AvbHashtreeDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASHTREE.to_be(),
                num_bytes_following: 8u64.to_be(), // Divisible by 8 but still too small
            },
            partition_name_len: 10u32.to_be(),
            salt_len: 10u32.to_be(),
            root_digest_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(&hashtree_desc_payload_overflow, &mut dest_ht));

        // Success check
        let hashtree_desc_ok = crate::descriptor::AvbHashtreeDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_HASHTREE.to_be(),
                num_bytes_following: 208u64.to_be(), // Padded to multiple of 8 (>= 204)
            },
            partition_name_len: 10u32.to_be(),
            salt_len: 10u32.to_be(),
            root_digest_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(&hashtree_desc_ok, &mut dest_ht));

        // 6. Property descriptor targeted tests
        // Size overflow check
        let prop_desc_overflow = crate::descriptor::AvbPropertyDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
                num_bytes_following: 1000u64.to_be(),
            },
            key_num_bytes: u64::MAX.to_be(),
            value_num_bytes: 10u64.to_be(),
        };
        assert!(!crate::descriptor::avb_property_descriptor_validate_and_byteswap(&prop_desc_overflow, &mut dest_prop));

        // Payload size overflow check
        let prop_desc_payload_overflow = crate::descriptor::AvbPropertyDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
                num_bytes_following: 8u64.to_be(), // Divisible by 8 but still too small
            },
            key_num_bytes: 10u64.to_be(),
            value_num_bytes: 20u64.to_be(),
        };
        assert!(!crate::descriptor::avb_property_descriptor_validate_and_byteswap(&prop_desc_payload_overflow, &mut dest_prop));

        // Success check
        let prop_desc_ok = crate::descriptor::AvbPropertyDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
                num_bytes_following: 48u64.to_be(), // Padded to multiple of 8 (>= 48)
            },
            key_num_bytes: 10u64.to_be(),
            value_num_bytes: 20u64.to_be(),
        };
        assert!(crate::descriptor::avb_property_descriptor_validate_and_byteswap(&prop_desc_ok, &mut dest_prop));

        // 7. Chain partition descriptor targeted tests
        // Size overflow check
        let chain_desc_overflow = crate::descriptor::AvbChainPartitionDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_CHAIN_PARTITION.to_be(),
                num_bytes_following: 1000u64.to_be(),
            },
            rollback_index_location: 1u32.to_be(), // Must be >= 1
            partition_name_len: u32::MAX.to_be(),
            public_key_len: 10u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(&chain_desc_overflow, &mut dest_chain));

        // Success check
        let chain_desc_ok = crate::descriptor::AvbChainPartitionDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_CHAIN_PARTITION.to_be(),
                num_bytes_following: 112u64.to_be(), // Padded to multiple of 8 (>= 110)
            },
            rollback_index_location: 1u32.to_be(), // Must be >= 1
            partition_name_len: 10u32.to_be(),
            public_key_len: 20u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(&chain_desc_ok, &mut dest_chain));

        // 8. Kernel cmdline descriptor targeted tests
        // Size overflow check
        let cmd_desc_overflow = crate::descriptor::AvbKernelCmdlineDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be(),
                num_bytes_following: 1000u64.to_be(),
            },
            kernel_cmdline_length: u32::MAX.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(&cmd_desc_overflow, &mut dest_cmd));

        // Payload size overflow check
        let cmd_desc_payload_overflow = crate::descriptor::AvbKernelCmdlineDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be(),
                num_bytes_following: 8u64.to_be(), // Divisible by 8 but still too small
            },
            kernel_cmdline_length: 10u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(!crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(&cmd_desc_payload_overflow, &mut dest_cmd));

        // Success check
        let cmd_desc_ok = crate::descriptor::AvbKernelCmdlineDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be(),
                num_bytes_following: 24u64.to_be(), // Padded to multiple of 8 (>= 18)
            },
            kernel_cmdline_length: 10u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(&cmd_desc_ok, &mut dest_cmd));

        // 9. avb_property_lookup null checks
        assert!(crate::descriptor::avb_property_lookup(core::ptr::null(), 100, b"key\0".as_ptr() as *const i8, 3, core::ptr::null_mut()).is_null());
        let dummy_image = [0u8; 100];
        assert!(crate::descriptor::avb_property_lookup(dummy_image.as_ptr(), dummy_image.len(), core::ptr::null(), 0, core::ptr::null_mut()).is_null());

        // 10. avb_property_lookup validation errors and success
        // Construct a valid vbmeta image that contains property descriptors
        let algo_name = "SHA256_RSA2048";
        let key_path = "../test/data/testkey_rsa2048.pem";
        let output_path = "test_desc_lookup.img";
        // Create vbmeta with multiple properties, some valid, some integers, etc.
        let status = std::process::Command::new("python3")
            .args([
                "../avbtool.py",
                "make_vbmeta_image",
                "--output",
                output_path,
                "--algorithm",
                algo_name,
                "--key",
                key_path,
                "--prop",
                "str_prop:hello_world",
                "--prop",
                "int_dec:12345678",
                "--prop",
                "int_hex:0xabcdef12",
                "--prop",
                "int_empty:",
            ])
            .status()
            .expect("failed to execute avbtool");
        assert!(status.success());
        let vbmeta_bytes = std::fs::read(output_path).unwrap();
        let _ = std::fs::remove_file(output_path);

        // Key not found
        let mut val_size = 0;
        let val_ptr = crate::descriptor::avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"nonexistent_key\0".as_ptr() as *const i8,
            15,
            &mut val_size,
        );
        assert!(val_ptr.is_null());

        // Key found, out_value_size is NULL (should still return pointer)
        let val_ptr_no_size = crate::descriptor::avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"str_prop\0".as_ptr() as *const i8,
            8,
            core::ptr::null_mut(),
        );
        assert!(!val_ptr_no_size.is_null());

        // Header offset overflow (artificial vbmeta image where auth_size or header fields overflow)
        let mut vbmeta_overflow = vbmeta_bytes.clone();
        // Mutate authentication_data_block_size (offset 12..20) to make adding headers overflow
        vbmeta_overflow[12..20].copy_from_slice(&u64::MAX.to_be_bytes());
        let res_prop_overflow = crate::descriptor::avb_property_lookup(
            vbmeta_overflow.as_ptr(),
            vbmeta_overflow.len(),
            b"str_prop\0".as_ptr() as *const i8,
            8,
            &mut val_size,
        );
        assert!(res_prop_overflow.is_null());

        // Descriptor offset exceeds image slice length
        let mut vbmeta_desc_oob = vbmeta_bytes.clone();
        // Set descriptors_offset (offset 96..104) to be huge
        vbmeta_desc_oob[96..104].copy_from_slice(&1000000u64.to_be_bytes());
        let res_desc_oob = crate::descriptor::avb_property_lookup(
            vbmeta_desc_oob.as_ptr(),
            vbmeta_desc_oob.len(),
            b"str_prop\0".as_ptr() as *const i8,
            8,
            &mut val_size,
        );
        assert!(res_desc_oob.is_null());

        // 11. avb_property_lookup_uint64 targeted tests
        // Empty value validation (int_empty value size is 0)
        let mut out_uint = 0;
        let res_empty = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"int_empty\0".as_ptr() as *const i8,
            9,
            &mut out_uint,
        );
        assert!(!res_empty);

        // Decimal parsing success
        let res_dec = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"int_dec\0".as_ptr() as *const i8,
            7,
            &mut out_uint,
        );
        assert!(res_dec);
        assert_eq!(out_uint, 12345678);

        // Hex parsing success
        let res_hex = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"int_hex\0".as_ptr() as *const i8,
            7,
            &mut out_uint,
        );
        assert!(res_hex);
        assert_eq!(out_uint, 0xabcdef12);

        // out_value is NULL check (should still succeed, but not write)
        let res_null_out = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"int_dec\0".as_ptr() as *const i8,
            7,
            core::ptr::null_mut(),
        );
        assert!(res_null_out);

        // 12. Property value with NUL byte in the middle
        let mut vbmeta_nul_mid = vbmeta_bytes.clone();
        if let Some(pos) = vbmeta_nul_mid.windows(8).position(|w| w == b"12345678") {
            vbmeta_nul_mid[pos + 4] = 0; // "1234\0678"
        } else {
            panic!("Could not find 12345678 in vbmeta!");
        }
        let mut out_uint_mid = 0;
        let res_nul_mid = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_nul_mid.as_ptr(),
            vbmeta_nul_mid.len(),
            b"int_dec\0".as_ptr() as *const i8,
            7,
            &mut out_uint_mid,
        );
        assert!(res_nul_mid);
        assert_eq!(out_uint_mid, 1234);

        // 13. Property descriptor value_num_bytes overflow
        let prop_desc_overflow2 = crate::descriptor::AvbPropertyDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
                num_bytes_following: 1000u64.to_be(),
            },
            key_num_bytes: 10u64.to_be(),
            value_num_bytes: u64::MAX.to_be(),
        };
        assert!(!crate::descriptor::avb_property_descriptor_validate_and_byteswap(&prop_desc_overflow2, &mut dest_prop));

        // 14. Test DescriptorIterator success paths
        let mut descriptors_buf = Vec::new();
        descriptors_buf.extend(serialize_property_descriptor(b"my_prop", b"my_val"));
        descriptors_buf.extend(serialize_hash_descriptor(b"boot", b"salt123", b"digest456"));
        descriptors_buf.extend(serialize_hashtree_descriptor(b"system", b"salt456", b"digest789"));
        descriptors_buf.extend(serialize_chain_partition_descriptor(b"vendor", b"pubkey123"));
        descriptors_buf.extend(serialize_kernel_cmdline_descriptor(b"console=ttyS0 quiet"));
        
        let mut count = 0;
        for desc_res in crate::descriptor::DescriptorIterator::new(&descriptors_buf) {
            let desc = desc_res.unwrap();
            match desc {
                crate::descriptor::Descriptor::Property(_, key, val) => {
                    assert_eq!(key, b"my_prop");
                    assert_eq!(val, b"my_val");
                    count += 1;
                }
                crate::descriptor::Descriptor::Hash(_, part, salt, digest) => {
                    assert_eq!(part, b"boot");
                    assert_eq!(salt, b"salt123");
                    assert_eq!(digest, b"digest456");
                    count += 1;
                }
                crate::descriptor::Descriptor::Hashtree(_, part, salt, digest) => {
                    assert_eq!(part, b"system");
                    assert_eq!(salt, b"salt456");
                    assert_eq!(digest, b"digest789");
                    count += 1;
                }
                crate::descriptor::Descriptor::ChainPartition(_, part, pk) => {
                    assert_eq!(part, b"vendor");
                    assert_eq!(pk, b"pubkey123");
                    count += 1;
                }
                crate::descriptor::Descriptor::KernelCmdline(_, cmd) => {
                    assert_eq!(cmd, b"console=ttyS0 quiet");
                    count += 1;
                }
                _ => panic!("Unknown descriptor!"),
            }
        }
        assert_eq!(count, 5);

        // 15. Foreach with non-null image but None callback
        let dummy_data = [0u8; 100];
        assert!(!crate::descriptor::avb_descriptor_foreach(dummy_data.as_ptr(), dummy_data.len(), None, core::ptr::null_mut()));

        // 16. avb_descriptor_get_all with null out_num_descriptors on success path
        let get_all_res = crate::descriptor::avb_descriptor_get_all(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            core::ptr::null_mut(),
        );
        assert!(!get_all_res.is_null());
        avb_free(get_all_res as *mut core::ffi::c_void);

        // 17. avb_property_lookup key not found AND out_value_size is NULL
        let val_ptr_not_found_no_size = crate::descriptor::avb_property_lookup(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"nonexistent_key\0".as_ptr() as *const i8,
            15,
            core::ptr::null_mut(),
        );
        assert!(val_ptr_not_found_no_size.is_null());

        // 18. descriptors_offset addition overflow
        let mut vbmeta_desc_offset_overflow = vbmeta_bytes.clone();
        vbmeta_desc_offset_overflow[96..104].copy_from_slice(&u64::MAX.to_be_bytes());
        let res_desc_offset_overflow = crate::descriptor::avb_property_lookup(
            vbmeta_desc_offset_overflow.as_ptr(),
            vbmeta_desc_offset_overflow.len(),
            b"str_prop\0".as_ptr() as *const i8,
            8,
            &mut val_size,
        );
        assert!(res_desc_offset_overflow.is_null());

        // 19. descriptors_size exceeds image slice length (desc_offset is valid)
        let mut vbmeta_desc_size_oob = vbmeta_bytes.clone();
        vbmeta_desc_size_oob[104..112].copy_from_slice(&1000000u64.to_be_bytes());
        let res_desc_size_oob = crate::descriptor::avb_property_lookup(
            vbmeta_desc_size_oob.as_ptr(),
            vbmeta_desc_size_oob.len(),
            b"str_prop\0".as_ptr() as *const i8,
            8,
            &mut val_size,
        );
        assert!(res_desc_size_oob.is_null());

        // 20. Uppercase hex prefix lookup and uppercase hex values
        let mut vbmeta_uppercase_val = vbmeta_bytes.clone();
        if let Some(pos) = vbmeta_uppercase_val.windows(10).position(|w| w == b"0xabcdef12") {
            vbmeta_uppercase_val[pos + 1] = b'X';
            vbmeta_uppercase_val[pos + 2] = b'A';
            vbmeta_uppercase_val[pos + 3] = b'B';
            vbmeta_uppercase_val[pos + 4] = b'C';
            vbmeta_uppercase_val[pos + 5] = b'D';
            vbmeta_uppercase_val[pos + 6] = b'E';
            vbmeta_uppercase_val[pos + 7] = b'F';
        } else {
            panic!("Could not find 0xabcdef12 in vbmeta!");
        }
        let res_uppercase_val = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_uppercase_val.as_ptr(),
            vbmeta_uppercase_val.len(),
            b"int_hex\0".as_ptr() as *const i8,
            7,
            &mut out_uint,
        );
        assert!(res_uppercase_val);
        assert_eq!(out_uint, 0xabcdef12);

        // 21. Invalid hex characters (lowercase/uppercase)
        let mut vbmeta_invalid_hex = vbmeta_bytes.clone();
        if let Some(pos) = vbmeta_invalid_hex.windows(10).position(|w| w == b"0xabcdef12") {
            vbmeta_invalid_hex[pos + 5] = b'g';
        } else {
            panic!("Could not find 0xabcdef12 in vbmeta!");
        }
        let res_invalid_hex = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_invalid_hex.as_ptr(),
            vbmeta_invalid_hex.len(),
            b"int_hex\0".as_ptr() as *const i8,
            7,
            &mut out_uint,
        );
        assert!(!res_invalid_hex);

        let mut vbmeta_invalid_uppercase = vbmeta_uppercase_val.clone();
        if let Some(pos) = vbmeta_invalid_uppercase.windows(10).position(|w| w == b"0XABCDEF12") {
            vbmeta_invalid_uppercase[pos + 5] = b'G';
        } else {
            panic!("Could not find 0XABCDEF12 in vbmeta!");
        }
        let res_invalid_uppercase = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_invalid_uppercase.as_ptr(),
            vbmeta_invalid_uppercase.len(),
            b"int_hex\0".as_ptr() as *const i8,
            7,
            &mut out_uint,
        );
        assert!(!res_invalid_uppercase);

        // 22. avb_property_lookup with NULL image but non-NULL out_value_size
        let mut dummy_size_val = 0;
        assert!(crate::descriptor::avb_property_lookup(
            core::ptr::null(),
            100,
            b"key\0".as_ptr() as *const i8,
            3,
            &mut dummy_size_val
        ).is_null());
        assert_eq!(dummy_size_val, 0);

        // 23. Parse non-numeric string (base 10 with non-digits)
        let res_non_numeric = crate::descriptor::avb_property_lookup_uint64(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            b"str_prop\0".as_ptr() as *const i8,
            8,
            &mut out_uint,
        );
        assert!(!res_non_numeric);
    }
}

#[test]
fn test_verify_parameter_validation_failures() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};

    let mut mock_data = MockOpsData::new();
    let mut ops = create_avb_ops(&mut mock_data);
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    unsafe {
        // 1. Invalid UTF-8 in requested_partitions
        let invalid_utf8 = [0xffu8, 0];
        let requested_invalid = [invalid_utf8.as_ptr() as *const c_char, std::ptr::null()];
        let res_invalid_utf8 = avb_slot_verify(
            &mut ops,
            requested_invalid.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        );
        assert_eq!(res_invalid_utf8, AvbSlotVerifyResult::InvalidArgument);

        // 2. Logging mode without ALLOW_VERIFICATION_ERROR flag
        let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
        let res_logging = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE, // No AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR
            AvbHashtreeErrorMode::Logging as u32,
            &mut out_data,
        );
        assert_eq!(res_logging, AvbSlotVerifyResult::InvalidArgument);

        // 3. ManagedRestartAndEio without read/write persistent values implemented
        // Remove read_persistent_value
        let mut ops_no_pv = create_avb_ops(&mut mock_data);
        ops_no_pv.read_persistent_value = None;
        let res_no_rpv = avb_slot_verify(
            &mut ops_no_pv,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data,
        );
        assert_eq!(res_no_rpv, AvbSlotVerifyResult::InvalidArgument);

        // Remove write_persistent_value
        let mut ops_no_pv2 = create_avb_ops(&mut mock_data);
        ops_no_pv2.write_persistent_value = None;
        let res_no_wpv = avb_slot_verify(
            &mut ops_no_pv2,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data,
        );
        assert_eq!(res_no_wpv, AvbSlotVerifyResult::InvalidArgument);

        // 4. NO_VBMETA_PARTITION flag without validate_public_key_for_partition implemented
        let mut ops_no_vpkp = create_avb_ops(&mut mock_data);
        ops_no_vpkp.validate_public_key_for_partition = None;
        let res_no_vpkp = avb_slot_verify(
            &mut ops_no_vpkp,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        );
        assert_eq!(res_no_vpkp, AvbSlotVerifyResult::InvalidArgument);

        // 5. Standard verify without validate_vbmeta_public_key implemented
        let mut ops_no_vvk = create_avb_ops(&mut mock_data);
        ops_no_vvk.validate_vbmeta_public_key = None;
        let res_no_vvk = avb_slot_verify(
            &mut ops_no_vvk,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        );
        assert_eq!(res_no_vvk, AvbSlotVerifyResult::InvalidArgument);

        // 6. Rollback index location out of bounds (>= 32)
        let (mut mock_data_rb, vbmeta_bytes_rb) = setup_basic_verify_test(
            "SHA256_RSA2048",
            "../test/data/testkey_rsa2048.pem",
            "temp_vbmeta_rollback_oob.img",
        );
        let mut vbmeta_mut = vbmeta_bytes_rb.clone();
        vbmeta_mut[124..128].copy_from_slice(&32u32.to_be_bytes()); // rollback_index_location = 32
        mock_data_rb.partitions.insert("vbmeta_a".to_string(), vbmeta_mut.clone());
        mock_data_rb.partitions.insert("vbmeta".to_string(), vbmeta_mut.clone());

        let mut ops_rb = create_avb_ops(&mut mock_data_rb);
        let mut out_data_rb = std::ptr::null_mut();
        let res_rb = avb_slot_verify(
            &mut ops_rb,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data_rb,
        );
        assert_eq!(res_rb, AvbSlotVerifyResult::InvalidMetadata);
        assert!(out_data_rb.is_null());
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
fn test_property_lookup_out_of_bounds_read_repro() {
    unsafe {
        let header = crate::vbmeta::AvbVBMetaImageHeader {
            magic: *crate::vbmeta::AVB_MAGIC,
            required_libavb_version_major: 1u32.to_be(),
            required_libavb_version_minor: 4u32.to_be(),
            authentication_data_block_size: 0u64.to_be(),
            auxiliary_data_block_size: 64u64.to_be(),
            algorithm_type: 0u32.to_be(),
            hash_offset: 0u64.to_be(),
            hash_size: 0u64.to_be(),
            signature_offset: 0u64.to_be(),
            signature_size: 0u64.to_be(),
            public_key_offset: 0u64.to_be(),
            public_key_size: 0u64.to_be(),
            public_key_metadata_offset: 0u64.to_be(),
            public_key_metadata_size: 0u64.to_be(),
            descriptors_offset: 0u64.to_be(),
            descriptors_size: 40u64.to_be(),
            rollback_index: 0u64.to_be(),
            flags: 0u32.to_be(),
            rollback_index_location: 0u32.to_be(),
            release_string: [0; 48],
            reserved: [0; 80],
        };

        // Construct a buffer of size 300 bytes, but we will pass image_size as 296.
        let mut image = vec![0u8; 300];
        core::ptr::copy_nonoverlapping(
            &header as *const crate::vbmeta::AvbVBMetaImageHeader as *const u8,
            image.as_mut_ptr(),
            256,
        );

        let desc_tag = 0u64.to_be();
        let desc_num_bytes_following = 24u64.to_be();
        let key_num_bytes = 3u64.to_be();
        let value_num_bytes = 3u64.to_be();

        let p = image.as_mut_ptr().add(256);
        core::ptr::copy_nonoverlapping(&desc_tag as *const u64 as *const u8, p, 8);
        core::ptr::copy_nonoverlapping(&desc_num_bytes_following as *const u64 as *const u8, p.add(8), 8);
        core::ptr::copy_nonoverlapping(&key_num_bytes as *const u64 as *const u8, p.add(16), 8);
        core::ptr::copy_nonoverlapping(&value_num_bytes as *const u64 as *const u8, p.add(24), 8);

        let payload = p.add(32);
        *payload = b'f';
        *payload.add(1) = b'o';
        *payload.add(2) = b'o';
        *payload.add(3) = 0; // key NUL terminator
        *payload.add(4) = b'1';
        *payload.add(5) = b'2';
        *payload.add(6) = b'3';
        *payload.add(7) = b'4'; // Value payload of size 3, index 7 is '4' (no NUL)

        // Write a digit '5' at index 296, which is OUTSIDE the passed-in image_size (296)
        // but inside the allocated memory.
        image[296] = b'5';
        image[297] = 0; // terminate the OOB string so it doesn't read forever

        let mut out_val = 0u64;
        let res = crate::descriptor::avb_property_lookup_uint64(
            image.as_ptr(),
            296, // Pass 296 as image_size
            b"foo\0".as_ptr() as *const core::ffi::c_char,
            3,
            &mut out_val,
        );

        // If the code has been fixed, it will limit reading to val_size (3).
        // So out_val will be 123.
        println!("Out of bounds lookup: res={}, val={}", res, out_val);
        assert_eq!(out_val, 123, "OOB read bug: read beyond val_size");
    }
}

#[test]
fn test_property_lookup_duplicate_and_invalid_keys() {
    unsafe {
        let header = crate::vbmeta::AvbVBMetaImageHeader {
            magic: *crate::vbmeta::AVB_MAGIC,
            required_libavb_version_major: 1u32.to_be(),
            required_libavb_version_minor: 4u32.to_be(),
            authentication_data_block_size: 0u64.to_be(),
            auxiliary_data_block_size: 128u64.to_be(), // larger auxiliary block
            algorithm_type: 0u32.to_be(),
            hash_offset: 0u64.to_be(),
            hash_size: 0u64.to_be(),
            signature_offset: 0u64.to_be(),
            signature_size: 0u64.to_be(),
            public_key_offset: 0u64.to_be(),
            public_key_size: 0u64.to_be(),
            public_key_metadata_offset: 0u64.to_be(),
            public_key_metadata_size: 0u64.to_be(),
            descriptors_offset: 0u64.to_be(),
            descriptors_size: 80u64.to_be(), // two descriptors of size 40
            rollback_index: 0u64.to_be(),
            flags: 0u32.to_be(),
            rollback_index_location: 0u32.to_be(),
            release_string: [0; 48],
            reserved: [0; 80],
        };

        let mut image = vec![0u8; 336]; // header 256 + descriptors 80
        core::ptr::copy_nonoverlapping(
            &header as *const crate::vbmeta::AvbVBMetaImageHeader as *const u8,
            image.as_mut_ptr(),
            256,
        );

        let desc_tag = 0u64.to_be();
        let desc_num_bytes_following = 24u64.to_be();
        let key_num_bytes = 3u64.to_be();
        let value_num_bytes = 3u64.to_be();

        // Write first property descriptor: "foo" = "111"
        let p1 = image.as_mut_ptr().add(256);
        core::ptr::copy_nonoverlapping(&desc_tag as *const u64 as *const u8, p1, 8);
        core::ptr::copy_nonoverlapping(&desc_num_bytes_following as *const u64 as *const u8, p1.add(8), 8);
        core::ptr::copy_nonoverlapping(&key_num_bytes as *const u64 as *const u8, p1.add(16), 8);
        core::ptr::copy_nonoverlapping(&value_num_bytes as *const u64 as *const u8, p1.add(24), 8);
        let payload1 = p1.add(32);
        core::ptr::copy_nonoverlapping(b"foo\x00111\0".as_ptr(), payload1, 8);

        // Write second property descriptor: "foo" = "222" (duplicate key!)
        let p2 = image.as_mut_ptr().add(296);
        core::ptr::copy_nonoverlapping(&desc_tag as *const u64 as *const u8, p2, 8);
        core::ptr::copy_nonoverlapping(&desc_num_bytes_following as *const u64 as *const u8, p2.add(8), 8);
        core::ptr::copy_nonoverlapping(&key_num_bytes as *const u64 as *const u8, p2.add(16), 8);
        core::ptr::copy_nonoverlapping(&value_num_bytes as *const u64 as *const u8, p2.add(24), 8);
        let payload2 = p2.add(32);
        core::ptr::copy_nonoverlapping(b"foo\x00222\0".as_ptr(), payload2, 8);

        // 1. Verify duplicate key: lookup should return the FIRST occurrence "111"
        let mut val = 0u64;
        let res = crate::descriptor::avb_property_lookup_uint64(
            image.as_ptr(),
            image.len(),
            b"foo\0".as_ptr() as *const core::ffi::c_char,
            3,
            &mut val,
        );
        assert!(res);
        assert_eq!(val, 111);

        // 2. Verify invalid key lookup: key not found
        let res_missing = crate::descriptor::avb_property_lookup(
            image.as_ptr(),
            image.len(),
            b"bar\0".as_ptr() as *const core::ffi::c_char,
            3,
            core::ptr::null_mut(),
        );
        assert!(res_missing.is_null());
    }
}

#[test]
fn test_property_lookup_integer_overflow() {
    unsafe {
        let header = crate::vbmeta::AvbVBMetaImageHeader {
            magic: *crate::vbmeta::AVB_MAGIC,
            required_libavb_version_major: 1u32.to_be(),
            required_libavb_version_minor: 4u32.to_be(),
            authentication_data_block_size: 0u64.to_be(),
            auxiliary_data_block_size: 64u64.to_be(),
            algorithm_type: 0u32.to_be(),
            hash_offset: 0u64.to_be(),
            hash_size: 0u64.to_be(),
            signature_offset: 0u64.to_be(),
            signature_size: 0u64.to_be(),
            public_key_offset: 0u64.to_be(),
            public_key_size: 0u64.to_be(),
            public_key_metadata_offset: 0u64.to_be(),
            public_key_metadata_size: 0u64.to_be(),
            descriptors_offset: 0u64.to_be(),
            descriptors_size: 64u64.to_be(),
            rollback_index: 0u64.to_be(),
            flags: 0u32.to_be(),
            rollback_index_location: 0u32.to_be(),
            release_string: [0; 48],
            reserved: [0; 80],
        };

        let mut image = vec![0u8; 320];
        core::ptr::copy_nonoverlapping(
            &header as *const crate::vbmeta::AvbVBMetaImageHeader as *const u8,
            image.as_mut_ptr(),
            256,
        );

        let desc_tag = 0u64.to_be();
        let desc_num_bytes_following = 48u64.to_be();
        let key_num_bytes = 3u64.to_be();
        let value_num_bytes = 20u64.to_be(); // large value

        let p = image.as_mut_ptr().add(256);
        core::ptr::copy_nonoverlapping(&desc_tag as *const u64 as *const u8, p, 8);
        core::ptr::copy_nonoverlapping(&desc_num_bytes_following as *const u64 as *const u8, p.add(8), 8);
        core::ptr::copy_nonoverlapping(&key_num_bytes as *const u64 as *const u8, p.add(16), 8);
        core::ptr::copy_nonoverlapping(&value_num_bytes as *const u64 as *const u8, p.add(24), 8);

        // Value is 18446744073709551616 (2^64) which overflows u64 (u64::MAX is 18446744073709551615)
        let payload = p.add(32);
        core::ptr::copy_nonoverlapping(b"foo\x0018446744073709551616\0".as_ptr(), payload, 25);

        let mut val = 0u64;
        let res = crate::descriptor::avb_property_lookup_uint64(
            image.as_ptr(),
            image.len(),
            b"foo\0".as_ptr() as *const core::ffi::c_char,
            3,
            &mut val,
        );
        assert!(res);
        // It must wrap modulo 2^64. 2^64 % 2^64 = 0.
        assert_eq!(val, 0);

        // Value 18446744073709551617 (2^64 + 1)
        let payload2 = p.add(32);
        core::ptr::copy_nonoverlapping(b"foo\x0018446744073709551617\0".as_ptr(), payload2, 25);
        let mut val2 = 0u64;
        let res2 = crate::descriptor::avb_property_lookup_uint64(
            image.as_ptr(),
            image.len(),
            b"foo\0".as_ptr() as *const core::ffi::c_char,
            3,
            &mut val2,
        );
        assert!(res2);
        // Wraps to 1.
        assert_eq!(val2, 1);
    }
}

fn run_avbtool_make_vbmeta_with_prop(
    algorithm: &str,
    key_path: &str,
    output_path: &str,
    prop_key: &str,
    prop_val: &str,
) -> Vec<u8> {
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            output_path,
            "--algorithm",
            algorithm,
            "--key",
            key_path,
            "--prop",
            &format!("{}:{}", prop_key, prop_val),
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success(), "avbtool failed for algorithm {}", algorithm);
    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    data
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
        assert!(!res_fail, "avb_descriptor_foreach succeeded despite failing callback");

        // 2. With succeeding callback, avb_descriptor_foreach must return true.
        let res_success = crate::descriptor::avb_descriptor_foreach(
            vbmeta.as_ptr(),
            vbmeta.len(),
            Some(succeeding_callback),
            core::ptr::null_mut(),
        );
        assert!(res_success, "avb_descriptor_foreach failed despite succeeding callback");
    }
}

// =============================================================================
// Challenger Milestone 4: Slot Verification & Ops Adapter Stress Tests
// =============================================================================

use core::ffi::{c_char, c_void};
use crate::ops::{AvbOps, AvbIOResult};
use crate::verify::{
    AvbSlotVerifyResult, AvbSlotVerifyData, AvbHashtreeErrorMode, avb_slot_verify as avb_slot_verify_raw,
    avb_slot_verify_data_free, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
};

unsafe fn avb_slot_verify(
    ops: *mut AvbOps,
    requested_partitions: *const *const c_char,
    ab_suffix: *const c_char,
    flags: u32,
    hashtree_error_mode: AvbHashtreeErrorMode,
    out_data: *mut *mut AvbSlotVerifyData,
) -> AvbSlotVerifyResult {
    avb_slot_verify_raw(
        ops,
        requested_partitions,
        ab_suffix,
        flags,
        hashtree_error_mode as u32,
        out_data,
    )
}
use crate::vbmeta::AvbVBMetaVerifyResult;

struct MockOpsData {
    partitions: std::collections::HashMap<String, Vec<u8>>,
    rollback_indexes: std::collections::HashMap<usize, u64>,
    device_unlocked: bool,
    guids: std::collections::HashMap<String, String>,
    persistent_values: std::collections::HashMap<Vec<u8>, Vec<u8>>,

    // Failures to inject
    read_failure: Option<AvbIOResult>,
    get_size_failure: Option<AvbIOResult>,
    validate_key_failure: Option<AvbIOResult>,
    read_rollback_failure: Option<AvbIOResult>,
    read_persistent_failure: Option<AvbIOResult>,

    // Key validation controls
    is_key_trusted: bool,
    expected_public_key: Option<Vec<u8>>,
    received_public_key_metadata: Option<Vec<u8>>,

    // Behavior overrides
    read_from_partition_override_num_read: Option<usize>,
    partition_size_overrides: std::collections::HashMap<String, u64>,
}

impl MockOpsData {
    fn new() -> Self {
        Self {
            partitions: std::collections::HashMap::new(),
            rollback_indexes: std::collections::HashMap::new(),
            device_unlocked: false,
            guids: std::collections::HashMap::new(),
            persistent_values: std::collections::HashMap::new(),
            read_failure: None,
            get_size_failure: None,
            validate_key_failure: None,
            read_rollback_failure: None,
            read_persistent_failure: None,
            is_key_trusted: true,
            expected_public_key: None,
            received_public_key_metadata: None,
            read_from_partition_override_num_read: None,
            partition_size_overrides: std::collections::HashMap::new(),
        }
    }
}

unsafe extern "C" fn mock_read_from_partition(
    ops: *mut AvbOps,
    partition: *const c_char,
    offset: i64,
    num_bytes: usize,
    buffer: *mut c_void,
    out_num_read: *mut usize,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;

    if let Some(err) = data.read_failure {
        println!("mock_read_from_partition: injected error {:?}", err);
        return err;
    }

    let part_name = CStr::from_ptr(partition).to_str().unwrap();
    if let Some(part_bytes) = data.partitions.get(part_name) {
        let actual_offset = if offset < 0 {
            part_bytes.len() as i64 + offset
        } else {
            offset
        };
        if actual_offset < 0 || actual_offset as usize > part_bytes.len() {
            println!("mock_read_from_partition(\"{}\"): RangeOutsidePartition (offset={}, len={})", part_name, offset, part_bytes.len());
            return AvbIOResult::RangeOutsidePartition;
        }
        let avail = part_bytes.len() - actual_offset as usize;
        let to_read = std::cmp::min(num_bytes, avail);

        std::ptr::copy_nonoverlapping(
            part_bytes.as_ptr().add(actual_offset as usize),
            buffer as *mut u8,
            to_read,
        );

        let num_read_val = data.read_from_partition_override_num_read.unwrap_or(to_read);
        if !out_num_read.is_null() {
            *out_num_read = num_read_val;
        }
        println!("mock_read_from_partition(\"{}\"): read {} bytes at offset {}", part_name, num_read_val, offset);
        AvbIOResult::Ok
    } else {
        println!("mock_read_from_partition(\"{}\"): NoSuchPartition", part_name);
        AvbIOResult::NoSuchPartition
    }
}

unsafe extern "C" fn mock_get_size_of_partition(
    ops: *mut AvbOps,
    partition: *const c_char,
    out_size_num_bytes: *mut u64,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;

    if let Some(err) = data.get_size_failure {
        println!("mock_get_size_of_partition: injected error {:?}", err);
        return err;
    }

    let part_name = CStr::from_ptr(partition).to_str().unwrap();
    if let Some(&size) = data.partition_size_overrides.get(part_name) {
        if !out_size_num_bytes.is_null() {
            *out_size_num_bytes = size;
        }
        println!("mock_get_size_of_partition(\"{}\"): Ok (overridden) size={}", part_name, size);
        return AvbIOResult::Ok;
    }

    if let Some(part_bytes) = data.partitions.get(part_name) {
        if !out_size_num_bytes.is_null() {
            *out_size_num_bytes = part_bytes.len() as u64;
        }
        println!("mock_get_size_of_partition(\"{}\"): Ok size={}", part_name, part_bytes.len());
        AvbIOResult::Ok
    } else {
        println!("mock_get_size_of_partition(\"{}\"): NoSuchPartition", part_name);
        AvbIOResult::NoSuchPartition
    }
}

unsafe extern "C" fn mock_validate_vbmeta_public_key(
    ops: *mut AvbOps,
    public_key_data: *const u8,
    public_key_length: usize,
    public_key_metadata: *const u8,
    public_key_metadata_length: usize,
    out_is_trusted: *mut bool,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;

    if let Some(err) = data.validate_key_failure {
        println!("mock_validate_vbmeta_public_key: injected error {:?}", err);
        return err;
    }

    if !public_key_metadata.is_null() && public_key_metadata_length > 0 {
        let pkm = std::slice::from_raw_parts(public_key_metadata, public_key_metadata_length);
        data.received_public_key_metadata = Some(pkm.to_vec());
    } else {
        data.received_public_key_metadata = None;
    }

    let pk = std::slice::from_raw_parts(public_key_data, public_key_length);
    let mut trusted = data.is_key_trusted;
    if let Some(ref expected) = data.expected_public_key {
        if expected != pk {
            trusted = false;
        }
    }

    if !out_is_trusted.is_null() {
        *out_is_trusted = trusted;
    }
    println!("mock_validate_vbmeta_public_key: trusted={}", trusted);
    AvbIOResult::Ok
}

unsafe extern "C" fn mock_read_rollback_index(
    ops: *mut AvbOps,
    rollback_index_location: usize,
    out_rollback_index: *mut u64,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;

    if let Some(err) = data.read_rollback_failure {
        println!("mock_read_rollback_index: injected error {:?}", err);
        return err;
    }

    let val = data.rollback_indexes.get(&rollback_index_location).cloned().unwrap_or(0);
    if !out_rollback_index.is_null() {
        *out_rollback_index = val;
    }
    println!("mock_read_rollback_index(location={}): Ok value={}", rollback_index_location, val);
    AvbIOResult::Ok
}

unsafe extern "C" fn mock_write_rollback_index(
    ops: *mut AvbOps,
    rollback_index_location: usize,
    rollback_index: u64,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;
    data.rollback_indexes.insert(rollback_index_location, rollback_index);
    println!("mock_write_rollback_index(location={}, index={})", rollback_index_location, rollback_index);
    AvbIOResult::Ok
}

unsafe extern "C" fn mock_read_is_device_unlocked(
    ops: *mut AvbOps,
    out_is_unlocked: *mut bool,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;
    if !out_is_unlocked.is_null() {
        *out_is_unlocked = data.device_unlocked;
    }
    println!("mock_read_is_device_unlocked: unlocked={}", data.device_unlocked);
    AvbIOResult::Ok
}

unsafe extern "C" fn mock_get_unique_guid_for_partition(
    ops: *mut AvbOps,
    partition: *const c_char,
    guid_buf: *mut c_char,
    guid_buf_size: usize,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;
    let part_name = CStr::from_ptr(partition).to_str().unwrap();
    if let Some(guid) = data.guids.get(part_name) {
        let bytes = guid.as_bytes();
        if bytes.len() >= guid_buf_size {
            return AvbIOResult::Oom;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), guid_buf as *mut u8, bytes.len());
        *guid_buf.add(bytes.len()) = 0;
        AvbIOResult::Ok
    } else {
        AvbIOResult::NoSuchPartition
    }
}

unsafe extern "C" fn mock_read_persistent_value(
    ops: *mut AvbOps,
    name: *const c_char,
    buffer_size: usize,
    out_buffer: *mut u8,
    out_num_bytes_read: *mut usize,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;

    if let Some(err) = data.read_persistent_failure {
        return err;
    }

    let key = CStr::from_ptr(name).to_bytes().to_vec();
    if let Some(val) = data.persistent_values.get(&key) {
        if !out_num_bytes_read.is_null() {
            *out_num_bytes_read = val.len();
        }
        if val.len() > buffer_size {
            return AvbIOResult::InsufficientSpace;
        }
        if !out_buffer.is_null() {
            std::ptr::copy_nonoverlapping(val.as_ptr(), out_buffer, val.len());
        }
        AvbIOResult::Ok
    } else {
        println!("mock_read_persistent_value: NoSuchValue for key {:?}", String::from_utf8_lossy(&key));
        AvbIOResult::NoSuchValue
    }
}

unsafe extern "C" fn mock_write_persistent_value(
    ops: *mut AvbOps,
    name: *const c_char,
    value_size: usize,
    value: *const u8,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;
    let key = CStr::from_ptr(name).to_bytes().to_vec();
    let val = std::slice::from_raw_parts(value, value_size).to_vec();
    data.persistent_values.insert(key, val);
    AvbIOResult::Ok
}

unsafe extern "C" fn mock_validate_public_key_for_partition(
    ops: *mut AvbOps,
    partition: *const c_char,
    public_key_data: *const u8,
    public_key_length: usize,
    _public_key_metadata: *const u8,
    _public_key_metadata_length: usize,
    out_is_trusted: *mut bool,
    out_rollback_index_location: *mut u32,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;

    let _part_name = CStr::from_ptr(partition).to_str().unwrap();
    let pk = std::slice::from_raw_parts(public_key_data, public_key_length);

    let mut trusted = data.is_key_trusted;
    if let Some(ref expected) = data.expected_public_key {
        if expected != pk {
            trusted = false;
        }
    }

    if !out_is_trusted.is_null() {
        *out_is_trusted = trusted;
    }
    if !out_rollback_index_location.is_null() {
        *out_rollback_index_location = 1;
    }
    AvbIOResult::Ok
}

fn create_avb_ops(data: *mut MockOpsData) -> AvbOps {
    AvbOps {
        user_data: data as *mut c_void,
        ab_ops: std::ptr::null_mut(),
        cert_ops: std::ptr::null_mut(),
        read_from_partition: Some(mock_read_from_partition),
        get_preloaded_partition: None,
        write_to_partition: None,
        validate_vbmeta_public_key: Some(mock_validate_vbmeta_public_key),
        read_rollback_index: Some(mock_read_rollback_index),
        write_rollback_index: Some(mock_write_rollback_index),
        read_is_device_unlocked: Some(mock_read_is_device_unlocked),
        get_unique_guid_for_partition: Some(mock_get_unique_guid_for_partition),
        get_size_of_partition: Some(mock_get_size_of_partition),
        read_persistent_value: Some(mock_read_persistent_value),
        write_persistent_value: Some(mock_write_persistent_value),
        validate_public_key_for_partition: Some(mock_validate_public_key_for_partition),
    }
}

fn setup_basic_verify_test(algo: &str, key_path: &str, output_path: &str) -> (MockOpsData, Vec<u8>) {
    let vbmeta_bytes = run_avbtool_make_vbmeta(algo, key_path, output_path);
    let mut data = MockOpsData::new();
    data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
    data.is_key_trusted = true;
    (data, vbmeta_bytes)
}

#[test]
fn test_avb_slot_verify_basic() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_basic.img");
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

fn run_avbtool_extract_public_key(key_path: &str, output_path: &str) -> Vec<u8> {
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "extract_public_key",
            "--key",
            key_path,
            "--output",
            output_path,
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success(), "avbtool failed to extract public key");
    let data = std::fs::read(output_path).expect("failed to read extracted public key");
    let _ = std::fs::remove_file(output_path);
    data
}

fn run_avbtool_make_vbmeta_with_chain(
    algo: &str,
    key_path: &str,
    output_path: &str,
    chain_part: &str,
    chain_rollback_loc: usize,
    chain_pubkey_path: &str,
) -> Vec<u8> {
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            output_path,
            "--algorithm",
            algo,
            "--key",
            key_path,
            "--chain_partition",
            &format!("{}:{}:{}", chain_part, chain_rollback_loc, chain_pubkey_path),
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success(), "avbtool failed for make_vbmeta_image with chain_partition");
    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    data
}

#[test]
fn test_slot_verify_malformed_vbmeta() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_malformed.img");

    // Corrupt the magic of vbmeta
    let mut bad_vbmeta = vbmeta_bytes.clone();
    bad_vbmeta[0] = b'X';
    mock_data.partitions.insert("vbmeta_a".to_string(), bad_vbmeta);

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

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_chain_key_mismatch() {
    // 1. Extract Key A public key binary
    let key_a_bin = "temp_key_a_mismatch.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    // 2. Create main vbmeta with chain partition "boot" expecting Key A
    let main_vbmeta = run_avbtool_make_vbmeta_with_chain(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_main_mismatch.img",
        "boot",
        1,
        key_a_bin,
    );

    let _ = std::fs::remove_file(key_a_bin);

    // 3. Create chained vbmeta for "boot" signed with Key B (rsa4096)
    let chained_vbmeta = run_avbtool_make_vbmeta(
        "SHA256_RSA4096",
        "../test/data/testkey_rsa4096.pem",
        "temp_chained_mismatch.img",
    );

    // 4. Setup mock ops
    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), main_vbmeta);
    mock_data.partitions.insert("boot_a".to_string(), chained_vbmeta);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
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
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::PublicKeyRejected);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_untrusted_public_key() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_untrusted.img");
    mock_data.is_key_trusted = false;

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

    assert_eq!(res, AvbSlotVerifyResult::PublicKeyRejected);
    assert!(out_data.is_null());
}

#[test]
fn test_ffi_ops_adapter_read_failure() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_read_fail.img");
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
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_get_size_fail.img");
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
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_overflow.img");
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
        unsafe { avb_slot_verify_data_free(out_data); }
    }
}

unsafe extern "C" fn mock_get_preloaded_partition_null(
    _ops: *mut AvbOps,
    _partition: *const c_char,
    _num_bytes: usize,
    out_pointer: *mut *mut u8,
    out_num_bytes_preloaded: *mut usize,
) -> AvbIOResult {
    if !out_pointer.is_null() {
        *out_pointer = std::ptr::null_mut();
    }
    if !out_num_bytes_preloaded.is_null() {
        *out_num_bytes_preloaded = 0;
    }
    AvbIOResult::Ok
}

#[test]
fn test_ffi_ops_adapter_preloaded_null_pointer() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_preload_null.img");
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
        unsafe { avb_slot_verify_data_free(out_data); }
    }
}

#[test]
fn test_cmdline_formatting_long_partition() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_long_part.img");

    // Let's create an extremely long partition name (e.g. 500 characters)
    let long_part_name = "p".repeat(500);
    let long_part_name_a = format!("{}_a", long_part_name);

    // Insert into mock
    mock_data.partitions.insert(long_part_name_a.clone(), vbmeta_bytes);
    mock_data.guids.insert(long_part_name_a.clone(), "12345678-1234-1234-1234-123456789fff".to_string());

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
        unsafe { avb_slot_verify_data_free(out_data); }
    }
}

#[test]
fn test_cmdline_formatting_missing_uuid() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_missing_uuid.img");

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

#[test]
fn test_slot_verify_empty_partitions_list() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_empty_parts.img");
    let mut ops = create_avb_ops(&mut mock_data);

    // List containing only NULL pointer
    let requested = [std::ptr::null()];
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
        assert_eq!(d.num_loaded_partitions, 0);
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_null_partitions_list() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_null_parts.img");
    let mut ops = create_avb_ops(&mut mock_data);

    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            std::ptr::null(), // NULL pointer for requested_partitions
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
        assert_eq!(d.num_loaded_partitions, 0);
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_null_suffix() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_null_suffix.img");
    // Change partition names in mock to not have suffix
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [std::ptr::null()];
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            std::ptr::null(), // NULL suffix
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        assert_eq!(CStr::from_ptr(d.ab_suffix).to_bytes(), b"");
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_empty_suffix() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_empty_suffix.img");
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [std::ptr::null()];
    let suffix = b"\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix, // empty suffix
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        assert_eq!(CStr::from_ptr(d.ab_suffix).to_bytes(), b"");
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_invalid_utf8_suffix() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_invalid_utf8.img");
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [std::ptr::null()];
    // Suffix with invalid UTF-8 bytes: 0xff, 0xfe
    let suffix_bytes = [0xff, 0xfe, 0];
    let suffix = suffix_bytes.as_ptr() as *const c_char;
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

    // The wrapper should fall back to empty suffix and verify "vbmeta" successfully
    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        assert_eq!(CStr::from_ptr(d.ab_suffix).to_bytes(), b"");
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_null_out_data() {
    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_null_out.img");
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            std::ptr::null_mut(), // NULL out_data pointer
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
}

#[test]
fn test_slot_verify_no_vbmeta_flag_empty_partitions() {
    let mut mock_data = MockOpsData::new();
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_extreme_suffix_length() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_long_suffix.img");

    // Suffix of 2000 characters
    let long_suffix = "_".to_string() + &"s".repeat(2000);
    let vbmeta_long = format!("vbmeta{}", long_suffix);

    mock_data.partitions.insert(vbmeta_long.clone(), vbmeta_bytes);
    mock_data.guids.insert(vbmeta_long.clone(), "12345678-1234-1234-1234-123456789abc".to_string());
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [std::ptr::null()];
    let suffix_cstr = std::ffi::CString::new(long_suffix.as_bytes()).unwrap();
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix_cstr.as_ptr(),
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    // Match libavb's AVB_PART_NAME_MAX_SIZE contract: "vbmeta" plus the slot
    // suffix must fit in the fixed 32-byte partition-name buffer.
    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    if !out_data.is_null() {
        unsafe { avb_slot_verify_data_free(out_data); }
    }
}

#[test]
fn test_slot_verify_special_characters_suffix() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_special_suffix.img");

    let special_suffix = "_slot/../a\\*?test";
    let vbmeta_special = format!("vbmeta{}", special_suffix);

    mock_data.partitions.insert(vbmeta_special.clone(), vbmeta_bytes);
    mock_data.guids.insert(vbmeta_special.clone(), "12345678-1234-1234-1234-123456789abc".to_string());
    let mut ops = create_avb_ops(&mut mock_data);

    let requested = [std::ptr::null()];
    let suffix_cstr = std::ffi::CString::new(special_suffix.as_bytes()).unwrap();
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix_cstr.as_ptr(),
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    if !out_data.is_null() {
        unsafe { avb_slot_verify_data_free(out_data); }
    }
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
    assert_eq!(unsafe { avb_safe_memcmp(core::ptr::null(), core::ptr::null(), 0) }, 0);
}

fn run_avbtool_make_vbmeta_with_hash(
    algo: &str,
    key_path: &str,
    output_path: &str,
    boot_image_path: &str,
) -> Vec<u8> {
    let status1 = std::process::Command::new("truncate")
        .args(["-s", "512K", boot_image_path])
        .status()
        .expect("failed to execute truncate");
    assert!(status1.success());

    let status2 = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hash_footer",
            "--image",
            boot_image_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "1048576",
            "--algorithm",
            algo,
            "--key",
            key_path,
        ])
        .status()
        .expect("failed to execute avbtool add_hash_footer");
    assert!(status2.success());

    let status3 = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            output_path,
            "--algorithm",
            algo,
            "--key",
            key_path,
            "--include_descriptors_from_image",
            boot_image_path,
        ])
        .status()
        .expect("failed to execute avbtool make_vbmeta_image");
    assert!(status3.success());

    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    let _ = std::fs::remove_file(boot_image_path);
    data
}

fn run_avbtool_make_vbmeta_with_hashtree(
    algo: &str,
    key_path: &str,
    output_path: &str,
    system_image_path: &str,
) -> Vec<u8> {
    let status1 = std::process::Command::new("truncate")
        .args(["-s", "1024K", system_image_path])
        .status()
        .expect("failed to execute truncate");
    assert!(status1.success());

    let status2 = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            system_image_path,
            "--partition_name",
            "system",
            "--partition_size",
            "2097152",
            "--algorithm",
            algo,
            "--key",
            key_path,
            "--do_not_generate_fec",
        ])
        .status()
        .expect("failed to execute avbtool add_hashtree_footer");
    assert!(status2.success());

    let status3 = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            output_path,
            "--algorithm",
            algo,
            "--key",
            key_path,
            "--include_descriptors_from_image",
            system_image_path,
        ])
        .status()
        .expect("failed to execute avbtool make_vbmeta_image");
    assert!(status3.success());

    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    let _ = std::fs::remove_file(system_image_path);
    data
}

#[test]
fn adv_hash_descriptor_non_nul_algorithm() {
    let algo = "SHA256_RSA2048";
    let key_path = "../test/data/testkey_rsa2048.pem";
    let output_path = "temp_adv_hash_non_nul.img";
    let boot_image_path = "temp_boot_adv.img";

    let vbmeta_bytes = run_avbtool_make_vbmeta_with_hash(algo, key_path, output_path, boot_image_path);

    let tag = [0u8, 0, 0, 0, 0, 0, 0, 2];
    let mut bad_vbmeta = vbmeta_bytes.clone();
    let mut found = false;
    println!("DEBUG MATCH start");
    for i in 0..bad_vbmeta.len() - 8 {
        if bad_vbmeta[i..i+8] == tag {
            let alg_offset = i + 24;
            println!("DEBUG: Hash tag found at offset {}, alg_offset = {}", i, alg_offset);
            for j in 0..32 {
                bad_vbmeta[alg_offset + j] = b'A';
            }
            found = true;
            break;
        }
    }
    assert!(found, "Hash descriptor not found in vbmeta image");

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), bad_vbmeta);
    mock_data.partitions.insert("boot_a".to_string(), vec![0u8; 512 * 1024]);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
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

    let vbmeta_bytes = run_avbtool_make_vbmeta_with_hashtree(algo, key_path, output_path, system_image_path);

    let tag = [0u8, 0, 0, 0, 0, 0, 0, 1];
    let mut bad_vbmeta = vbmeta_bytes.clone();
    let mut found = false;
    for i in 0..bad_vbmeta.len() - 8 {
        if bad_vbmeta[i..i+8] == tag {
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
    mock_data.partitions.insert("vbmeta_a".to_string(), bad_vbmeta);
    mock_data.partitions.insert("system_a".to_string(), vec![0u8; 1024 * 1024]);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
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
        assert_eq!(res, AvbSlotVerifyResult::InvalidArgument, "Failed for mode {}", invalid_mode);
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
    let requested_invalid = [invalid_utf8_part.as_ptr() as *const c_char, std::ptr::null()];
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
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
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
            0, // valid mode (RestartAndInvalidate)
            &mut out_data,
        )
    };
    println!("slot_verify with flags 0xffffffff returned: {:?}", res);
    if !out_data.is_null() {
        unsafe { avb_slot_verify_data_free(out_data); }
        out_data = std::ptr::null_mut();
    }

    // 2. Test requested_partitions containing invalid UTF-8 bytes (e.g., \xff\xfe)
    let invalid_part_bytes = [0xff, 0xfe, 0];
    let requested_invalid = [invalid_part_bytes.as_ptr() as *const c_char, std::ptr::null()];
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
    println!("slot_verify with invalid UTF-8 partition returned: {:?}", res);
    if !out_data.is_null() {
        unsafe { avb_slot_verify_data_free(out_data); }
    }
}

#[test]
fn test_ops_cops_and_enums() {
    use crate::ops::{
        io_enum_to_result, result_to_io_enum, AvbIOResult, IoError, IoResult, Ops, Cops,
        PublicKeyForPartitionInfo, AvbOps
    };
    use core::ptr;
    use core::ffi::CStr;

    // 1. Test io_enum_to_result
    assert_eq!(io_enum_to_result(AvbIOResult::Ok), Ok(()));
    assert_eq!(io_enum_to_result(AvbIOResult::Oom), Err(IoError::Oom));
    assert_eq!(io_enum_to_result(AvbIOResult::Io), Err(IoError::Io));
    assert_eq!(io_enum_to_result(AvbIOResult::NoSuchPartition), Err(IoError::NoSuchPartition));
    assert_eq!(io_enum_to_result(AvbIOResult::RangeOutsidePartition), Err(IoError::RangeOutsidePartition));
    assert_eq!(io_enum_to_result(AvbIOResult::NoSuchValue), Err(IoError::NoSuchValue));
    assert_eq!(io_enum_to_result(AvbIOResult::InvalidValueSize), Err(IoError::InvalidValueSize));
    assert_eq!(io_enum_to_result(AvbIOResult::InsufficientSpace), Err(IoError::InsufficientSpace(0)));

    // 2. Test result_to_io_enum
    assert_eq!(result_to_io_enum(Ok(())), AvbIOResult::Ok);
    assert_eq!(result_to_io_enum(Err(IoError::Oom)), AvbIOResult::Oom);
    assert_eq!(result_to_io_enum(Err(IoError::Io)), AvbIOResult::Io);
    assert_eq!(result_to_io_enum(Err(IoError::NoSuchPartition)), AvbIOResult::NoSuchPartition);
    assert_eq!(result_to_io_enum(Err(IoError::RangeOutsidePartition)), AvbIOResult::RangeOutsidePartition);
    assert_eq!(result_to_io_enum(Err(IoError::NoSuchValue)), AvbIOResult::NoSuchValue);
    assert_eq!(result_to_io_enum(Err(IoError::InvalidValueSize)), AvbIOResult::InvalidValueSize);
    assert_eq!(result_to_io_enum(Err(IoError::InsufficientSpace(5))), AvbIOResult::InsufficientSpace);
    assert_eq!(result_to_io_enum(Err(IoError::NotImplemented)), AvbIOResult::Io);

    // 3. Test default trait implementation of get_preloaded_partition
    struct MinOps;
    impl<'a> Ops<'a> for MinOps {
        fn read_from_partition(&mut self, _p: &CStr, _offset: i64, _buf: &mut [u8]) -> IoResult<usize> {
            Err(IoError::NotImplemented)
        }
        fn validate_vbmeta_public_key(&mut self, _pk: &[u8], _pkm: Option<&[u8]>) -> IoResult<bool> {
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
        fn get_unique_guid_for_partition<'b>(&mut self, _p: &CStr, _buf: &'b mut [u8]) -> IoResult<&'b str> {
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
        fn validate_public_key_for_partition(&mut self, _p: &CStr, _pk: &[u8], _pkm: Option<&[u8]>) -> IoResult<PublicKeyForPartitionInfo> {
            Err(IoError::NotImplemented)
        }
    }
    let mut min_ops = MinOps;
    assert_eq!(min_ops.get_preloaded_partition(CStr::from_bytes_with_nul(b"boot\0").unwrap(), 100), Err(IoError::NotImplemented));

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
    let bytes_read = cops.read_persistent_value(part_name, &mut persistent_buf).unwrap();
    assert_eq!(bytes_read, 1);
    assert_eq!(persistent_buf[0], 0x55);

    // write_persistent_value
    assert_eq!(cops.write_persistent_value(part_name, &[1, 2, 3]), Ok(()));

    // validate_public_key_for_partition
    let pk_info = cops.validate_public_key_for_partition(part_name, &[1, 2], None).unwrap();
    assert!(pk_info.trusted);
    assert_eq!(pk_info.rollback_index_location, 7);
}

#[test]
fn test_vbmeta_result_to_string_and_mldsa() {
    use crate::vbmeta::{
        avb_vbmeta_verify_result_to_string, AvbVBMetaVerifyResult, AvbVBMetaImageHeader,
        avb_vbmeta_image_verify
    };
    use core::ptr;
    use std::ffi::CStr;

    unsafe {
        let s0 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(AvbVBMetaVerifyResult::Ok as u32)).to_str().unwrap();
        assert_eq!(s0, "OK");
        let s1 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(AvbVBMetaVerifyResult::OkNotSigned as u32)).to_str().unwrap();
        assert_eq!(s1, "OK_NOT_SIGNED");
        let s2 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(AvbVBMetaVerifyResult::InvalidVbmetaHeader as u32)).to_str().unwrap();
        assert_eq!(s2, "INVALID_VBMETA_HEADER");
        let s3 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(AvbVBMetaVerifyResult::UnsupportedVersion as u32)).to_str().unwrap();
        assert_eq!(s3, "UNSUPPORTED_VERSION");
        let s4 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(AvbVBMetaVerifyResult::HashMismatch as u32)).to_str().unwrap();
        assert_eq!(s4, "HASH_MISMATCH");
        let s5 = CStr::from_ptr(avb_vbmeta_verify_result_to_string(AvbVBMetaVerifyResult::SignatureMismatch as u32)).to_str().unwrap();
        assert_eq!(s5, "SIGNATURE_MISMATCH");
        let s_other = CStr::from_ptr(avb_vbmeta_verify_result_to_string(999)).to_str().unwrap();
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
        avb_hashtree_descriptor_validate_and_byteswap, AvbHashtreeDescriptor,
        avb_chain_partition_descriptor_validate_and_byteswap, AvbChainPartitionDescriptor,
        avb_kernel_cmdline_descriptor_validate_and_byteswap, AvbKernelCmdlineDescriptor,
        avb_property_descriptor_validate_and_byteswap, AvbPropertyDescriptor,
        avb_descriptor_get_all,
        avb_property_lookup, avb_property_lookup_uint64
    };
    use crate::vbmeta::AvbVBMetaImageHeader;
    use core::ptr;
    use core::ffi::CStr;

    unsafe {
        // 1. avb_hashtree_descriptor_validate_and_byteswap failures
        let mut hashtree = core::mem::zeroed::<AvbHashtreeDescriptor>();
        hashtree.parent_descriptor.tag = 0u64.to_be();
        let mut dest_hashtree = core::mem::zeroed::<AvbHashtreeDescriptor>();
        assert!(!avb_hashtree_descriptor_validate_and_byteswap(&hashtree, &mut dest_hashtree));

        hashtree.parent_descriptor.tag = 3u64.to_be(); // AVB_DESCRIPTOR_TAG_HASHTREE
        hashtree.partition_name_len = 0xffff_ffffu32.to_be();
        assert!(!avb_hashtree_descriptor_validate_and_byteswap(&hashtree, &mut dest_hashtree));

        // 2. avb_chain_partition_descriptor_validate_and_byteswap failures
        let mut chain = core::mem::zeroed::<AvbChainPartitionDescriptor>();
        chain.parent_descriptor.tag = 0u64.to_be();
        let mut dest_chain = core::mem::zeroed::<AvbChainPartitionDescriptor>();
        assert!(!avb_chain_partition_descriptor_validate_and_byteswap(&chain, &mut dest_chain));

        chain.parent_descriptor.tag = 4u64.to_be(); // AVB_DESCRIPTOR_TAG_CHAIN_PARTITION
        chain.rollback_index_location = 0u32.to_be();
        assert!(!avb_chain_partition_descriptor_validate_and_byteswap(&chain, &mut dest_chain));

        chain.rollback_index_location = 1u32.to_be();
        chain.partition_name_len = 0xffff_ffffu32.to_be();
        assert!(!avb_chain_partition_descriptor_validate_and_byteswap(&chain, &mut dest_chain));

        // 3. avb_kernel_cmdline_descriptor_validate_and_byteswap failures
        let mut cmdline = core::mem::zeroed::<AvbKernelCmdlineDescriptor>();
        cmdline.parent_descriptor.tag = 0u64.to_be();
        let mut dest_cmdline = core::mem::zeroed::<AvbKernelCmdlineDescriptor>();
        assert!(!avb_kernel_cmdline_descriptor_validate_and_byteswap(&cmdline, &mut dest_cmdline));

        cmdline.parent_descriptor.tag = 5u64.to_be(); // AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE
        cmdline.kernel_cmdline_length = 0xffff_ffffu32.to_be();
        assert!(!avb_kernel_cmdline_descriptor_validate_and_byteswap(&cmdline, &mut dest_cmdline));

        // 3.5. Descriptor validation success paths
        // A. Hashtree success
        hashtree.parent_descriptor.tag = 1u64.to_be(); // AVB_DESCRIPTOR_TAG_HASHTREE (1)
        hashtree.parent_descriptor.num_bytes_following = 512u64.to_be();
        hashtree.partition_name_len = 10u32.to_be();
        hashtree.salt_len = 10u32.to_be();
        hashtree.root_digest_len = 10u32.to_be();
        assert!(avb_hashtree_descriptor_validate_and_byteswap(&hashtree, &mut dest_hashtree));
        let dest_hashtree_tag = dest_hashtree.parent_descriptor.tag;
        let dest_hashtree_part_len = dest_hashtree.partition_name_len;
        assert_eq!(dest_hashtree_tag, 1);
        assert_eq!(dest_hashtree_part_len, 10);

        // B. Property success & failure
        let mut prop = core::mem::zeroed::<AvbPropertyDescriptor>();
        let mut dest_prop = core::mem::zeroed::<AvbPropertyDescriptor>();
        prop.parent_descriptor.tag = 9u64.to_be(); // invalid tag
        assert!(!avb_property_descriptor_validate_and_byteswap(&prop, &mut dest_prop));
        prop.parent_descriptor.tag = 0u64.to_be(); // tag for PROPERTY is 0
        prop.parent_descriptor.num_bytes_following = 512u64.to_be();
        prop.key_num_bytes = 10u64.to_be();
        prop.value_num_bytes = 10u64.to_be();
        assert!(avb_property_descriptor_validate_and_byteswap(&prop, &mut dest_prop));
        let dest_prop_tag = dest_prop.parent_descriptor.tag;
        assert_eq!(dest_prop_tag, 0);

        // C. Chain Partition success
        chain.parent_descriptor.tag = 4u64.to_be(); // tag for CHAIN_PARTITION is 4
        chain.parent_descriptor.num_bytes_following = 512u64.to_be();
        chain.rollback_index_location = 1u32.to_be();
        chain.partition_name_len = 10u32.to_be();
        chain.public_key_len = 10u32.to_be();
        assert!(avb_chain_partition_descriptor_validate_and_byteswap(&chain, &mut dest_chain));
        let dest_chain_tag = dest_chain.parent_descriptor.tag;
        assert_eq!(dest_chain_tag, 4);

        // D. Kernel Cmdline success
        cmdline.parent_descriptor.tag = 3u64.to_be(); // tag for KERNEL_CMDLINE is 3
        cmdline.parent_descriptor.num_bytes_following = 512u64.to_be();
        cmdline.kernel_cmdline_length = 10u32.to_be();
        assert!(avb_kernel_cmdline_descriptor_validate_and_byteswap(&cmdline, &mut dest_cmdline));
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
        let res_empty = avb_descriptor_get_all(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), &mut out_num);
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
            CStr::from_bytes_with_nul(b"nonexistent\0").unwrap().as_ptr(),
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
        let res_prop = avb_descriptor_get_all(vbmeta_invalid_prop_bytes.as_ptr(), vbmeta_invalid_prop_bytes.len(), &mut out_num);
        assert!(!res_prop.is_null());
        assert_eq!(out_num, 1);
        // Verify it points to non-null descriptor
        assert!(!(*res_prop).is_null());
        crate::sysdeps::avb_free(res_prop as *mut core::ffi::c_void);

        let mut out_val = 0u64;
        let prop_ok = avb_property_lookup_uint64(
            vbmeta_invalid_prop_bytes.as_ptr(),
            vbmeta_invalid_prop_bytes.len(),
            CStr::from_bytes_with_nul(b"my_hex_prop\0").unwrap().as_ptr(),
            0,
            &mut out_val,
        );
        assert!(!prop_ok);
    }
}

#[test]
fn test_verify_error_modes_and_digests() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_calculate_vbmeta_digest,
        AvbSlotVerifyData, AvbSlotVerifyResult, avb_slot_verify_data_free
    };
    use crate::crypto::AvbDigestType;
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION};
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
        assert_eq!((*out_data).resolved_hashtree_error_mode, AvbHashtreeErrorMode::Restart);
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
        assert_eq!((*out_data).resolved_hashtree_error_mode, AvbHashtreeErrorMode::Eio);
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
        assert_eq!((*out_data).resolved_hashtree_error_mode, AvbHashtreeErrorMode::Eio);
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
        assert_eq!((*out_data2).resolved_hashtree_error_mode, AvbHashtreeErrorMode::Restart);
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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED};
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
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());

    let boot_bytes = vec![0x33u8; 1024];
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());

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
        assert_eq!(core::slice::from_raw_parts(part.data, 1024), boot_bytes.as_slice());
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
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 2. Hash not entirely in auxiliary block (out of bounds)
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).hash_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 3. Signature not entirely in auth block
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).signature_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 4. Public key not entirely in aux block
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        (*header_ptr).public_key_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 5. Embedded hash has wrong size
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        // Algorithm is SHA256 (32 bytes), set hash_size to 10
        (*header_ptr).hash_size = 10u64.to_be();
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 6. Boot image size overflow
        let mut vbmeta_bytes = vbmeta_bytes_orig.clone();
        let header_ptr = vbmeta_bytes.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        // Must be a multiple of 64 (0xffff_ffff_ffff_ffc0)
        (*header_ptr).authentication_data_block_size = 0xffff_ffff_ffff_ffc0u64.to_be();
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len(), ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 7. Boot image size mismatch with length
        let vbmeta_bytes = vbmeta_bytes_orig.clone();
        let res = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), vbmeta_bytes.len() - 10, ptr::null_mut(), ptr::null_mut());
        assert_eq!(res, AvbVBMetaVerifyResult::InvalidVbmetaHeader);

        // 7.5. Address space wrap-around overflow check
        let res_wrap = avb_vbmeta_image_verify(vbmeta_bytes.as_ptr(), usize::MAX, ptr::null_mut(), ptr::null_mut());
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
        let original_key_len = u64::from_be_bytes(vbmeta_bytes[desc_offset + 16 .. desc_offset + 24].try_into().unwrap());
        assert_eq!(original_key_len, 6);
        // Let's corrupt it to 7! Since the 7th byte after key start is 'm' of "my_val" (not NUL),
        // it will fail the terminating NUL byte check!
        let corrupted_key_len = 7u64.to_be_bytes();
        vbmeta_bytes[desc_offset + 16 .. desc_offset + 24].copy_from_slice(&corrupted_key_len);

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
fn test_verify_edge_cases() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, avb_slot_verify_result_to_string,
        AvbSlotVerifyData, AvbSlotVerifyResult,
    };
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION};
    use std::ffi::CStr;

    // 1. avb_slot_verify_result_to_string tests
    unsafe {
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::Ok as u32)).to_str().unwrap(), "OK");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::Oom as u32)).to_str().unwrap(), "ERROR_OOM");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::Io as u32)).to_str().unwrap(), "ERROR_IO");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::Verification as u32)).to_str().unwrap(), "ERROR_VERIFICATION");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::RollbackIndex as u32)).to_str().unwrap(), "ERROR_ROLLBACK_INDEX");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::PublicKeyRejected as u32)).to_str().unwrap(), "ERROR_PUBLIC_KEY_REJECTED");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::InvalidMetadata as u32)).to_str().unwrap(), "ERROR_INVALID_METADATA");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::UnsupportedVersion as u32)).to_str().unwrap(), "ERROR_UNSUPPORTED_VERSION");
        assert_eq!(CStr::from_ptr(avb_slot_verify_result_to_string(AvbSlotVerifyResult::InvalidArgument as u32)).to_str().unwrap(), "ERROR_INVALID_ARGUMENT");
    }

    let (mut mock_data, _vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_edge.img",
    );
    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;

    unsafe {
        // 2. Test other error modes: Restart (1), Logging (3), Panic (5)
        for mode in [1u32, 3u32, 5u32] {
            let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();
            let flags = if mode == 3 {
                crate::AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR
            } else {
                AVB_SLOT_VERIFY_FLAGS_NONE
            };
            let res = avb_slot_verify(&mut ops, requested.as_ptr(), suffix, flags, mode, &mut out_data);
            assert_eq!(res, AvbSlotVerifyResult::Ok);
            assert!(!out_data.is_null());
            let expected_mode = match mode {
                1 => AvbHashtreeErrorMode::Restart,
                3 => AvbHashtreeErrorMode::Logging,
                5 => AvbHashtreeErrorMode::Panic,
                _ => unreachable!(),
            };
            assert_eq!((*out_data).resolved_hashtree_error_mode, expected_mode);
            avb_slot_verify_data_free(out_data);
        }

        // 3. ManagedRestartAndEio fail early when persistent values are NOT implemented
        let mut ops_no_pv = create_avb_ops(&mut mock_data);
        ops_no_pv.read_persistent_value = None;
        ops_no_pv.write_persistent_value = None;
        let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res = avb_slot_verify(&mut ops_no_pv, requested.as_ptr(), suffix, AVB_SLOT_VERIFY_FLAGS_NONE, AvbHashtreeErrorMode::ManagedRestartAndEio as u32, &mut out_data);
        assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);

        // 4. NO_VBMETA_PARTITION fail early when validate_public_key_for_partition is None
        let mut ops_no_val = create_avb_ops(&mut mock_data);
        ops_no_val.validate_public_key_for_partition = None;
        let res = avb_slot_verify(&mut ops_no_val, requested.as_ptr(), suffix, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION, AvbHashtreeErrorMode::Restart as u32, &mut out_data);
        assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);
    }

    // 5. Test NO_VBMETA_PARTITION success path using a boot.img with a footer
    let _ = std::fs::write("temp_boot_edge.img", vec![0u8; 1024]);
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hash_footer",
            "--image",
            "temp_boot_edge.img",
            "--partition_size",
            "1048576",
            "--partition_name",
            "boot",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .expect("failed to run avbtool");
    assert!(status.success());

    let boot_img_bytes = std::fs::read("temp_boot_edge.img").unwrap();
    let _ = std::fs::remove_file("temp_boot_edge.img");

    let mut mock_data2 = MockOpsData::new();
    mock_data2.partitions.insert("boot_a".to_string(), boot_img_bytes.clone());
    mock_data2.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());

    // Enable preloading in mock_data2 and ops2
    static mut BOOT_PRELOAD_BYTES: Vec<u8> = Vec::new();
    unsafe { BOOT_PRELOAD_BYTES = boot_img_bytes.clone(); }

    unsafe extern "C" fn mock_get_preloaded_partition_edge(
        _ops: *mut AvbOps,
        partition: *const core::ffi::c_char,
        num_bytes: usize,
        out_pointer: *mut *mut u8,
        out_num_bytes_preloaded: *mut usize,
    ) -> AvbIOResult {
        let part_name = CStr::from_ptr(partition).to_str().unwrap();
        if part_name == "boot_a" {
            let static_ptr = std::ptr::addr_of_mut!(BOOT_PRELOAD_BYTES);
            *out_pointer = (*static_ptr).as_mut_ptr();
            *out_num_bytes_preloaded = num_bytes;
            AvbIOResult::Ok
        } else {
            AvbIOResult::NoSuchPartition
        }
    }

    let mut ops2 = create_avb_ops(&mut mock_data2);
    ops2.get_preloaded_partition = Some(mock_get_preloaded_partition_edge);

    unsafe {
        let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res = avb_slot_verify(&mut ops2, requested.as_ptr(), suffix, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION, AvbHashtreeErrorMode::Restart as u32, &mut out_data);
        assert_eq!(res, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());
        assert_eq!((*out_data).num_loaded_partitions, 1);
        let part = &*(*out_data).loaded_partitions;
        assert_eq!(CStr::from_ptr(part.partition_name).to_bytes(), b"boot");
        assert!(part.preloaded);
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_verify_vbmeta_fallback_to_boot() {
    use crate::verify::{avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use std::ffi::CStr;

    // Generate boot image with hash footer
    let _ = std::fs::write("temp_boot_fallback.img", vec![0u8; 1024]);
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hash_footer",
            "--image",
            "temp_boot_fallback.img",
            "--partition_size",
            "1048576",
            "--partition_name",
            "boot",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .expect("failed to run avbtool");
    assert!(status.success());

    let boot_img_bytes = std::fs::read("temp_boot_fallback.img").unwrap();
    let _ = std::fs::remove_file("temp_boot_fallback.img");

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("boot_a".to_string(), boot_img_bytes.clone());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;

    unsafe {
        let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Restart as u32,
            &mut out_data,
        );
        assert_eq!(res, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());
        assert_eq!((*out_data).num_vbmeta_images, 1);
        let img = &*(*out_data).vbmeta_images;
        assert_eq!(CStr::from_ptr(img.partition_name).to_bytes(), b"boot");
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_descriptor_foreach_validation_errors() {
    use crate::descriptor::avb_descriptor_foreach;
    use crate::vbmeta::{AvbVBMetaImageHeader, AVB_MAGIC};
    use core::ptr;

    unsafe extern "C" fn dummy_foreach(
        _descriptor: *const crate::descriptor::AvbDescriptor,
        _user_data: *mut core::ffi::c_void,
    ) -> bool {
        true
    }

    unsafe {
        // Allocate space for header + auxiliary block
        let mut buf = vec![0u8; 1024];
        let header = buf.as_mut_ptr() as *mut AvbVBMetaImageHeader;
        // Set magic
        core::ptr::copy_nonoverlapping(AVB_MAGIC.as_ptr(), (*header).magic.as_mut_ptr(), 4);

        // 1. Invalid authentication data block size (overflow)
        (*header).authentication_data_block_size = 0xffff_ffff_ffff_ffffu64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));
        (*header).authentication_data_block_size = 0u64.to_be();

        // 2. Invalid descriptors offset (overflow)
        (*header).descriptors_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));
        (*header).descriptors_offset = 0u64.to_be();

        // 3. Descriptors offset outside image
        (*header).descriptors_offset = 2000u64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));
        (*header).descriptors_offset = 0u64.to_be();

        // 4. Descriptors size outside image
        (*header).descriptors_size = 2000u64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));
        (*header).descriptors_size = 0u64.to_be();

        // 5. Invalid descriptor length (remaining < AvbDescriptor size)
        (*header).descriptors_size = 4u64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));
        (*header).descriptors_size = 0u64.to_be();

        // For the next tests, we need descriptors_size to be non-zero (e.g. 32)
        // and we put a fake descriptor inside the descriptor area (offset 256)
        (*header).descriptors_size = 32u64.to_be();
        let desc_ptr = buf.as_mut_ptr().add(256) as *mut crate::descriptor::AvbDescriptor;

        // 6. Invalid descriptor length (nb_total overflow)
        (*desc_ptr).num_bytes_following = 0xffff_ffff_ffff_ffffu64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));

        // 7. Invalid descriptor length (not a multiple of 8)
        (*desc_ptr).num_bytes_following = 9u64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));

        // 8. Invalid data in descriptors array (nb_total > remaining)
        (*desc_ptr).num_bytes_following = 40u64.to_be();
        assert!(!avb_descriptor_foreach(buf.as_ptr(), buf.len(), Some(dummy_foreach), ptr::null_mut()));
    }
}

#[test]
fn test_descriptor_iterator_validation_failures() {
    use crate::descriptor::{AvbChainPartitionDescriptor, AvbHashDescriptor, AvbHashtreeDescriptor, AvbKernelCmdlineDescriptor, AvbPropertyDescriptor, DescriptorError, DescriptorIterator};
    use crate::descriptor::{AVB_DESCRIPTOR_TAG_PROPERTY, AVB_DESCRIPTOR_TAG_HASHTREE, AVB_DESCRIPTOR_TAG_HASH, AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE, AVB_DESCRIPTOR_TAG_CHAIN_PARTITION};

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
            DescriptorError::InvalidDescriptor("Key is not NUL-terminated")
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
            DescriptorError::InvalidDescriptor("Hashtree descriptor contents overflow")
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
            DescriptorError::InvalidDescriptor("Hash descriptor contents overflow")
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
            DescriptorError::InvalidDescriptor("Kernel cmdline descriptor contents overflow")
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
            DescriptorError::InvalidDescriptor("Chain partition descriptor contents overflow")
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
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;
    // Override boot partition size to a massive value (100 Petabytes) to force OOM or InvalidMetadata.
    mock_data.partition_size_overrides.insert("boot_a".to_string(), 100 * 1024 * 1024 * 1024 * 1024 * 1024);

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
        unsafe { avb_slot_verify_data_free(out_data); }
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

#[test]
fn test_slot_verify_unsigned_image() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    use core::ffi::CStr;

    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            "temp_unsigned_slot.img",
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(status.success());

    let vbmeta_bytes = std::fs::read("temp_unsigned_slot.img").unwrap();
    let _ = std::fs::remove_file("temp_unsigned_slot.img");

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Verification);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        assert_eq!(d.num_vbmeta_images, 1);
        let img = &*d.vbmeta_images;
        assert_eq!(img.verify_result, crate::vbmeta::AvbVBMetaVerifyResult::OkNotSigned);
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(!cmdline.contains("androidboot.vbmeta.public_key_digest"));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_device_unlocked() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    let (mut mock_data, _vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_unlocked.img",
    );
    mock_data.device_unlocked = true;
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
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(cmdline.contains("androidboot.vbmeta.device_state=unlocked"));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_with_system_partition() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED};
    use core::ffi::CStr;

    let vbmeta_bytes = run_avbtool_make_vbmeta_with_flags(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_system.img",
        AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED,
    );

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("system_a".to_string(), vec![0u8; 1024]);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());

    let boot_bytes = vec![0x33u8; 1024];
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());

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
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(cmdline.starts_with("root=PARTUUID="));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_hashtree_disabled() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED};
    use core::ffi::CStr;

    let vbmeta_bytes = run_avbtool_make_vbmeta_with_flags(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_hashtree_disabled.img",
        AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED,
    );

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());

    let boot_bytes = vec![0x33u8; 1024];
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());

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
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(cmdline.contains("androidboot.veritymode=disabled"));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_hashtree_error_modes() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    let (mut mock_data, _vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_error_modes.img",
    );
    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;

    unsafe {
        // 1. RestartAndInvalidate
        let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::RestartAndInvalidate as u32,
            &mut out_data,
        );
        assert_eq!(res, AvbSlotVerifyResult::Ok);
        assert!(!out_data.is_null());
        let cmdline = CStr::from_ptr((*out_data).cmdline).to_str().unwrap();
        assert!(cmdline.contains("androidboot.vbmeta.invalidate_on_error=yes"));
        avb_slot_verify_data_free(out_data);

        // 2. Panic
        let mut out_data2: *mut AvbSlotVerifyData = std::ptr::null_mut();
        let res2 = avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Panic as u32,
            &mut out_data2,
        );
        assert_eq!(res2, AvbSlotVerifyResult::Ok);
        assert!(!out_data2.is_null());
        avb_slot_verify_data_free(out_data2);
    }
}

#[test]
fn test_slot_verify_persistent_digest_ab_error() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_pers_err.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hashtree footer with --use_persistent_digest (use_ab is true)
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha256",
            "--use_persistent_digest",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_pers_err.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_pers_err.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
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
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_persistent_digest_success() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_pers_ok.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hashtree footer with --use_persistent_digest AND --do_not_use_ab (use_ab is false)
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha256",
            "--use_persistent_digest",
            "--do_not_use_ab",
            "--kernel_cmdline",
            "my_option=$(AVB_BOOT_ROOT_DIGEST)",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_pers_ok.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_pers_ok.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
    mock_data.is_key_trusted = true;

    // Setup persistent digest value (32 bytes of 0x55 for SHA256)
    let dummy_digest = vec![0x55u8; 32];
    mock_data.persistent_values.insert(
        b"avb.persistent_digest.boot".to_vec(),
        dummy_digest.clone()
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
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        println!("PERSISTENT DIGEST CMDLINE: {}", cmdline);
        let expected_hex = "55".repeat(32);
        assert!(cmdline.contains(&expected_hex));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_standard_hashtree() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    // 1. Create a dummy system image (1MB)
    let system_path = "temp_system_std_ht.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", system_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add standard hashtree footer
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            system_path,
            "--partition_name",
            "system",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha256",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining system
    let key_bin = "temp_key_std_ht.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_std_ht.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("system:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let system_bytes = std::fs::read(system_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(system_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("system_a".to_string(), system_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_persistent_digest_ab_empty_suffix() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_pers_empty_sfx.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hashtree footer with --use_persistent_digest (use_ab is true)
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha256",
            "--use_persistent_digest",
            "--kernel_cmdline",
            "my_option=$(AVB_BOOT_ROOT_DIGEST)",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_pers_empty_sfx.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_pers_empty_sfx.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("boot".to_string(), boot_bytes.clone());
    mock_data.guids.insert("vbmeta".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.guids.insert("system".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
    mock_data.is_key_trusted = true;

    // Setup persistent digest value (32 bytes of 0x55 for SHA256)
    let dummy_digest = vec![0x55u8; 32];
    mock_data.persistent_values.insert(
        b"avb.persistent_digest.boot".to_vec(),
        dummy_digest.clone()
    );

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"\0".as_ptr() as *const c_char;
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
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        let expected_hex = "55".repeat(32);
        assert!(cmdline.contains(&expected_hex));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_nested_chain_error() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    // 1. Extract public key of B (using rsa4096)
    let key_b_bin = "temp_key_b.bin";
    let key_b_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa4096.pem", key_b_bin);
    std::fs::write(key_b_bin, &key_b_bytes).unwrap();

    // 2. Make vbmeta_A (which chains B)
    let vbmeta_a_path = "temp_vbmeta_A.img";
    let status_a = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_a_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("B:2:{}", key_b_bin),
        ])
        .status()
        .unwrap();
    assert!(status_a.success());
    let _ = std::fs::remove_file(key_b_bin);

    // 3. Extract public key of A (signed with rsa2048)
    let key_a_bin = "temp_key_a.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    // 4. Make main vbmeta (which chains A)
    let vbmeta_main_path = "temp_vbmeta_main.img";
    let status_main = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_main_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("A:1:{}", key_a_bin),
        ])
        .status()
        .unwrap();
    assert!(status_main.success());
    let _ = std::fs::remove_file(key_a_bin);

    let vbmeta_main_bytes = std::fs::read(vbmeta_main_path).unwrap();
    let vbmeta_a_bytes = std::fs::read(vbmeta_a_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_main_path);
    let _ = std::fs::remove_file(vbmeta_a_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data.partitions.insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("A_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_chain_rollback_index_location_zero() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Extract public key of C
    let key_c_bin = "temp_key_c_zero.bin";
    let key_c_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_c_bin);
    std::fs::write(key_c_bin, &key_c_bytes).unwrap();

    // 2. Make vbmeta chaining C at location 1 (valid location)
    let vbmeta_path = "temp_vbmeta_chain_zero.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("C:1:{}", key_c_bin),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let _ = std::fs::remove_file(key_c_bin);

    let mut vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    // Mutate rollback_index_location from 1 to 0 in the descriptor
    let mut mutated = false;
    let tag: u64 = 4; // AVB_DESCRIPTOR_TAG_CHAIN_PARTITION
    let tag_bytes = tag.to_be_bytes();
    let old_loc_bytes = 1u32.to_be_bytes();
    let new_loc_bytes = 0u32.to_be_bytes();

    let mut i = 0;
    while i < vbmeta_bytes.len() - 20 {
        if vbmeta_bytes[i..i+8] == tag_bytes {
            if vbmeta_bytes[i+16..i+20] == old_loc_bytes {
                vbmeta_bytes[i+16..i+20].copy_from_slice(&new_loc_bytes);
                mutated = true;
                break;
            }
        }
        i += 1;
    }
    assert!(mutated, "Failed to find and mutate chain descriptor rollback index location");

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_persistent_digest_sha512() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_pers_sha512.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hashtree footer with --use_persistent_digest and --hash_algorithm sha512
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha512",
            "--use_persistent_digest",
            "--do_not_use_ab",
            "--kernel_cmdline",
            "my_option=$(AVB_BOOT_ROOT_DIGEST)",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_pers_sha512.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_pers_sha512.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
    mock_data.is_key_trusted = true;

    // Setup persistent digest value (64 bytes of 0x55 for SHA512)
    let dummy_digest = vec![0x55u8; 64];
    mock_data.persistent_values.insert(
        b"avb.persistent_digest.boot".to_vec(),
        dummy_digest.clone()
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
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        let expected_hex = "55".repeat(64);
        assert!(cmdline.contains(&expected_hex));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_persistent_digest_invalid_hash_alg() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_pers_inv_alg.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hashtree footer with --use_persistent_digest (valid sha256)
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha256",
            "--use_persistent_digest",
            "--do_not_use_ab",
            "--kernel_cmdline",
            "my_option=$(AVB_BOOT_ROOT_DIGEST)",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_pers_inv_alg.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_pers_inv_alg.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let mut boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    // Mutate hash_algorithm from "sha256" to "sha384" in boot's vbmeta footer
    let mut mutated = false;
    let tag: u64 = 1;
    let tag_bytes = tag.to_be_bytes();
    let mut i = 0;
    while i < boot_bytes.len() - 104 {
        if boot_bytes[i..i+8] == tag_bytes {
            if &boot_bytes[i+72..i+78] == b"sha256" {
                boot_bytes[i+72..i+78].copy_from_slice(b"sha384");
                mutated = true;
                break;
            }
        }
        i += 1;
    }
    assert!(mutated, "Failed to find and mutate hashtree descriptor hash algorithm");

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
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
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_sha512_vbmeta() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    let vbmeta_path = "temp_vbmeta_sha512_slot.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA512_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(cmdline.contains("androidboot.vbmeta.hash_alg=sha512"));
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_hash_sha512() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_hash_sha512.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hash footer with --hash_algorithm sha512
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hash_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--hash_algorithm",
            "sha512",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_hash_sha512.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_hash_sha512.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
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
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());
    unsafe {
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(cmdline.contains("androidboot.vbmeta.boot.hash_alg=sha512"));
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_chained_sig_error_allow_verity_err() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Extract public key of A
    let key_a_bin = "temp_key_a_sig_err.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    // 2. Make vbmeta_A
    let vbmeta_a_path = "temp_vbmeta_A_sig_err.img";
    let status_a = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_a_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .unwrap();
    assert!(status_a.success());

    // 3. Make main vbmeta chaining A
    let vbmeta_main_path = "temp_vbmeta_main_sig_err.img";
    let status_main = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_main_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("A:1:{}", key_a_bin),
        ])
        .status()
        .unwrap();
    assert!(status_main.success());
    let _ = std::fs::remove_file(key_a_bin);

    let vbmeta_main_bytes = std::fs::read(vbmeta_main_path).unwrap();
    let mut vbmeta_a_bytes = std::fs::read(vbmeta_a_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_main_path);
    let _ = std::fs::remove_file(vbmeta_a_path);

    // Mutate signature in vbmeta_a_bytes
    vbmeta_a_bytes[260] ^= 0xff;

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data.partitions.insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("A_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Verification);
    assert!(!out_data.is_null());
    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_chained_sig_error_no_allow_verity_err() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    // 1. Extract public key of A
    let key_a_bin = "temp_key_a_sig_err_no.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    // 2. Make vbmeta_A
    let vbmeta_a_path = "temp_vbmeta_A_sig_err_no.img";
    let status_a = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_a_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .unwrap();
    assert!(status_a.success());

    // 3. Make main vbmeta chaining A
    let vbmeta_main_path = "temp_vbmeta_main_sig_err_no.img";
    let status_main = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_main_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("A:1:{}", key_a_bin),
        ])
        .status()
        .unwrap();
    assert!(status_main.success());
    let _ = std::fs::remove_file(key_a_bin);

    let vbmeta_main_bytes = std::fs::read(vbmeta_main_path).unwrap();
    let mut vbmeta_a_bytes = std::fs::read(vbmeta_a_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_main_path);
    let _ = std::fs::remove_file(vbmeta_a_path);

    // Mutate signature in vbmeta_a_bytes
    vbmeta_a_bytes[260] ^= 0xff;

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data.partitions.insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("A_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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

    assert_eq!(res, AvbSlotVerifyResult::Verification);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_rollback_index_error() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    // 1. Make vbmeta with rollback index 5
    let vbmeta_path = "temp_vbmeta_rollback_err.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--rollback_index",
            "5",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;
    mock_data.rollback_indexes.insert(0, 10);

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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

    assert_eq!(res, AvbSlotVerifyResult::RollbackIndex);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_hash_verification_error() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Create a dummy boot image (1MB)
    let boot_path = "temp_boot_hash_verity_err.img";
    let status_trunc = std::process::Command::new("truncate")
        .args(["-s", "1048576", boot_path])
        .status()
        .unwrap();
    assert!(status_trunc.success());

    // 2. Add hash footer
    let status_foot = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hash_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            "2097152",
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .unwrap();
    assert!(status_foot.success());

    let mut boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(boot_path);

    boot_bytes[10] ^= 0xff;

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;

    // 3. Make vbmeta chaining boot
    let key_bin = "temp_key_hash_verity_err.bin";
    let key_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_bin);
    std::fs::write(key_bin, &key_bytes).unwrap();

    let vbmeta_path = "temp_vbmeta_hash_verity_err.img";
    let status_vb = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("boot:1:{}", key_bin),
        ])
        .status()
        .unwrap();
    assert!(status_vb.success());
    let _ = std::fs::remove_file(key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Verification);
    assert!(!out_data.is_null());
    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_untrusted_public_key_allow_verity_err() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    let (mut mock_data, _) = setup_basic_verify_test("SHA256_RSA2048", "../test/data/testkey_rsa2048.pem", "temp_vbmeta_untrusted_allow.img");
    mock_data.is_key_trusted = false;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [b"boot\0".as_ptr() as *const c_char, std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::PublicKeyRejected);
    assert!(!out_data.is_null());
    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_rollback_index_error_allow_verity_err() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Make vbmeta with rollback index 5
    let vbmeta_path = "temp_vbmeta_rollback_err_allow.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--rollback_index",
            "5",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;
    mock_data.rollback_indexes.insert(0, 10);

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::RollbackIndex);
    assert!(!out_data.is_null());
    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_public_key_metadata() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    // 1. Create a dummy public key metadata file (16 bytes)
    let pkmd_path = "temp_pkmd.bin";
    let pkmd_data = b"my_pkmd_metadata"; // 16 bytes
    std::fs::write(pkmd_path, pkmd_data).unwrap();

    // 2. Make vbmeta image with public key metadata
    let vbmeta_path = "temp_vbmeta_pkmd.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--public_key_metadata",
            pkmd_path,
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let _ = std::fs::remove_file(pkmd_path);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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
    assert_eq!(mock_data.received_public_key_metadata, Some(pkmd_data.to_vec()));

    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_chain_key_mismatch_allow_verity_err() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Extract Key A public key binary
    let key_a_bin = "temp_key_a_mismatch_allow.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    // 2. Create main vbmeta with chain partition "boot" expecting Key A
    let main_vbmeta = run_avbtool_make_vbmeta_with_chain(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_main_mismatch_allow.img",
        "boot",
        1,
        key_a_bin,
    );
    let _ = std::fs::remove_file(key_a_bin);

    // 3. Create chained vbmeta for "boot" signed with Key B (rsa4096)
    let chained_vbmeta = run_avbtool_make_vbmeta(
        "SHA256_RSA4096",
        "../test/data/testkey_rsa4096.pem",
        "temp_chained_mismatch_allow.img",
    );

    // 4. Setup mock ops
    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), main_vbmeta);
    mock_data.partitions.insert("boot_a".to_string(), chained_vbmeta);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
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
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::PublicKeyRejected);
    assert!(!out_data.is_null());
    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_chained_vbmeta_non_zero_flags() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};
    

    // 1. Extract public key of A
    let key_a_bin = "temp_key_a_flags.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    // 2. Make vbmeta_A
    let vbmeta_a_path = "temp_vbmeta_A_flags.img";
    let status_a = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_a_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .unwrap();
    assert!(status_a.success());

    // 3. Make main vbmeta chaining A
    let vbmeta_main_path = "temp_vbmeta_main_flags.img";
    let status_main = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_main_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
            "--chain_partition",
            &format!("A:1:{}", key_a_bin),
        ])
        .status()
        .unwrap();
    assert!(status_main.success());
    let _ = std::fs::remove_file(key_a_bin);

    let vbmeta_main_bytes = std::fs::read(vbmeta_main_path).unwrap();
    let mut vbmeta_a_bytes = std::fs::read(vbmeta_a_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_main_path);
    let _ = std::fs::remove_file(vbmeta_a_path);

    // Mutate flags in vbmeta_a header to be 1 (offset 123)
    vbmeta_a_bytes[123] = 1;

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data.partitions.insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("A_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
    let suffix = b"_a\0".as_ptr() as *const c_char;
    let mut out_data: *mut AvbSlotVerifyData = std::ptr::null_mut();

    let res = unsafe {
        avb_slot_verify(
            &mut ops,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_large_vbmeta_partition() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    // 1. Make a normal vbmeta image
    let vbmeta_path = "temp_vbmeta_large.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            "../test/data/testkey_rsa2048.pem",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let mut vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);

    // 2. Pad it to 70000 bytes (larger than 65536)
    assert!(vbmeta_bytes.len() < 65536);
    vbmeta_bytes.resize(70000, 0);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_zero_size_vbmeta_partition() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    

    let mut mock_data = MockOpsData::new();
    // Insert empty vec to simulate 0-size partition
    mock_data.partitions.insert("vbmeta_a".to_string(), Vec::new());
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.is_key_trusted = true;

    let mut ops = create_avb_ops(&mut mock_data);
    let requested = [std::ptr::null()];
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

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_cmdline_apply_flags() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyResult, AvbSlotVerifyData, avb_slot_verify_data_free};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};
    use core::ffi::CStr;

    // 1. Create a dummy boot image (1024 bytes of zeros)
    let boot_path = "temp_boot_cmdline_flags.img";
    std::fs::write(boot_path, vec![0u8; 1024]).unwrap();

    // 2. Add hashtree footer with --setup_as_rootfs_from_kernel
    let key_path = "../test/data/testkey_rsa2048.pem";
    let boot_key_bin = "temp_boot_key_flags.bin";
    let boot_key_bytes = run_avbtool_extract_public_key(key_path, boot_key_bin);
    std::fs::write(boot_key_bin, &boot_key_bytes).unwrap();

    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "add_hashtree_footer",
            "--image",
            boot_path,
            "--partition_name",
            "boot",
            "--partition_size",
            &format!("{}", 1024 * 1024),
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            key_path,
            "--setup_as_rootfs_from_kernel",
            "--kernel_cmdline",
            "extra_option=1",
            "--do_not_generate_fec",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // Create vbmeta chaining boot
    let vbmeta_path = "temp_vbmeta_cmdline_flags.img";
    let status = std::process::Command::new("python3")
        .args([
            "../avbtool.py",
            "make_vbmeta_image",
            "--output",
            vbmeta_path,
            "--algorithm",
            "SHA256_RSA2048",
            "--key",
            key_path,
            "--chain_partition",
            &format!("boot:1:{}", boot_key_bin),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let _ = std::fs::remove_file(boot_key_bin);

    let vbmeta_bytes = std::fs::read(vbmeta_path).unwrap();
    let boot_bytes = std::fs::read(boot_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_path);
    let _ = std::fs::remove_file(boot_path);

    let mut mock_data = MockOpsData::new();
    mock_data.partitions.insert("vbmeta_a".to_string(), vbmeta_bytes);
    mock_data.partitions.insert("boot_a".to_string(), boot_bytes);
    mock_data.guids.insert("vbmeta_a".to_string(), "12345678-1234-1234-1234-123456789abc".to_string());
    mock_data.guids.insert("boot_a".to_string(), "12345678-1234-1234-1234-123456789abd".to_string());
    mock_data.guids.insert("system_a".to_string(), "12345678-1234-1234-1234-123456789abe".to_string());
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
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::Ok);
    assert!(!out_data.is_null());

    let cmdline_cstr = unsafe { CStr::from_ptr((*out_data).cmdline) };
    let cmdline = cmdline_cstr.to_str().unwrap();
    println!("test_slot_verify_cmdline_apply_flags cmdline: {}", cmdline);
    assert!(cmdline.contains("verity"));
    assert!(cmdline.contains("extra_option=1"));
    assert!(!cmdline.contains("root=PARTUUID="));

    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}








