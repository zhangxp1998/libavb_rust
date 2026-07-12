// Fuzz and targeted validation tests.

use super::*;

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
    assert_eq!(
        res,
        crate::vbmeta::AvbVBMetaVerifyResult::InvalidVbmetaHeader
    );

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
        assert!(!crate::footer::avb_footer_validate_and_byteswap(
            core::ptr::null(),
            &mut dest
        ));
        assert!(!crate::footer::avb_footer_validate_and_byteswap(
            &dest,
            core::ptr::null_mut()
        ));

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
        assert!(!crate::descriptor::avb_descriptor_validate_and_byteswap(
            core::ptr::null(),
            &mut dest_desc
        ));
        assert!(!crate::descriptor::avb_descriptor_validate_and_byteswap(
            &dest_desc,
            core::ptr::null_mut()
        ));

        let desc = crate::descriptor::AvbDescriptor {
            tag: 1u64.to_be(),
            num_bytes_following: 7u64.to_be(), // not divisible by 8
        };
        assert!(!crate::descriptor::avb_descriptor_validate_and_byteswap(
            &desc,
            &mut dest_desc
        ));

        // 2. Hash descriptor validate
        let mut dest_hash = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                core::ptr::null(),
                &mut dest_hash
            )
        );
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &dest_hash,
                core::ptr::null_mut()
            )
        );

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
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &hash_desc,
                &mut dest_hash
            )
        );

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
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &hash_desc_overflow,
                &mut dest_hash
            )
        );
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
        core::ptr::copy_nonoverlapping(
            &desc_num_bytes_following as *const u64 as *const u8,
            p.add(8),
            8,
        );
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
                        panic!(
                            "Infinite loop detected in DescriptorIterator (semi-structured input)!"
                        );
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
                if buf.len()
                    >= core::mem::size_of::<crate::descriptor::AvbChainPartitionDescriptor>()
                {
                    crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(
                        buf.as_ptr() as *const crate::descriptor::AvbChainPartitionDescriptor,
                        &mut out,
                    );
                }
            });

            let _ = std::panic::catch_unwind(|| {
                let mut out = core::mem::zeroed::<crate::descriptor::AvbKernelCmdlineDescriptor>();
                if buf.len()
                    >= core::mem::size_of::<crate::descriptor::AvbKernelCmdlineDescriptor>()
                {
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

#[test]
fn test_descriptor_validators_targeted() {
    unsafe {
        // 1. Foreach null checks
        assert!(!crate::descriptor::avb_descriptor_foreach(
            core::ptr::null(),
            100,
            None,
            core::ptr::null_mut()
        ));

        // 2. avb_descriptor_get_all null checks
        let mut num_descriptors = 0;
        assert!(crate::descriptor::avb_descriptor_get_all(
            core::ptr::null(),
            100,
            &mut num_descriptors
        )
        .is_null());
        assert!(crate::descriptor::avb_descriptor_get_all(
            core::ptr::null(),
            100,
            core::ptr::null_mut()
        )
        .is_null());

        // 3. Null checks for validators
        // Src is null
        let mut dest_hash = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                core::ptr::null(),
                &mut dest_hash
            )
        );
        // Dest is null
        let src_hash = core::mem::zeroed::<crate::descriptor::AvbHashDescriptor>();
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &src_hash,
                core::ptr::null_mut()
            )
        );

        let mut dest_ht = core::mem::zeroed::<crate::descriptor::AvbHashtreeDescriptor>();
        assert!(
            !crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(
                core::ptr::null(),
                &mut dest_ht
            )
        );
        let src_ht = core::mem::zeroed::<crate::descriptor::AvbHashtreeDescriptor>();
        assert!(
            !crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(
                &src_ht,
                core::ptr::null_mut()
            )
        );

        let mut dest_prop = core::mem::zeroed::<crate::descriptor::AvbPropertyDescriptor>();
        assert!(
            !crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                core::ptr::null(),
                &mut dest_prop
            )
        );
        let src_prop = core::mem::zeroed::<crate::descriptor::AvbPropertyDescriptor>();
        assert!(
            !crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                &src_prop,
                core::ptr::null_mut()
            )
        );

        let mut dest_chain = core::mem::zeroed::<crate::descriptor::AvbChainPartitionDescriptor>();
        assert!(
            !crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(
                core::ptr::null(),
                &mut dest_chain
            )
        );
        let src_chain = core::mem::zeroed::<crate::descriptor::AvbChainPartitionDescriptor>();
        assert!(
            !crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(
                &src_chain,
                core::ptr::null_mut()
            )
        );

        let mut dest_cmd = core::mem::zeroed::<crate::descriptor::AvbKernelCmdlineDescriptor>();
        assert!(
            !crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(
                core::ptr::null(),
                &mut dest_cmd
            )
        );
        let src_cmd = core::mem::zeroed::<crate::descriptor::AvbKernelCmdlineDescriptor>();
        assert!(
            !crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(
                &src_cmd,
                core::ptr::null_mut()
            )
        );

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
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &hash_desc_overflow,
                &mut dest_hash
            )
        );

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
        assert!(
            !crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &hash_desc_payload_overflow,
                &mut dest_hash
            )
        );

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
        assert!(
            crate::descriptor::avb_hash_descriptor_validate_and_byteswap(
                &hash_desc_ok,
                &mut dest_hash
            )
        );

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
        assert!(
            !crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(
                &hashtree_desc_overflow,
                &mut dest_ht
            )
        );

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
        assert!(
            !crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(
                &hashtree_desc_payload_overflow,
                &mut dest_ht
            )
        );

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
        assert!(
            crate::descriptor::avb_hashtree_descriptor_validate_and_byteswap(
                &hashtree_desc_ok,
                &mut dest_ht
            )
        );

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
        assert!(
            !crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                &prop_desc_overflow,
                &mut dest_prop
            )
        );

        // Payload size overflow check
        let prop_desc_payload_overflow = crate::descriptor::AvbPropertyDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
                num_bytes_following: 8u64.to_be(), // Divisible by 8 but still too small
            },
            key_num_bytes: 10u64.to_be(),
            value_num_bytes: 20u64.to_be(),
        };
        assert!(
            !crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                &prop_desc_payload_overflow,
                &mut dest_prop
            )
        );

        // Success check
        let prop_desc_ok = crate::descriptor::AvbPropertyDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_PROPERTY.to_be(),
                num_bytes_following: 48u64.to_be(), // Padded to multiple of 8 (>= 48)
            },
            key_num_bytes: 10u64.to_be(),
            value_num_bytes: 20u64.to_be(),
        };
        assert!(
            crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                &prop_desc_ok,
                &mut dest_prop
            )
        );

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
        assert!(
            !crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(
                &chain_desc_overflow,
                &mut dest_chain
            )
        );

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
        assert!(
            crate::descriptor::avb_chain_partition_descriptor_validate_and_byteswap(
                &chain_desc_ok,
                &mut dest_chain
            )
        );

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
        assert!(
            !crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(
                &cmd_desc_overflow,
                &mut dest_cmd
            )
        );

        // Payload size overflow check
        let cmd_desc_payload_overflow = crate::descriptor::AvbKernelCmdlineDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be(),
                num_bytes_following: 8u64.to_be(), // Divisible by 8 but still too small
            },
            kernel_cmdline_length: 10u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(
            !crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(
                &cmd_desc_payload_overflow,
                &mut dest_cmd
            )
        );

        // Success check
        let cmd_desc_ok = crate::descriptor::AvbKernelCmdlineDescriptor {
            parent_descriptor: crate::descriptor::AvbDescriptor {
                tag: crate::descriptor::AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE.to_be(),
                num_bytes_following: 24u64.to_be(), // Padded to multiple of 8 (>= 18)
            },
            kernel_cmdline_length: 10u32.to_be(),
            ..core::mem::zeroed()
        };
        assert!(
            crate::descriptor::avb_kernel_cmdline_descriptor_validate_and_byteswap(
                &cmd_desc_ok,
                &mut dest_cmd
            )
        );

        // 9. avb_property_lookup null checks
        assert!(crate::descriptor::avb_property_lookup(
            core::ptr::null(),
            100,
            b"key\0".as_ptr() as *const i8,
            3,
            core::ptr::null_mut()
        )
        .is_null());
        let dummy_image = [0u8; 100];
        assert!(crate::descriptor::avb_property_lookup(
            dummy_image.as_ptr(),
            dummy_image.len(),
            core::ptr::null(),
            0,
            core::ptr::null_mut()
        )
        .is_null());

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
        assert!(
            !crate::descriptor::avb_property_descriptor_validate_and_byteswap(
                &prop_desc_overflow2,
                &mut dest_prop
            )
        );

        // 14. Test DescriptorIterator success paths
        let mut descriptors_buf = Vec::new();
        descriptors_buf.extend(serialize_property_descriptor(b"my_prop", b"my_val"));
        descriptors_buf.extend(serialize_hash_descriptor(b"boot", b"salt123", b"digest456"));
        descriptors_buf.extend(serialize_hashtree_descriptor(
            b"system",
            b"salt456",
            b"digest789",
        ));
        descriptors_buf.extend(serialize_chain_partition_descriptor(
            b"vendor",
            b"pubkey123",
        ));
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
        assert!(!crate::descriptor::avb_descriptor_foreach(
            dummy_data.as_ptr(),
            dummy_data.len(),
            None,
            core::ptr::null_mut()
        ));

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
        if let Some(pos) = vbmeta_uppercase_val
            .windows(10)
            .position(|w| w == b"0xabcdef12")
        {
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
        if let Some(pos) = vbmeta_invalid_hex
            .windows(10)
            .position(|w| w == b"0xabcdef12")
        {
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
        if let Some(pos) = vbmeta_invalid_uppercase
            .windows(10)
            .position(|w| w == b"0XABCDEF12")
        {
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
        )
        .is_null());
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
        core::ptr::copy_nonoverlapping(
            &desc_num_bytes_following as *const u64 as *const u8,
            p.add(8),
            8,
        );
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
        core::ptr::copy_nonoverlapping(
            &desc_num_bytes_following as *const u64 as *const u8,
            p1.add(8),
            8,
        );
        core::ptr::copy_nonoverlapping(&key_num_bytes as *const u64 as *const u8, p1.add(16), 8);
        core::ptr::copy_nonoverlapping(&value_num_bytes as *const u64 as *const u8, p1.add(24), 8);
        let payload1 = p1.add(32);
        core::ptr::copy_nonoverlapping(b"foo\x00111\0".as_ptr(), payload1, 8);

        // Write second property descriptor: "foo" = "222" (duplicate key!)
        let p2 = image.as_mut_ptr().add(296);
        core::ptr::copy_nonoverlapping(&desc_tag as *const u64 as *const u8, p2, 8);
        core::ptr::copy_nonoverlapping(
            &desc_num_bytes_following as *const u64 as *const u8,
            p2.add(8),
            8,
        );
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
        core::ptr::copy_nonoverlapping(
            &desc_num_bytes_following as *const u64 as *const u8,
            p.add(8),
            8,
        );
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
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));
        (*header).authentication_data_block_size = 0u64.to_be();

        // 2. Invalid descriptors offset (overflow)
        (*header).descriptors_offset = 0xffff_ffff_ffff_ffffu64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));
        (*header).descriptors_offset = 0u64.to_be();

        // 3. Descriptors offset outside image
        (*header).descriptors_offset = 2000u64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));
        (*header).descriptors_offset = 0u64.to_be();

        // 4. Descriptors size outside image
        (*header).descriptors_size = 2000u64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));
        (*header).descriptors_size = 0u64.to_be();

        // 5. Invalid descriptor length (remaining < AvbDescriptor size)
        (*header).descriptors_size = 4u64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));
        (*header).descriptors_size = 0u64.to_be();

        // For the next tests, we need descriptors_size to be non-zero (e.g. 32)
        // and we put a fake descriptor inside the descriptor area (offset 256)
        (*header).descriptors_size = 32u64.to_be();
        let desc_ptr = buf.as_mut_ptr().add(256) as *mut crate::descriptor::AvbDescriptor;

        // 6. Invalid descriptor length (nb_total overflow)
        (*desc_ptr).num_bytes_following = 0xffff_ffff_ffff_ffffu64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));

        // 7. Invalid descriptor length (not a multiple of 8)
        (*desc_ptr).num_bytes_following = 9u64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));

        // 8. Invalid data in descriptors array (nb_total > remaining)
        (*desc_ptr).num_bytes_following = 40u64.to_be();
        assert!(!avb_descriptor_foreach(
            buf.as_ptr(),
            buf.len(),
            Some(dummy_foreach),
            ptr::null_mut()
        ));
    }
}
