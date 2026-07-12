// Slot verification integration tests.

use super::*;

#[test]
fn test_verify_parameter_validation_failures() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
    use crate::{
        AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
        AVB_SLOT_VERIFY_FLAGS_NONE, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
    };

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
        mock_data_rb
            .partitions
            .insert("vbmeta_a".to_string(), vbmeta_mut.clone());
        mock_data_rb
            .partitions
            .insert("vbmeta".to_string(), vbmeta_mut.clone());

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
fn test_slot_verify_malformed_vbmeta() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_malformed.img",
    );

    // Corrupt the magic of vbmeta
    let mut bad_vbmeta = vbmeta_bytes.clone();
    bad_vbmeta[0] = b'X';
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), bad_vbmeta);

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
fn test_slot_verify_untrusted_public_key() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_untrusted.img",
    );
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
fn test_slot_verify_empty_partitions_list() {
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_empty_parts.img",
    );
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
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_null_parts.img",
    );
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
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_null_suffix.img",
    );
    // Change partition names in mock to not have suffix
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_empty_suffix.img",
    );
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_invalid_utf8.img",
    );
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_null_out.img",
    );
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
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_long_suffix.img",
    );

    // Suffix of 2000 characters
    let long_suffix = "_".to_string() + &"s".repeat(2000);
    let vbmeta_long = format!("vbmeta{}", long_suffix);

    mock_data
        .partitions
        .insert(vbmeta_long.clone(), vbmeta_bytes);
    mock_data.guids.insert(
        vbmeta_long.clone(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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

    // It should fail with InvalidMetadata because the partition name + suffix exceeds the stack buffer limit
    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    if !out_data.is_null() {
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}

#[test]
fn test_slot_verify_special_characters_suffix() {
    let (mut mock_data, vbmeta_bytes) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_special_suffix.img",
    );

    let special_suffix = "_slot/../a\\*?test";
    let vbmeta_special = format!("vbmeta{}", special_suffix);

    mock_data
        .partitions
        .insert(vbmeta_special.clone(), vbmeta_bytes);
    mock_data.guids.insert(
        vbmeta_special.clone(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
        unsafe {
            avb_slot_verify_data_free(out_data);
        }
    }
}

#[test]
fn test_verify_edge_cases() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, avb_slot_verify_result_to_string,
        AvbSlotVerifyData, AvbSlotVerifyResult,
    };
    use crate::{
        AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
    };
    use std::ffi::CStr;

    // 1. avb_slot_verify_result_to_string tests
    unsafe {
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::Ok as u32
            ))
            .to_str()
            .unwrap(),
            "OK"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::Oom as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_OOM"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::Io as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_IO"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::Verification as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_VERIFICATION"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::RollbackIndex as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_ROLLBACK_INDEX"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::PublicKeyRejected as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_PUBLIC_KEY_REJECTED"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::InvalidMetadata as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_INVALID_METADATA"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::UnsupportedVersion as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_UNSUPPORTED_VERSION"
        );
        assert_eq!(
            CStr::from_ptr(avb_slot_verify_result_to_string(
                AvbSlotVerifyResult::InvalidArgument as u32
            ))
            .to_str()
            .unwrap(),
            "ERROR_INVALID_ARGUMENT"
        );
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
            let res = avb_slot_verify(
                &mut ops,
                requested.as_ptr(),
                suffix,
                flags,
                mode,
                &mut out_data,
            );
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
        let res = avb_slot_verify(
            &mut ops_no_pv,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NONE,
            AvbHashtreeErrorMode::ManagedRestartAndEio as u32,
            &mut out_data,
        );
        assert_eq!(res, AvbSlotVerifyResult::InvalidArgument);

        // 4. NO_VBMETA_PARTITION fail early when validate_public_key_for_partition is None
        let mut ops_no_val = create_avb_ops(&mut mock_data);
        ops_no_val.validate_public_key_for_partition = None;
        let res = avb_slot_verify(
            &mut ops_no_val,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
            AvbHashtreeErrorMode::Restart as u32,
            &mut out_data,
        );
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
    mock_data2
        .partitions
        .insert("boot_a".to_string(), boot_img_bytes.clone());
    mock_data2.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );

    // Enable preloading in mock_data2 and ops2
    static mut BOOT_PRELOAD_BYTES: Vec<u8> = Vec::new();
    unsafe {
        BOOT_PRELOAD_BYTES = boot_img_bytes.clone();
    }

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
        let res = avb_slot_verify(
            &mut ops2,
            requested.as_ptr(),
            suffix,
            AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
            AvbHashtreeErrorMode::Restart as u32,
            &mut out_data,
        );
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
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("boot_a".to_string(), boot_img_bytes.clone());
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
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
fn test_slot_verify_unsigned_image() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
        assert_eq!(
            img.verify_result,
            crate::vbmeta::AvbVBMetaVerifyResult::OkNotSigned
        );
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(!cmdline.contains("androidboot.vbmeta.public_key_digest"));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_device_unlocked() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
        "temp_vbmeta_system.img",
        AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED,
    );

    let mut mock_data = MockOpsData::new();
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("system_a".to_string(), vec![0u8; 1024]);
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
    mock_data.guids.insert(
        "system_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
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
        let d = &*out_data;
        let cmdline = CStr::from_ptr(d.cmdline).to_str().unwrap();
        assert!(cmdline.starts_with("root=PARTUUID="));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_sha512_vbmeta() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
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
fn test_slot_verify_hash_verification_error() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("boot_a".to_string(), boot_bytes.clone());
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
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

    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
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
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR};

    let (mut mock_data, _) = setup_basic_verify_test(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_untrusted_allow.img",
    );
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
fn test_slot_verify_public_key_metadata() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    assert_eq!(
        mock_data.received_public_key_metadata,
        Some(pkmd_data.to_vec())
    );

    unsafe {
        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_large_vbmeta_partition() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes);
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};

    let mut mock_data = MockOpsData::new();
    // Insert empty vec to simulate 0-size partition
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), Vec::new());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes);
    mock_data
        .partitions
        .insert("boot_a".to_string(), boot_bytes);
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
    mock_data.guids.insert(
        "system_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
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
