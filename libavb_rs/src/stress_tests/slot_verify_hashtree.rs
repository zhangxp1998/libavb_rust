// Hashtree, persistent digest, chain partition, and rollback slot verification tests.

use super::*;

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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), main_vbmeta);
    mock_data
        .partitions
        .insert("boot_a".to_string(), chained_vbmeta);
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
            AvbHashtreeErrorMode::Eio,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::PublicKeyRejected);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_hashtree_disabled() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
    use crate::{
        AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE, AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED,
    };
    use core::ffi::CStr;

    let vbmeta_bytes = run_avbtool_make_vbmeta_with_flags(
        "SHA256_RSA2048",
        "../test/data/testkey_rsa2048.pem",
        "temp_vbmeta_hashtree_disabled.img",
        AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED,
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
        assert!(cmdline.contains("androidboot.veritymode=disabled"));

        avb_slot_verify_data_free(out_data);
    }
}

#[test]
fn test_slot_verify_hashtree_error_modes() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_persistent_digest_success() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data.guids.insert(
        "system_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
    );
    mock_data.is_key_trusted = true;

    // Setup persistent digest value (32 bytes of 0x55 for SHA256)
    let dummy_digest = vec![0x55u8; 32];
    mock_data
        .persistent_values
        .insert(b"avb.persistent_digest.boot".to_vec(), dummy_digest.clone());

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
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("system_a".to_string(), system_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "system_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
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
fn test_slot_verify_persistent_digest_ab_empty_suffix() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    mock_data
        .partitions
        .insert("boot".to_string(), boot_bytes.clone());
    mock_data.guids.insert(
        "vbmeta".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "boot".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
    mock_data.guids.insert(
        "system".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
    );
    mock_data.is_key_trusted = true;

    // Setup persistent digest value (32 bytes of 0x55 for SHA256)
    let dummy_digest = vec![0x55u8; 32];
    mock_data
        .persistent_values
        .insert(b"avb.persistent_digest.boot".to_vec(), dummy_digest.clone());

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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data
        .partitions
        .insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "A_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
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
fn test_slot_verify_chain_rollback_index_location_zero() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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
        if vbmeta_bytes[i..i + 8] == tag_bytes {
            if vbmeta_bytes[i + 16..i + 20] == old_loc_bytes {
                vbmeta_bytes[i + 16..i + 20].copy_from_slice(&new_loc_bytes);
                mutated = true;
                break;
            }
        }
        i += 1;
    }
    assert!(
        mutated,
        "Failed to find and mutate chain descriptor rollback index location"
    );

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
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data.guids.insert(
        "system_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
    );
    mock_data.is_key_trusted = true;

    // Setup persistent digest value (64 bytes of 0x55 for SHA512)
    let dummy_digest = vec![0x55u8; 64];
    mock_data
        .persistent_values
        .insert(b"avb.persistent_digest.boot".to_vec(), dummy_digest.clone());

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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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
        if boot_bytes[i..i + 8] == tag_bytes {
            if &boot_bytes[i + 72..i + 78] == b"sha256" {
                boot_bytes[i + 72..i + 78].copy_from_slice(b"sha384");
                mutated = true;
                break;
            }
        }
        i += 1;
    }
    assert!(
        mutated,
        "Failed to find and mutate hashtree descriptor hash algorithm"
    );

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
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_chained_sig_error_allow_verity_err() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data
        .partitions
        .insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "A_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data
        .partitions
        .insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "A_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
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

    assert_eq!(res, AvbSlotVerifyResult::Verification);
    assert!(out_data.is_null());
}

#[test]
fn test_slot_verify_rollback_index_error() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
fn test_slot_verify_rollback_index_error_allow_verity_err() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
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
fn test_slot_verify_chain_key_mismatch_allow_verity_err() {
    use crate::verify::{
        avb_slot_verify, avb_slot_verify_data_free, AvbSlotVerifyData, AvbSlotVerifyResult,
    };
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), main_vbmeta);
    mock_data
        .partitions
        .insert("boot_a".to_string(), chained_vbmeta);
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
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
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
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_main_bytes.clone());
    mock_data
        .partitions
        .insert("A_a".to_string(), vbmeta_a_bytes.clone());
    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "A_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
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
            AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR,
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    assert_eq!(res, AvbSlotVerifyResult::InvalidMetadata);
    assert!(out_data.is_null());
}

#[test]
fn test_chained_verification_bypass_abort() {
    use crate::verify::{avb_slot_verify, AvbSlotVerifyData, AvbSlotVerifyResult};
    use crate::{AvbHashtreeErrorMode, AVB_SLOT_VERIFY_FLAGS_NONE};

    // 1. Extract public key of A and B
    let key_a_bin = "temp_key_a_bypass.bin";
    let key_a_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_a_bin);
    std::fs::write(key_a_bin, &key_a_bytes).unwrap();

    let key_b_bin = "temp_key_b_bypass.bin";
    let key_b_bytes = run_avbtool_extract_public_key("../test/data/testkey_rsa2048.pem", key_b_bin);
    std::fs::write(key_b_bin, &key_b_bytes).unwrap();

    // 2. Make vbmeta_A (which we will mutate)
    let vbmeta_a_path = "temp_vbmeta_A_bypass.img";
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

    // 3. Make main vbmeta chaining A and B
    let vbmeta_main_path = "temp_vbmeta_main_bypass.img";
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
            "--chain_partition",
            &format!("B:2:{}", key_b_bin),
        ])
        .status()
        .unwrap();
    assert!(status_main.success());

    let _ = std::fs::remove_file(key_a_bin);
    let _ = std::fs::remove_file(key_b_bin);

    let vbmeta_main_bytes = std::fs::read(vbmeta_main_path).unwrap();
    let mut vbmeta_a_bytes = std::fs::read(vbmeta_a_path).unwrap();
    let _ = std::fs::remove_file(vbmeta_main_path);
    let _ = std::fs::remove_file(vbmeta_a_path);

    // Mutate signature in vbmeta_a_bytes to cause verification failure
    vbmeta_a_bytes[260] ^= 0xff;

    let mut mock_data = MockOpsData::new();
    mock_data
        .partitions
        .insert("vbmeta_a".to_string(), vbmeta_main_bytes);
    mock_data
        .partitions
        .insert("A_a".to_string(), vbmeta_a_bytes);
    // Note: B_a is NOT inserted in mock_data.partitions!

    mock_data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    mock_data.guids.insert(
        "A_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
    mock_data.guids.insert(
        "B_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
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
            AVB_SLOT_VERIFY_FLAGS_NONE, // No allow verification error (locked device)
            AvbHashtreeErrorMode::Eio as u32,
            &mut out_data,
        )
    };

    // It must return Verification and NOT Io (which would happen if B_a was read and failed)
    assert_eq!(res, AvbSlotVerifyResult::Verification);
    assert!(out_data.is_null());
}
