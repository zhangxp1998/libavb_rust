// Stress and correctness tests for libavb_rs.

use crate::math::*;
use crate::ops::{AvbIOResult, AvbOps};
use crate::sysdeps::*;
use crate::util::*;
use crate::vbmeta::AvbVBMetaVerifyResult;
use crate::verify::{
    avb_slot_verify as avb_slot_verify_raw, avb_slot_verify_data_free, AvbHashtreeErrorMode,
    AvbSlotVerifyData, AvbSlotVerifyResult, AVB_SLOT_VERIFY_FLAGS_NONE,
    AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION,
};
use crate::version::*;
use crate::AvbAllocator;
use core::alloc::GlobalAlloc;
use core::alloc::Layout;
use core::ffi::CStr;
use std::vec;
use std::vec::Vec;

pub mod basic;
pub mod crypto;
pub mod slot_verify;
pub mod slot_verify_hashtree;
pub mod validation;

// Stress and correctness tests for libavb_rs.
use crate::crc32::*;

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

fn run_avbtool_make_vbmeta(algorithm: &str, key_path: &str, output_path: &str) -> Vec<u8> {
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
    assert!(
        status.success(),
        "avbtool failed for algorithm {}",
        algorithm
    );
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
        core::ptr::write_unaligned(
            buf.as_mut_ptr() as *mut crate::descriptor::AvbHashDescriptor,
            desc,
        );
    }
    let mut offset = struct_size;
    buf[offset..offset + partition_name.len()].copy_from_slice(partition_name);
    offset += partition_name.len();
    buf[offset..offset + salt.len()].copy_from_slice(salt);
    offset += salt.len();
    buf[offset..offset + digest.len()].copy_from_slice(digest);
    buf
}

fn serialize_hashtree_descriptor(
    partition_name: &[u8],
    salt: &[u8],
    root_digest: &[u8],
) -> Vec<u8> {
    let struct_size = core::mem::size_of::<crate::descriptor::AvbHashtreeDescriptor>();
    let num_bytes_following =
        struct_size - 16 + partition_name.len() + salt.len() + root_digest.len();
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
        core::ptr::write_unaligned(
            buf.as_mut_ptr() as *mut crate::descriptor::AvbHashtreeDescriptor,
            desc,
        );
    }
    let mut offset = struct_size;
    buf[offset..offset + partition_name.len()].copy_from_slice(partition_name);
    offset += partition_name.len();
    buf[offset..offset + salt.len()].copy_from_slice(salt);
    offset += salt.len();
    buf[offset..offset + root_digest.len()].copy_from_slice(root_digest);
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
        core::ptr::write_unaligned(
            buf.as_mut_ptr() as *mut crate::descriptor::AvbPropertyDescriptor,
            desc,
        );
    }
    let mut offset = struct_size;
    buf[offset..offset + key.len()].copy_from_slice(key);
    buf[offset + key.len()] = 0;
    offset += key.len() + 1;
    buf[offset..offset + value.len()].copy_from_slice(value);
    buf[offset + value.len()] = 0;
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
        core::ptr::write_unaligned(
            buf.as_mut_ptr() as *mut crate::descriptor::AvbChainPartitionDescriptor,
            desc,
        );
    }
    let mut offset = struct_size;
    buf[offset..offset + partition_name.len()].copy_from_slice(partition_name);
    offset += partition_name.len();
    buf[offset..offset + public_key.len()].copy_from_slice(public_key);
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
        core::ptr::write_unaligned(
            buf.as_mut_ptr() as *mut crate::descriptor::AvbKernelCmdlineDescriptor,
            desc,
        );
    }
    let offset = struct_size;
    buf[offset..offset + cmdline.len()].copy_from_slice(cmdline);
    buf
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
    assert!(
        status.success(),
        "avbtool failed for algorithm {}",
        algorithm
    );
    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    data
}

// =============================================================================
// Challenger Milestone 4: Slot Verification & Ops Adapter Stress Tests
// =============================================================================
use core::ffi::{c_char, c_void};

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
            println!(
                "mock_read_from_partition(\"{}\"): RangeOutsidePartition (offset={}, len={})",
                part_name,
                offset,
                part_bytes.len()
            );
            return AvbIOResult::RangeOutsidePartition;
        }
        let avail = part_bytes.len() - actual_offset as usize;
        let to_read = std::cmp::min(num_bytes, avail);

        std::ptr::copy_nonoverlapping(
            part_bytes.as_ptr().add(actual_offset as usize),
            buffer as *mut u8,
            to_read,
        );

        let num_read_val = data
            .read_from_partition_override_num_read
            .unwrap_or(to_read);
        if !out_num_read.is_null() {
            *out_num_read = num_read_val;
        }
        println!(
            "mock_read_from_partition(\"{}\"): read {} bytes at offset {}",
            part_name, num_read_val, offset
        );
        AvbIOResult::Ok
    } else {
        println!(
            "mock_read_from_partition(\"{}\"): NoSuchPartition",
            part_name
        );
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
        println!(
            "mock_get_size_of_partition(\"{}\"): Ok (overridden) size={}",
            part_name, size
        );
        return AvbIOResult::Ok;
    }

    if let Some(part_bytes) = data.partitions.get(part_name) {
        if !out_size_num_bytes.is_null() {
            *out_size_num_bytes = part_bytes.len() as u64;
        }
        println!(
            "mock_get_size_of_partition(\"{}\"): Ok size={}",
            part_name,
            part_bytes.len()
        );
        AvbIOResult::Ok
    } else {
        println!(
            "mock_get_size_of_partition(\"{}\"): NoSuchPartition",
            part_name
        );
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

    let val = data
        .rollback_indexes
        .get(&rollback_index_location)
        .cloned()
        .unwrap_or(0);
    if !out_rollback_index.is_null() {
        *out_rollback_index = val;
    }
    println!(
        "mock_read_rollback_index(location={}): Ok value={}",
        rollback_index_location, val
    );
    AvbIOResult::Ok
}

unsafe extern "C" fn mock_write_rollback_index(
    ops: *mut AvbOps,
    rollback_index_location: usize,
    rollback_index: u64,
) -> AvbIOResult {
    let data_ptr = (*ops).user_data as *mut MockOpsData;
    let data = &mut *data_ptr;
    data.rollback_indexes
        .insert(rollback_index_location, rollback_index);
    println!(
        "mock_write_rollback_index(location={}, index={})",
        rollback_index_location, rollback_index
    );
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
    println!(
        "mock_read_is_device_unlocked: unlocked={}",
        data.device_unlocked
    );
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
        println!(
            "mock_read_persistent_value: NoSuchValue for key {:?}",
            String::from_utf8_lossy(&key)
        );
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

fn setup_basic_verify_test(
    algo: &str,
    key_path: &str,
    output_path: &str,
) -> (MockOpsData, Vec<u8>) {
    let vbmeta_bytes = run_avbtool_make_vbmeta(algo, key_path, output_path);
    let mut data = MockOpsData::new();
    data.partitions
        .insert("vbmeta_a".to_string(), vbmeta_bytes.clone());
    data.partitions
        .insert("vbmeta".to_string(), vbmeta_bytes.clone());
    data.guids.insert(
        "vbmeta_a".to_string(),
        "12345678-1234-1234-1234-123456789abc".to_string(),
    );
    data.guids.insert(
        "boot_a".to_string(),
        "12345678-1234-1234-1234-123456789abd".to_string(),
    );
    data.guids.insert(
        "system_a".to_string(),
        "12345678-1234-1234-1234-123456789abe".to_string(),
    );
    data.is_key_trusted = true;
    (data, vbmeta_bytes)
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
            &format!(
                "{}:{}:{}",
                chain_part, chain_rollback_loc, chain_pubkey_path
            ),
        ])
        .status()
        .expect("failed to execute avbtool");
    assert!(
        status.success(),
        "avbtool failed for make_vbmeta_image with chain_partition"
    );
    let data = std::fs::read(output_path).expect("failed to read output vbmeta image");
    let _ = std::fs::remove_file(output_path);
    data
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
