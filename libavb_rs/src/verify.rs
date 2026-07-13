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

//! Slot verification pipeline implementation.

extern crate alloc;

use crate::ops::{Ops, Cops, AvbOps, IoError};
use crate::crypto::{AvbDigestType, AvbAlgorithmType, AvbSHA256Ctx, AvbSHA512Ctx};

use crate::vbmeta::{AvbVBMetaVerifyResult, AvbVBMetaImageHeader, AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED, AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED};
use crate::descriptor::{
    Descriptor, DescriptorError, DescriptorIterator,
};
use crate::footer::AvbFooter;
use crate::sysdeps::avb_free;
use crate::util::{avb_malloc, avb_calloc, avb_validate_utf8};
use core::ffi::{c_char, c_void, CStr};
use core::ptr;
use core::slice;
use alloc::string::{String, ToString};
use alloc::{vec, vec::Vec};
use alloc::format;

pub const MAX_NUMBER_OF_VBMETA_IMAGES: usize = 32;
pub const AVB_MAX_NUMBER_OF_LOADED_PARTITIONS: usize = 32;

pub const AVB_NPV_PERSISTENT_DIGEST_PREFIX: &str = "avb.persistent_digest.";

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvbSlotVerifyResult {
    Ok = 0,
    Oom = 1,
    Io = 2,
    Verification = 3,
    RollbackIndex = 4,
    PublicKeyRejected = 5,
    InvalidMetadata = 6,
    UnsupportedVersion = 7,
    InvalidArgument = 8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvbHashtreeErrorMode {
    RestartAndInvalidate = 0,
    Restart = 1,
    Eio = 2,
    Logging = 3,
    ManagedRestartAndEio = 4,
    Panic = 5,
}

pub type AvbSlotVerifyFlags = u32;
pub const AVB_SLOT_VERIFY_FLAGS_NONE: AvbSlotVerifyFlags = 0;
pub const AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR: AvbSlotVerifyFlags = 1 << 0;
pub const AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION: AvbSlotVerifyFlags = 1 << 1;
pub const AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION: AvbSlotVerifyFlags = 1 << 2;

#[repr(C)]
pub struct AvbPartitionData {
    pub partition_name: *mut c_char,
    pub data: *mut u8,
    pub data_size: usize,
    pub preloaded: bool,
    pub verify_result: AvbSlotVerifyResult,
    pub digest: *mut u8,
    pub digest_size: usize,
    pub digest_type: AvbDigestType,
}

#[repr(C)]
pub struct AvbVBMetaData {
    pub partition_name: *mut c_char,
    pub vbmeta_data: *mut u8,
    pub vbmeta_size: usize,
    pub verify_result: AvbVBMetaVerifyResult,
}

#[repr(C)]
pub struct AvbSlotVerifyData {
    pub ab_suffix: *mut c_char,
    pub vbmeta_images: *mut AvbVBMetaData,
    pub num_vbmeta_images: usize,
    pub loaded_partitions: *mut AvbPartitionData,
    pub num_loaded_partitions: usize,
    pub cmdline: *mut c_char,
    pub rollback_indexes: [u64; 32],
    pub resolved_hashtree_error_mode: AvbHashtreeErrorMode,
}

fn to_cstr_buf(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

unsafe fn to_c_malloc_str(s: &str) -> *mut c_char {
    let bytes = s.as_bytes();
    let ptr = avb_malloc(bytes.len() + 1) as *mut u8;
    if ptr.is_null() {
        return ptr::null_mut();
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
    *ptr.add(bytes.len()) = 0;
    ptr as *mut c_char
}

fn bin2hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn result_should_continue(result: AvbSlotVerifyResult) -> bool {
    matches!(
        result,
        AvbSlotVerifyResult::Ok
            | AvbSlotVerifyResult::Verification
            | AvbSlotVerifyResult::RollbackIndex
            | AvbSlotVerifyResult::PublicKeyRejected
    )
}

enum RawBufferState<'a> {
    Owned(Vec<u8>),
    Preloaded(&'a [u8]),
}

struct PartitionDataState<'a> {
    partition_name: String,
    data: RawBufferState<'a>,
    verify_result: AvbSlotVerifyResult,
    digest: Vec<u8>,
    digest_type: AvbDigestType,
}

struct VBMetaImageState {
    partition_name: String,
    vbmeta_data: Vec<u8>,
    vbmeta_size: usize,
    verify_result: AvbVBMetaVerifyResult,
}

struct VerificationState<'a> {
    vbmeta_images: Vec<VBMetaImageState>,
    loaded_partitions: Vec<PartitionDataState<'a>>,
    cmdline: String,
    rollback_indexes: [u64; 32],
    resolved_hashtree_error_mode: AvbHashtreeErrorMode,
    additional_cmdline_subst: Vec<(String, String)>,
}

fn read_persistent_digest(
    ops: &mut dyn Ops,
    part_name: &str,
    expected_digest_size: usize,
    initial_digest: Option<&[u8]>,
    out_digest: &mut [u8],
) -> Result<(), AvbSlotVerifyResult> {
    let key = format!("{}{}", AVB_NPV_PERSISTENT_DIGEST_PREFIX, part_name);
    let key_cstr = to_cstr_buf(&key);
    let key_c = CStr::from_bytes_until_nul(&key_cstr).unwrap();

    let res = ops.read_persistent_value(key_c, out_digest);
    match res {
        Ok(bytes_read) => {
            if bytes_read != expected_digest_size {
                crate::avb_error!("Persistent digest is not of expected size.\n");
                return Err(AvbSlotVerifyResult::InvalidMetadata);
            }
            Ok(())
        }
        Err(IoError::NoSuchValue) => {
            if let Some(init_digest) = initial_digest {
                let is_unlocked = ops.read_is_device_unlocked().map_err(|e| match e {
                    IoError::Oom => AvbSlotVerifyResult::Oom,
                    _ => AvbSlotVerifyResult::Io,
                })?;
                if is_unlocked {
                    crate::avb_error!("Digest does not exist, device unlocked so not initializing digest.\n");
                    return Err(AvbSlotVerifyResult::Verification);
                }
                ops.write_persistent_value(key_c, init_digest).map_err(|e| match e {
                    IoError::Oom => AvbSlotVerifyResult::Oom,
                    _ => AvbSlotVerifyResult::Io,
                })?;
                read_persistent_digest(ops, part_name, expected_digest_size, None, out_digest)
            } else {
                crate::avb_error!("Persistent digest does not exist.\n");
                Err(AvbSlotVerifyResult::Verification)
            }
        }
        Err(IoError::Oom) => Err(AvbSlotVerifyResult::Oom),
        Err(IoError::InvalidValueSize) | Err(IoError::InsufficientSpace(_)) => {
            crate::avb_error!("Persistent digest is not of expected size.\n");
            Err(AvbSlotVerifyResult::InvalidMetadata)
        }
        Err(_) => {
            crate::avb_error!("Error reading persistent digest.\n");
            Err(AvbSlotVerifyResult::Io)
        }
    }
}

fn calculate_vbmeta_digest(vbmeta_images_data: &[&[u8]], digest_type: AvbDigestType) -> Vec<u8> {
    match digest_type {
        AvbDigestType::Sha256 => {
            let mut ctx = AvbSHA256Ctx::new();
            for data in vbmeta_images_data {
                ctx.update(data);
            }
            ctx.finalize().to_vec()
        }
        AvbDigestType::Sha512 => {
            let mut ctx = AvbSHA512Ctx::new();
            for data in vbmeta_images_data {
                ctx.update(data);
            }
            ctx.finalize().to_vec()
        }
    }
}

fn manage_hashtree_error_mode(
    ops: &mut dyn Ops,
    flags: AvbSlotVerifyFlags,
    vbmeta_images: &[VBMetaImageState],
    out_mode: &mut AvbHashtreeErrorMode,
) -> Result<(), AvbSlotVerifyResult> {
    let verity_mode_key = CStr::from_bytes_with_nul(b"avb.managed_verity_mode\0").unwrap();

    if (flags & AVB_SLOT_VERIFY_FLAGS_RESTART_CAUSED_BY_HASHTREE_CORRUPTION) != 0 {
        crate::avb_error!("Rebooting because of dm-verity corruption - recording OS instance and using 'eio' mode.\n");
        let images_data: Vec<&[u8]> = vbmeta_images.iter().map(|img| &img.vbmeta_data[..img.vbmeta_size]).collect();
        let digest = calculate_vbmeta_digest(&images_data, AvbDigestType::Sha256);
        ops.write_persistent_value(verity_mode_key, &digest).map_err(|e| match e {
            IoError::Oom => AvbSlotVerifyResult::Oom,
            _ => AvbSlotVerifyResult::Io,
        })?;
        *out_mode = AvbHashtreeErrorMode::Eio;
        return Ok(());
    }

    let mut stored_digest = [0u8; 32];
    let res = ops.read_persistent_value(verity_mode_key, &mut stored_digest);
    match res {
        Ok(read_bytes) => {
            if read_bytes == 0 {
                crate::avb_error!("No dm-verity corruption - using in 'restart' mode.\n");
                *out_mode = AvbHashtreeErrorMode::Restart;
                return Ok(());
            }
            if read_bytes != 32 {
                crate::avb_error!("Unexpected number of bytes read from avb.managed_verity_mode.\n");
                return Err(AvbSlotVerifyResult::Io);
            }
            let images_data: Vec<&[u8]> = vbmeta_images.iter().map(|img| &img.vbmeta_data[..img.vbmeta_size]).collect();
            let current_digest = calculate_vbmeta_digest(&images_data, AvbDigestType::Sha256);
            if current_digest == stored_digest {
                crate::avb_error!("Same OS instance detected - staying in 'eio' mode.\n");
                *out_mode = AvbHashtreeErrorMode::Eio;
            } else {
                crate::avb_error!("New OS instance detected - changing from 'eio' to 'restart' mode.\n");
                ops.write_persistent_value(verity_mode_key, &[]).map_err(|e| match e {
                    IoError::Oom => AvbSlotVerifyResult::Oom,
                    _ => AvbSlotVerifyResult::Io,
                })?;
                *out_mode = AvbHashtreeErrorMode::Restart;
            }
            Ok(())
        }
        Err(IoError::NoSuchValue) => {
            crate::avb_error!("No dm-verity corruption - using in 'restart' mode.\n");
            *out_mode = AvbHashtreeErrorMode::Restart;
            Ok(())
        }
        Err(IoError::Oom) => Err(AvbSlotVerifyResult::Oom),
        Err(_) => {
            crate::avb_error!("Error reading from avb.managed_verity_mode.\n");
            Err(AvbSlotVerifyResult::Io)
        }
    }
}

fn try_create_vec_zeroed(size: usize) -> Result<Vec<u8>, AvbSlotVerifyResult> {
    let mut v = Vec::new();
    v.try_reserve_exact(size).map_err(|_| {
        crate::avb_error!("Failed to allocate buffer: out of memory.\n");
        AvbSlotVerifyResult::Oom
    })?;
    v.resize(size, 0);
    Ok(v)
}

fn load_requested_partitions<'a>(
    ops: &mut dyn Ops<'a>,
    requested_partitions: &[&str],
    ab_suffix: &str,
    state: &mut VerificationState<'a>,
) -> Result<(), AvbSlotVerifyResult> {
    for part in requested_partitions {
        let full_partition_name = format!("{}{}", part, ab_suffix);
        let full_partition_name_cstr = to_cstr_buf(&full_partition_name);
        let full_partition_name_c = CStr::from_bytes_until_nul(&full_partition_name_cstr).unwrap();

        let mut image_size = 0u64;
        ops.get_size_of_partition(full_partition_name_c)
            .map_err(|e| match e {
                IoError::Oom => AvbSlotVerifyResult::Oom,
                _ => AvbSlotVerifyResult::Io,
            })
            .map(|size| image_size = size)?;

        let image_size_usize = usize::try_from(image_size).map_err(|_| {
            crate::avb_error!("Partition size too large to load.\n");
            AvbSlotVerifyResult::InvalidMetadata
        })?;

        let raw_data = match ops.get_preloaded_partition(full_partition_name_c, image_size_usize) {
            Ok(data) => {
                if data.len() != image_size_usize {
                    crate::avb_error!("Read incorrect number of bytes.\n");
                    return Err(AvbSlotVerifyResult::Io);
                }
                RawBufferState::Preloaded(data)
            }
            Err(IoError::NotImplemented) => {
                let mut image_buf = try_create_vec_zeroed(image_size_usize)?;
                let num_read = ops
                    .read_from_partition(full_partition_name_c, 0, &mut image_buf)
                    .map_err(|e| match e {
                        IoError::Oom => AvbSlotVerifyResult::Oom,
                        _ => AvbSlotVerifyResult::Io,
                    })?;
                if num_read != image_buf.len() {
                    crate::avb_error!("Read incorrect number of bytes.\n");
                    return Err(AvbSlotVerifyResult::Io);
                }
                RawBufferState::Owned(image_buf)
            }
            Err(IoError::Oom) => return Err(AvbSlotVerifyResult::Oom),
            Err(_) => return Err(AvbSlotVerifyResult::Io),
        };

        if state.loaded_partitions.len() == AVB_MAX_NUMBER_OF_LOADED_PARTITIONS {
            crate::avb_error!("Too many loaded partitions.\n");
            return Err(AvbSlotVerifyResult::Oom);
        }
        state.loaded_partitions.push(PartitionDataState {
            partition_name: part.to_string(),
            data: raw_data,
            verify_result: AvbSlotVerifyResult::Ok,
            digest: Vec::new(),
            digest_type: AvbDigestType::Sha256,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_and_verify_hash_partition<'a>(
    ops: &mut dyn Ops<'a>,
    requested_partitions: &[&str],
    ab_suffix: &str,
    allow_verification_error: bool,
    hash_desc: &crate::descriptor::AvbHashDescriptor,
    part_name_bytes: &[u8],
    salt: &[u8],
    desc_digest: &[u8],
    state: &mut VerificationState<'a>,
) -> Result<AvbSlotVerifyResult, AvbSlotVerifyResult> {
    if !unsafe { avb_validate_utf8(part_name_bytes.as_ptr(), part_name_bytes.len()) } {
        crate::avb_error!("Partition name is not valid UTF-8.\n");
        return Err(AvbSlotVerifyResult::InvalidMetadata);
    }

    let part_name = String::from_utf8_lossy(part_name_bytes).into_owned();

    let mut found = false;
    for &req in requested_partitions {
        if req == part_name {
            found = true;
            break;
        }
    }
    if !found {
        return Ok(AvbSlotVerifyResult::Ok);
    }

    let full_partition_name = if (hash_desc.flags & 1) != 0 {
        part_name.clone()
    } else {
        if hash_desc.digest_len == 0 && !ab_suffix.is_empty() {
            crate::avb_error!("Cannot use A/B with a persistent digest.\n");
            return Err(AvbSlotVerifyResult::InvalidMetadata);
        }
        format!("{}{}", part_name, ab_suffix)
    };

    let full_partition_name_cstr = to_cstr_buf(&full_partition_name);
    let full_partition_name_c = CStr::from_bytes_until_nul(&full_partition_name_cstr).unwrap();

    let mut image_size = hash_desc.image_size;
    if allow_verification_error {
        ops.get_size_of_partition(full_partition_name_c).map_err(|e| match e {
            IoError::Oom => AvbSlotVerifyResult::Oom,
            _ => AvbSlotVerifyResult::Io,
        }).map(|size| image_size = size)?;
    }

    let image_size_usize = usize::try_from(image_size).map_err(|_| {
        crate::avb_error!("Partition size too large to load.\n");
        AvbSlotVerifyResult::InvalidMetadata
    })?;

    let raw_data = match ops.get_preloaded_partition(full_partition_name_c, image_size_usize) {
        Ok(data) => {
            if data.len() != image_size_usize {
                crate::avb_error!("Read incorrect number of bytes.\n");
                return Err(AvbSlotVerifyResult::Io);
            }
            RawBufferState::Preloaded(data)
        }
        Err(IoError::NotImplemented) => {
            let mut image_buf = try_create_vec_zeroed(image_size_usize)?;
            let num_read = ops
                .read_from_partition(full_partition_name_c, 0, &mut image_buf)
                .map_err(|e| match e {
                    IoError::Oom => AvbSlotVerifyResult::Oom,
                    _ => AvbSlotVerifyResult::Io,
                })?;
            if num_read != image_buf.len() {
                crate::avb_error!("Read incorrect number of bytes.\n");
                return Err(AvbSlotVerifyResult::Io);
            }
            RawBufferState::Owned(image_buf)
        }
        Err(IoError::Oom) => return Err(AvbSlotVerifyResult::Oom),
        Err(_) => return Err(AvbSlotVerifyResult::Io),
    };

    let partition_data = match &raw_data {
        RawBufferState::Preloaded(slice) => *slice,
        RawBufferState::Owned(vec) => &vec[..],
    };
    let image_size_to_hash = core::cmp::min(hash_desc.image_size, image_size);
    let data_to_hash = &partition_data[..image_size_to_hash as usize];

    let len = hash_desc.hash_algorithm.iter().position(|&x| x == 0).unwrap_or(32);
    let alg_name = core::str::from_utf8(&hash_desc.hash_algorithm[..len]).unwrap_or("");

    let digest;
    let digest_type;
    if alg_name == "sha256" {
        let mut ctx = AvbSHA256Ctx::new();
        ctx.update(salt);
        ctx.update(data_to_hash);
        digest = ctx.finalize().to_vec();
        digest_type = AvbDigestType::Sha256;
    } else if alg_name == "sha512" {
        let mut ctx = AvbSHA512Ctx::new();
        ctx.update(salt);
        ctx.update(data_to_hash);
        digest = ctx.finalize().to_vec();
        digest_type = AvbDigestType::Sha512;
    } else {
        crate::avb_error!("Unsupported hash algorithm.\n");
        return Err(AvbSlotVerifyResult::InvalidMetadata);
    }

    let mut expected_digest_buf = vec![0u8; digest.len()];
    let expected_digest = if hash_desc.digest_len == 0 {
        read_persistent_digest(ops, &part_name, digest.len(), Some(&digest), &mut expected_digest_buf)?;
        &expected_digest_buf
    } else {
        desc_digest
    };

    let mut verify_result = AvbSlotVerifyResult::Ok;
    if digest.len() != expected_digest.len() {
        crate::avb_error!("Digest in descriptor not of expected size.\n");
        return Err(AvbSlotVerifyResult::InvalidMetadata);
    }
    if digest != expected_digest {
        crate::avb_error!("Hash of data does not match digest in descriptor.\n");
        verify_result = AvbSlotVerifyResult::Verification;
    }

    if state.loaded_partitions.len() == AVB_MAX_NUMBER_OF_LOADED_PARTITIONS {
        crate::avb_error!("Too many loaded partitions.\n");
        return Err(AvbSlotVerifyResult::Oom);
    }
    state.loaded_partitions.push(PartitionDataState {
        partition_name: part_name,
        data: raw_data,
        verify_result,
        digest,
        digest_type,
    });

    Ok(verify_result)
}

#[allow(clippy::too_many_arguments)]
fn load_and_verify_vbmeta<'a>(
    ops: &mut dyn Ops<'a>,
    requested_partitions: &[&str],
    ab_suffix: &str,
    flags: AvbSlotVerifyFlags,
    allow_verification_error: bool,
    toplevel_vbmeta_flags: &mut u32,
    rollback_index_location: u32,
    partition_name: &str,
    expected_public_key: Option<&[u8]>,
    state: &mut VerificationState<'a>,
    out_algorithm_type: &mut AvbAlgorithmType,
    out_toplevel_vbmeta_public_key_data: &mut Option<Vec<u8>>,
    use_ab_suffix: bool,
) -> Result<AvbSlotVerifyResult, AvbSlotVerifyResult> {
    let full_partition_name_len = if use_ab_suffix {
        partition_name.len().checked_add(ab_suffix.len())
    } else {
        Some(partition_name.len())
    };
    if full_partition_name_len.is_none_or(|len| len >= 32) {
        crate::avb_error!("Partition name and suffix does not fit.\n");
        return Err(AvbSlotVerifyResult::InvalidMetadata);
    }

    let is_main_vbmeta = rollback_index_location == 0 && (flags & AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION) == 0;
    let look_for_vbmeta_footer = !partition_name.starts_with("vbmeta");

    let full_partition_name = if use_ab_suffix {
        format!("{}{}", partition_name, ab_suffix)
    } else {
        partition_name.to_string()
    };
    let full_partition_name_cstr = to_cstr_buf(&full_partition_name);
    let full_partition_name_c = CStr::from_bytes_until_nul(&full_partition_name_cstr).unwrap();

    let mut vbmeta_offset = 0u64;
    let mut vbmeta_size = 65536usize;

    let mut io_ret = Ok(());

    if look_for_vbmeta_footer {
        let mut footer_buf = [0u8; 64];
        let io_res = ops.read_from_partition(full_partition_name_c, -64, &mut footer_buf);
        match io_res {
            Ok(_) => {
                if let Some(footer) = AvbFooter::try_from_bytes(&footer_buf) {
                    if footer.vbmeta_size > 65536 {
                        crate::avb_error!("Invalid vbmeta size in footer.\n");
                    } else {
                        vbmeta_offset = footer.vbmeta_offset;
                        vbmeta_size = footer.vbmeta_size as usize;
                    }
                } else {
                    crate::avb_error!("No footer detected.\n");
                }
            }
            Err(e) => {
                if e == IoError::NoSuchPartition {
                    io_ret = Err(IoError::NoSuchPartition);
                } else if e == IoError::Oom {
                    return Err(AvbSlotVerifyResult::Oom);
                } else {
                    crate::avb_error!("Error loading footer.\n");
                    return Err(AvbSlotVerifyResult::Io);
                }
            }
        }
    } else {
        let io_res = ops.get_size_of_partition(full_partition_name_c);
        match io_res {
            Ok(size) => {
                if size < vbmeta_size as u64 && size > 0 {
                    vbmeta_size = size as usize;
                }
            }
            Err(e) => {
                io_ret = Err(e);
            }
        }
    }

    let mut vbmeta_buf = Vec::new();
    if io_ret != Err(IoError::NoSuchPartition) {
        vbmeta_buf = vec![0u8; vbmeta_size];
        let io_res = ops.read_from_partition(full_partition_name_c, vbmeta_offset as i64, &mut vbmeta_buf);
        match io_res {
            Ok(num_read) => vbmeta_buf.truncate(num_read),
            Err(e) => io_ret = Err(e),
        }
    }

    if let Err(e) = io_ret {
        if is_main_vbmeta && e == IoError::NoSuchPartition && !look_for_vbmeta_footer {
            return load_and_verify_vbmeta(
                ops,
                requested_partitions,
                ab_suffix,
                flags,
                allow_verification_error,
                toplevel_vbmeta_flags,
                0,
                "boot",
                None,
                state,
                out_algorithm_type,
                out_toplevel_vbmeta_public_key_data,
                use_ab_suffix,
            );
        } else {
            crate::avb_error!("Error loading vbmeta data.\n");
            return Err(if e == IoError::Oom {
                AvbSlotVerifyResult::Oom
            } else {
                AvbSlotVerifyResult::Io
            });
        }
    }

    let header_bytes: &[u8; 256] = vbmeta_buf
        .get(..256)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            crate::avb_error!("Error verifying vbmeta image: invalid vbmeta header\n");
            AvbSlotVerifyResult::InvalidMetadata
        })?;
    let vbmeta_header = AvbVBMetaImageHeader::try_from_bytes(header_bytes).ok_or_else(|| {
        crate::avb_error!("Error verifying vbmeta image: invalid vbmeta header\n");
        AvbSlotVerifyResult::InvalidMetadata
    })?;

    let mut ret = AvbSlotVerifyResult::Ok;
    let mut pk_slice: Option<&[u8]> = None;
    let vbmeta_ret: AvbVBMetaVerifyResult;

    match vbmeta_header.verify_image(&vbmeta_buf) {
        Ok(pubkey) => {
            vbmeta_ret = AvbVBMetaVerifyResult::Ok;
            pk_slice = pubkey;
            if is_main_vbmeta {
                *out_toplevel_vbmeta_public_key_data = pubkey.map(|pk| pk.to_vec());
            }
        }
        Err(e) => {
            vbmeta_ret = e;
            match e {
                AvbVBMetaVerifyResult::OkNotSigned
                | AvbVBMetaVerifyResult::HashMismatch
                | AvbVBMetaVerifyResult::SignatureMismatch => {
                    ret = AvbSlotVerifyResult::Verification;
                    crate::avb_error!("Error verifying vbmeta image: verification mismatch\n");
                    if !allow_verification_error {
                        return Err(ret);
                    }
                }
                AvbVBMetaVerifyResult::InvalidVbmetaHeader => {
                    crate::avb_error!("Error verifying vbmeta image: invalid vbmeta header\n");
                    return Err(AvbSlotVerifyResult::InvalidMetadata);
                }
                AvbVBMetaVerifyResult::UnsupportedVersion => {
                    crate::avb_error!("Error verifying vbmeta image: unsupported AVB version\n");
                    return Err(AvbSlotVerifyResult::UnsupportedVersion);
                }
                _ => unreachable!(),
            }
        }
    }

    if is_main_vbmeta {
        *toplevel_vbmeta_flags = vbmeta_header.flags;
    } else if vbmeta_header.flags != 0 {
        crate::avb_error!("chained vbmeta image has non-zero flags\n");
        return Err(AvbSlotVerifyResult::InvalidMetadata);
    }

    let mut rollback_index_location_to_use = rollback_index_location;
    if is_main_vbmeta {
        rollback_index_location_to_use = vbmeta_header.rollback_index_location;
    }

    if let Some(pk) = pk_slice {
        if let Some(expected_pk) = expected_public_key {
            assert!(!is_main_vbmeta);
            if expected_pk != pk {
                crate::avb_error!("Public key used to sign data does not match key in chain partition descriptor.\n");
                ret = AvbSlotVerifyResult::PublicKeyRejected;
                if !allow_verification_error {
                    return Err(ret);
                }
            }
        } else {
            let mut key_is_trusted = false;
            let pk_metadata = if vbmeta_header.public_key_metadata_size > 0 {
                let offset = core::mem::size_of::<AvbVBMetaImageHeader>()
                    + vbmeta_header.authentication_data_block_size as usize
                    + vbmeta_header.public_key_metadata_offset as usize;
                Some(&vbmeta_buf[offset..offset + vbmeta_header.public_key_metadata_size as usize])
            } else {
                None
            };

            let io_res = if (flags & AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION) != 0 {
                ops.validate_public_key_for_partition(
                    full_partition_name_c,
                    pk,
                    pk_metadata,
                ).map(|info| {
                    key_is_trusted = info.trusted;
                    rollback_index_location_to_use = info.rollback_index_location;
                })
            } else {
                assert!(is_main_vbmeta);
                ops.validate_vbmeta_public_key(pk, pk_metadata).map(|trusted| {
                    key_is_trusted = trusted;
                })
            };

            match io_res {
                Ok(_) => {
                    if !key_is_trusted {
                        crate::avb_error!("Public key used to sign data rejected.\n");
                        ret = AvbSlotVerifyResult::PublicKeyRejected;
                        if !allow_verification_error {
                            return Err(ret);
                        }
                    }
                }
                Err(IoError::Oom) => return Err(AvbSlotVerifyResult::Oom),
                Err(_) => {
                    crate::avb_error!("Error while checking public key used to sign data.\n");
                    return Err(AvbSlotVerifyResult::Io);
                }
            }
        }
    }

    let io_res = ops.read_rollback_index(rollback_index_location_to_use as usize);
    match io_res {
        Ok(stored_rollback_index) => {
            if vbmeta_header.rollback_index < stored_rollback_index {
                crate::avb_error!("Image rollback index is less than the stored rollback index.\n");
                ret = AvbSlotVerifyResult::RollbackIndex;
                if !allow_verification_error {
                    return Err(ret);
                }
            }
        }
        Err(IoError::Oom) => return Err(AvbSlotVerifyResult::Oom),
        Err(_) => {
            crate::avb_error!("Error getting rollback index for location.\n");
            return Err(AvbSlotVerifyResult::Io);
        }
    }

    let vbmeta_size_actual = core::mem::size_of::<AvbVBMetaImageHeader>()
        + vbmeta_header.authentication_data_block_size as usize
        + vbmeta_header.auxiliary_data_block_size as usize;

    if state.vbmeta_images.len() == MAX_NUMBER_OF_VBMETA_IMAGES {
        crate::avb_error!("Too many vbmeta images.\n");
        return Err(AvbSlotVerifyResult::Oom);
    }
    state.vbmeta_images.push(VBMetaImageState {
        partition_name: partition_name.to_string(),
        vbmeta_data: vbmeta_buf[..vbmeta_size_actual].to_vec(),
        vbmeta_size: vbmeta_size_actual,
        verify_result: vbmeta_ret,
    });

    if (vbmeta_header.flags & AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED) != 0 {
        crate::avb_error!("VERIFICATION_DISABLED bit is set.\n");
        load_requested_partitions(ops, requested_partitions, ab_suffix, state)?;
        return Ok(ret);
    }

    let descriptors_data = usize::try_from(vbmeta_header.authentication_data_block_size)
        .ok()
        .and_then(|auth_size| core::mem::size_of::<AvbVBMetaImageHeader>().checked_add(auth_size))
        .and_then(|aux_start| {
            usize::try_from(vbmeta_header.descriptors_offset)
                .ok()
                .and_then(|offset| aux_start.checked_add(offset))
        })
        .and_then(|start| {
            usize::try_from(vbmeta_header.descriptors_size)
                .ok()
                .and_then(|size| start.checked_add(size))
                .map(|end| (start, end))
        })
        .and_then(|(start, end)| vbmeta_buf.get(start..end))
        .unwrap_or_else(|| {
            crate::avb_error!("Descriptors not inside passed-in data.\n");
            &[]
        });

    for desc_res in DescriptorIterator::new(descriptors_data) {
        let desc = match desc_res {
            Ok(desc) => desc,
            Err(DescriptorError::InvalidContainer(_)) => break,
            Err(DescriptorError::InvalidDescriptor(_)) => {
                return Err(AvbSlotVerifyResult::InvalidMetadata);
            }
        };
        match desc {
            Descriptor::Hash(sub_desc, part_bytes, salt, expected_digest) => {
                let sub_res = load_and_verify_hash_partition(
                    ops,
                    requested_partitions,
                    ab_suffix,
                    allow_verification_error,
                    &sub_desc,
                    part_bytes,
                    salt,
                    expected_digest,
                    state,
                );
                match sub_res {
                    Ok(r) => {
                        if r != AvbSlotVerifyResult::Ok {
                            ret = r;
                        }
                    }
                    Err(e) => {
                        ret = e;
                        if !result_should_continue(ret) {
                            return Err(ret);
                        }
                    }
                }
            }
            Descriptor::ChainPartition(chain_desc, part_bytes, expected_pk) => {
                if !is_main_vbmeta {
                    crate::avb_error!("Encountered chain descriptor not in main image.\n");
                    return Err(AvbSlotVerifyResult::InvalidMetadata);
                }
                if chain_desc.rollback_index_location == 0 {
                    crate::avb_error!("Chain partition has invalid rollback_index_location field.\n");
                    return Err(AvbSlotVerifyResult::InvalidMetadata);
                }
                let chain_use_ab = (chain_desc.flags & 1) == 0;
                let part_name_str = core::str::from_utf8(part_bytes).map_err(|_| {
                    crate::avb_error!("Partition name is not valid UTF-8.\n");
                    AvbSlotVerifyResult::InvalidMetadata
                })?;

                let sub_res = load_and_verify_vbmeta(
                    ops,
                    requested_partitions,
                    ab_suffix,
                    flags,
                    allow_verification_error,
                    toplevel_vbmeta_flags,
                    chain_desc.rollback_index_location,
                    part_name_str,
                    Some(expected_pk),
                    state,
                    out_algorithm_type,
                    out_toplevel_vbmeta_public_key_data,
                    chain_use_ab,
                );
                match sub_res {
                    Ok(r) => {
                        if r != AvbSlotVerifyResult::Ok {
                            ret = r;
                        }
                    }
                    Err(e) => {
                        ret = e;
                        if !result_should_continue(ret) {
                            return Err(ret);
                        }
                    }
                }
            }
            Descriptor::KernelCmdline(cmd_desc, cmdline_bytes) => {
                let cmdline_str = core::str::from_utf8(cmdline_bytes).map_err(|_| {
                    crate::avb_error!("Kernel cmdline is not valid UTF-8.\n");
                    AvbSlotVerifyResult::InvalidMetadata
                })?;
                let apply_cmdline = if (*toplevel_vbmeta_flags & 1) != 0 {
                    (cmd_desc.flags & 1) == 0
                } else {
                    (cmd_desc.flags & 2) == 0
                };

                if apply_cmdline {
                    if !state.cmdline.is_empty() {
                        state.cmdline.push(' ');
                    }
                    state.cmdline.push_str(cmdline_str);
                }
            }
            Descriptor::Hashtree(tree_desc, part_bytes, _, _) => {
                if tree_desc.root_digest_len == 0 {
                    let part_name_str = core::str::from_utf8(part_bytes).map_err(|_| {
                        crate::avb_error!("Partition name is not valid UTF-8.\n");
                        AvbSlotVerifyResult::InvalidMetadata
                    })?;
                    let use_ab = (tree_desc.flags & 1) == 0;
                    if use_ab && !ab_suffix.is_empty() {
                        crate::avb_error!("Cannot use A/B with a persistent root digest.\n");
                        return Err(AvbSlotVerifyResult::InvalidMetadata);
                    }
                    if part_bytes.len() >= 32 {
                        crate::avb_error!("Partition name does not fit.\n");
                        return Err(AvbSlotVerifyResult::InvalidMetadata);
                    }

                    let len = tree_desc.hash_algorithm.iter().position(|&x| x == 0).unwrap_or(32);
                    let alg_name = core::str::from_utf8(&tree_desc.hash_algorithm[..len]).unwrap_or("");
                    let digest_len = match alg_name {
                        "sha1" => 20,
                        "sha256" => 32,
                        "sha512" => 64,
                        _ => {
                            crate::avb_error!("Unsupported hash algorithm.\n");
                            return Err(AvbSlotVerifyResult::InvalidMetadata);
                        }
                    };

                    let mut digest_buf = vec![0u8; digest_len];
                    read_persistent_digest(ops, part_name_str, digest_len, None, &mut digest_buf)?;

                    let subst_key = format!("$(AVB_{}_ROOT_DIGEST)", part_name_str.to_uppercase());
                    let subst_val = bin2hex(&digest_buf);
                    state.additional_cmdline_subst.push((subst_key, subst_val));
                }
            }
            _ => {}
        }
    }

    if rollback_index_location_to_use >= 32 {
        crate::avb_error!("Invalid rollback_index_location.\n");
        return Err(AvbSlotVerifyResult::InvalidMetadata);
    }
    state.rollback_indexes[rollback_index_location_to_use as usize] = vbmeta_header.rollback_index;

    if is_main_vbmeta {
        *out_algorithm_type = unsafe { core::mem::transmute::<u32, AvbAlgorithmType>(vbmeta_header.algorithm_type) };
    }

    Ok(ret)
}

fn has_system_partition(ops: &mut dyn Ops, ab_suffix: &str) -> bool {
    let name = format!("system{}", ab_suffix);
    let name_cstr = to_cstr_buf(&name);
    let name_c = CStr::from_bytes_until_nul(&name_cstr).unwrap();
    let mut guid_buf = [0u8; 37];
    ops.get_unique_guid_for_partition(name_c, &mut guid_buf).is_ok()
}

fn cmdline_append_option(cmdline: &mut String, key: &str, value: &str) {
    if !cmdline.is_empty() {
        cmdline.push(' ');
    }
    cmdline.push_str(key);
    cmdline.push('=');
    cmdline.push_str(value);
}

fn cmdline_append_version(cmdline: &mut String, key: &str, major: u32, minor: u32) {
    cmdline_append_option(cmdline, key, &format!("{}.{}", major, minor));
}

fn cmdline_append_uint64(cmdline: &mut String, key: &str, val: u64) {
    cmdline_append_option(cmdline, key, &format!("{}", val));
}

#[allow(clippy::too_many_arguments)]
fn append_options<'a>(
    ops: &mut dyn Ops<'a>,
    flags: AvbSlotVerifyFlags,
    state: &mut VerificationState<'a>,
    toplevel_vbmeta: &AvbVBMetaImageHeader,
    toplevel_public_key: Option<&[u8]>,
    algorithm_type: AvbAlgorithmType,
    hashtree_error_mode: AvbHashtreeErrorMode,
    resolved_hashtree_error_mode: AvbHashtreeErrorMode,
) -> Result<(), AvbSlotVerifyResult> {
    if (flags & AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION) == 0 {
        cmdline_append_option(&mut state.cmdline, "androidboot.vbmeta.device", "PARTUUID=$(ANDROID_VBMETA_PARTUUID)");
        if let Some(pk) = toplevel_public_key {
            let mut ctx = AvbSHA256Ctx::new();
            ctx.update(pk);
            let digest = ctx.finalize();
            cmdline_append_option(&mut state.cmdline, "androidboot.vbmeta.public_key_digest", &bin2hex(&digest));
        }
    }

    cmdline_append_version(&mut state.cmdline, "androidboot.vbmeta.avb_version", 1, 4);

    let is_unlocked = ops.read_is_device_unlocked().map_err(|e| match e {
        IoError::Oom => AvbSlotVerifyResult::Oom,
        _ => AvbSlotVerifyResult::Io,
    })?;
    cmdline_append_option(&mut state.cmdline, "androidboot.vbmeta.device_state", if is_unlocked { "unlocked" } else { "locked" });

    let (hash_alg, digest_type, _) = match algorithm_type {
        AvbAlgorithmType::Sha512Rsa2048 | AvbAlgorithmType::Sha512Rsa4096 | AvbAlgorithmType::Sha512Rsa8192 => {
            ("sha512", AvbDigestType::Sha512, 64)
        }
        _ => {
            ("sha256", AvbDigestType::Sha256, 32)
        }
    };

    let total_size: usize = state.vbmeta_images.iter().map(|img| img.vbmeta_size).sum();
    let images_data: Vec<&[u8]> = state.vbmeta_images.iter().map(|img| &img.vbmeta_data[..img.vbmeta_size]).collect();
    let digest = calculate_vbmeta_digest(&images_data, digest_type);

    cmdline_append_option(&mut state.cmdline, "androidboot.vbmeta.hash_alg", hash_alg);
    cmdline_append_uint64(&mut state.cmdline, "androidboot.vbmeta.size", total_size as u64);
    cmdline_append_option(&mut state.cmdline, "androidboot.vbmeta.digest", &bin2hex(&digest));

    if (toplevel_vbmeta.flags & AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED) != 0 {
        cmdline_append_option(&mut state.cmdline, "androidboot.veritymode", "disabled");
    } else {
        let mut verity_mode = "enforcing";
        let mut dm_verity_mode = "restart_on_corruption";

        match resolved_hashtree_error_mode {
            AvbHashtreeErrorMode::RestartAndInvalidate => {
                cmdline_append_option(&mut state.cmdline, "androidboot.vbmeta.invalidate_on_error", "yes");
                verity_mode = "enforcing";
                dm_verity_mode = "restart_on_corruption";
            }
            AvbHashtreeErrorMode::Restart => {
                verity_mode = "enforcing";
                dm_verity_mode = "restart_on_corruption";
            }
            AvbHashtreeErrorMode::Eio => {
                verity_mode = "eio";
                dm_verity_mode = "ignore_zero_blocks";
            }
            AvbHashtreeErrorMode::Logging => {
                verity_mode = "logging";
                dm_verity_mode = "ignore_corruption";
            }
            AvbHashtreeErrorMode::Panic => {
                verity_mode = "panicking";
                dm_verity_mode = "panic_on_corruption";
            }
            _ => {}
        }

        state.cmdline = state.cmdline.replace("$(ANDROID_VERITY_MODE)", dm_verity_mode);
        cmdline_append_option(&mut state.cmdline, "androidboot.veritymode", verity_mode);
    }

    if hashtree_error_mode == AvbHashtreeErrorMode::ManagedRestartAndEio {
        cmdline_append_option(&mut state.cmdline, "androidboot.veritymode.managed", "yes");
    }

    for part in &state.loaded_partitions {
        if !part.digest.is_empty() {
            let hash_alg_key = format!("androidboot.vbmeta.{}.hash_alg", part.partition_name);
            let digest_key = format!("androidboot.vbmeta.{}.digest", part.partition_name);
            let alg_val = match part.digest_type {
                AvbDigestType::Sha256 => "sha256",
                AvbDigestType::Sha512 => "sha512",
            };
            cmdline_append_option(&mut state.cmdline, &hash_alg_key, alg_val);
            cmdline_append_option(&mut state.cmdline, &digest_key, &bin2hex(&part.digest));
        }
    }

    Ok(())
}

fn sub_cmdline(
    ops: &mut dyn Ops<'_>,
    cmdline: &str,
    ab_suffix: &str,
    using_boot_for_vbmeta: bool,
    additional_substitutions: &[(String, String)],
) -> Result<String, AvbSlotVerifyResult> {
    let mut ret = cmdline.to_string();

    let part_names = ["system", "boot", "vbmeta"];
    let placeholders = ["$(ANDROID_SYSTEM_PARTUUID)", "$(ANDROID_BOOT_PARTUUID)", "$(ANDROID_VBMETA_PARTUUID)"];

    let mut part_names_to_use = part_names;
    if using_boot_for_vbmeta {
        part_names_to_use[2] = "boot";
    }

    for (i, placeholder) in placeholders.iter().enumerate() {
        if !ret.contains(placeholder) {
            continue;
        }
        let part_name = format!("{}{}", part_names_to_use[i], ab_suffix);
        let part_name_cstr = to_cstr_buf(&part_name);
        let part_name_c = CStr::from_bytes_until_nul(&part_name_cstr).unwrap();

        let mut guid_buf = [0u8; 37];
        let guid = ops
            .get_unique_guid_for_partition(part_name_c, &mut guid_buf)
            .map_err(|e| match e {
                IoError::Oom => AvbSlotVerifyResult::Oom,
                _ => AvbSlotVerifyResult::Io,
            })?;
        ret = ret.replace(placeholder, guid);
    }

    for (token, value) in additional_substitutions {
        ret = ret.replace(token, value);
    }

    Ok(ret)
}

#[no_mangle]
pub unsafe extern "C" fn avb_slot_verify(
    ops: *mut AvbOps,
    requested_partitions: *const *const c_char,
    ab_suffix: *const c_char,
    flags: AvbSlotVerifyFlags,
    hashtree_error_mode: u32,
    out_data: *mut *mut AvbSlotVerifyData,
) -> AvbSlotVerifyResult {
    if !(0..=5).contains(&hashtree_error_mode) {
        return AvbSlotVerifyResult::InvalidArgument;
    }
    let hashtree_error_mode_enum = match hashtree_error_mode {
        0 => AvbHashtreeErrorMode::RestartAndInvalidate,
        1 => AvbHashtreeErrorMode::Restart,
        2 => AvbHashtreeErrorMode::Eio,
        3 => AvbHashtreeErrorMode::Logging,
        4 => AvbHashtreeErrorMode::ManagedRestartAndEio,
        5 => AvbHashtreeErrorMode::Panic,
        _ => unreachable!(),
    };
    if ops.is_null() {
        return AvbSlotVerifyResult::InvalidArgument;
    }
    if !out_data.is_null() {
        *out_data = ptr::null_mut();
    }

    let mut req_partitions = Vec::new();
    if !requested_partitions.is_null() {
        let mut i = 0;
        loop {
            let ptr = *requested_partitions.add(i);
            if ptr.is_null() {
                break;
            }
            let cstr = CStr::from_ptr(ptr);
            match cstr.to_str() {
                Ok(s) => req_partitions.push(s),
                Err(_) => return AvbSlotVerifyResult::InvalidArgument,
            }
            i += 1;
        }
    }

    let suffix = if ab_suffix.is_null() {
        ""
    } else {
        CStr::from_ptr(ab_suffix).to_str().unwrap_or("")
    };

    let allow_verification_error = (flags & AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR) != 0;

    if hashtree_error_mode_enum == AvbHashtreeErrorMode::Logging && !allow_verification_error {
        return AvbSlotVerifyResult::InvalidArgument;
    }

    let mut cops = Cops::new(ops);

    if hashtree_error_mode_enum == AvbHashtreeErrorMode::ManagedRestartAndEio
        && ((*ops).read_persistent_value.is_none() || (*ops).write_persistent_value.is_none())
    {
        crate::avb_error!("Persistent values required for AVB_HASHTREE_ERROR_MODE_MANAGED_RESTART_AND_EIO but are not implemented.\n");
        return AvbSlotVerifyResult::InvalidArgument;
    }

    if (flags & AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION) != 0 {
        if (*ops).validate_public_key_for_partition.is_none() {
            crate::avb_error!("AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION was passed but validate_public_key_for_partition() isn't implemented.\n");
            return AvbSlotVerifyResult::InvalidArgument;
        }
    } else if (*ops).validate_vbmeta_public_key.is_none() {
        return AvbSlotVerifyResult::InvalidArgument;
    }

    let mut state = VerificationState {
        vbmeta_images: Vec::new(),
        loaded_partitions: Vec::new(),
        cmdline: String::new(),
        rollback_indexes: [0; 32],
        resolved_hashtree_error_mode: hashtree_error_mode_enum,
        additional_cmdline_subst: Vec::new(),
    };

    let mut toplevel_vbmeta_flags = 0u32;
    let mut algorithm_type = AvbAlgorithmType::None;
    let mut toplevel_public_key_data: Option<Vec<u8>> = None;

    let mut ret = AvbSlotVerifyResult::Ok;

    if (flags & AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION) != 0 {
        if req_partitions.is_empty() {
            return AvbSlotVerifyResult::InvalidArgument;
        }
        for part in &req_partitions {
            let res = load_and_verify_vbmeta(
                &mut cops,
                &req_partitions,
                suffix,
                flags,
                allow_verification_error,
                &mut toplevel_vbmeta_flags,
                0,
                part,
                None,
                &mut state,
                &mut algorithm_type,
                &mut toplevel_public_key_data,
                true,
            );
            match res {
                Ok(r) => {
                    if r != AvbSlotVerifyResult::Ok {
                        ret = r;
                        if !allow_verification_error {
                            return ret;
                        }
                    }
                }
                Err(e) => {
                    ret = e;
                    if !allow_verification_error {
                        return ret;
                    }
                }
            }
        }
    } else {
        let res = load_and_verify_vbmeta(
            &mut cops,
            &req_partitions,
            suffix,
            flags,
            allow_verification_error,
            &mut toplevel_vbmeta_flags,
            0,
            "vbmeta",
            None,
            &mut state,
            &mut algorithm_type,
            &mut toplevel_public_key_data,
            true,
        );
        match res {
            Ok(r) => {
                if r != AvbSlotVerifyResult::Ok {
                    ret = r;
                    if !allow_verification_error {
                        return ret;
                    }
                }
            }
            Err(e) => {
                ret = e;
                if !allow_verification_error {
                    return ret;
                }
            }
        }
    }

    if !result_should_continue(ret) {
        return ret;
    }

    let mut using_boot_for_vbmeta = false;
    if (flags & AVB_SLOT_VERIFY_FLAGS_NO_VBMETA_PARTITION) == 0
        && !state.vbmeta_images.is_empty()
        && state.vbmeta_images[0].partition_name == "boot"
    {
        using_boot_for_vbmeta = true;
    }

    let toplevel_vbmeta = if !state.vbmeta_images.is_empty() {
        let bytes: &[u8; 256] = match state.vbmeta_images[0].vbmeta_data[0..256].try_into() {
            Ok(b) => b,
            Err(_) => return AvbSlotVerifyResult::InvalidMetadata,
        };
        match AvbVBMetaImageHeader::try_from_bytes(bytes) {
            Some(h) => h,
            None => return AvbSlotVerifyResult::InvalidMetadata,
        }
    } else {
        AvbVBMetaImageHeader::default()
    };

    if (toplevel_vbmeta.flags & AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED) != 0 {
        if has_system_partition(&mut cops, suffix) {
            state.cmdline = "root=PARTUUID=$(ANDROID_SYSTEM_PARTUUID)".to_string();
        } else {
            state.cmdline = String::new();
        }
    } else {
        let mut resolved_mode = hashtree_error_mode_enum;
        if hashtree_error_mode_enum == AvbHashtreeErrorMode::ManagedRestartAndEio {
            let res = manage_hashtree_error_mode(&mut cops, flags, &state.vbmeta_images, &mut resolved_mode);
            if let Err(e) = res {
                return e;
            }
        }
        state.resolved_hashtree_error_mode = resolved_mode;

        let res = append_options(
            &mut cops,
            flags,
            &mut state,
            &toplevel_vbmeta,
            toplevel_public_key_data.as_deref(),
            algorithm_type,
            hashtree_error_mode_enum,
            resolved_mode,
        );
        if let Err(e) = res {
            return e;
        }
    }

    if !state.cmdline.is_empty() {
        let new_cmdline = sub_cmdline(
            &mut cops,
            &state.cmdline,
            suffix,
            using_boot_for_vbmeta,
            &state.additional_cmdline_subst,
        );
        match new_cmdline {
            Ok(c) => state.cmdline = c,
            Err(e) => return e,
        }
    }

    if !out_data.is_null() {
        let data_ptr = avb_calloc(core::mem::size_of::<AvbSlotVerifyData>()) as *mut AvbSlotVerifyData;
        if data_ptr.is_null() {
            return AvbSlotVerifyResult::Oom;
        }

        let d = &mut *data_ptr;
        d.ab_suffix = to_c_malloc_str(suffix);
        d.resolved_hashtree_error_mode = state.resolved_hashtree_error_mode;
        d.rollback_indexes = state.rollback_indexes;

        if !state.cmdline.is_empty() {
            d.cmdline = to_c_malloc_str(&state.cmdline);
        } else {
            d.cmdline = to_c_malloc_str("");
        }

        d.num_vbmeta_images = state.vbmeta_images.len();
        if d.num_vbmeta_images > 0 {
            d.vbmeta_images = avb_calloc(d.num_vbmeta_images * core::mem::size_of::<AvbVBMetaData>()) as *mut AvbVBMetaData;
            if d.vbmeta_images.is_null() {
                avb_slot_verify_data_free(data_ptr);
                return AvbSlotVerifyResult::Oom;
            }
            for i in 0..d.num_vbmeta_images {
                let src = &state.vbmeta_images[i];
                let dest = &mut *d.vbmeta_images.add(i);
                dest.partition_name = to_c_malloc_str(&src.partition_name);
                dest.vbmeta_size = src.vbmeta_size;
                dest.verify_result = src.verify_result;
                dest.vbmeta_data = avb_malloc(src.vbmeta_size) as *mut u8;
                if dest.vbmeta_data.is_null() {
                    avb_slot_verify_data_free(data_ptr);
                    return AvbSlotVerifyResult::Oom;
                }
                ptr::copy_nonoverlapping(src.vbmeta_data.as_ptr(), dest.vbmeta_data, src.vbmeta_size);
            }
        }

        d.num_loaded_partitions = state.loaded_partitions.len();
        if d.num_loaded_partitions > 0 {
            d.loaded_partitions = avb_calloc(d.num_loaded_partitions * core::mem::size_of::<AvbPartitionData>()) as *mut AvbPartitionData;
            if d.loaded_partitions.is_null() {
                avb_slot_verify_data_free(data_ptr);
                return AvbSlotVerifyResult::Oom;
            }
            for i in 0..d.num_loaded_partitions {
                let src = &state.loaded_partitions[i];
                let dest = &mut *d.loaded_partitions.add(i);
                dest.partition_name = to_c_malloc_str(&src.partition_name);
                dest.verify_result = src.verify_result;
                dest.digest_type = src.digest_type;

                if !src.digest.is_empty() {
                    dest.digest_size = src.digest.len();
                    dest.digest = avb_malloc(src.digest.len()) as *mut u8;
                    if dest.digest.is_null() {
                        avb_slot_verify_data_free(data_ptr);
                        return AvbSlotVerifyResult::Oom;
                    }
                    ptr::copy_nonoverlapping(src.digest.as_ptr(), dest.digest, src.digest.len());
                }

                match &src.data {
                    RawBufferState::Owned(v) => {
                        dest.data_size = v.len();
                        dest.preloaded = false;
                        if dest.data_size > 0 {
                            dest.data = avb_malloc(v.len()) as *mut u8;
                            if dest.data.is_null() {
                                avb_slot_verify_data_free(data_ptr);
                                return AvbSlotVerifyResult::Oom;
                            }
                            ptr::copy_nonoverlapping(v.as_ptr(), dest.data, v.len());
                        }
                    }
                    RawBufferState::Preloaded(slice) => {
                        dest.data_size = slice.len();
                        dest.preloaded = true;
                        dest.data = slice.as_ptr() as *mut u8;
                    }
                }
            }
        }

        *out_data = data_ptr;
    }

    if !allow_verification_error && ret != AvbSlotVerifyResult::Ok && !out_data.is_null() {
        let data_ptr = *out_data;
        if !data_ptr.is_null() {
            avb_slot_verify_data_free(data_ptr);
            *out_data = ptr::null_mut();
        }
    }

    ret
}

#[no_mangle]
pub unsafe extern "C" fn avb_slot_verify_data_free(data: *mut AvbSlotVerifyData) {
    if data.is_null() {
        return;
    }
    let d = &mut *data;
    if !d.ab_suffix.is_null() {
        avb_free(d.ab_suffix as *mut c_void);
    }
    if !d.cmdline.is_null() {
        avb_free(d.cmdline as *mut c_void);
    }
    if !d.vbmeta_images.is_null() {
        for i in 0..d.num_vbmeta_images {
            let img = &mut *d.vbmeta_images.add(i);
            if !img.partition_name.is_null() {
                avb_free(img.partition_name as *mut c_void);
            }
            if !img.vbmeta_data.is_null() {
                avb_free(img.vbmeta_data as *mut c_void);
            }
        }
        avb_free(d.vbmeta_images as *mut c_void);
    }
    if !d.loaded_partitions.is_null() {
        for i in 0..d.num_loaded_partitions {
            let part = &mut *d.loaded_partitions.add(i);
            if !part.partition_name.is_null() {
                avb_free(part.partition_name as *mut c_void);
            }
            if !part.data.is_null() && !part.preloaded {
                avb_free(part.data as *mut c_void);
            }
            if !part.digest.is_null() {
                avb_free(part.digest as *mut c_void);
            }
        }
        avb_free(d.loaded_partitions as *mut c_void);
    }
    avb_free(data as *mut c_void);
}

#[no_mangle]
pub unsafe extern "C-unwind" fn avb_slot_verify_data_calculate_vbmeta_digest(
    data: *const AvbSlotVerifyData,
    digest_type: u32,
    out_digest: *mut u8,
) {
    if data.is_null() || out_digest.is_null() {
        return;
    }
    let d = &*data;
    let digest_type = match digest_type {
        0 => AvbDigestType::Sha256,
        1 => AvbDigestType::Sha512,
        _ => {
            crate::avb_error!("Unknown digest type\n");
            crate::sysdeps::avb_abort();
        }
    };
    let mut images_data = Vec::new();
    for i in 0..d.num_vbmeta_images {
        let img = &*d.vbmeta_images.add(i);
        images_data.push(slice::from_raw_parts(img.vbmeta_data, img.vbmeta_size));
    }
    let digest = calculate_vbmeta_digest(&images_data, digest_type);
    ptr::copy_nonoverlapping(digest.as_ptr(), out_digest, digest.len());
}

#[no_mangle]
pub unsafe extern "C" fn avb_slot_verify_result_to_string(result: u32) -> *const c_char {
    let s = match result {
        0 => b"OK\0".as_ptr(),
        1 => b"ERROR_OOM\0".as_ptr(),
        2 => b"ERROR_IO\0".as_ptr(),
        3 => b"ERROR_VERIFICATION\0".as_ptr(),
        4 => b"ERROR_ROLLBACK_INDEX\0".as_ptr(),
        5 => b"ERROR_PUBLIC_KEY_REJECTED\0".as_ptr(),
        6 => b"ERROR_INVALID_METADATA\0".as_ptr(),
        7 => b"ERROR_UNSUPPORTED_VERSION\0".as_ptr(),
        8 => b"ERROR_INVALID_ARGUMENT\0".as_ptr(),
        _ => {
            crate::avb_error!("Unknown AvbSlotVerifyResult value.\n");
            b"(unknown)\0".as_ptr()
        }
    };
    s as *const c_char
}
