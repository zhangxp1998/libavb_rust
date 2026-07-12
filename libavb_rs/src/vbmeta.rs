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

//! VBMeta image header definitions and validation.

use crate::crypto::{avb_get_algorithm_hash_size, AvbAlgorithmType, AvbSHA256Ctx, AvbSHA512Ctx};
use crate::rsa::avb_rsa_verify;

pub const AVB_VERSION_MAJOR: u32 = 1;
pub const AVB_VERSION_MINOR: u32 = 4;
pub const AVB_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_MAGIC_LEN: usize = 4;
pub const AVB_RELEASE_STRING_SIZE: usize = 48;
pub const AVB_VBMETA_IMAGE_HEADER_SIZE: usize = 256;

pub const AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED: u32 = 1;
pub const AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED: u32 = 2;

/// Binary format for header of the vbmeta image.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbVBMetaImageHeader {
    pub magic: [u8; 4],
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: [u8; 48],
    pub reserved: [u8; 80],
}

/// Return codes used in avb_vbmeta_image_verify().
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvbVBMetaVerifyResult {
    Ok = 0,
    OkNotSigned = 1,
    InvalidVbmetaHeader = 2,
    UnsupportedVersion = 3,
    HashMismatch = 4,
    SignatureMismatch = 5,
}

/// Copies `src` to `dest`, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_vbmeta_image_header_to_host_byte_order(
    src: *const AvbVBMetaImageHeader,
    dest: *mut AvbVBMetaImageHeader,
) {
    if src.is_null() || dest.is_null() {
        return;
    }
    let mut bytes = [0u8; AVB_VBMETA_IMAGE_HEADER_SIZE];
    // SAFETY: src is verified to be non-null and we copy exactly AVB_VBMETA_IMAGE_HEADER_SIZE bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            src as *const u8,
            bytes.as_mut_ptr(),
            AVB_VBMETA_IMAGE_HEADER_SIZE,
        );
    }
    let h = AvbVBMetaImageHeader::from_bytes_unconditional(&bytes);
    // SAFETY: dest is verified to be non-null. We use write_unaligned because
    // AvbVBMetaImageHeader is a packed struct and dest might be unaligned.
    unsafe {
        core::ptr::write_unaligned(dest, h);
    }
}

/// Get a textual representation of `result`.
#[no_mangle]
pub extern "C" fn avb_vbmeta_verify_result_to_string(result: u32) -> *const core::ffi::c_char {
    let ret = match result {
        0 => b"OK\0".as_ptr(),
        1 => b"OK_NOT_SIGNED\0".as_ptr(),
        2 => b"INVALID_VBMETA_HEADER\0".as_ptr(),
        3 => b"UNSUPPORTED_VERSION\0".as_ptr(),
        4 => b"HASH_MISMATCH\0".as_ptr(),
        5 => b"SIGNATURE_MISMATCH\0".as_ptr(),
        _ => {
            crate::avb_error!("Unknown AvbVBMetaVerifyResult value.\n");
            b"(unknown)\0".as_ptr()
        }
    };
    ret as *const core::ffi::c_char
}

/// Checks that vbmeta image at `data` of size `length` is a valid vbmeta image.
#[no_mangle]
pub unsafe extern "C" fn avb_vbmeta_image_verify(
    data: *const u8,
    length: usize,
    out_public_key_data: *mut *const u8,
    out_public_key_length: *mut usize,
) -> AvbVBMetaVerifyResult {
    if data.is_null() || length > isize::MAX as usize {
        return AvbVBMetaVerifyResult::InvalidVbmetaHeader;
    }
    if !out_public_key_data.is_null() {
        unsafe {
            *out_public_key_data = core::ptr::null();
        }
    }
    if !out_public_key_length.is_null() {
        unsafe {
            *out_public_key_length = 0;
        }
    }

    // SAFETY: data is verified to be non-null. The caller promises that the
    // memory at `data` of size `length` is readable.
    let slice = unsafe { core::slice::from_raw_parts(data, length) };

    match AvbVBMetaImageHeader::verify(slice) {
        Ok(verified) => {
            if !out_public_key_data.is_null() {
                unsafe {
                    *out_public_key_data = verified
                        .public_key
                        .map_or(core::ptr::null(), |pk| pk.as_ptr());
                }
            }
            if !out_public_key_length.is_null() {
                unsafe {
                    *out_public_key_length = verified.public_key.map_or(0, |pk| pk.len());
                }
            }
            verified.status
        }
        Err(e) => e,
    }
}

/// Detailed success information returned by safe `AvbVBMetaImageHeader::verify`.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedVBMeta<'a> {
    pub header: AvbVBMetaImageHeader,
    pub public_key: Option<&'a [u8]>,
    pub status: AvbVBMetaVerifyResult,
}

impl AvbVBMetaImageHeader {
    /// Safe Rust byteswap from a byte slice unconditionally.
    pub fn from_bytes_unconditional(bytes: &[u8; AVB_VBMETA_IMAGE_HEADER_SIZE]) -> Self {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);

        let required_libavb_version_major = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
        let required_libavb_version_minor = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let authentication_data_block_size = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let auxiliary_data_block_size = u64::from_be_bytes(bytes[20..28].try_into().unwrap());
        let algorithm_type = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
        let hash_offset = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
        let hash_size = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
        let signature_offset = u64::from_be_bytes(bytes[48..56].try_into().unwrap());
        let signature_size = u64::from_be_bytes(bytes[56..64].try_into().unwrap());
        let public_key_offset = u64::from_be_bytes(bytes[64..72].try_into().unwrap());
        let public_key_size = u64::from_be_bytes(bytes[72..80].try_into().unwrap());
        let public_key_metadata_offset = u64::from_be_bytes(bytes[80..88].try_into().unwrap());
        let public_key_metadata_size = u64::from_be_bytes(bytes[88..96].try_into().unwrap());
        let descriptors_offset = u64::from_be_bytes(bytes[96..104].try_into().unwrap());
        let descriptors_size = u64::from_be_bytes(bytes[104..112].try_into().unwrap());
        let rollback_index = u64::from_be_bytes(bytes[112..120].try_into().unwrap());
        let flags = u32::from_be_bytes(bytes[120..124].try_into().unwrap());
        let rollback_index_location = u32::from_be_bytes(bytes[124..128].try_into().unwrap());

        let mut release_string = [0u8; 48];
        release_string.copy_from_slice(&bytes[128..176]);

        let mut reserved = [0u8; 80];
        reserved.copy_from_slice(&bytes[176..256]);

        Self {
            magic,
            required_libavb_version_major,
            required_libavb_version_minor,
            authentication_data_block_size,
            auxiliary_data_block_size,
            algorithm_type,
            hash_offset,
            hash_size,
            signature_offset,
            signature_size,
            public_key_offset,
            public_key_size,
            public_key_metadata_offset,
            public_key_metadata_size,
            descriptors_offset,
            descriptors_size,
            rollback_index,
            flags,
            rollback_index_location,
            release_string,
            reserved,
        }
    }

    /// Safe Rust validation and byteswap from a byte slice.
    pub fn try_from_bytes(bytes: &[u8; AVB_VBMETA_IMAGE_HEADER_SIZE]) -> Option<Self> {
        let h = Self::from_bytes_unconditional(bytes);
        if &h.magic != AVB_MAGIC {
            crate::avb_error!("Magic is incorrect.\n");
            return None;
        }
        Some(h)
    }

    /// Safe Rust verification of a vbmeta image.
    ///
    /// Returns the verified header, a reference to the public key data (if present),
    /// and the verification status (which will be `Ok` or `OkNotSigned`).
    pub fn verify<'a>(data: &'a [u8]) -> Result<VerifiedVBMeta<'a>, AvbVBMetaVerifyResult> {
        if data.len() < AVB_VBMETA_IMAGE_HEADER_SIZE {
            crate::avb_error!("Length is smaller than header.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        let header_bytes: &[u8; AVB_VBMETA_IMAGE_HEADER_SIZE] =
            data[0..AVB_VBMETA_IMAGE_HEADER_SIZE].try_into().unwrap();
        let h =
            Self::try_from_bytes(header_bytes).ok_or(AvbVBMetaVerifyResult::InvalidVbmetaHeader)?;

        match h.verify_image(data) {
            Ok(pubkey) => Ok(VerifiedVBMeta {
                header: h,
                public_key: pubkey,
                status: AvbVBMetaVerifyResult::Ok,
            }),
            Err(AvbVBMetaVerifyResult::OkNotSigned) => Ok(VerifiedVBMeta {
                header: h,
                public_key: None,
                status: AvbVBMetaVerifyResult::OkNotSigned,
            }),
            Err(e) => Err(e),
        }
    }

    /// Verify the vbmeta image data against this header.
    ///
    /// Returns the public key slice if verification succeeds.
    pub fn verify_image<'a>(
        &self,
        data: &'a [u8],
    ) -> Result<Option<&'a [u8]>, AvbVBMetaVerifyResult> {
        if self.required_libavb_version_major != AVB_VERSION_MAJOR
            || self.required_libavb_version_minor > AVB_VERSION_MINOR
        {
            crate::avb_error!("Mismatch between image version and libavb version.\n");
            return Err(AvbVBMetaVerifyResult::UnsupportedVersion);
        }

        if self.release_string[AVB_RELEASE_STRING_SIZE - 1] != 0 {
            crate::avb_error!("Release string does not end with a NUL byte.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        if (self.authentication_data_block_size & 0x3f) != 0
            || (self.auxiliary_data_block_size & 0x3f) != 0
        {
            crate::avb_error!("Block size is not a multiple of 64.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        let block_total = (AVB_VBMETA_IMAGE_HEADER_SIZE as u64)
            .checked_add(self.authentication_data_block_size)
            .and_then(|t| t.checked_add(self.auxiliary_data_block_size))
            .ok_or_else(|| {
                crate::avb_error!("Overflow while computing size of boot image.\n");
                AvbVBMetaVerifyResult::InvalidVbmetaHeader
            })?;

        if block_total > data.len() as u64 {
            crate::avb_error!("Block sizes add up to more than given length.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        let hash_end = self
            .hash_offset
            .checked_add(self.hash_size)
            .ok_or_else(|| {
                crate::avb_error!("Hash size overflow.\n");
                AvbVBMetaVerifyResult::InvalidVbmetaHeader
            })?;
        if hash_end > self.authentication_data_block_size {
            crate::avb_error!("Hash is not entirely in its block.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        let signature_end = self
            .signature_offset
            .checked_add(self.signature_size)
            .ok_or_else(|| {
                crate::avb_error!("Signature size overflow.\n");
                AvbVBMetaVerifyResult::InvalidVbmetaHeader
            })?;
        if signature_end > self.authentication_data_block_size {
            crate::avb_error!("Signature is not entirely in its block.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        let pubkey_end = self
            .public_key_offset
            .checked_add(self.public_key_size)
            .ok_or_else(|| {
                crate::avb_error!("Public key size overflow.\n");
                AvbVBMetaVerifyResult::InvalidVbmetaHeader
            })?;
        if pubkey_end > self.auxiliary_data_block_size {
            crate::avb_error!("Public key is not entirely in its block.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        if self.public_key_metadata_size > 0 {
            let pubkey_md_end = self
                .public_key_metadata_offset
                .checked_add(self.public_key_metadata_size)
                .ok_or_else(|| {
                    crate::avb_error!("Public key metadata size overflow.\n");
                    AvbVBMetaVerifyResult::InvalidVbmetaHeader
                })?;
            if pubkey_md_end > self.auxiliary_data_block_size {
                crate::avb_error!("Public key metadata is not entirely in its block.\n");
                return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
            }
        }

        if self.algorithm_type == AvbAlgorithmType::None as u32 {
            return Err(AvbVBMetaVerifyResult::OkNotSigned);
        }

        let algorithm_hash_size = unsafe { avb_get_algorithm_hash_size(self.algorithm_type) };
        if algorithm_hash_size == usize::MAX {
            crate::avb_error!("Invalid or unknown algorithm.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        if self.hash_size as usize != algorithm_hash_size {
            crate::avb_error!("Embedded hash has wrong size.\n");
            return Err(AvbVBMetaVerifyResult::InvalidVbmetaHeader);
        }

        let auth_start = AVB_VBMETA_IMAGE_HEADER_SIZE;
        let auth_end = auth_start + self.authentication_data_block_size as usize;
        let aux_start = auth_end;
        let aux_end = aux_start + self.auxiliary_data_block_size as usize;

        let auth_block = &data[auth_start..auth_end];
        let aux_block = &data[aux_start..aux_end];

        let ret = match self.algorithm_type {
            1..=3 => {
                let mut sha256_ctx = AvbSHA256Ctx::new();
                sha256_ctx.update(&data[0..AVB_VBMETA_IMAGE_HEADER_SIZE]);
                sha256_ctx.update(aux_block);
                let computed_hash = sha256_ctx.finalize();
                Self::image_verify_rsa_safe(self, auth_block, aux_block, &computed_hash)
            }
            4..=6 => {
                let mut sha512_ctx = AvbSHA512Ctx::new();
                sha512_ctx.update(&data[0..AVB_VBMETA_IMAGE_HEADER_SIZE]);
                sha512_ctx.update(aux_block);
                let computed_hash = sha512_ctx.finalize();
                Self::image_verify_rsa_safe(self, auth_block, aux_block, &computed_hash)
            }
            7 | 8 => {
                crate::avb_error!("ML-DSA verification not implemented.\n");
                AvbVBMetaVerifyResult::SignatureMismatch
            }
            _ => {
                crate::avb_error!("Unknown algorithm.\n");
                AvbVBMetaVerifyResult::InvalidVbmetaHeader
            }
        };

        if ret == AvbVBMetaVerifyResult::Ok {
            let pubkey = if self.public_key_size > 0 {
                let start = self.public_key_offset as usize;
                let end = start + self.public_key_size as usize;
                Some(&aux_block[start..end])
            } else {
                None
            };
            Ok(pubkey)
        } else {
            Err(ret)
        }
    }

    fn image_verify_rsa_safe(
        h: &Self,
        auth_block: &[u8],
        aux_block: &[u8],
        computed_hash: &[u8],
    ) -> AvbVBMetaVerifyResult {
        let hash_start = h.hash_offset as usize;
        let hash_end = hash_start + h.hash_size as usize;
        let hash_in_block = &auth_block[hash_start..hash_end];

        // Use constant time comparison
        let mut mismatch = 0u8;
        for (a, b) in hash_in_block.iter().zip(computed_hash.iter()) {
            mismatch |= a ^ b;
        }
        if mismatch != 0 {
            crate::avb_error!("Hash does not match!\n");
            return AvbVBMetaVerifyResult::HashMismatch;
        }

        let pubkey_start = h.public_key_offset as usize;
        let pubkey_end = pubkey_start + h.public_key_size as usize;
        let pubkey = &aux_block[pubkey_start..pubkey_end];

        let sig_start = h.signature_offset as usize;
        let sig_end = sig_start + h.signature_size as usize;
        let signature = &auth_block[sig_start..sig_end];

        // avb_rsa_verify is unsafe, but we wrap it in a safe call since we have slices.
        let verification_result = unsafe {
            avb_rsa_verify(
                h.algorithm_type,
                pubkey.as_ptr(),
                pubkey.len(),
                signature.as_ptr(),
                signature.len(),
                hash_in_block.as_ptr(),
                hash_in_block.len(),
            )
        };

        if !verification_result {
            return AvbVBMetaVerifyResult::SignatureMismatch;
        }

        AvbVBMetaVerifyResult::Ok
    }
}

impl Default for AvbVBMetaImageHeader {
    fn default() -> Self {
        Self {
            magic: [0; 4],
            required_libavb_version_major: 0,
            required_libavb_version_minor: 0,
            authentication_data_block_size: 0,
            auxiliary_data_block_size: 0,
            algorithm_type: 0,
            hash_offset: 0,
            hash_size: 0,
            signature_offset: 0,
            signature_size: 0,
            public_key_offset: 0,
            public_key_size: 0,
            public_key_metadata_offset: 0,
            public_key_metadata_size: 0,
            descriptors_offset: 0,
            descriptors_size: 0,
            rollback_index: 0,
            flags: 0,
            rollback_index_location: 0,
            release_string: [0; 48],
            reserved: [0; 80],
        }
    }
}
