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

//! VBMeta image footer parsing and validation.

// No imports needed from crate::util now.


pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const AVB_FOOTER_MAGIC_LEN: usize = 4;
pub const AVB_FOOTER_SIZE: usize = 64;
pub const AVB_FOOTER_VERSION_MAJOR: u32 = 1;
pub const AVB_FOOTER_VERSION_MINOR: u32 = 0;

/// The struct used as a footer on partitions.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbFooter {
    pub magic: [u8; 4],
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub reserved: [u8; 28],
}

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_footer_validate_and_byteswap(
    src: *const AvbFooter,
    dest: *mut AvbFooter,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }

    let mut bytes = [0u8; AVB_FOOTER_SIZE];
    // SAFETY: src is verified to be non-null and we copy exactly AVB_FOOTER_SIZE bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(src as *const u8, bytes.as_mut_ptr(), AVB_FOOTER_SIZE);
    }

    if let Some(footer) = AvbFooter::try_from_bytes(&bytes) {
        // SAFETY: dest is verified to be non-null. We use write_unaligned because
        // AvbFooter is a packed struct and dest might be unaligned.
        unsafe {
            core::ptr::write_unaligned(dest, footer);
        }
        true
    } else {
        false
    }
}

impl AvbFooter {
    /// Safe Rust validation and byteswap from a byte slice.
    pub fn try_from_bytes(bytes: &[u8; AVB_FOOTER_SIZE]) -> Option<Self> {
        let magic: [u8; 4] = bytes[0..4].try_into().ok()?;
        if &magic != AVB_FOOTER_MAGIC {
            crate::avb_error!("Footer magic is incorrect.\n");
            return None;
        }

        let version_major = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
        if version_major > AVB_FOOTER_VERSION_MAJOR {
            crate::avb_error!("No support for footer version.\n");
            return None;
        }

        let version_minor = u32::from_be_bytes(bytes[8..12].try_into().ok()?);
        let original_image_size = u64::from_be_bytes(bytes[12..20].try_into().ok()?);
        let vbmeta_offset = u64::from_be_bytes(bytes[20..28].try_into().ok()?);
        let vbmeta_size = u64::from_be_bytes(bytes[28..36].try_into().ok()?);
        let mut reserved = [0u8; 28];
        reserved.copy_from_slice(&bytes[36..64]);

        Some(Self {
            magic,
            version_major,
            version_minor,
            original_image_size,
            vbmeta_offset,
            vbmeta_size,
            reserved,
        })
    }
}

impl Default for AvbFooter {
    fn default() -> Self {
        Self {
            magic: [0; 4],
            version_major: 0,
            version_minor: 0,
            original_image_size: 0,
            vbmeta_offset: 0,
            vbmeta_size: 0,
            reserved: [0; 28],
        }
    }
}

