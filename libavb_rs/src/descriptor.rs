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

//! AVB Descriptors parsing, validation and lookup.

use crate::math::{avb_safe_add, avb_safe_add_to};
use crate::util::{avb_be32toh, avb_be64toh};
use crate::vbmeta::{AvbVBMetaImageHeader, AVB_MAGIC, AVB_MAGIC_LEN};

pub const AVB_DESCRIPTOR_TAG_PROPERTY: u64 = 0;
pub const AVB_DESCRIPTOR_TAG_HASHTREE: u64 = 1;
pub const AVB_DESCRIPTOR_TAG_HASH: u64 = 2;
pub const AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE: u64 = 3;
pub const AVB_DESCRIPTOR_TAG_CHAIN_PARTITION: u64 = 4;

/// Header for a serialized descriptor.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbDescriptor {
    pub tag: u64,
    pub num_bytes_following: u64,
}

/// A descriptor containing information about hash for an image.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbHashDescriptor {
    pub parent_descriptor: AvbDescriptor,
    pub image_size: u64,
    pub hash_algorithm: [u8; 32],
    pub partition_name_len: u32,
    pub salt_len: u32,
    pub digest_len: u32,
    pub flags: u32,
    pub reserved: [u8; 60],
}

/// A descriptor containing information about a dm-verity hashtree.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbHashtreeDescriptor {
    pub parent_descriptor: AvbDescriptor,
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: [u8; 32],
    pub partition_name_len: u32,
    pub salt_len: u32,
    pub root_digest_len: u32,
    pub flags: u32,
    pub reserved: [u8; 60],
}

/// A descriptor for properties (free-form key/value pairs).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbPropertyDescriptor {
    pub parent_descriptor: AvbDescriptor,
    pub key_num_bytes: u64,
    pub value_num_bytes: u64,
}

/// A descriptor containing a pointer to signed integrity data stored on another partition.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbChainPartitionDescriptor {
    pub parent_descriptor: AvbDescriptor,
    pub rollback_index_location: u32,
    pub partition_name_len: u32,
    pub public_key_len: u32,
    pub flags: u32,
    pub reserved: [u8; 60],
}

/// A descriptor containing information to be appended to the kernel command-line.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct AvbKernelCmdlineDescriptor {
    pub parent_descriptor: AvbDescriptor,
    pub flags: u32,
    pub kernel_cmdline_length: u32,
}

/// Safe Rust descriptor enum representation.
#[derive(Debug, Clone, Copy)]
pub enum Descriptor<'a> {
    Property(AvbPropertyDescriptor, &'a [u8], &'a [u8]), // (descriptor, key, value)
    Hashtree(AvbHashtreeDescriptor, &'a [u8], &'a [u8], &'a [u8]), // (descriptor, partition_name, salt, root_digest)
    Hash(AvbHashDescriptor, &'a [u8], &'a [u8], &'a [u8]), // (descriptor, partition_name, salt, digest)
    KernelCmdline(AvbKernelCmdlineDescriptor, &'a [u8]), // (descriptor, cmdline)
    ChainPartition(AvbChainPartitionDescriptor, &'a [u8], &'a [u8]), // (descriptor, partition_name, public_key)
    Unknown(AvbDescriptor, &'a [u8]),
}

/// Safe Rust descriptor parsing iterator.
pub struct DescriptorIterator<'a> {
    data: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorError {
    InvalidContainer(&'static str),
    InvalidDescriptor(&'static str),
}

impl<'a> DescriptorIterator<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl<'a> Iterator for DescriptorIterator<'a> {
    type Item = Result<Descriptor<'a>, DescriptorError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            return None;
        }

        if self.data.len() < core::mem::size_of::<AvbDescriptor>() {
            self.data = &[];
            return Some(Err(DescriptorError::InvalidContainer(
                "Truncated descriptor header",
            )));
        }

        let desc_ptr = self.data.as_ptr() as *const AvbDescriptor;
        let desc = unsafe { core::ptr::read_unaligned(desc_ptr) };

        let tag = u64::from_be(desc.tag);
        let num_bytes_following = u64::from_be(desc.num_bytes_following);

        if (num_bytes_following & 7) != 0 {
            self.data = &[];
            return Some(Err(DescriptorError::InvalidContainer(
                "Descriptor size is not divisible by 8",
            )));
        }

        let total_size = usize::try_from(num_bytes_following)
            .ok()
            .and_then(|size| core::mem::size_of::<AvbDescriptor>().checked_add(size));
        let Some(total_size) = total_size.filter(|size| *size <= self.data.len()) else {
            self.data = &[];
            return Some(Err(DescriptorError::InvalidContainer(
                "Descriptor size exceeds remaining data",
            )));
        };

        let payload = &self.data[core::mem::size_of::<AvbDescriptor>()..total_size];
        self.data = &self.data[total_size..];

        match tag {
            AVB_DESCRIPTOR_TAG_PROPERTY => {
                let header_size = core::mem::size_of::<AvbPropertyDescriptor>();
                if total_size < header_size {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Truncated AvbPropertyDescriptor",
                    )));
                }
                let prop_ptr = desc_ptr as *const AvbPropertyDescriptor;
                let prop = unsafe { core::ptr::read_unaligned(prop_ptr) };

                let key_len = u64::from_be(prop.key_num_bytes) as usize;
                let val_len = u64::from_be(prop.value_num_bytes) as usize;

                let payload_header_size = header_size - core::mem::size_of::<AvbDescriptor>();
                let expected_payload = payload_header_size + key_len + 1 + val_len + 1;
                if payload.len() < expected_payload {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Property descriptor key/value overflow",
                    )));
                }

                let key_start = payload_header_size;
                let key = &payload[key_start..key_start + key_len];
                if payload[key_start + key_len] != 0 {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Key is not NUL-terminated",
                    )));
                }

                let val_start = key_start + key_len + 1;
                let val = &payload[val_start..val_start + val_len];

                // Convert prop fields to host byte order
                let mut prop_host = prop;
                prop_host.parent_descriptor.tag = tag;
                prop_host.parent_descriptor.num_bytes_following = num_bytes_following;
                prop_host.key_num_bytes = key_len as u64;
                prop_host.value_num_bytes = val_len as u64;

                Some(Ok(Descriptor::Property(prop_host, key, val)))
            }
            AVB_DESCRIPTOR_TAG_HASHTREE => {
                let header_size = core::mem::size_of::<AvbHashtreeDescriptor>();
                if total_size < header_size {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Truncated AvbHashtreeDescriptor",
                    )));
                }
                let tree_ptr = desc_ptr as *const AvbHashtreeDescriptor;
                let tree = unsafe { core::ptr::read_unaligned(tree_ptr) };

                let part_len = u32::from_be(tree.partition_name_len) as usize;
                let salt_len = u32::from_be(tree.salt_len) as usize;
                let root_digest_len = u32::from_be(tree.root_digest_len) as usize;

                let payload_header_size = header_size - core::mem::size_of::<AvbDescriptor>();
                let expected_payload = payload_header_size + part_len + salt_len + root_digest_len;
                if payload.len() < expected_payload {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Hashtree descriptor contents overflow",
                    )));
                }

                let part_start = payload_header_size;
                let part = &payload[part_start..part_start + part_len];
                let salt_start = part_start + part_len;
                let salt = &payload[salt_start..salt_start + salt_len];
                let digest_start = salt_start + salt_len;
                let digest = &payload[digest_start..digest_start + root_digest_len];

                let mut tree_host = tree;
                tree_host.parent_descriptor.tag = tag;
                tree_host.parent_descriptor.num_bytes_following = num_bytes_following;
                tree_host.dm_verity_version = u32::from_be(tree.dm_verity_version);
                tree_host.image_size = u64::from_be(tree.image_size);
                tree_host.tree_offset = u64::from_be(tree.tree_offset);
                tree_host.tree_size = u64::from_be(tree.tree_size);
                tree_host.data_block_size = u32::from_be(tree.data_block_size);
                tree_host.hash_block_size = u32::from_be(tree.hash_block_size);
                tree_host.fec_num_roots = u32::from_be(tree.fec_num_roots);
                tree_host.fec_offset = u64::from_be(tree.fec_offset);
                tree_host.fec_size = u64::from_be(tree.fec_size);
                tree_host.partition_name_len = part_len as u32;
                tree_host.salt_len = salt_len as u32;
                tree_host.root_digest_len = root_digest_len as u32;
                tree_host.flags = u32::from_be(tree.flags);

                Some(Ok(Descriptor::Hashtree(tree_host, part, salt, digest)))
            }
            AVB_DESCRIPTOR_TAG_HASH => {
                let header_size = core::mem::size_of::<AvbHashDescriptor>();
                if total_size < header_size {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Truncated AvbHashDescriptor",
                    )));
                }
                let hash_ptr = desc_ptr as *const AvbHashDescriptor;
                let hash_desc = unsafe { core::ptr::read_unaligned(hash_ptr) };

                let part_len = u32::from_be(hash_desc.partition_name_len) as usize;
                let salt_len = u32::from_be(hash_desc.salt_len) as usize;
                let digest_len = u32::from_be(hash_desc.digest_len) as usize;

                let payload_header_size = header_size - core::mem::size_of::<AvbDescriptor>();
                let expected_payload = payload_header_size + part_len + salt_len + digest_len;
                if payload.len() < expected_payload {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Hash descriptor contents overflow",
                    )));
                }

                let part_start = payload_header_size;
                let part = &payload[part_start..part_start + part_len];
                let salt_start = part_start + part_len;
                let salt = &payload[salt_start..salt_start + salt_len];
                let digest_start = salt_start + salt_len;
                let digest = &payload[digest_start..digest_start + digest_len];

                let mut hash_host = hash_desc;
                hash_host.parent_descriptor.tag = tag;
                hash_host.parent_descriptor.num_bytes_following = num_bytes_following;
                hash_host.image_size = u64::from_be(hash_desc.image_size);
                hash_host.partition_name_len = part_len as u32;
                hash_host.salt_len = salt_len as u32;
                hash_host.digest_len = digest_len as u32;
                hash_host.flags = u32::from_be(hash_desc.flags);

                Some(Ok(Descriptor::Hash(hash_host, part, salt, digest)))
            }
            AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE => {
                let header_size = core::mem::size_of::<AvbKernelCmdlineDescriptor>();
                if total_size < header_size {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Truncated AvbKernelCmdlineDescriptor",
                    )));
                }
                let cmd_ptr = desc_ptr as *const AvbKernelCmdlineDescriptor;
                let cmd = unsafe { core::ptr::read_unaligned(cmd_ptr) };

                let cmd_len = u32::from_be(cmd.kernel_cmdline_length) as usize;
                let payload_header_size = header_size - core::mem::size_of::<AvbDescriptor>();
                if payload.len() < payload_header_size + cmd_len {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Kernel cmdline descriptor contents overflow",
                    )));
                }

                let cmd_start = payload_header_size;
                let cmdline = &payload[cmd_start..cmd_start + cmd_len];

                let mut cmd_host = cmd;
                cmd_host.parent_descriptor.tag = tag;
                cmd_host.parent_descriptor.num_bytes_following = num_bytes_following;
                cmd_host.flags = u32::from_be(cmd.flags);
                cmd_host.kernel_cmdline_length = cmd_len as u32;

                Some(Ok(Descriptor::KernelCmdline(cmd_host, cmdline)))
            }
            AVB_DESCRIPTOR_TAG_CHAIN_PARTITION => {
                let header_size = core::mem::size_of::<AvbChainPartitionDescriptor>();
                if total_size < header_size {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Truncated AvbChainPartitionDescriptor",
                    )));
                }
                let chain_ptr = desc_ptr as *const AvbChainPartitionDescriptor;
                let chain = unsafe { core::ptr::read_unaligned(chain_ptr) };

                let part_len = u32::from_be(chain.partition_name_len) as usize;
                let key_len = u32::from_be(chain.public_key_len) as usize;

                let payload_header_size = header_size - core::mem::size_of::<AvbDescriptor>();
                if payload.len() < payload_header_size + part_len + key_len {
                    self.data = &[];
                    return Some(Err(DescriptorError::InvalidDescriptor(
                        "Chain partition descriptor contents overflow",
                    )));
                }

                let part_start = payload_header_size;
                let part = &payload[part_start..part_start + part_len];
                let key_start = part_start + part_len;
                let key = &payload[key_start..key_start + key_len];

                let mut chain_host = chain;
                chain_host.parent_descriptor.tag = tag;
                chain_host.parent_descriptor.num_bytes_following = num_bytes_following;
                chain_host.rollback_index_location = u32::from_be(chain.rollback_index_location);
                chain_host.partition_name_len = part_len as u32;
                chain_host.public_key_len = key_len as u32;
                chain_host.flags = u32::from_be(chain.flags);

                Some(Ok(Descriptor::ChainPartition(chain_host, part, key)))
            }
            _ => {
                let mut desc_host = desc;
                desc_host.tag = tag;
                desc_host.num_bytes_following = num_bytes_following;
                Some(Ok(Descriptor::Unknown(desc_host, payload)))
            }
        }
    }
}

/// FFI signature for callback function used in avb_descriptor_foreach().
pub type AvbDescriptorForeachFunc = unsafe extern "C" fn(
    descriptor: *const AvbDescriptor,
    user_data: *mut core::ffi::c_void,
) -> bool;

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_descriptor_validate_and_byteswap(
    src: *const AvbDescriptor,
    dest: *mut AvbDescriptor,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let src_val = core::ptr::read_unaligned(src);
    let tag = avb_be64toh(src_val.tag);
    let num_bytes_following = avb_be64toh(src_val.num_bytes_following);

    core::ptr::write_unaligned(dest, AvbDescriptor { tag, num_bytes_following });

    if (num_bytes_following & 0x07) != 0 {
        crate::avb_error!("Descriptor size is not divisible by 8.\n");
        return false;
    }
    true
}

/// Convenience function to iterate over all descriptors in a vbmeta image.
#[no_mangle]
pub unsafe extern "C" fn avb_descriptor_foreach(
    image_data: *const u8,
    image_size: usize,
    foreach_func: Option<AvbDescriptorForeachFunc>,
    user_data: *mut core::ffi::c_void,
) -> bool {
    if image_data.is_null() || foreach_func.is_none() {
        crate::avb_error!("image_data or foreach_func is NULL\n.");
        return false;
    }
    let foreach_fn = foreach_func.unwrap();

    if image_size < core::mem::size_of::<AvbVBMetaImageHeader>() {
        crate::avb_error!("Length is smaller than header.\n");
        return false;
    }

    if crate::util::avb_safe_memcmp(
        image_data as *const core::ffi::c_void,
        AVB_MAGIC.as_ptr() as *const core::ffi::c_void,
        AVB_MAGIC_LEN,
    ) != 0
    {
        crate::avb_error!("Magic is incorrect.\n");
        return false;
    }

    let header = &*(image_data as *const AvbVBMetaImageHeader);
    let auth_size = avb_be64toh(header.authentication_data_block_size);
    let desc_offset_val = avb_be64toh(header.descriptors_offset);
    let desc_size_val = avb_be64toh(header.descriptors_size);

    let mut desc_offset = 0u64;
    if !avb_safe_add(&mut desc_offset, core::mem::size_of::<AvbVBMetaImageHeader>() as u64, auth_size) {
        crate::avb_error!("Invalid authentication data block size.\n");
        return false;
    }
    if !avb_safe_add_to(&mut desc_offset, desc_offset_val) {
        crate::avb_error!("Invalid descriptors offset.\n");
        return false;
    }

    if desc_offset > image_size as u64 {
        crate::avb_error!("Descriptors not inside passed-in data.\n");
        return false;
    }

    let desc_start = image_data.add(desc_offset as usize);
    if desc_size_val > (image_size as u64 - desc_offset) {
        crate::avb_error!("Descriptors not inside passed-in data.\n");
        return false;
    }

    let desc_end = desc_start.add(desc_size_val as usize);
    let mut p = desc_start;

    while p < desc_end {
        let remaining = desc_end as usize - p as usize;
        if remaining < core::mem::size_of::<AvbDescriptor>() {
            crate::avb_error!("Invalid descriptor length.\n");
            return false;
        }

        let dh = p as *const AvbDescriptor;
        let nb_following = avb_be64toh(core::ptr::read_unaligned(core::ptr::addr_of!((*dh).num_bytes_following)));

        let mut nb_total = 0u64;
        if !avb_safe_add(&mut nb_total, core::mem::size_of::<AvbDescriptor>() as u64, nb_following) {
            crate::avb_error!("Invalid descriptor length.\n");
            return false;
        }

        if (nb_total & 7) != 0 {
            crate::avb_error!("Invalid descriptor length.\n");
            return false;
        }

        if nb_total > remaining as u64 {
            crate::avb_error!("Invalid data in descriptors array.\n");
            return false;
        }

        if !foreach_fn(dh, user_data) {
            return false;
        }

        p = p.add(nb_total as usize);
    }

    true
}

/// Gets all descriptors in a vbmeta image.
#[no_mangle]
pub unsafe extern "C" fn avb_descriptor_get_all(
    image_data: *const u8,
    image_size: usize,
    out_num_descriptors: *mut usize,
) -> *mut *const AvbDescriptor {
    let mut num_descriptors = 0;
    unsafe extern "C" fn count_descriptors(
        _descriptor: *const AvbDescriptor,
        user_data: *mut core::ffi::c_void,
    ) -> bool {
        let count_ptr = user_data as *mut usize;
        *count_ptr += 1;
        true
    }

    if !avb_descriptor_foreach(
        image_data,
        image_size,
        Some(count_descriptors),
        &mut num_descriptors as *mut usize as *mut core::ffi::c_void,
    ) {
        if !out_num_descriptors.is_null() {
            *out_num_descriptors = 0;
        }
        return core::ptr::null_mut();
    }

    let arr_size = (num_descriptors + 1) * core::mem::size_of::<*const AvbDescriptor>();
    let descriptors = crate::util::avb_calloc(arr_size) as *mut *const AvbDescriptor;
    if descriptors.is_null() {
        if !out_num_descriptors.is_null() {
            *out_num_descriptors = 0;
        }
        return core::ptr::null_mut();
    }

    struct SetDescriptorData {
        descriptor_number: usize,
        descriptors: *mut *const AvbDescriptor,
    }
    let mut data = SetDescriptorData {
        descriptor_number: 0,
        descriptors,
    };

    unsafe extern "C" fn set_descriptors(
        descriptor: *const AvbDescriptor,
        user_data: *mut core::ffi::c_void,
    ) -> bool {
        let data = &mut *(user_data as *mut SetDescriptorData);
        *data.descriptors.add(data.descriptor_number) = descriptor;
        data.descriptor_number += 1;
        true
    }

    avb_descriptor_foreach(
        image_data,
        image_size,
        Some(set_descriptors),
        &mut data as *mut SetDescriptorData as *mut core::ffi::c_void,
    );

    if !out_num_descriptors.is_null() {
        *out_num_descriptors = num_descriptors;
    }

    descriptors
}

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_hash_descriptor_validate_and_byteswap(
    src: *const AvbHashDescriptor,
    dest: *mut AvbHashDescriptor,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let mut d = core::ptr::read_unaligned(src);

    if !avb_descriptor_validate_and_byteswap(
        core::ptr::addr_of!(d.parent_descriptor),
        core::ptr::addr_of_mut!(d.parent_descriptor),
    ) {
        return false;
    }

    if d.parent_descriptor.tag != AVB_DESCRIPTOR_TAG_HASH {
        crate::avb_error!("Invalid tag for hash descriptor.\n");
        return false;
    }

    d.image_size = avb_be64toh(d.image_size);
    d.partition_name_len = avb_be32toh(d.partition_name_len);
    d.salt_len = avb_be32toh(d.salt_len);
    d.digest_len = avb_be32toh(d.digest_len);
    d.flags = avb_be32toh(d.flags);

    let mut expected_size = (core::mem::size_of::<AvbHashDescriptor>() - core::mem::size_of::<AvbDescriptor>()) as u64;
    if !avb_safe_add_to(&mut expected_size, d.partition_name_len as u64)
        || !avb_safe_add_to(&mut expected_size, d.salt_len as u64)
        || !avb_safe_add_to(&mut expected_size, d.digest_len as u64)
    {
        crate::avb_error!("Overflow while adding up sizes.\n");
        return false;
    }

    if expected_size > d.parent_descriptor.num_bytes_following {
        crate::avb_error!("Descriptor payload size overflow.\n");
        return false;
    }

    core::ptr::write_unaligned(dest, d);
    true
}

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_hashtree_descriptor_validate_and_byteswap(
    src: *const AvbHashtreeDescriptor,
    dest: *mut AvbHashtreeDescriptor,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let mut d = core::ptr::read_unaligned(src);

    if !avb_descriptor_validate_and_byteswap(
        core::ptr::addr_of!(d.parent_descriptor),
        core::ptr::addr_of_mut!(d.parent_descriptor),
    ) {
        return false;
    }

    if d.parent_descriptor.tag != AVB_DESCRIPTOR_TAG_HASHTREE {
        crate::avb_error!("Invalid tag for hashtree descriptor.\n");
        return false;
    }

    d.dm_verity_version = avb_be32toh(d.dm_verity_version);
    d.image_size = avb_be64toh(d.image_size);
    d.tree_offset = avb_be64toh(d.tree_offset);
    d.tree_size = avb_be64toh(d.tree_size);
    d.data_block_size = avb_be32toh(d.data_block_size);
    d.hash_block_size = avb_be32toh(d.hash_block_size);
    d.fec_num_roots = avb_be32toh(d.fec_num_roots);
    d.fec_offset = avb_be64toh(d.fec_offset);
    d.fec_size = avb_be64toh(d.fec_size);
    d.partition_name_len = avb_be32toh(d.partition_name_len);
    d.salt_len = avb_be32toh(d.salt_len);
    d.root_digest_len = avb_be32toh(d.root_digest_len);
    d.flags = avb_be32toh(d.flags);

    let mut expected_size = (core::mem::size_of::<AvbHashtreeDescriptor>() - core::mem::size_of::<AvbDescriptor>()) as u64;
    if !avb_safe_add_to(&mut expected_size, d.partition_name_len as u64)
        || !avb_safe_add_to(&mut expected_size, d.salt_len as u64)
        || !avb_safe_add_to(&mut expected_size, d.root_digest_len as u64)
    {
        crate::avb_error!("Overflow while adding up sizes.\n");
        return false;
    }

    if expected_size > d.parent_descriptor.num_bytes_following {
        crate::avb_error!("Descriptor payload size overflow.\n");
        return false;
    }

    core::ptr::write_unaligned(dest, d);
    true
}

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_property_descriptor_validate_and_byteswap(
    src: *const AvbPropertyDescriptor,
    dest: *mut AvbPropertyDescriptor,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let mut d = core::ptr::read_unaligned(src);

    if !avb_descriptor_validate_and_byteswap(
        core::ptr::addr_of!(d.parent_descriptor),
        core::ptr::addr_of_mut!(d.parent_descriptor),
    ) {
        return false;
    }

    if d.parent_descriptor.tag != AVB_DESCRIPTOR_TAG_PROPERTY {
        crate::avb_error!("Invalid tag for property descriptor.\n");
        return false;
    }

    d.key_num_bytes = avb_be64toh(d.key_num_bytes);
    d.value_num_bytes = avb_be64toh(d.value_num_bytes);

    let mut expected_size = (core::mem::size_of::<AvbPropertyDescriptor>() - core::mem::size_of::<AvbDescriptor>() + 2) as u64;
    if !avb_safe_add_to(&mut expected_size, d.key_num_bytes)
        || !avb_safe_add_to(&mut expected_size, d.value_num_bytes)
    {
        crate::avb_error!("Overflow while adding up sizes.\n");
        return false;
    }

    if expected_size > d.parent_descriptor.num_bytes_following {
        crate::avb_error!("Descriptor payload size overflow.\n");
        return false;
    }

    core::ptr::write_unaligned(dest, d);
    true
}

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_chain_partition_descriptor_validate_and_byteswap(
    src: *const AvbChainPartitionDescriptor,
    dest: *mut AvbChainPartitionDescriptor,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let mut d = core::ptr::read_unaligned(src);

    if !avb_descriptor_validate_and_byteswap(
        core::ptr::addr_of!(d.parent_descriptor),
        core::ptr::addr_of_mut!(d.parent_descriptor),
    ) {
        return false;
    }

    if d.parent_descriptor.tag != AVB_DESCRIPTOR_TAG_CHAIN_PARTITION {
        crate::avb_error!("Invalid tag for chain partition descriptor.\n");
        return false;
    }

    d.rollback_index_location = avb_be32toh(d.rollback_index_location);
    d.partition_name_len = avb_be32toh(d.partition_name_len);
    d.public_key_len = avb_be32toh(d.public_key_len);
    d.flags = avb_be32toh(d.flags);

    if d.rollback_index_location < 1 {
        crate::avb_error!("Invalid rollback index location value.\n");
        return false;
    }

    let mut expected_size = (core::mem::size_of::<AvbChainPartitionDescriptor>() - core::mem::size_of::<AvbDescriptor>()) as u64;
    if !avb_safe_add_to(&mut expected_size, d.partition_name_len as u64)
        || !avb_safe_add_to(&mut expected_size, d.public_key_len as u64)
    {
        crate::avb_error!("Overflow while adding up sizes.\n");
        return false;
    }

    if expected_size > d.parent_descriptor.num_bytes_following {
        crate::avb_error!("Descriptor payload size overflow.\n");
        return false;
    }

    core::ptr::write_unaligned(dest, d);
    true
}

/// Copies `src` to `dest` and validates, byte-swapping fields in the process.
#[no_mangle]
pub unsafe extern "C" fn avb_kernel_cmdline_descriptor_validate_and_byteswap(
    src: *const AvbKernelCmdlineDescriptor,
    dest: *mut AvbKernelCmdlineDescriptor,
) -> bool {
    if src.is_null() || dest.is_null() {
        return false;
    }
    let mut d = core::ptr::read_unaligned(src);

    if !avb_descriptor_validate_and_byteswap(
        core::ptr::addr_of!(d.parent_descriptor),
        core::ptr::addr_of_mut!(d.parent_descriptor),
    ) {
        return false;
    }

    if d.parent_descriptor.tag != AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE {
        crate::avb_error!("Invalid tag for kernel cmdline descriptor.\n");
        return false;
    }

    d.flags = avb_be32toh(d.flags);
    d.kernel_cmdline_length = avb_be32toh(d.kernel_cmdline_length);

    let mut expected_size = (core::mem::size_of::<AvbKernelCmdlineDescriptor>() - core::mem::size_of::<AvbDescriptor>()) as u64;
    if !avb_safe_add_to(&mut expected_size, d.kernel_cmdline_length as u64) {
        crate::avb_error!("Overflow while adding up sizes.\n");
        return false;
    }

    if expected_size > d.parent_descriptor.num_bytes_following {
        crate::avb_error!("Descriptor payload size overflow.\n");
        return false;
    }

    core::ptr::write_unaligned(dest, d);
    true
}

/// Convenience function for looking up the value for a property with name `key` in a vbmeta image.
#[no_mangle]
pub unsafe extern "C" fn avb_property_lookup(
    image_data: *const u8,
    image_size: usize,
    key: *const core::ffi::c_char,
    key_size: usize,
    out_value_size: *mut usize,
) -> *const core::ffi::c_char {
    if image_data.is_null() || key.is_null() {
        if !out_value_size.is_null() {
            *out_value_size = 0;
        }
        return core::ptr::null();
    }
    let image_slice = unsafe { core::slice::from_raw_parts(image_data, image_size) };
    let key_slice = unsafe { core::slice::from_raw_parts(key as *const u8, if key_size == 0 { crate::util::avb_strlen(key) } else { key_size }) };

    if image_slice.len() < core::mem::size_of::<AvbVBMetaImageHeader>() {
        return core::ptr::null();
    }
    if &image_slice[..AVB_MAGIC_LEN] != AVB_MAGIC {
        return core::ptr::null();
    }

    let header_bytes: &[u8; 256] = match image_slice[..256].try_into() {
        Ok(b) => b,
        Err(_) => return core::ptr::null(),
    };
    let header = match AvbVBMetaImageHeader::try_from_bytes(header_bytes) {
        Some(h) => h,
        None => return core::ptr::null(),
    };

    let auth_size = header.authentication_data_block_size;
    let desc_offset_val = header.descriptors_offset;
    let desc_size_val = header.descriptors_size;

    let mut desc_offset = 0u64;
    if !avb_safe_add(&mut desc_offset, core::mem::size_of::<AvbVBMetaImageHeader>() as u64, auth_size)
        || !avb_safe_add_to(&mut desc_offset, desc_offset_val)
    {
        return core::ptr::null();
    }

    if desc_offset > image_slice.len() as u64 || desc_size_val > (image_slice.len() as u64 - desc_offset) {
        return core::ptr::null();
    }

    let descriptors_data = &image_slice[desc_offset as usize..(desc_offset + desc_size_val) as usize];

    for desc_res in DescriptorIterator::new(descriptors_data) {
        if let Ok(Descriptor::Property(_, prop_key, prop_val)) = desc_res {
            if prop_key == key_slice {
                if !out_value_size.is_null() {
                    *out_value_size = prop_val.len();
                }
                return prop_val.as_ptr() as *const core::ffi::c_char;
            }
        }
    }

    if !out_value_size.is_null() {
        *out_value_size = 0;
    }
    core::ptr::null()
}

/// Like avb_property_lookup() but parses the initial portions of the value as an unsigned 64-bit integer.
#[no_mangle]
pub unsafe extern "C" fn avb_property_lookup_uint64(
    image_data: *const u8,
    image_size: usize,
    key: *const core::ffi::c_char,
    key_size: usize,
    out_value: *mut u64,
) -> bool {
    let mut val_size = 0;
    let val_ptr = avb_property_lookup(image_data, image_size, key, key_size, &mut val_size);
    if val_ptr.is_null() {
        return false;
    }

    let val_slice = unsafe { core::slice::from_raw_parts(val_ptr as *const u8, val_size) };
    if val_slice.is_empty() {
        return false;
    }

    let mut base = 10;
    let mut s = val_slice;
    if s.starts_with(b"0x") || s.starts_with(b"0X") {
        base = 16;
        s = &s[2..];
    }

    let mut parsed_val: u64 = 0;
    for &c in s {
        if c == 0 {
            break;
        }
        let digit = if c.is_ascii_digit() {
            (c - b'0') as u64
        } else if base == 16 && (b'a'..=b'f').contains(&c) {
            (c - b'a' + 10) as u64
        } else if base == 16 && (b'A'..=b'F').contains(&c) {
            (c - b'A' + 10) as u64
        } else {
            crate::avb_error!("Invalid digit.\n");
            return false;
        };
        parsed_val = parsed_val.wrapping_mul(base).wrapping_add(digit);
    }

    if !out_value.is_null() {
        *out_value = parsed_val;
    }
    true
}
