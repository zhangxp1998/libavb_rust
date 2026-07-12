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

//! User callback APIs and C ops adapter.

use core::ffi::{c_char, c_void, CStr};
use core::ptr;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvbIOResult {
    Ok = 0,
    Oom = 1,
    Io = 2,
    NoSuchPartition = 3,
    RangeOutsidePartition = 4,
    NoSuchValue = 5,
    InvalidValueSize = 6,
    InsufficientSpace = 7,
}

#[repr(C)]
pub struct AvbOps {
    pub user_data: *mut c_void,
    pub ab_ops: *mut c_void,
    pub cert_ops: *mut c_void,

    pub read_from_partition: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            partition: *const c_char,
            offset: i64,
            num_bytes: usize,
            buffer: *mut c_void,
            out_num_read: *mut usize,
        ) -> AvbIOResult,
    >,
    pub get_preloaded_partition: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            partition: *const c_char,
            num_bytes: usize,
            out_pointer: *mut *mut u8,
            out_num_bytes_preloaded: *mut usize,
        ) -> AvbIOResult,
    >,
    pub write_to_partition: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            partition: *const c_char,
            offset: i64,
            num_bytes: usize,
            buffer: *const c_void,
        ) -> AvbIOResult,
    >,
    pub validate_vbmeta_public_key: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            public_key_data: *const u8,
            public_key_length: usize,
            public_key_metadata: *const u8,
            public_key_metadata_length: usize,
            out_is_trusted: *mut bool,
        ) -> AvbIOResult,
    >,
    pub read_rollback_index: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            rollback_index_location: usize,
            out_rollback_index: *mut u64,
        ) -> AvbIOResult,
    >,
    pub write_rollback_index: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            rollback_index_location: usize,
            rollback_index: u64,
        ) -> AvbIOResult,
    >,
    pub read_is_device_unlocked:
        Option<unsafe extern "C" fn(ops: *mut AvbOps, out_is_unlocked: *mut bool) -> AvbIOResult>,
    pub get_unique_guid_for_partition: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            partition: *const c_char,
            guid_buf: *mut c_char,
            guid_buf_size: usize,
        ) -> AvbIOResult,
    >,
    pub get_size_of_partition: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            partition: *const c_char,
            out_size_num_bytes: *mut u64,
        ) -> AvbIOResult,
    >,
    pub read_persistent_value: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            name: *const c_char,
            buffer_size: usize,
            out_buffer: *mut u8,
            out_num_bytes_read: *mut usize,
        ) -> AvbIOResult,
    >,
    pub write_persistent_value: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            name: *const c_char,
            value_size: usize,
            value: *const u8,
        ) -> AvbIOResult,
    >,
    pub validate_public_key_for_partition: Option<
        unsafe extern "C" fn(
            ops: *mut AvbOps,
            partition: *const c_char,
            public_key_data: *const u8,
            public_key_length: usize,
            public_key_metadata: *const u8,
            public_key_metadata_length: usize,
            out_is_trusted: *mut bool,
            out_rollback_index_location: *mut u32,
        ) -> AvbIOResult,
    >,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoError {
    Oom,
    Io,
    NoSuchPartition,
    RangeOutsidePartition,
    NoSuchValue,
    InvalidValueSize,
    InsufficientSpace(usize),
    NotImplemented,
}

pub type IoResult<T> = Result<T, IoError>;

pub fn io_enum_to_result(result: AvbIOResult) -> IoResult<()> {
    match result {
        AvbIOResult::Ok => Ok(()),
        AvbIOResult::Oom => Err(IoError::Oom),
        AvbIOResult::Io => Err(IoError::Io),
        AvbIOResult::NoSuchPartition => Err(IoError::NoSuchPartition),
        AvbIOResult::RangeOutsidePartition => Err(IoError::RangeOutsidePartition),
        AvbIOResult::NoSuchValue => Err(IoError::NoSuchValue),
        AvbIOResult::InvalidValueSize => Err(IoError::InvalidValueSize),
        AvbIOResult::InsufficientSpace => Err(IoError::InsufficientSpace(0)),
    }
}

pub fn result_to_io_enum(result: IoResult<()>) -> AvbIOResult {
    match result {
        Ok(()) => AvbIOResult::Ok,
        Err(IoError::Oom) => AvbIOResult::Oom,
        Err(IoError::Io) => AvbIOResult::Io,
        Err(IoError::NoSuchPartition) => AvbIOResult::NoSuchPartition,
        Err(IoError::RangeOutsidePartition) => AvbIOResult::RangeOutsidePartition,
        Err(IoError::NoSuchValue) => AvbIOResult::NoSuchValue,
        Err(IoError::InvalidValueSize) => AvbIOResult::InvalidValueSize,
        Err(IoError::InsufficientSpace(_)) => AvbIOResult::InsufficientSpace,
        Err(IoError::NotImplemented) => AvbIOResult::Io,
    }
}

pub struct PublicKeyForPartitionInfo {
    pub trusted: bool,
    pub rollback_index_location: u32,
}

pub trait Ops<'a> {
    fn read_from_partition(
        &mut self,
        partition: &CStr,
        offset: i64,
        buffer: &mut [u8],
    ) -> IoResult<usize>;

    fn get_preloaded_partition(
        &mut self,
        _partition: &CStr,
        _num_bytes: usize,
    ) -> IoResult<&'a [u8]> {
        Err(IoError::NotImplemented)
    }

    fn validate_vbmeta_public_key(
        &mut self,
        public_key: &[u8],
        public_key_metadata: Option<&[u8]>,
    ) -> IoResult<bool>;

    fn read_rollback_index(&mut self, rollback_index_location: usize) -> IoResult<u64>;

    fn write_rollback_index(&mut self, rollback_index_location: usize, index: u64) -> IoResult<()>;

    fn read_is_device_unlocked(&mut self) -> IoResult<bool>;

    fn get_unique_guid_for_partition<'b>(
        &mut self,
        partition: &CStr,
        guid_buf: &'b mut [u8],
    ) -> IoResult<&'b str>;

    fn get_size_of_partition(&mut self, partition: &CStr) -> IoResult<u64>;

    fn read_persistent_value(&mut self, name: &CStr, value: &mut [u8]) -> IoResult<usize>;

    fn write_persistent_value(&mut self, name: &CStr, value: &[u8]) -> IoResult<()>;

    fn validate_public_key_for_partition(
        &mut self,
        partition: &CStr,
        public_key: &[u8],
        public_key_metadata: Option<&[u8]>,
    ) -> IoResult<PublicKeyForPartitionInfo>;
}

pub struct Cops {
    ops: *mut AvbOps,
}

impl Cops {
    pub fn new(ops: *mut AvbOps) -> Self {
        Self { ops }
    }
}

impl<'a> Ops<'a> for Cops {
    fn read_from_partition(
        &mut self,
        partition: &CStr,
        offset: i64,
        buffer: &mut [u8],
    ) -> IoResult<usize> {
        unsafe {
            let read_fn = (*self.ops)
                .read_from_partition
                .ok_or(IoError::NotImplemented)?;
            let mut out_num_read = 0;
            let res = read_fn(
                self.ops,
                partition.as_ptr(),
                offset,
                buffer.len(),
                buffer.as_mut_ptr() as *mut c_void,
                &mut out_num_read,
            );
            io_enum_to_result(res)?;
            Ok(out_num_read)
        }
    }

    fn get_preloaded_partition(
        &mut self,
        partition: &CStr,
        num_bytes: usize,
    ) -> IoResult<&'a [u8]> {
        unsafe {
            let preload_fn = (*self.ops)
                .get_preloaded_partition
                .ok_or(IoError::NotImplemented)?;
            let mut out_pointer: *mut u8 = ptr::null_mut();
            let mut out_num_bytes_preloaded = 0;
            let res = preload_fn(
                self.ops,
                partition.as_ptr(),
                num_bytes,
                &mut out_pointer,
                &mut out_num_bytes_preloaded,
            );
            io_enum_to_result(res)?;
            if out_pointer.is_null() {
                return Err(IoError::NotImplemented);
            }
            Ok(core::slice::from_raw_parts(
                out_pointer,
                out_num_bytes_preloaded,
            ))
        }
    }

    fn validate_vbmeta_public_key(
        &mut self,
        public_key: &[u8],
        public_key_metadata: Option<&[u8]>,
    ) -> IoResult<bool> {
        unsafe {
            let val_fn = (*self.ops)
                .validate_vbmeta_public_key
                .ok_or(IoError::NotImplemented)?;
            let pk_meta_ptr = public_key_metadata.map_or(ptr::null(), |m| m.as_ptr());
            let pk_meta_len = public_key_metadata.map_or(0, |m| m.len());
            let mut out_is_trusted = false;
            let res = val_fn(
                self.ops,
                public_key.as_ptr(),
                public_key.len(),
                pk_meta_ptr,
                pk_meta_len,
                &mut out_is_trusted,
            );
            io_enum_to_result(res)?;
            Ok(out_is_trusted)
        }
    }

    fn read_rollback_index(&mut self, rollback_index_location: usize) -> IoResult<u64> {
        unsafe {
            let read_fn = (*self.ops)
                .read_rollback_index
                .ok_or(IoError::NotImplemented)?;
            let mut out_rollback_index = 0;
            let res = read_fn(self.ops, rollback_index_location, &mut out_rollback_index);
            io_enum_to_result(res)?;
            Ok(out_rollback_index)
        }
    }

    fn write_rollback_index(&mut self, rollback_index_location: usize, index: u64) -> IoResult<()> {
        unsafe {
            let write_fn = (*self.ops)
                .write_rollback_index
                .ok_or(IoError::NotImplemented)?;
            let res = write_fn(self.ops, rollback_index_location, index);
            io_enum_to_result(res)?;
            Ok(())
        }
    }

    fn read_is_device_unlocked(&mut self) -> IoResult<bool> {
        unsafe {
            let read_fn = (*self.ops)
                .read_is_device_unlocked
                .ok_or(IoError::NotImplemented)?;
            let mut out_is_unlocked = false;
            let res = read_fn(self.ops, &mut out_is_unlocked);
            io_enum_to_result(res)?;
            Ok(out_is_unlocked)
        }
    }

    fn get_unique_guid_for_partition<'b>(
        &mut self,
        partition: &CStr,
        guid_buf: &'b mut [u8],
    ) -> IoResult<&'b str> {
        unsafe {
            let guid_fn = (*self.ops)
                .get_unique_guid_for_partition
                .ok_or(IoError::NotImplemented)?;
            let res = guid_fn(
                self.ops,
                partition.as_ptr(),
                guid_buf.as_mut_ptr() as *mut c_char,
                guid_buf.len(),
            );
            io_enum_to_result(res)?;
            let len = guid_buf.iter().position(|&b| b == 0).ok_or(IoError::Io)?;
            core::str::from_utf8(&guid_buf[..len]).map_err(|_| IoError::Io)
        }
    }

    fn get_size_of_partition(&mut self, partition: &CStr) -> IoResult<u64> {
        unsafe {
            let size_fn = (*self.ops)
                .get_size_of_partition
                .ok_or(IoError::NotImplemented)?;
            let mut out_size = 0;
            let res = size_fn(self.ops, partition.as_ptr(), &mut out_size);
            io_enum_to_result(res)?;
            Ok(out_size)
        }
    }

    fn read_persistent_value(&mut self, name: &CStr, value: &mut [u8]) -> IoResult<usize> {
        unsafe {
            let read_fn = (*self.ops)
                .read_persistent_value
                .ok_or(IoError::NotImplemented)?;
            let mut out_num_bytes_read = 0;
            let res = read_fn(
                self.ops,
                name.as_ptr(),
                value.len(),
                value.as_mut_ptr(),
                &mut out_num_bytes_read,
            );
            io_enum_to_result(res)?;
            Ok(out_num_bytes_read)
        }
    }

    fn write_persistent_value(&mut self, name: &CStr, value: &[u8]) -> IoResult<()> {
        unsafe {
            let write_fn = (*self.ops)
                .write_persistent_value
                .ok_or(IoError::NotImplemented)?;
            let res = write_fn(self.ops, name.as_ptr(), value.len(), value.as_ptr());
            io_enum_to_result(res)?;
            Ok(())
        }
    }

    fn validate_public_key_for_partition(
        &mut self,
        partition: &CStr,
        public_key: &[u8],
        public_key_metadata: Option<&[u8]>,
    ) -> IoResult<PublicKeyForPartitionInfo> {
        unsafe {
            let val_fn = (*self.ops)
                .validate_public_key_for_partition
                .ok_or(IoError::NotImplemented)?;
            let pk_meta_ptr = public_key_metadata.map_or(ptr::null(), |m| m.as_ptr());
            let pk_meta_len = public_key_metadata.map_or(0, |m| m.len());
            let mut out_is_trusted = false;
            let mut out_rollback_index_location = 0;
            let res = val_fn(
                self.ops,
                partition.as_ptr(),
                public_key.as_ptr(),
                public_key.len(),
                pk_meta_ptr,
                pk_meta_len,
                &mut out_is_trusted,
                &mut out_rollback_index_location,
            );
            io_enum_to_result(res)?;
            Ok(PublicKeyForPartitionInfo {
                trusted: out_is_trusted,
                rollback_index_location: out_rollback_index_location,
            })
        }
    }
}
