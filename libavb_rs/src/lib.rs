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

#![allow(clippy::missing_safety_doc)]
#![allow(clippy::manual_c_str_literals)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod sysdeps;

#[macro_export]
macro_rules! avb_error {
    ($msg:expr) => {
        #[allow(unused_unsafe)]
        unsafe {
            $crate::sysdeps::avb_print(concat!($msg, "\0").as_ptr() as *const core::ffi::c_char);
        }
    };
}

pub mod crc32;
pub mod math;
pub mod util;
pub mod version;
pub mod crypto;
pub mod sha;
pub mod rsa;
pub mod mldsa;
pub mod vbmeta;
pub mod footer;
pub mod descriptor;
pub mod ops;
#[cfg(feature = "alloc")]
pub mod verify;

// Re-export public symbols.
pub use crc32::*;
pub use math::*;
pub use util::*;
pub use version::*;
pub use crypto::*;
pub use sha::*;
pub use rsa::*;
pub use mldsa::*;
pub use vbmeta::*;
pub use footer::*;
pub use descriptor::*;
pub use ops::*;
#[cfg(feature = "alloc")]
pub use verify::*;


// Panic handler.
#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe {
        sysdeps::avb_abort();
    }
}

// Global Allocator.
#[cfg(any(all(not(feature = "std"), feature = "alloc"), test))]
pub struct AvbAllocator;

#[cfg(any(all(not(feature = "std"), feature = "alloc"), test))]
unsafe impl core::alloc::GlobalAlloc for AvbAllocator {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let align = layout.align();
        let size = layout.size();
        let word_align = core::mem::size_of::<usize>();
        if align <= word_align {
            unsafe { sysdeps::avb_malloc_(size) as *mut u8 }
        } else {
            let total_size = match size
                .checked_add(align)
                .and_then(|s| s.checked_add(word_align))
            {
                Some(s) => s,
                None => return core::ptr::null_mut(),
            };
            let raw_ptr = unsafe { sysdeps::avb_malloc_(total_size) as *mut u8 };
            if raw_ptr.is_null() {
                return core::ptr::null_mut();
            }
            let raw_addr = raw_ptr as usize;
            let min_aligned_addr = raw_addr + word_align;
            let aligned_addr = (min_aligned_addr + align - 1) & !(align - 1);
            let original_ptr_location = (aligned_addr - word_align) as *mut *mut u8;
            unsafe {
                original_ptr_location.write(raw_ptr);
            }
            aligned_addr as *mut u8
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        let align = layout.align();
        let word_align = core::mem::size_of::<usize>();
        if align <= word_align {
            unsafe { sysdeps::avb_free(ptr as *mut core::ffi::c_void) }
        } else {
            let original_ptr_location = (ptr as usize - word_align) as *const *mut u8;
            let raw_ptr = unsafe { original_ptr_location.read() };
            unsafe { sysdeps::avb_free(raw_ptr as *mut core::ffi::c_void) }
        }
    }
}

#[cfg(all(not(feature = "std"), feature = "alloc"))]
#[global_allocator]
static ALLOCATOR: AvbAllocator = AvbAllocator;

#[cfg(test)]
pub mod stress_tests;
