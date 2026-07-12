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

//! Imports of the host platform's sysdeps.

#[cfg(not(test))]
extern "C-unwind" {
    /// Allocates `size` bytes.
    pub fn avb_malloc_(size: usize) -> *mut core::ffi::c_void;

    /// Frees memory.
    pub fn avb_free(ptr: *mut core::ffi::c_void);

    /// Prints out a message.
    pub fn avb_print(message: *const core::ffi::c_char);

    /// Aborts the program.
    pub fn avb_abort() -> !;

    /// Divides dividend by 10, saves back, returns remainder.
    pub fn avb_div_by_10(dividend: *mut u64) -> u32;
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
extern "C" {
    fn malloc(size: usize) -> *mut core::ffi::c_void;
    fn free(ptr: *mut core::ffi::c_void);
}

#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn avb_malloc_(size: usize) -> *mut core::ffi::c_void {
    malloc(size)
}

#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn avb_free(ptr: *mut core::ffi::c_void) {
    free(ptr)
}

#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn avb_print(message: *const core::ffi::c_char) {
    if !message.is_null() {
        let cstr = core::ffi::CStr::from_ptr(message);
        if let Ok(s) = cstr.to_str() {
            std::print!("{}", s);
        }
    }
}

#[cfg(test)]
#[no_mangle]
pub unsafe extern "C-unwind" fn avb_abort() -> ! {
    panic!("avb_abort was called");
}

#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn avb_div_by_10(dividend: *mut u64) -> u32 {
    let rem = (*dividend % 10) as u32;
    *dividend /= 10;
    rem
}

/// Helper for `avb_printv` variadic wrapper.
#[no_mangle]
pub unsafe extern "C" fn rust_avb_printv(
    first: *const core::ffi::c_char,
    rest: *const *const core::ffi::c_char,
    rest_count: usize,
) {
    if first.is_null() {
        return;
    }
    unsafe {
        avb_print(first);
        for i in 0..rest_count {
            let arg = *rest.add(i);
            if !arg.is_null() {
                avb_print(arg);
            }
        }
    }
}
