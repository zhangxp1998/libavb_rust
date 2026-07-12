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

//! Version utility.

/// Returns the AVB version string (NUL-terminated).
#[no_mangle]
pub extern "C" fn avb_version_string() -> *const core::ffi::c_char {
    b"1.4.0\0".as_ptr() as *const core::ffi::c_char
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn test_avb_version_string() {
        unsafe {
            let ver = avb_version_string();
            assert!(!ver.is_null());
            assert_eq!(CStr::from_ptr(ver).to_bytes(), b"1.4.0");
        }
    }
}
