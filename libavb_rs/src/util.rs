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

//! String helpers, allocator wrappers, and formatting utilities.

pub const AVB_MAX_DIGITS_UINT64: usize = 32;

/// Returns the length of `str`, excluding the terminating NUL-byte.
#[no_mangle]
pub unsafe extern "C" fn avb_strlen(str: *const core::ffi::c_char) -> usize {
    if str.is_null() {
        return 0;
    }
    // Safety: The caller guarantees `str` points to a valid NUL-terminated string.
    unsafe { core::ffi::CStr::from_ptr(str).to_bytes().len() }
}

/// Allocates memory and logs an error on failure.
#[no_mangle]
pub extern "C" fn avb_malloc(size: usize) -> *mut core::ffi::c_void {
    let ret = unsafe { crate::sysdeps::avb_malloc_(size) };
    if ret.is_null() {
        crate::avb_error!("Failed to allocate memory.\n");
    }
    ret
}

/// Allocates zero-initialized memory.
#[no_mangle]
pub extern "C" fn avb_calloc(size: usize) -> *mut core::ffi::c_void {
    let ptr = avb_malloc(size);
    if !ptr.is_null() {
        unsafe {
            core::ptr::write_bytes(ptr as *mut u8, 0, size);
        }
    }
    ptr
}

/// Duplicates a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn avb_strdup(str: *const core::ffi::c_char) -> *mut core::ffi::c_char {
    if str.is_null() {
        return core::ptr::null_mut();
    }
    // Safety: The caller guarantees `str` points to a valid NUL-terminated string.
    let cstr = unsafe { core::ffi::CStr::from_ptr(str) };
    let bytes = cstr.to_bytes_with_nul();
    let ret = avb_malloc(bytes.len()) as *mut core::ffi::c_char;
    if !ret.is_null() {
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr() as *const core::ffi::c_char,
                ret,
                bytes.len(),
            );
        }
    }
    ret
}

/// Helper for `avb_strdupv` variadic wrapper.
#[no_mangle]
pub unsafe extern "C" fn rust_avb_strdupv(
    first: *const core::ffi::c_char,
    rest: *const *const core::ffi::c_char,
    rest_count: usize,
) -> *mut core::ffi::c_char {
    if first.is_null() {
        return core::ptr::null_mut();
    }
    let mut strings = [core::ptr::null(); 32];
    let mut lengths = [0; 32];

    strings[0] = first;
    lengths[0] = unsafe { avb_strlen(first) };
    let mut total_length = lengths[0] as u64;
    let mut num_strings = 1;

    for i in 0..rest_count {
        let arg = unsafe { *rest.add(i) };
        if arg.is_null() {
            break;
        }
        if num_strings >= 32 {
            crate::sysdeps::avb_abort();
        }
        let len = unsafe { avb_strlen(arg) };
        strings[num_strings] = arg;
        lengths[num_strings] = len;

        let mut temp = total_length;
        if !unsafe { crate::math::avb_safe_add(&mut temp, total_length, len as u64) } {
            crate::sysdeps::avb_abort();
        }
        total_length = temp;
        num_strings += 1;
    }

    let alloc_size = match usize::try_from(total_length) {
        Ok(len) => match len.checked_add(1) {
            Some(size) => size,
            None => return core::ptr::null_mut(),
        },
        Err(_) => return core::ptr::null_mut(),
    };
    let ret = avb_malloc(alloc_size) as *mut core::ffi::c_char;
    if ret.is_null() {
        return core::ptr::null_mut();
    }

    let mut dest = ret;
    for i in 0..num_strings {
        core::ptr::copy_nonoverlapping(strings[i], dest, lengths[i]);
        dest = dest.add(lengths[i]);
    }
    *dest = 0;
    ret
}

/// Finds the first occurrence of `needle` in `haystack`.
#[no_mangle]
pub unsafe extern "C" fn avb_strstr(
    haystack: *const core::ffi::c_char,
    needle: *const core::ffi::c_char,
) -> *const core::ffi::c_char {
    if haystack.is_null() || needle.is_null() {
        return core::ptr::null();
    }
    // Safety: The caller guarantees both arguments are valid NUL-terminated strings.
    let h_cstr = unsafe { core::ffi::CStr::from_ptr(haystack) };
    let n_cstr = unsafe { core::ffi::CStr::from_ptr(needle) };

    let h_bytes = h_cstr.to_bytes();
    let n_bytes = n_cstr.to_bytes();

    if n_bytes.is_empty() {
        return haystack;
    }

    if let Some(pos) = h_bytes.windows(n_bytes.len()).position(|w| w == n_bytes) {
        unsafe { haystack.add(pos) }
    } else {
        core::ptr::null()
    }
}

/// Finds the first occurrence of `str` in NULL-terminated string array `strings`.
#[no_mangle]
pub unsafe extern "C" fn avb_strv_find_str(
    strings: *const *const core::ffi::c_char,
    str: *const core::ffi::c_char,
    str_size: usize,
) -> *const core::ffi::c_char {
    if strings.is_null() || str.is_null() {
        return core::ptr::null();
    }
    // Safety: The caller guarantees `str` is valid for at least `str_size` bytes.
    let target_slice = unsafe { core::slice::from_raw_parts(str as *const u8, str_size) };

    let mut n = 0;
    loop {
        // Safety: `strings` is a NULL-terminated array of pointers.
        let s = unsafe { *strings.add(n) };
        if s.is_null() {
            break;
        }
        // Safety: `s` is a valid NUL-terminated string.
        let s_len = unsafe { avb_strlen(s) };
        if s_len == str_size {
            let s_slice = unsafe { core::slice::from_raw_parts(s as *const u8, str_size) };
            if s_slice == target_slice {
                return s;
            }
        }
        n += 1;
    }
    core::ptr::null()
}

/// Concatenates `str1` and `str2` into `buf`.
#[no_mangle]
pub unsafe extern "C" fn avb_str_concat(
    buf: *mut core::ffi::c_char,
    buf_size: usize,
    str1: *const core::ffi::c_char,
    str1_len: usize,
    str2: *const core::ffi::c_char,
    str2_len: usize,
) -> bool {
    if buf_size == 0 || buf.is_null() || str1.is_null() || str2.is_null() {
        return false;
    }
    let mut combined_len = 0;
    if !unsafe { crate::math::avb_safe_add(&mut combined_len, str1_len as u64, str2_len as u64) } {
        crate::avb_error!("Overflow when adding string sizes.\n");
        return false;
    }
    if combined_len > (buf_size - 1) as u64 {
        crate::avb_error!("Insufficient buffer space.\n");
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(str1, buf, str1_len);
        core::ptr::copy_nonoverlapping(str2, buf.add(str1_len), str2_len);
        *buf.add(combined_len as usize) = 0;
    }
    true
}

/// Returns the basename of a POSIX path.
#[no_mangle]
pub unsafe extern "C" fn avb_basename(str: *const core::ffi::c_char) -> *const core::ffi::c_char {
    if str.is_null() {
        return core::ptr::null();
    }
    // Safety: The caller guarantees `str` is a valid NUL-terminated string.
    let cstr = unsafe { core::ffi::CStr::from_ptr(str) };
    let bytes = cstr.to_bytes();
    if bytes.len() >= 2 {
        if let Some(pos) = bytes[..bytes.len() - 1].iter().rposition(|&b| b == b'/') {
            return unsafe { str.add(pos + 1) };
        }
    }
    str
}

/// Converts any lowercase ASCII characters to uppercase in place.
#[no_mangle]
pub unsafe extern "C" fn avb_uppercase(str: *mut core::ffi::c_char) {
    if str.is_null() {
        return;
    }
    unsafe {
        let mut i = 0;
        while *str.add(i) != 0 {
            let c = *str.add(i);
            if c >= b'a' as core::ffi::c_char && c <= b'z' as core::ffi::c_char {
                *str.add(i) -= 0x20;
            }
            i += 1;
        }
    }
}

/// Converts bytes to a hex-encoded string.
#[no_mangle]
pub unsafe extern "C" fn avb_bin2hex(data: *const u8, data_len: usize) -> *mut core::ffi::c_char {
    if data.is_null() && data_len > 0 {
        return core::ptr::null_mut();
    }
    let alloc_size = match data_len.checked_mul(2).and_then(|x| x.checked_add(1)) {
        Some(size) => size,
        None => return core::ptr::null_mut(),
    };
    let hex_data = avb_malloc(alloc_size) as *mut core::ffi::c_char;
    if hex_data.is_null() {
        return core::ptr::null_mut();
    }

    // Safety: if data_len > 0, `data` is valid for `data_len` bytes.
    let data_slice = if data.is_null() {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(data, data_len) }
    };

    // Safety: `hex_data` is allocated with `alloc_size` which is `data_len * 2 + 1`.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(hex_data as *mut u8, alloc_size) };

    let hex_digits = b"0123456789abcdef";
    for (i, &val) in data_slice.iter().enumerate() {
        out_slice[i * 2] = hex_digits[(val >> 4) as usize];
        out_slice[i * 2 + 1] = hex_digits[(val & 0x0f) as usize];
    }
    out_slice[data_len * 2] = 0;

    hex_data
}

/// Writes `value` to `digits` in base 10.
#[no_mangle]
pub unsafe extern "C" fn avb_uint64_to_base10(
    mut value: u64,
    digits: *mut core::ffi::c_char,
) -> usize {
    if digits.is_null() {
        return 0;
    }
    let mut rev_digits = [0 as core::ffi::c_char; AVB_MAX_DIGITS_UINT64];
    let mut num_digits = 0;

    for _ in 0..(AVB_MAX_DIGITS_UINT64 - 1) {
        let rem = unsafe { crate::sysdeps::avb_div_by_10(&mut value) };
        rev_digits[num_digits] = (rem + b'0' as u32) as core::ffi::c_char;
        num_digits += 1;
        if value == 0 {
            break;
        }
    }

    unsafe {
        for n in 0..num_digits {
            *digits.add(n) = rev_digits[num_digits - 1 - n];
        }
        *digits.add(num_digits) = 0;
    }
    num_digits
}

/// Safe memory comparison without data-dependent branch.
#[no_mangle]
pub unsafe extern "C" fn avb_safe_memcmp(
    s1: *const core::ffi::c_void,
    s2: *const core::ffi::c_void,
    n: usize,
) -> i32 {
    if n == 0 {
        return 0;
    }
    // Safety: The caller guarantees `s1` and `s2` are valid for at least `n` bytes.
    let slice1 = unsafe { core::slice::from_raw_parts(s1 as *const u8, n) };
    let slice2 = unsafe { core::slice::from_raw_parts(s2 as *const u8, n) };

    let mut result = 0u8;
    for (&b1, &b2) in slice1.iter().zip(slice2.iter()) {
        result |= b1 ^ b2;
    }

    if result != 0 {
        1
    } else {
        0
    }
}

/// Validates if `data` of size `num_bytes` is valid UTF-8.
#[no_mangle]
pub unsafe extern "C" fn avb_validate_utf8(data: *const u8, num_bytes: usize) -> bool {
    if num_bytes == 0 {
        return true;
    }
    if data.is_null() {
        return false;
    }
    let slice = unsafe { core::slice::from_raw_parts(data, num_bytes) };
    core::str::from_utf8(slice).is_ok()
}

/// Replaces all occurrences of `search` in `str` with `replace`.
#[no_mangle]
pub unsafe extern "C" fn avb_replace(
    str: *const core::ffi::c_char,
    search: *const core::ffi::c_char,
    replace: *const core::ffi::c_char,
) -> *mut core::ffi::c_char {
    if str.is_null() || search.is_null() || replace.is_null() {
        return core::ptr::null_mut();
    }
    // Safety: The caller guarantees all three are valid NUL-terminated strings.
    let c_str = unsafe { core::ffi::CStr::from_ptr(str) };
    let c_search = unsafe { core::ffi::CStr::from_ptr(search) };
    let c_replace = unsafe { core::ffi::CStr::from_ptr(replace) };

    let bytes_str = c_str.to_bytes();
    let bytes_search = c_search.to_bytes();
    let bytes_replace = c_replace.to_bytes();

    if bytes_search.is_empty() {
        return unsafe { avb_strdup(str) };
    }
    if bytes_str.len() < bytes_search.len() {
        return unsafe { avb_strdup(str) };
    }

    let mut matches = 0;
    let mut i = 0;
    while i <= bytes_str.len() - bytes_search.len() {
        if &bytes_str[i..i + bytes_search.len()] == bytes_search {
            matches += 1;
            i += bytes_search.len();
        } else {
            i += 1;
        }
    }

    if matches == 0 {
        return unsafe { avb_strdup(str) };
    }

    let new_len = || -> Option<usize> {
        let diff = (bytes_replace.len() as isize).checked_sub(bytes_search.len() as isize)?;
        let total_diff = diff.checked_mul(matches as isize)?;
        let new_len_isize = (bytes_str.len() as isize).checked_add(total_diff)?;
        usize::try_from(new_len_isize).ok()
    }();
    let Some(new_len) = new_len else {
        return core::ptr::null_mut();
    };

    let alloc_size = match new_len.checked_add(1) {
        Some(s) => s,
        None => return core::ptr::null_mut(),
    };

    let ret = avb_malloc(alloc_size) as *mut core::ffi::c_char;
    if ret.is_null() {
        return core::ptr::null_mut();
    }

    // Safety: `ret` is allocated with `alloc_size` which is `new_len + 1`.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(ret as *mut u8, alloc_size) };

    let mut src_idx = 0;
    let mut dest_idx = 0;
    while src_idx < bytes_str.len() {
        if src_idx + bytes_search.len() <= bytes_str.len()
            && &bytes_str[src_idx..src_idx + bytes_search.len()] == bytes_search
        {
            out_slice[dest_idx..dest_idx + bytes_replace.len()].copy_from_slice(bytes_replace);
            dest_idx += bytes_replace.len();
            src_idx += bytes_search.len();
        } else {
            out_slice[dest_idx] = bytes_str[src_idx];
            dest_idx += 1;
            src_idx += 1;
        }
    }
    out_slice[dest_idx] = 0;

    ret
}

/// Converts a 32-bit big-endian value to host byte order.
#[no_mangle]
pub extern "C" fn avb_be32toh(in_val: u32) -> u32 {
    u32::from_be(in_val)
}

/// Converts a 64-bit big-endian value to host byte order.
#[no_mangle]
pub extern "C" fn avb_be64toh(in_val: u64) -> u64 {
    u64::from_be(in_val)
}

/// Converts a 32-bit value from host byte order to big-endian.
#[no_mangle]
pub extern "C" fn avb_htobe32(in_val: u32) -> u32 {
    in_val.to_be()
}

/// Converts a 64-bit value from host byte order to big-endian.
#[no_mangle]
pub extern "C" fn avb_htobe64(in_val: u64) -> u64 {
    in_val.to_be()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn test_avb_strlen() {
        assert_eq!(unsafe { avb_strlen(core::ptr::null()) }, 0);
        assert_eq!(
            unsafe { avb_strlen(b"\0".as_ptr() as *const core::ffi::c_char) },
            0
        );
        assert_eq!(
            unsafe { avb_strlen(b"hello\0".as_ptr() as *const core::ffi::c_char) },
            5
        );
    }

    #[test]
    fn test_avb_malloc_calloc_free() {
        let ptr = avb_malloc(10);
        assert!(!ptr.is_null());
        unsafe {
            core::ptr::write_bytes(ptr as *mut u8, 0x41, 10);
            assert_eq!(*(ptr as *const u8), 0x41);
            crate::sysdeps::avb_free(ptr);
        }

        let ptr2 = avb_calloc(20);
        assert!(!ptr2.is_null());
        unsafe {
            for i in 0..20 {
                assert_eq!(*(ptr2 as *const u8).add(i), 0);
            }
            crate::sysdeps::avb_free(ptr2);
        }
    }

    #[test]
    fn test_avb_strdup() {
        let original = b"duplicate me!\0".as_ptr() as *const core::ffi::c_char;
        let dup = unsafe { avb_strdup(original) };
        assert!(!dup.is_null());
        unsafe {
            let dup_cstr = CStr::from_ptr(dup);
            assert_eq!(dup_cstr.to_bytes(), b"duplicate me!");
            crate::sysdeps::avb_free(dup as *mut core::ffi::c_void);
        }
    }

    #[test]
    fn test_avb_strdupv() {
        unsafe {
            let s1 = b"Hello \0".as_ptr() as *const core::ffi::c_char;
            let s2 = b"world \0".as_ptr() as *const core::ffi::c_char;
            let s3 = b"of Rust!\0".as_ptr() as *const core::ffi::c_char;
            let rest = [s2, s3];

            let dup = rust_avb_strdupv(s1, rest.as_ptr(), rest.len());
            assert!(!dup.is_null());
            let dup_cstr = CStr::from_ptr(dup);
            assert_eq!(dup_cstr.to_bytes(), b"Hello world of Rust!");
            crate::sysdeps::avb_free(dup as *mut core::ffi::c_void);
        }
    }

    #[test]
    fn test_avb_strstr() {
        let haystack = b"abcdefg\0".as_ptr() as *const core::ffi::c_char;
        let needle1 = b"cde\0".as_ptr() as *const core::ffi::c_char;
        let needle2 = b"xyz\0".as_ptr() as *const core::ffi::c_char;
        let needle3 = b"\0".as_ptr() as *const core::ffi::c_char;

        let res1 = unsafe { avb_strstr(haystack, needle1) };
        assert!(!res1.is_null());
        unsafe {
            assert_eq!(CStr::from_ptr(res1).to_bytes(), b"cdefg");
        }

        let res2 = unsafe { avb_strstr(haystack, needle2) };
        assert!(res2.is_null());

        let res3 = unsafe { avb_strstr(haystack, needle3) };
        assert_eq!(res3, haystack);
    }

    #[test]
    fn test_avb_strv_find_str() {
        let strings_data = [
            b"apple\0".as_ptr() as *const core::ffi::c_char,
            b"banana\0".as_ptr() as *const core::ffi::c_char,
            b"cherry\0".as_ptr() as *const core::ffi::c_char,
            core::ptr::null(),
        ];
        let strings = strings_data.as_ptr();

        let query1 = b"banana\0".as_ptr() as *const core::ffi::c_char;
        let res1 = unsafe { avb_strv_find_str(strings, query1, 6) };
        assert!(!res1.is_null());
        unsafe {
            assert_eq!(CStr::from_ptr(res1).to_bytes(), b"banana");
        }

        let query2 = b"grape\0".as_ptr() as *const core::ffi::c_char;
        let res2 = unsafe { avb_strv_find_str(strings, query2, 5) };
        assert!(res2.is_null());
    }

    #[test]
    fn test_avb_str_concat() {
        let mut buf = [0 as core::ffi::c_char; 20];
        let str1 = b"hello \0".as_ptr() as *const core::ffi::c_char;
        let str2 = b"world\0".as_ptr() as *const core::ffi::c_char;

        assert!(unsafe { avb_str_concat(buf.as_mut_ptr(), 20, str1, 6, str2, 5) });
        unsafe {
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"hello world");
        }

        assert!(unsafe { !avb_str_concat(buf.as_mut_ptr(), 10, str1, 6, str2, 5) });
    }

    #[test]
    fn test_avb_basename() {
        let path1 = b"/usr/local/bin/rustc\0".as_ptr() as *const core::ffi::c_char;
        let path2 = b"rustc\0".as_ptr() as *const core::ffi::c_char;
        let path3 = b"/\0".as_ptr() as *const core::ffi::c_char;

        unsafe {
            assert_eq!(CStr::from_ptr(avb_basename(path1)).to_bytes(), b"rustc");
            assert_eq!(CStr::from_ptr(avb_basename(path2)).to_bytes(), b"rustc");
            assert_eq!(CStr::from_ptr(avb_basename(path3)).to_bytes(), b"/");
        }
    }

    #[test]
    fn test_avb_uppercase() {
        let mut data = *b"Hello World 123!\0";
        let ptr = data.as_mut_ptr() as *mut core::ffi::c_char;
        unsafe { avb_uppercase(ptr) };
        unsafe {
            assert_eq!(CStr::from_ptr(ptr).to_bytes(), b"HELLO WORLD 123!");
        }
    }

    #[test]
    fn test_avb_bin2hex() {
        let bin = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hex = unsafe { avb_bin2hex(bin.as_ptr(), bin.len()) };
        assert!(!hex.is_null());
        unsafe {
            assert_eq!(CStr::from_ptr(hex).to_bytes(), b"0123456789abcdef");
            crate::sysdeps::avb_free(hex as *mut core::ffi::c_void);
        }
    }

    #[test]
    fn test_avb_uint64_to_base10() {
        let mut digits = [0 as core::ffi::c_char; AVB_MAX_DIGITS_UINT64];
        let len = unsafe { avb_uint64_to_base10(1234567890, digits.as_mut_ptr()) };
        assert_eq!(len, 10);
        unsafe {
            assert_eq!(CStr::from_ptr(digits.as_ptr()).to_bytes(), b"1234567890");
        }
    }

    #[test]
    fn test_avb_safe_memcmp() {
        let a = b"abc";
        let b = b"abc";
        let c = b"abd";

        assert_eq!(
            unsafe {
                avb_safe_memcmp(
                    a.as_ptr() as *const core::ffi::c_void,
                    b.as_ptr() as *const core::ffi::c_void,
                    3,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                avb_safe_memcmp(
                    a.as_ptr() as *const core::ffi::c_void,
                    c.as_ptr() as *const core::ffi::c_void,
                    3,
                )
            },
            1
        );
    }

    #[test]
    fn test_aligned_allocator() {
        use crate::AvbAllocator;
        use core::alloc::GlobalAlloc;
        use core::alloc::Layout;

        // Try standard word alignment
        let layout_word = Layout::from_size_align(16, core::mem::size_of::<usize>()).unwrap();
        let ptr_word = unsafe { AvbAllocator.alloc(layout_word) };
        assert!(!ptr_word.is_null());
        assert_eq!(ptr_word as usize % layout_word.align(), 0);
        unsafe { AvbAllocator.dealloc(ptr_word, layout_word) };

        // Try over-alignment (e.g. 64 bytes)
        let layout_align = Layout::from_size_align(32, 64).unwrap();
        let ptr_align = unsafe { AvbAllocator.alloc(layout_align) };
        assert!(!ptr_align.is_null());
        assert_eq!(ptr_align as usize % 64, 0);
        unsafe { AvbAllocator.dealloc(ptr_align, layout_align) };
    }

    #[test]
    fn test_avb_replace() {
        unsafe {
            let str_val =
                b"$(FOO) blah bah $(FOO $(FOO) blah\0".as_ptr() as *const core::ffi::c_char;
            let search = b"$(FOO)\0".as_ptr() as *const core::ffi::c_char;
            let replace = b"OK\0".as_ptr() as *const core::ffi::c_char;
            let res = avb_replace(str_val, search, replace);
            assert!(!res.is_null());
            assert_eq!(CStr::from_ptr(res).to_bytes(), b"OK blah bah $(FOO OK blah");
            crate::sysdeps::avb_free(res as *mut core::ffi::c_void);

            // test search not found
            let search_not_found = b"$(BAR)\0".as_ptr() as *const core::ffi::c_char;
            let res2 = avb_replace(str_val, search_not_found, replace);
            assert!(!res2.is_null());
            assert_eq!(
                CStr::from_ptr(res2).to_bytes(),
                b"$(FOO) blah bah $(FOO $(FOO) blah"
            );
            crate::sysdeps::avb_free(res2 as *mut core::ffi::c_void);

            // test empty search
            let empty_search = b"\0".as_ptr() as *const core::ffi::c_char;
            let res3 = avb_replace(str_val, empty_search, replace);
            assert!(!res3.is_null());
            assert_eq!(
                CStr::from_ptr(res3).to_bytes(),
                b"$(FOO) blah bah $(FOO $(FOO) blah"
            );
            crate::sysdeps::avb_free(res3 as *mut core::ffi::c_void);
        }
    }

    #[test]
    fn test_avb_validate_utf8() {
        unsafe {
            let valid = b"hello world";
            assert!(avb_validate_utf8(valid.as_ptr(), valid.len()));

            let invalid = b"hello \xff world";
            assert!(!avb_validate_utf8(invalid.as_ptr(), invalid.len()));

            let empty = b"";
            assert!(avb_validate_utf8(empty.as_ptr(), empty.len()));
            assert!(avb_validate_utf8(core::ptr::null(), 0));
            assert!(!avb_validate_utf8(core::ptr::null(), 5));
        }
    }

    #[test]
    fn test_avb_bin2hex_null_zero() {
        unsafe {
            // C compatibility: avb_bin2hex(NULL, 0) returns an empty string pointer ("")
            let hex = avb_bin2hex(core::ptr::null(), 0);
            assert!(!hex.is_null());
            assert_eq!(CStr::from_ptr(hex).to_bytes(), b"");
            crate::sysdeps::avb_free(hex as *mut core::ffi::c_void);

            // NULL input with non-zero length returns NULL
            let hex2 = avb_bin2hex(core::ptr::null(), 5);
            assert!(hex2.is_null());
        }
    }

    #[test]
    fn test_avb_replace_non_utf8() {
        unsafe {
            let str_val = b"hello \xff\xfe world\0".as_ptr() as *const core::ffi::c_char;
            let search = b"\xff\xfe\0".as_ptr() as *const core::ffi::c_char;
            let replace = b"\xaa\xbb\0".as_ptr() as *const core::ffi::c_char;
            let res = avb_replace(str_val, search, replace);
            assert!(!res.is_null());
            assert_eq!(CStr::from_ptr(res).to_bytes(), b"hello \xaa\xbb world");
            crate::sysdeps::avb_free(res as *mut core::ffi::c_void);
        }
    }

    #[test]
    fn test_aligned_allocator_overflow() {
        use crate::AvbAllocator;
        use core::alloc::GlobalAlloc;
        use core::alloc::Layout;

        #[allow(dead_code)]
        struct LayoutRepr {
            size: usize,
            align: core::num::NonZeroUsize,
        }

        let repr = LayoutRepr {
            size: usize::MAX - 8,
            align: core::num::NonZeroUsize::new(16).unwrap(),
        };

        let layout: Layout = unsafe { core::mem::transmute(repr) };
        let ptr = unsafe { AvbAllocator.alloc(layout) };
        assert!(ptr.is_null());
    }
}
