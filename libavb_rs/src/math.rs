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

//! Checked math operations and endianness conversions.

/// Converts a 16-bit unsigned integer from big-endian to host byte order.
#[no_mangle]
pub extern "C" fn avb_be16toh(in_val: u16) -> u16 {
    u16::from_be(in_val)
}

/// Converts a 16-bit unsigned integer from host to big-endian byte order.
#[no_mangle]
pub extern "C" fn avb_htobe16(in_val: u16) -> u16 {
    in_val.to_be()
}


/// Adds `value_to_add` to `value` with overflow protection.
/// Returns false if overflow occurs, true otherwise.
/// Modifies the value even on overflow.
#[no_mangle]
pub unsafe extern "C" fn avb_safe_add_to(value: *mut u64, value_to_add: u64) -> bool {
    if value.is_null() {
        return false;
    }
    unsafe {
        let original = *value;
        let (sum, overflow) = original.overflowing_add(value_to_add);
        *value = sum;
        if overflow {
            crate::avb_error!("Overflow when adding values.\n");
        }
        !overflow
    }
}

/// Adds `a` and `b` with overflow protection, returning result in `out_result`.
/// `out_result` can be NULL if only checking for overflow.
#[no_mangle]
pub unsafe extern "C" fn avb_safe_add(out_result: *mut u64, a: u64, b: u64) -> bool {
    let mut dummy: u64 = 0;
    let res_ptr = if out_result.is_null() {
        &mut dummy as *mut u64
    } else {
        out_result
    };
    unsafe {
        *res_ptr = a;
        avb_safe_add_to(res_ptr, b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{avb_be32toh, avb_be64toh, avb_htobe32, avb_htobe64};

    #[test]
    fn test_endian_conversions() {
        let val16 = 0x1234u16;
        let be16 = avb_htobe16(val16);
        assert_eq!(avb_be16toh(be16), val16);

        let val32 = 0x12345678u32;
        let be32 = avb_htobe32(val32);
        assert_eq!(avb_be32toh(be32), val32);

        let val64 = 0x123456789abcdef0u64;
        let be64 = avb_htobe64(val64);
        assert_eq!(avb_be64toh(be64), val64);
    }

    #[test]
    fn test_avb_safe_add() {
        let mut result = 0u64;

        // No overflow
        assert!(unsafe { avb_safe_add(&mut result, 10, 20) });
        assert_eq!(result, 30);

        // Overflow
        assert!(unsafe { !avb_safe_add(&mut result, u64::MAX, 1) });
        assert_eq!(result, 0); // wrapping add makes it 0

        // NULL out_result (just checking overflow)
        assert!(unsafe { avb_safe_add(core::ptr::null_mut(), 10, 20) });
        assert!(unsafe { !avb_safe_add(core::ptr::null_mut(), u64::MAX, 1) });
    }

    #[test]
    fn test_avb_safe_add_to() {
        let mut val = 10u64;
        assert!(unsafe { avb_safe_add_to(&mut val, 20) });
        assert_eq!(val, 30);

        assert!(unsafe { !avb_safe_add_to(&mut val, u64::MAX) });
        assert_eq!(val, 29); // wrapping addition: 30 + u64::MAX = 29
    }
}
