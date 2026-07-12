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

//! CRC32 implementation using bit reversal.

/// Calculates the CRC-32 for data in `buf` of size `buf_size`.
#[no_mangle]
pub unsafe extern "C" fn avb_crc32(buf: *const u8, buf_size: usize) -> u32 {
    if buf.is_null() {
        return 0;
    }
    let mut crc: u32 = 0xFFFFFFFF;
    unsafe {
        for i in 0..buf_size {
            let b = *buf.add(i);
            crc ^= (b.reverse_bits() as u32) << 24;
            for _ in 0..8 {
                if (crc & 0x80000000) != 0 {
                    crc = (crc << 1) ^ 0x04C11DB7;
                } else {
                    crc <<= 1;
                }
            }
        }
    }
    (!crc).reverse_bits()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_avb_crc32() {
        assert_eq!(unsafe { avb_crc32(core::ptr::null(), 0) }, 0);

        let empty = b"";
        assert_eq!(unsafe { avb_crc32(empty.as_ptr(), empty.len()) }, 0);

        let data1 = b"a";
        assert_eq!(
            unsafe { avb_crc32(data1.as_ptr(), data1.len()) },
            0xe8b7be43
        );

        let data2 = b"123456789";
        assert_eq!(
            unsafe { avb_crc32(data2.as_ptr(), data2.len()) },
            0xcbf43926
        );

        let data3 = b"abc";
        assert_eq!(
            unsafe { avb_crc32(data3.as_ptr(), data3.len()) },
            0x352441c2
        );
    }
}
