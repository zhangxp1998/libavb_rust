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

#include <stdarg.h>
#include <stddef.h>

// Forward declarations of the stable Rust FFI helper functions.
char* rust_avb_strdupv(const char* first, const char** rest, size_t rest_count);
void rust_avb_printv(const char* first, const char** rest, size_t rest_count);

char* avb_strdupv(const char* first, ...) {
    if (first == NULL) {
        return NULL;
    }

    const char* args[32];
    size_t count = 0;

    va_list ap;
    va_start(ap, first);
    while (count < 32) {
        const char* arg = va_arg(ap, const char*);
        if (arg == NULL) {
            break;
        }
        args[count++] = arg;
    }
    va_end(ap);

    return rust_avb_strdupv(first, args, count);
}

void avb_printv(const char* first, ...) {
    if (first == NULL) {
        return;
    }

    const char* args[32];
    size_t count = 0;

    va_list ap;
    va_start(ap, first);
    while (count < 32) {
        const char* arg = va_arg(ap, const char*);
        if (arg == NULL) {
            break;
        }
        args[count++] = arg;
    }
    va_end(ap);

    rust_avb_printv(first, args, count);
}

#include <string.h>

void* avb_memcpy(void* dest, const void* src, size_t n) {
    return memcpy(dest, src, n);
}

void* avb_memset(void* dest, int c, size_t n) {
    return memset(dest, c, n);
}

