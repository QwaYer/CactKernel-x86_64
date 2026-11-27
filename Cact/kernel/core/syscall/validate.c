/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#include "validate.h"
#include "klib.h"
#include "memory.h"

// Validate that a pointer range falls entirely within one user range: the low
// user range, or the mmap window above 4 GiB.  Checks NULL, the low bound, the
// kernel's MMIO gap, integer overflow, and the range's upper bound.
int validate_user_ptr(const void* ptr, uint32_t size) {
    if (!ptr) return 0;   // NULL pointer
    return user_range_ok((uint64_t)(uintptr_t)ptr, (uint64_t)size);
}

// Validate a null-terminated userspace string.
// Every byte it is read from must be a user address, and a null terminator must
// be found within USER_STR_MAX bytes without leaving the user range.
int validate_user_str(const char* str) {
    uintptr_t addr = (uintptr_t)str;
    if (!str)                     return 0;   // NULL pointer
    if (!user_addr_ok((uint64_t)addr)) return 0;
    for (uint32_t i = 0; i < USER_STR_MAX; i++) {
        if (!user_addr_ok((uint64_t)addr + i)) return 0;  // left the user range
        if (str[i] == '\0')          return 1; // found null terminator
    }
    return 0;   // string too long or missing null terminator
}

int copy_to_user(void* dst, const void* src, uint32_t size) {
    if (!validate_user_ptr(dst, size)) return -1;
    memcpy(dst, src, size);
    return 0;
}

int copy_from_user(void* dst, const void* src, uint32_t size) {
    if (!validate_user_ptr(src, size)) return -1;
    memcpy(dst, src, size);
    return 0;
}

// Validate a user string and copy it to a kernel heap buffer.
// Returns a kmalloc'd buffer on success, NULL on failure.
// Caller must kfree() the returned buffer.
char* copy_path_from_user(const char* user_str) {
    if (!validate_user_str(user_str)) return 0;
    int len = 0;
    while (user_str[len] && len < USER_STR_MAX - 1) len++;
    char* buf = (char*)kmalloc((size_t)len + 1);
    if (!buf) return 0;
    int i;
    for (i = 0; i < len; i++) buf[i] = user_str[i];
    buf[i] = '\0';
    return buf;
}