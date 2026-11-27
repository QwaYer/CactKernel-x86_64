/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#ifndef SC_VALIDATE_H
#define SC_VALIDATE_H

#include "kernel.h"

#ifndef KERNEL_BASE
#define KERNEL_BASE      0xC0000000U
#endif
#define USER_SPACE_START 0x08000000U  /* low 128 MiB is identity-mapped kernel space */
#define USER_STR_MAX     4096

/* The mmap window sits above the kernel's low MMIO window: the low user range
 * is [USER_SPACE_START, KERNEL_BASE) and the window is [MMAP_BASE, MMAP_LIMIT),
 * with the kernel's xAPIC/PCI-hole window in the gap between them.  A user
 * pointer is valid in either range, never in the gap. */
#define MMAP_BASE        0x0000000100000000ULL   /* 4 GiB */
#define MMAP_LIMIT       0x0000600000000000ULL   /* 96 TiB */

static inline int user_addr_ok(uint64_t a) {
    return (a >= USER_SPACE_START && a < (uint64_t)KERNEL_BASE)
        || (a >= MMAP_BASE && a < MMAP_LIMIT);
}

/* The whole range [a, a+size) must lie in a single user range; a range that
 * crosses the kernel's MMIO window (or wraps) is refused. */
static inline int user_range_ok(uint64_t a, uint64_t size) {
    if (size == 0) return user_addr_ok(a);
    if (a < USER_SPACE_START) return 0;
    uint64_t end = a + size;
    if (end < a) return 0;                              /* wrap */
    if (a < (uint64_t)KERNEL_BASE) return end <= (uint64_t)KERNEL_BASE;
    if (a >= MMAP_BASE && a < MMAP_LIMIT) return end <= MMAP_LIMIT;
    return 0;
}

int validate_user_ptr(const void* ptr, uint32_t size);
int validate_user_str(const char* str);

int copy_to_user(void* dst, const void* src, uint32_t size);
int copy_from_user(void* dst, const void* src, uint32_t size);

char* copy_path_from_user(const char* user_str);

#endif 
