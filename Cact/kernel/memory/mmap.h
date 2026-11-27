/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#ifndef MMAP_H
#define MMAP_H

#include <stdint.h>
#include "memory.h"

#define PROT_NONE   0x0
#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define PROT_EXEC   0x4

#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANON        0x20
#define MAP_ANONYMOUS   MAP_ANON

#define MAP_FAILED      ((void*)-1)

/* mmap window.  The identity map is now confined to the boot reservation and
 * every frame is reached through the direct map (phase 5.4c), so a user mapping
 * anywhere in the user half is safe — these bounds are a layout choice, not a
 * shadowing constraint.  The window starts at 0x80000000 and runs to
 * MMAP_LIMIT; the SHM window and the user stack live in the upper part of that
 * range. */
#define MMAP_BASE       0x80000000u
#define MMAP_LIMIT      0xBF000000u

#define MMAP_MAX_REGIONS  256

typedef struct mmap_region {
    uint64_t  base;
    uint64_t  length;
    uint32_t  flags;
    uint32_t  prot;
    int       fd;
    uint64_t  file_off;
    uint8_t   is_used;
    int       shobj;   /* memfd backing object handle for MAP_SHARED, else 0 */
} mmap_region_t;

typedef struct mmap_table {
    mmap_region_t regions[MMAP_MAX_REGIONS];
} mmap_table_t;

/* 256 regions of 48 bytes; must match `MmapTable` in
 * sync/src/kernel_types.rs, whose own assert pins the same size. */
_Static_assert(sizeof(mmap_table_t) == MMAP_MAX_REGIONS * 48u,
               "mmap_table_t must match MmapTable in kernel_types.rs");

void           mmap_table_init(mmap_table_t* tbl);
void           mmap_table_clone(mmap_table_t* src, mmap_table_t* dst,
                                uint64_t* src_pd, uint64_t* dst_pd);
void           mmap_table_free(mmap_table_t* tbl, uint64_t* pd);
void*          do_mmap(uint64_t* pd, mmap_table_t* tbl,
                       uint64_t hint, uint64_t length,
                       int prot, int flags, int fd, uint64_t offset);
int            do_munmap(uint64_t* pd, mmap_table_t* tbl,
                         uint64_t addr, uint64_t length);
int            do_mprotect(uint64_t* pd, mmap_table_t* tbl,
                           uint64_t addr, uint64_t length, int prot,
                           uint64_t brk_start, uint64_t brk_end);
mmap_region_t* mmap_find_region(mmap_table_t* tbl, uint64_t addr);
void           mmap_print_regions(const mmap_table_t* tbl);


typedef struct {
    uint64_t addr;
    uint64_t length;
    int      prot;
    int      flags;
    int      fd;
    uint64_t offset;
} mmap_args_t;

#endif