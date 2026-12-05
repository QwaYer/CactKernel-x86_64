/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#ifndef INITFS_MODBLOB_H
#define INITFS_MODBLOB_H

#include <stdint.h>

/* Initialise the module table from the localbinrepo image GRUB loaded as a
 * multiboot2 module.  The image is served *in place* out of the reserved module
 * RAM — there is no size limit and no .bss copy (the copy that used to live here
 * capped the image at 24 MiB).  It is addressed through the kernel direct map,
 * which is the same VA under the bootstrap page tables and the real map
 * init_paging() installs, so pointers handed out here stay valid for the boot.
 * Returns 0 on success, negative on bad/missing image. */
int initfs_modblob_load(uint32_t phys_addr, uint32_t size);

/* Lookup a module image by canonical path (e.g. "/usr/lib/modules/ahci.cctk").
 * On hit, *out_data points into the image and *out_size is the payload size.
 * Returns 0 on hit, -1 on miss. */
int initfs_modblob_get(const char *path, const uint8_t **out_data,
                       uint32_t *out_size);

int initfs_modblob_count(void);
int initfs_modblob_at(int idx, const char **out_path,
                      const uint8_t **out_data, uint32_t *out_size);

#endif
