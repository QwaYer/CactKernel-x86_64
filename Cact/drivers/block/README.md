# drivers/block — block device layer, page cache and zram

The generic block layer: a registry of whole disks and their partitions, a
shared page cache, and a RAM-backed compressed block device (`zram`) used as
swap backing.

**Language / build:** C · meson directory `Cact/drivers/block` (subdirs
`blkdev/`, `pagecache/`, `zram/`). The actual storage controllers (**AHCI**,
**NVMe**) ship out-of-tree as `.cctk` modules.

## Responsibility

- **blkdev** — one table of `BLKDEV_MAX_DISKS` (8) whole disks, each with up to
  `BLKDEV_PARTS_PER_DISK` (16) partitions. 64-bit LBAs throughout. Whole disks
  are registered by storage kmods (`register_blkdev`); the partition layer probes
  **MBR/GPT** labels (`part.c`).
- **pagecache** — the shared file page cache that filesystems and modules use.
- **zram** — a RAM-backed block device with optional whole-page I/O
  (`blkdev_set_page_ops`), so swap reads/writes a page in one call; it is marked
  a non-boot candidate so it never displaces the root disk.
- Provide `/dev/disk/by-id/<ident>` links from a driver-supplied identity.

## Layout

| Path | Role |
|------|------|
| `blkdev/blkdev.c/.h` | device registry, sector and page I/O |
| `blkdev/part.c/.h` | MBR/GPT partition scan |
| `pagecache/pagecache.c/.h` | shared page cache |
| `zram/zram.c/.h` | compressed RAM block device |

## Interfaces

- **Exports:** `blkdev_init()`, `register_blkdev()`/`unregister_blkdev()`,
  `blkdev_read`/`blkdev_write` (+ `_page`), `blkdev_add_partition()`,
  `blkdev_find`/`blkdev_by_id`, `blkdev_set_probe_hook()`, `blkdev_set_ident()`;
  page-cache entry points.
- **ABI for modules:** `blkdev.h` (the storage kmod contract); a disk is limited
  only by what its driver reports (`BLKDEV_MAX_LBA` is a sanity sentinel).

## Dependencies

- **Calls into:** `cact_mm` (buffers), `fs/rust_vfs` (page cache users),
  `proc/sched` (I/O completion waits).
- **Called by:** `kernel/core` (boot phase B step 10), `fs/*`, `swap`.

## State & gaps

- Swap is **opt-in**: the partition layer attaches an MBR type-`0x82` or a
  Linux-swap-GUID GPT partition during its scan; with no swap partition nothing
  reaches the block layer.
- The block layer itself is in-tree; the AHCI/NVMe drivers are `.cctk`
  (`AHCI-for-Cact-x86_64` / `NVMe-for-Cact-x86_64`).
