# fs/memfd — anonymous memory files

A thin C VFS-node wrapper around the kernel's `memfd_create(2)`-style object.
The **backing storage** (page array, size, refcounts, locks, seals) is owned by
the Rust `cact_mm` crate (`kernel/memory/rust_mm/src/process/memfd.rs`); this
directory exposes the FFI surface and the C VFS glue.

**Language / build:** C (`memfd.c/.h`) + Rust backing in `cact_mm` · meson
directory `Cact/fs/memfd`.

## Responsibility

- Wrap a memfd handle in a `vfs_node_t` reachable through
  `read`/`write`/`ftruncate`/`mmap` on a normal fd.
- Support seals (`F_ADD_SEALS`/`F_GET_SEALS`) enforced by truncate/write, and
  `CACT_MFD_ALLOW_SEALING`.
- Expose `memfd_get_page()` — a direct-map pointer to a page's frame, used by
  subsystems that share an object without copying (**DRM GEM buffers**).

## Layout

| Path | Role |
|------|------|
| `memfd.h` | FFI surface (`memfd_*`), seals, `memfd_get_page`, VFS glue |
| `memfd.c` | the `vfs_node` wrapper and the `/dev/memfd` factory |

## Interfaces

- **ioctl:** `CACT_MEMFDCTL_*` (`0x3800`) on `/dev/memfd` — `memfd_create`.
- **Exports:** `memfd_create_vnode()`, `memfd_vnode_from_handle()` (wrap an
  existing handle — used by DRM PRIME export), `memfd_node_handle()`,
  `memfd_fd_handle()`, plus the Rust `memfd_*` FFI.

## Dependencies

- **Calls into:** `cact_mm` (storage, seals), `fs/rust_vfs` (node).
- **Called by:** the syscall layer, `drivers/gpu` (GEM/PRIME).

## State & gaps

- No fixed page cap: an object is bounded by free RAM
  (`MEMFD_PAGES_MAX = PMM_MAX_ADDR / PAGE_SIZE`), not the retired 1024-page
  limit.
