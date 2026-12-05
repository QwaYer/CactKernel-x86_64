# drivers/firmware — request_firmware / release_firmware

The kernel firmware loader for modules. Blobs live under `/usr/lib/firmware/`
(or `/usr/lib/`) and may be stored zstd-compressed; the loader returns a stable,
kernel-owned buffer.

**Language / build:** C · meson directory `Cact/drivers/firmware`.

## Responsibility

- Look a blob up, in order: (1) the `localbinrepo` archive the bootloader handed
  the kernel; (2) the VFS — a blob extracted there with `zstd`+`tar` or installed
  by `cactpkg`.
- Accept both an uncompressed `<name>` and a compressed `<name>.zst`, expanding
  the latter with the in-kernel zstd decompressor.
- Copy (and decompress) so the caller owns a stable buffer — the archive is
  shared with driver modules.
- Release the buffer on `release_firmware()`.

## Layout

| Path | Role |
|------|------|
| `firmware.c` | lookup (localbinrepo → VFS), `.zst` decompress, buffer ownership |
| `firmware.h` | `request_firmware()` / `release_firmware()` |

## Interfaces

- **Exports (ksym, to modules):** `request_firmware(name, &data, &len)` →
  `0`/negative; `release_firmware(data)`.

## Dependencies

- **Calls into:** `drivers/initfs` (localbinrepo), `fs/rust_vfs`/`fs/vfs` (VFS
  path), `drivers/zstd` (decompression), `cact_mm` (buffer).
- **Called by:** out-of-tree driver modules (Wi-Fi firmware, GPU blobs).

## State & gaps

- **Build-time table only**: there is no on-demand loader or workqueue, so a
  blob must be shipped in the build or already present in the VFS — this is the
  main blocker for GPU GuC/HuC/DMC firmware (see `ROADMAP.md`).
