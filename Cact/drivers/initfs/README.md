# drivers/initfs — localbinrepo staging and archive reader

Ingests the `localbinrepo` image the bootloader hands the kernel as a Multiboot2
module and serves module blobs out of it, plus a small tar reader for the
compressed `.tar.zst` archives.

**Language / build:** C · meson directory `Cact/drivers/initfs`.

## Responsibility

- **`initfs_modblob_load()`** — initialise the module table from the
  `localbinrepo` image. The image is served **in place** out of reserved module
  RAM (no size cap, no `.bss` copy — the old 24 MiB `.bss` staging is gone),
  addressed through the kernel direct map, so pointers stay valid for the boot.
- Look up a module image by canonical path
  (`/usr/lib/modules/…cctk`).
- **tarmod** — a minimal tar reader used to stream a single member out of a
  `.tar.zst` archive (e.g. `drvrepo`/`netdrvrepo`).

## Layout

| Path | Role |
|------|------|
| `initfs_modblob.c/.h` | module table load, path lookup, enumeration |
| `tarmod.c/.h` | tar member reader for the archive repos |
| `localbinrepo.h` | the archive-layout constants |

## Interfaces

- **Exports:** `initfs_modblob_load()`, `initfs_modblob_get()`,
  `initfs_modblob_count()`/`initfs_modblob_at()`; the `tarmod` reader.
- **Consumers:** `kernel/elf` module loader, `fs/vfs/{binfs,sbinfs,libfs,usrfs}`
  (the synthesized localbinrepo overlay), `drivers/firmware`.

## Dependencies

- **Calls into:** `kernel/core` (Multiboot2 modules), `cact_mm` (direct map).
- **Called by:** `kernel/core` (boot phase A, step 2).

## State & gaps

- The archive is read-only and shared with driver modules; a blob may be
  compressed (`<name>.zst`) and is expanded via `drivers/zstd` when read.
