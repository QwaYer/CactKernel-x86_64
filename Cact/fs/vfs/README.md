# fs/vfs — C filesystems and the localbinrepo overlay

The C-side filesystem set: the devfs/procfs/tmpfs/mntfs/… implementations, and
the synthesized **localbinrepo overlay** that mounts the boot archive's tree on
top of the root filesystem.

**Language / build:** C · meson directory `Cact/fs/vfs` (subdirs `binfs/`,
`sbinfs/`, `libfs/`, `usrfs/`, `varfs/`, `devfs/`, `procfs/`, `mntfs/`,
`etcfs/`, `tmpfs/`, `vfsdev/`).

## Responsibility

- Provide the C filesystem implementations over the VFS core (`fs/rust_vfs`).
- Build the **binfs / sbinfs / libfs / usrfs** mounts, each overlaying files
  from the `localbinrepo` archive on top of ext4; bare `/bin`, `/sbin`, `/lib`
  are symlinks into `/usr`.
- `localbinrepo_tree.c` synthesizes the archive's directory hierarchy.
- `mntfs` parses the mount table and mounts ext4 at boot; with no filesystem
  module it falls back to a **virtual nodisk root**.
- `fs_mod.c` is the filesystem-module glue.

## Layout

| Path | Role |
|------|------|
| `vfs.h`, `vfs_internal.h` | the C VFS ABI and internals |
| `localbinrepo_tree.c/.h` | archive → directory tree synthesis |
| `fs_mod.c/.h` | filesystem module registration |
| `devfs/` | device nodes as VFS files (incl. the `/dev/<name>` singletons) |
| `procfs/` | `/proc` (`procfs.c`, `procfs_proc.c`, `procfs_std.c`) |
| `mntfs/` | user-visible mount table + auto-mount policy at boot |
| `etcfs/` | passwd-like uid ↔ name mapping |
| `tmpfs/` | RAM-backed files |
| `binfs/ sbinfs/ libfs/ usrfs/ varfs/` | the localbinrepo-overlay mounts |
| `vfsdev/` | block-device nodes (`/dev/disk/by-id`, 64-bit size) |

## Interfaces

- **Exports:** `vfs_init()`, the per-filesystem init/ops, and the dir-op ioctls
  (`CACT_DIRCTL_*`) the C filesystems implement.
- **Symlinks:** `/bin`→`/usr/bin`, `/sbin`→`/usr/sbin`, `/lib`→`/usr/lib`.

## Dependencies

- **Calls into:** `fs/rust_vfs` (core), `drivers/initfs` (archive), `drivers/block`
  (ext4 volume), `kernel/core`.
- **Called by:** `kernel/core` (boot phases B/C), `proc/sched` (path lookups).

## State & gaps

- ext4 is an out-of-tree `.cctk`; without it the kernel still boots to
  `/usr/bin/init` on the virtual nodisk root.
