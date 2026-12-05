# fs/rust_vfs — VFS core (Rust)

The virtual filesystem core: the `file` object, the dentry cache, superblock and
ops tables, the generic page cache and the pipe implementation. It is the Rust
crate `cact_vfs`.

**Language / build:** Rust crate `cact_vfs` · meson directory `Cact/fs/rust_vfs`.

## Responsibility

- Define `struct file` and the fd table integration used by the syscall layer.
- Keep the **dentry cache** and superblock/ops structures a filesystem plugs in.
- Provide the **generic page cache** shared by filesystems.
- Implement **pipe** (the userspace-visible pipe lives here; the C node merely
  registers it — see `fs/pipe`).
- Expose the C ABI the rest of the kernel calls (`abi.rs`).

## Layout

| Path | Role |
|------|------|
| `src/vfs.rs`, `src/vfs_pure.rs` | VFS core and the pure/testable half |
| `src/file.rs` | `struct file` and per-fd state |
| `src/dcache.rs` | dentry cache |
| `src/sb.rs`, `src/ops.rs` | superblock and filesystem ops tables |
| `src/addr.rs` | path/address helpers |
| `src/pipe.rs` | pipe implementation |
| `src/abi.rs` | the C ABI surface |

## Interfaces

- **Exports (C ABI):** the VFS entry points the syscall dispatcher and C
  filesystems call; page-cache and `struct file` operations.
- **Contract:** a filesystem implements the `ops` the VFS requires; C
  filesystems live in `fs/vfs`.

## Dependencies

- **Calls into:** `cact_sync`, `cact_mm`, `kernel_rust`.
- **Called by:** `kernel/core` (syscall dispatch), `fs/vfs` (C filesystems),
  `fs/*` fd-type singletons.

## State & gaps

- The crate is `#![forbid(unsafe_code)]` — its C-facing unsafe lives in
  `kernel_rust`. Up to `VFS_MOUNT_MAX` (32) mounts; symlink resolution has
  `ELOOP` detection.
