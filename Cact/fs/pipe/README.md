# fs/pipe — `/dev/pipe` node registration

A thin C node that exposes pipe creation; the pipe itself lives in the Rust VFS
core (`fs/rust_vfs`, `src/pipe.rs`).

**Language / build:** C · meson directory `Cact/fs/pipe`.

## Responsibility

- Register `/dev/pipe` and service the pipe-creation ioctl, producing an fd pair
  backed by the VFS pipe implementation.

## Layout

| Path | Role |
|------|------|
| `pipe.h` | the pipe-node API |

## Interfaces

- **ioctl:** `CACT_PIPECTL_*` (`0x3600`) on `/dev/pipe` — `pipe` creation.

## Dependencies

- **Calls into:** `fs/rust_vfs` (the actual pipe), `fs/vfs/devfs` (node).
- **Called by:** the syscall layer (`pipe()` via the libc).

## State & gaps

- The C side is deliberately minimal — buffer management, blocking and readiness
  are in `cact_vfs`.
