# kernel/sync — locking and sleeping primitives

The kernel's synchronisation primitives: IRQ-safe spinlocks, sleeping mutexes
and counting semaphores. Originally a small C set, the implementation moved to
the Rust crate `cact_sync`; `sync.h` remains the C ABI.

**Language / build:** C header (`sync.h`) + Rust crate `cact_sync`
(`kernel/sync`) · meson directory `Cact/kernel/sync`.

## Responsibility

- Provide `irq_spinlock_t` (save/restore `IF` around the critical section) used
  by the scheduler, VFS and drivers.
- Provide sleeping mutexes and counting semaphores for paths that may block on
  semaphores while holding no spinlock (e.g. storage I/O at boot).
- Be the scheduler boundary: a sleeping primitive parks the current task through
  `sched_link.rs` instead of spinning.

## Layout

| Path | Role |
|------|------|
| `sync.h` | the C ABI (`irq_spinlock_t`, mutex/semaphore prototypes) |
| `src/lib.rs` | crate root |
| `src/spinlock.rs` | IRQ-safe spinlock |
| `src/mutex.rs` | sleeping mutex |
| `src/semaphore.rs` | counting semaphore |
| `src/sched_link.rs` | park/wake bridge into the scheduler |
| `src/task_abi.rs`, `src/kernel_types.rs` | shared type/task ABIs |

## Interfaces

- **Exports (C ABI):** the `sync.h` primitives; Rust crates call the safe
  functions directly.
- The crate is `#![forbid(unsafe_code)]` — the unsafe it needs lives in
  `kernel_rust`.

## Dependencies

- **Calls into:** `kernel_rust`.
- **Called by:** `cact_mm`, `sched`, `cact_vfs`, `cact_drm`, `cact80211`, and C
  subsystems that need an IRQ-safe lock.

## State & gaps

- `kernel/sync/sync.h` is the compatibility surface; new C callers should prefer
  the locking helpers a subsystem already exposes rather than re-implementing a
  spinlock.
