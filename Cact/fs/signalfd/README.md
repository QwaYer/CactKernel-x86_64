# fs/signalfd — signal-watching descriptors

A `/dev/signalfd` factory returning an fd that reports the calling process's
pending blocked signals selected by its mask.

**Language / build:** C · meson directory `Cact/fs/signalfd`.

## Responsibility

- Create a signal fd (`signalfd_create_vnode`) for a signal mask.
- Update the mask of an existing signalfd (`CACT_SIGNALFD_SETMASK`), and make
  `read` return the delivered signals and `poll` report readiness.

## Layout

| Path | Role |
|------|------|
| `signalfd.c` | the signal node and the `/dev/signalfd` factory |
| `signalfd.h` | `signalfd_create_vnode()` |

## Interfaces

- **ioctl:** `CACT_SIGNALFDCTL_*` (`0x3B00`) on `/dev/signalfd` —
  `signalfd_create` + `SETMASK`.

## Dependencies

- **Calls into:** `proc/sched` (pending/masked signal state), `fs/rust_vfs`
  (node).
- **Called by:** the syscall layer and userspace signal loops.

## State & gaps

- The signal numbering is CactOS's own mask-bit scheme (`NSIG` 19 in
  `proc/task.h`), shared with the libc's `<signal.h>` and the Rust mirrors.
