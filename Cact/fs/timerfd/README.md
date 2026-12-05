# fs/timerfd — timer descriptors

A `/dev/timerfd` factory returning an fd backed by a periodic or one-shot
monotonic timer driven off the 100 Hz kernel tick.

**Language / build:** C · meson directory `Cact/fs/timerfd`.

## Responsibility

- Create a timer fd (`timerfd_create_vnode`) for a given clock id.
- Implement `SETTIME`/`GETTIME` on the returned node's own ioctl, and make
  `read` report expirations and `poll` report readiness.

## Layout

| Path | Role |
|------|------|
| `timerfd.c` | the timer node and the `/dev/timerfd` factory |
| `timerfd.h` | `timerfd_create_vnode()` |

## Interfaces

- **ioctl:** `CACT_TIMERFDCTL_*` (`0x3A00`) on `/dev/timerfd` —
  `timerfd_create` + `SETTIME`/`GETTIME`.

## Dependencies

- **Calls into:** `drivers/timer` (tick), `fs/rust_vfs` (node), `proc/sched`
  (blocking read/poll).
- **Called by:** the syscall layer and userspace timer users.

## State & gaps

- The timer resolution is the kernel tick (100 Hz).
