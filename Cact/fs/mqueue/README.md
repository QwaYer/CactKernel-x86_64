# fs/mqueue — POSIX message queues

POSIX message queues implemented as a small filesystem mounted at `/dev/mqueue`,
where each file **is** a queue.

**Language / build:** C · meson directory `Cact/fs/mqueue`.

## Responsibility

- Map POSIX mq operations onto filesystem operations and descriptor ioctls:
  `mq_open` is open-or-create, `mq_unlink` is `unlink`, and send/receive
  (prioritised) are ioctls on the descriptor.

## Layout

| Path | Role |
|------|------|
| `mqueue.c` | the `/dev/mqueue` filesystem and the queue operations |
| `mqueue.h` | the API |

## Interfaces

- **ioctl:** `CACT_MQCTL_*` (`0x4000`) on a message-queue fd — queue init, send,
  receive, getattr/setattr, notify.

## Dependencies

- **Calls into:** `fs/rust_vfs`/`fs/vfs` (VFS registration), `cact_sync`
  (queue locking), `proc/sched` (blocking receive, signal interruption).
- **Called by:** the syscall layer via `/dev/mqueue` nodes.

## State & gaps

- The queue *is* a file: there is no separate `mq_t` object outside the VFS; the
  prioritised send/receive semantics ride the descriptor ioctls.
