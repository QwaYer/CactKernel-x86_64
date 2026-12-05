# fs/epoll — readiness multiplexing

A `/dev/epoll` factory returning an fd that multiplexes the readiness of other
fds. It is level-triggered and built over the kernel's `poll` machinery.

**Language / build:** C · meson directory `Cact/fs/epoll`.

## Responsibility

- Create an epoll fd (`epoll_create_vnode`).
- Handle `EPOLL_CTL_ADD`/`MOD`/`DEL` and `EPOLL_WAIT` on the node's own ioctl,
  reporting ready fds.

## Layout

| Path | Role |
|------|------|
| `epoll.c` | the epoll node, interest list, wait loop |
| `epoll.h` | `epoll_create_vnode()` |

## Interfaces

- **ioctl:** `CACT_EPOLLCTL_*` (`0x3C00`) on `/dev/epoll` — `epoll_create`,
  `EPOLL_CTL`, `EPOLL_WAIT`.

## Dependencies

- **Calls into:** `fs/rust_vfs` (node), the poll machinery (per-fd `.poll` ops),
  `proc/sched` (blocking wait).
- **Called by:** the syscall layer and userspace event loops (libinput, Wayland).

## State & gaps

- Level-triggered only (no edge-triggered mode); readiness comes from each
  watched node's `.poll` op, so a node that reports real readiness
  (`POLLIN`/`POLLOUT`/`POLLHUP`) is what makes epoll useful.
