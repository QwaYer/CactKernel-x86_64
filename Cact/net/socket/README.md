# net/socket — the socket VFS node type

Defines the kernel socket handle (`ksock_t`) and the VFS-node operations for a
socket fd. The protocol implementations live in the Rust `cact_net` crate; the
syscall relay handlers are under `kernel/core/syscall/sock/`.

**Language / build:** C header (`socket.h`) · the socket VFS node used by
`kernel/core/syscall/sock/` and `fs/rust_vfs`.

## Responsibility

- Model a kernel socket: kind (`KS_TCP`/`KS_UDP`/`KS_RAW`), protocol index,
  `shutdown` state, socket options (`SO_REUSEADDR`, `SO_KEEPALIVE`,
  `TCP_NODELAY`, `SO_ERROR`) and `O_NONBLOCK`.
- Provide the socket-node operations: `ksock_create`, `ksock_tcp_accept`,
  `ksock_shutdown`, `ksock_set_nonblock`, `ksock_bind`/`ksock_bind6`,
  `ksock_getsockname`/`ksock_getpeername` (and v6 variants).
- Carry the address-family field so the address ioctls know how to read/write a
  `sockaddr`.

## Layout

| Path | Role |
|------|------|
| `socket.h` | `ksock_t`, address-family/type/option constants, the socket-node API |

## Interfaces

- **`KSOCK_MAX`** (16) kernel socket nodes; the `nonblock` field is last because
  the Rust mirror (`cact_net` `Ksock`) pins its offset/size.
- **ioctls:** `CACT_SOCKCTL_*` (`0x3300`) and the v6 additions (`0x3310`+) on a
  socket fd.

## Dependencies

- **Calls into:** `cact_net` (the actual TCP/UDP/raw sockets), `fs/rust_vfs`
  (the VFS node).
- **Called by:** `kernel/core/syscall/sock/` (the `CACT_SOCKCTL_*` relay).

## State & gaps

- The ABI is **additive**: the v4 `CACT_SOCKCTL_*` calls are unchanged and the v6
  set was added alongside, so a binary built against the v4 ABI keeps working.
