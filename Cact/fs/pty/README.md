# fs/pty — pseudo-terminals

Pseudo-terminal support: `/dev/ptmx` (master) and `/dev/pts/<n>` (slaves), used
by the shell, terminal emulators and `cactsole`.

**Language / build:** C · meson directory `Cact/fs/pty`.

## Responsibility

- Provide the master/slave pair: opening `/dev/ptmx` allocates a slave and
  returns the master fd; the slave appears as `/dev/pts/<n>`.
- Track slave locking and hand the slave number back through the ioctl.

## Layout

| Path | Role |
|------|------|
| `pty.c` | master/slave allocation, data path, lock state |
| `pty.h` | the pty API |

## Interfaces

- **ioctl:** `CACT_PTYCTL_*` (`0x3E00`) on `/dev/ptmx` — pts number, slave lock.

## Dependencies

- **Calls into:** `drivers/tty` (line discipline), `fs/rust_vfs`/`fs/vfs`
  (nodes), `proc/sched` (blocking).
- **Called by:** the syscall layer and userspace terminal programs.

## State & gaps

- The VT/PTY layer has **no automated test coverage** (see `ROADMAP.md`).
