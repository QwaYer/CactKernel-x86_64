# drivers/tty — virtual terminals and line discipline

The Unix-style VT layer: `/dev/tty1..N` allocated on demand up to `TTY_MAX_VT`,
each with `termios` + line discipline (canonical/raw) and a replay ring; `/dev/tty0`
is an alias for the active VT (as on Linux).

**Language / build:** C · meson directory `Cact/drivers/tty`.

## Responsibility

- Allocate and register VTs on demand (`tty_alloc()`), never hardcoded by devfs.
- Track the active VT and the console **foreground process group**; support
  `Alt+F<n>` switching.
- Queue a VT switch from interrupt context and perform it later in process
  context (`tty_activate_deferred()` → the console task), so a keystroke IRQ
  never registers a device node.
- Keep per-VT input queues (a keystroke lands on whichever VT is active).
- Per-task **controlling terminal** (`tty_get_ctty()`/`tty_set_ctty()`), keyed by
  pid because the process metadata block is shared with Rust.

## Layout

| Path | Role |
|------|------|
| `tty.c` | VT allocation, activate/switch, read/write/ioctl, line discipline |
| `tty.h` | constants (`TTY_MAX_VT` 63, `TTY_OUTBUF` 4096) and the API |

## Interfaces

- **Exports:** `tty_init()`, `tty_alloc()`/`tty_free()`/`tty_activate()`,
  `tty_activate_deferred()`, `tty_console_task_init()`,
  `tty_read`/`tty_write`/`tty_ioctl`, `tty_input()`, `tty_get_ctty()`/
  `tty_set_ctty()`/`tty_clear_ctty()`.
- **ioctl:** `CACT_TTYCTL_*` (`0x3D00`) on `/dev/ttyN` — VT activate/state/ctty,
  console foreground pgrp.

## Dependencies

- **Calls into:** `drivers/video` (console rendering), `proc/sched` (console
  task), `kernel/core` (`console_on_write`, `terminal_winsize`).
- **Called by:** `fs/vfs/devfs` (`tty_init()`), the keyboard path.

## State & gaps

- VTs are dynamic: the count is not fixed at boot, and `/dev/tty0` is always an
  alias, never a terminal of its own. There is no automated test coverage for the
  VT/PTY layer (see `ROADMAP.md`).
