# kernel/core — boot, exceptions, syscall dispatch, console

The kernel's C/NASM entry layer: it parses the Multiboot2 record, runs the
three-phase boot, installs the IDT and the fast-syscall MSRs, dispatches the
15 core traps and every VFS-node ioctl, and owns the framebuffer/serial console
and the kernel log.

**Language / build:** C + NASM · meson directory `Cact/kernel/core` (includes
`syscall/` and `kern_ver/`).

## Responsibility

- Parse the Multiboot2 tag list into `multiboot_info_t` / `mb2_mmap_table_t`.
- Run boot phase A (`init()`), phase B (`kernel_setup_hardware()`) and phase C
  (the `kernel_bootstrap_main` thread).
- Own the IDT gates and the exception/IRQ/device-ISR stubs.
- Dispatch `SYSCALL`/`SYSRET` traps and relay ioctls to the VFS-node handlers.
- Provide `printk`/`pr_*` logging, the `klog` ring, `klib` string helpers and
  the COM1 serial mirror.

## Layout

| Path | Role |
|------|------|
| `kernel.c` | `init()`: magic check, Multiboot2 parse, `kernel_setup_hardware()`, `sti`, idle task |
| `kernel_boot.c` | `kernel_setup_hardware()` (phase B) and `kernel_spawn_bootstrap()` (phase C) |
| `multiboot2.c/.h` | Multiboot2 tag walk, memory map, modules, framebuffer tag |
| `kernel_exc.c` | `exception_handler()` — panic dump and ring-3 signal translation |
| `exception_stubs.asm` | per-vector exception stubs, `isr_common_stub` |
| `device_isrs.asm`, `msidev_stubs.asm` | device/IRQ and MSI stub trampolines |
| `syscall_entries.asm` | `SYSCALL`/`SYSRET` entry (`swapgs`, per-CPU stack) |
| `irqstat.c/.h`, `stack_guard.c` | IRQ statistics; kernel-stack canary |
| `klog.c/.h`, `serial.c/.h` | ring-buffer log; COM1 output |
| `klib.c/.h`, `kernel.h` | string/number helpers; shared prototypes and `pr_*` macros |
| `context.inc` | the register-push order defining `struct context_frame` |
| `syscall/` | trap dispatch (`helper.c`, `validate.c`, `mod.c`), `syscalls.h`, `ioctl_abi.h`, and the `io/`, `mem/`, `module/`, `process/`, `sock/` relay handlers |
| `kern_ver/` | `version.c` — the build-time banner (`/proc/version`, `uname`) |

## Interfaces

- **ABI headers:** `syscalls.h` (the 15 trap numbers, `SYSCALL_COUNT`) and
  `ioctl_abi.h` (every relay command and protocol struct). Both must stay
  byte-for-byte in sync with the libc's `syscall.h`.
- **Logging:** `printk`, `printk_color`, `pr_emerg`…`pr_debug`.
- **Exceptions:** `exception_handler(struct context_frame *)`, `read_cr2()`,
  `get_current_pd()`.
- **Boot:** `init()` (kernel.asm calls it), `kernel_setup_hardware()`,
  `kernel_spawn_bootstrap()`.

## Dependencies

- **Calls into:** `cpudev` (features, MSRs), `memory`/`rust_mm`, `proc`/`sched`,
  `gdt`, `idt`, every `drivers/*`, `fs/*` and `net/*` subsystem.
- **Called by:** `kernel.asm`/`gdt.asm` (entry), and all subsystems that log or
  dispatch a syscall.

## State & gaps

- The **15-trap** syscall ABI is final; the legacy `int 0x80` path is gone
  (long mode uses `SYSCALL`/`SYSRET` only). New functionality arrives as a
  VFS-node ioctl, never a new trap.
- The LAPIC timer vector is `0xFE` (not `0x20`, which the ACPI SCI claims).
