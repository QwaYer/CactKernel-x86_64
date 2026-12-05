# kernel/smp — application-processor bring-up

Wakes the non-boot cores (APs), each of which loads its per-CPU GDT/TSS and
starts dispatching tasks after the boot core releases the scheduler. Also
provides the park/resume hooks the ACPI S3 path uses.

**Language / build:** C + NASM · meson directory `Cact/kernel/smp`. The bring-up
logic itself lives in Rust (`sched/src/smp.rs`); this directory holds the C
ABI header and the real-mode trampoline.

## Responsibility

- Stage and run the AP trampoline (the one page still identity-mapped at
  `0x8000`, executed before the core can jump to the higher half).
- Hand each AP its per-CPU GDT/TSS environment.
- Gate AP task dispatch on `sched_boot_complete()` — until then the boot core
  keeps the global scheduler locks.
- Park every worker before S3 and restore it afterwards.

## Layout

| Path | Role |
|------|------|
| `trampoline.asm` | real-mode → long-mode AP trampoline staged at `0x8000` |
| `smp.h` | the C-facing ABI for the Rust bring-up |

## Interfaces

- **Exports:** `smp_init()`, `smp_self_cpu()`, `smp_cpu_online()`,
  `smp_migrate_to_master()`, `smp_suspend_workers()`, `smp_resume_workers()`.
- The INIT–SIPI sequence and the per-CPU GDT/TSS setup are implemented in
  `sched/src/smp.rs`.

## Dependencies

- **Calls into:** `gdt`, `cpudev`, `sched` (run queues, energy governor).
- **Called by:** `kernel/core` (boot phase B, step 9) and the ACPI S3 path
  (`drivers/acpi/power.c`).

## State & gaps

- `smp_suspend_workers()` returns `-1` and changes nothing when a worker is
  busy; the caller must abort the suspend. There is **no CPU-affinity API** —
  only the kernel places tasks (see `proc/sched`).
