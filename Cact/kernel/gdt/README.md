# kernel/gdt — global descriptor table, TSS and TLS

Builds the 64-bit GDT (kernel/user code and data, per-CPU TSS descriptors) and
manages the long-mode TSS, the `%fs` per-task TLS base and the per-CPU `%gs`
base used by `swapgs`.

**Language / build:** C + NASM · meson directory `Cact/kernel/gdt`.

## Responsibility

- Lay out segment descriptors plus one 16-byte TSS descriptor **per CPU**
  (`GDT_TSS_SLOT`, `GDT_TSS_SLOTS`, `MAX_CPUS`).
- Keep the long-mode TSS: `rsp0` (the ring-3 → ring-0 stack) and the IST stacks
  (`IST_DOUBLE_FAULT`, `IST_NMI`).
- Program TLS: `%fs` base through `IA32_FS_BASE` (a descriptor slot stays valid
  for the selector), and each core's `%gs` base for `swapgs`.
- Reload the GDT after S3 resume without disturbing the runtime TSS.

## Layout

| Path | Role |
|------|------|
| `gdt.c` | descriptor setup, TSS build/`write_tss`, IST, TLS/`%gs` base, `gdt_reload()` |
| `gdt.asm` | `gdt_flush()` (load GDTR, reload CS/SS) and `tss_flush()` (`LTR`) |
| `gdt.h` | structures, slot/selector macros, prototypes |

## Interfaces

- **Exports:** `init_gdt()`, `gdt_reload()`, `set_gdt_gate()`, `write_tss()`,
  `tss_set_ist()`, `gdt_write_tls()`, `gdt_write_gs_base()`, `gdt_load_fs()`,
  and the `tss_entry` / `gdt_flush()` / `tss_flush()` symbols.
- **Selectors:** `GDT_TLS_SEL` (RPL 3), `USER_CODE_SEL`/`USER_DATA_SEL` (in
  `proc/task.h`).

## Dependencies

- **Calls into:** nothing; a low-level primitive.
- **Called by:** `kernel/core` (early boot), `smp` (per-CPU GDT/TSS on APs),
  `proc/sched` (TSS `rsp0` and `%fs` on every context switch), `idt` (IST).

## State & gaps

- Long mode has no hardware task switching, so the TSS carries only `rsp0`, the
  IST pointers and a `iomap_base`; there is no register image and no `ss0`.
