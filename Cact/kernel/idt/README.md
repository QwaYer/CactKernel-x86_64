# kernel/idt — interrupt descriptor table and FPU/SSE bring-up

Installs the 256-entry 64-bit IDT (exception gates plus the APIC/IPI vectors),
places the stack-critical exceptions on their IST stacks, and initialises the
x87 FPU/SSE state the 64-bit compiler depends on.

**Language / build:** C + NASM · meson directory `Cact/kernel/idt` (includes
`fpu/`).

## Responsibility

- Build IDT gates (`set_idt_gate`, `set_idt_gate_ist`) and load the IDTR.
- Route `#DF`/NMI to dedicated IST stacks (from `gdt`).
- Enable x87 + SSE (`CR4.OSFXSR`) so the kernel's own 64-bit code can use XMM.
- Provide the FPU context save/restore hook used on task switches.

## Layout

| Path | Role |
|------|------|
| `idt.c` | gate installation, `init_idt()`, `idt_reload()`, `idt_gate_handler()` |
| `idt.h` | `idt_entry`/`idt_ptr`, prototypes |
| `fpu/` | x87/SSE initialisation and per-task FPU context handling |

## Interfaces

- **Exports:** `init_idt()`, `idt_reload()`, `set_idt_gate()`,
  `set_idt_gate_ist()`, `idt_gate_handler()`, plus `fpu_global_init()`.
- **Vectors:** the LAPIC timer tick is vector `0xFE` (`LAPIC_TIMER_VECTOR` in
  `kernel/core/kernel.h`); the energy governor's `IPI_HALT`/`IPI_WAKEUP`
  vectors (`0xF8`/`0xF9`) are installed here.

## Dependencies

- **Calls into:** `gdt` (IST stacks), `kernel/core` (exception stubs).
- **Called by:** `kernel/core` (boot phase B, step 3).

## State & gaps

- `CR4.OSFXSR` is enabled but **not** `OSXSAVE`: only legacy SSE is guaranteed,
  never AVX/AVX-512. Any kernel crypto must be built force-soft (this is why the
  Rust `cact_crypto` crate pins `sha2` to `force-soft`).
