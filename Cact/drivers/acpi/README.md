# drivers/acpi — ACPI engine (ACPICA) and platform bring-up

Integrates the vendored **ACPICA** interpreter and uses it for the platform
tables, the interrupt controllers, CPU C-states, thermal, power and
**S3 suspend/resume**.

**Language / build:** C + NASM plus the vendored `acpica/` tree · meson
directory `Cact/drivers/acpi`. The ACPI platform layer actually compiled is
documented in `PLATFORM.md`.

## Responsibility

- Find and parse **RSDP/MADT/FADT** (and friends) via ACPICA; drive the local
  APIC and **I/O APIC**.
- Expose CPU C-states from `_CST` (`cstates.c`) to the energy governor.
- Power control: **S5** soft-off, reset, and **S3 suspend/resume** (FACS wake
  vector, real-mode wake trampoline).
- Thermal (`thermal.c`), EFI configuration-table access (`efi_config.c`), and
  the OSL glue (memory, I/O, sync) that ACPICA needs.

## Layout

| Path | Role |
|------|------|
| `acpi.c` | RSDP/MADT/FADT discovery and platform init |
| `apic.c/.h` | local APIC / I/O APIC, vector setup |
| `cstates.c` | `_CST` parsing; C1/C3/C6 MWAIT hints |
| `power.c`, `suspend.asm`, `wake.asm` | S5/reset, S3 enter/exit |
| `thermal.c/.h`, `efi_config.c/.h` | thermal; EFI config table |
| `osl.c`, `osl_io.c`, `osl_sync.c` | ACPICA OS layer (memory/IO/sync) |
| `cact_acenv.h`, `cact_acpi.h`, `PLATFORM.md` | platform config injected at build time |
| `acpica/` | vendored ACPICA source |

## Interfaces

- **Exports:** the ACPI/APIC init entry points called from
  `kernel_setup_hardware()`, `acpi_suspend()` (via `CACT_SYSCTL_REBOOT` +
  `CACT_REBOOT_SUSPEND`), and the C-state hooks the governor calls.
- **IOAPIC/SCI:** the SCI vector is `0x20 + FADT.SciInterrupt` — which is why
  the scheduler tick uses `0xFE`, not `0x20`.

## Dependencies

- **Calls into:** `kernel/core`, `smp` (park/resume workers for S3), `gdt`
  (`gdt_reload()` on resume), `timer` (timebase), `cpudev`.
- **Called by:** `kernel/core` (boot phase B, steps 5–9), `kernel/energy`.

## State & gaps

- ACPI is the source of deep C-states: without a fixed-hardware (`0x7F`) MWAIT
  hint a core idles at C1 (see `kernel/energy`).
- S3 works in QEMU; poweroff/reboot/halt remain one-way.
