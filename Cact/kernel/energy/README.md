# kernel/energy — CPU power / C-state governor interface

The C-facing interface for the per-core energy governor. The governor itself is
implemented in Rust, in the `sched` crate, so this directory contains only the
header that the rest of the C kernel includes.

**Language / build:** C header only · meson directory `Cact/kernel/energy`.
Implementation: `Cact/kernel/proc/sched/src/energy.rs` (+ `energy_model.rs`,
`cstate.rs`, `decision.rs`, `monitor.rs`).

## Responsibility

- Declare the master/worker core model and the C-state controls the boot path
  and ACPI code call into.
- Keep the C and Rust sides agreeing on the governor's ABI.

## Layout

| Path | Role |
|------|------|
| `energy.h` | the governor's C ABI — entry points the C kernel calls |

## Interfaces

- **Exports (C-facing, implemented in `sched`):** the energy init/enable hooks
  called from `kernel_setup_hardware()` and the C-state controller entry points.
- **Rust implementation:** `sched/src/energy.rs` (controller),
  `energy_model.rs` (pure decision model), `cstate.rs`, `monitor.rs`
  (per-tick load), `decision.rs` (placement/balance decisions).

## Dependencies

- **Calls into:** `sched` (per-core run queues, balance), `drivers/acpi`
  (`_CST` tables, MWAIT hints), `cpudev` (topology).
- **Called by:** `kernel/core` (boot phase B, step 8), `drivers/acpi` (S3).

## State & gaps

- C1 is `HLT`; deeper states (C3/C6, mapped to MWAIT hints) are entered **only**
  when ACPI supplies a fixed-hardware (`0x7F`) MWAIT hint via `_CST`
  (`drivers/acpi/cstates.c`). Without it a core idles at C1 and the controller
  logs `C3/C6 pending _CST`.
- Deep states are gated on **all** SMT siblings of a physical core being idle;
  a whole physical core is parked/offlined as one unit.
