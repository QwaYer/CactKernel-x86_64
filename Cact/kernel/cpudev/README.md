# kernel/cpudev — CPU detection and control primitives

Detects the CPU vendor and feature set from CPUID, commits the fast-syscall MSR
setup (`LSTAR`/`STAR`/`SFMASK`, `EFER.SCE`), and provides the shared
MSR/CR accessors used across the kernel (including by the hypervisor backends).

**Language / build:** C · meson directory `Cact/kernel/cpudev`.

## Responsibility

- Decode CPUID leaves (vendor, standard/extended features, leaf 7, thermal,
  topology leaf `0xB`/`0x1F` via `cact_cpuid()`).
- Report `cpu_features_*()` bitmaps and `cpu_has_*()` predicates.
- Program the per-CPU fast-syscall entry (`cpu_syscall_commit()`), including the
  `SYSCALL` entry stack via `syscall_set_esp0()`.
- Provide `cpu_msr.h` (`cpu_rdmsr`/`cpu_wrmsr`) and `cpu_cr.h` (CR0/2/3/4
  accessors) — the shared low-level CPU layer the hypervisor reuses.
- Program each core's per-CPU `%gs` base (`percpu_gs_init()`).

## Layout

| Path | Role |
|------|------|
| `cpudev.c/.h` | CPUID decode, vendor/feature tables, MSR commit, topology hooks |
| `cpu_msr.h` | `cpu_rdmsr` / `cpu_wrmsr` inline accessors |
| `cpu_cr.h` | CR0/2/3/4 read/write accessors |
| `cpu_ops.c/.h` | small misc CPU operations |

## Interfaces

- **Exports:** `cpudev_init()`, `cpu_vendor()`, `cpu_features_edx/ecx/ext_edx/
  leaf7_*()`, `cpu_has_sep/syscall/monitor/x2apic/rdrand/invariant_tsc()`,
  `cpu_tsc_hz_from_cpuid()`, `cpu_brand_str()`, `cact_cpuid()`,
  `cpu_syscall_commit()`, `percpu_gs_init()`.
- Used by the Rust scheduler (`sched/src/cpu_topo.rs`/`topology.rs`) for the
  package/core/SMT decode.

## Dependencies

- **Calls into:** nothing kernel-side beyond basic types; it is a low-level leaf.
- **Called by:** `kernel/core` (boot), `proc/sched`, `hypervisor` (VMX/SVM
  capability detection and `cpu_msr.h`/`cpu_cr.h`).

## State & gaps

- `VMX` is detected (`CPU_FEATURE_VMX`); the SVM/AMD-V capability bits and the
  `IA32_FEATURE_CONTROL` / `IA32_VMX_BASIC` reads are exercised by the
  hypervisor bring-up (see `Cact/kernel/hypervisor`).
- `SYSCALL_MECH_*` still names `INT80`/`SYSENTER` for historical reasons; only
  `SYSCALL_MECH_SYSCALL` is selectable on x86_64.
