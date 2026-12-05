# kernel/hypervisor — CactOS as a host hypervisor (VMM)

An in-kernel **host/VMM subsystem**, not a driver: the kernel drives the
hardware virtualization extensions (Intel VT-x and AMD-V) itself, runs guests,
and hands control to userspace over a `/dev/chv` ioctl uAPI — a KVM-like
service.

**Language / build:** C + NASM (low-level primitives, regions, EPT/NPT) + Rust
crate `cact_hv` (the VM/vCPU model and exit dispatch) · meson directories
`Cact/kernel/hypervisor`, `.../vmx`, `.../svm`, `.../rust_hv`.

## Responsibility

- Detect the CPU virtualization extensions and expose them as `HV_CAP_VMX` /
  `HV_CAP_SVM` (and the nested case via `hv_running_as_guest()`).
- Provide a **backend-neutral** VM/vCPU model; the rest of the kernel and the
  uAPI never see backend specifics.
- Enter/leave host mode per CPU (VMX root / SVM host) and launch a guest.
- Build **EPT** (Intel) and **NPT** (AMD) nested page tables from the start — no
  shadow paging.
- Expose vCPU state (regs/sregs/msrs), interrupt injection and guest memory
  slots through `/dev/chv`.

## Layout

| Path | Role |
|------|------|
| `hypervisor.c/.h` | backend-neutral core: caps, vCPU state, guest run, memory slots |
| `chv.c` | the `/dev/chv` character device (`CACT_CHVCTL_*`) |
| `vmx/` | Intel VT-x: `vmx.c`, `vmx_launch.c`, `vmx_ops.c/h`, `vmx_insn.h`, `vmcs_fields.h`, `ept.c/h` |
| `svm/` | AMD-V: `svm.c/h` (VMCB, `VMSAVE`/`VMLOAD`, `EFER.SVME`) |
| `rust_hv/` | the `cact_hv` crate — the vCPU model and exit dispatch (rlib) |

## Interfaces

- **Exports (C ABI):** `hypervisor_init()`, `hv_capabilities()`,
  `hv_run_guest()`, `hv_get/set_regs`, `hv_get/set_sregs`, `hv_get/set_msrs`,
  `hv_inject_irq()`, `hv_add/del_memory_region()`, `chv_devfs_init()`,
  `hv_ptable_pages()` / `hv_guest_memory_pages()`.
- **uAPI:** `CACT_CHVCTL_*` (`0x4100`) on `/dev/chv` — `CAPS`, `RUN`,
  `GET/SET_REGS`, `GET/SET_SREGS`, `GET/SET_MSRS`, `INJECT_IRQ`,
  `MAP/UNMAP_MEMORY`.

## Dependencies

- **Calls into:** `cpudev` (`cpu_msr.h`/`cpu_cr.h`, CPUID), `cact_mm` (`kalloc`,
  `vmm_v2p`, `vmm_pin_range`), `kernel/core` (console), `kernel_abi` (the Rust
  thunks), `drivers/acpi` (nested/CPUID handling).
- **Called by:** `kernel/core` (`hypervisor_init()` after `cpudev_init()`),
  `fs/vfs/devfs` (`chv_devfs_init()`).

## State & gaps

- Both backends are intended, but the **Intel** path is the one exercised: a
  64-bit guest and a 16-bit real-mode guest run, `CPUID`/I/O/HLT exits are
  handled, EPT translation and the MMIO-hook EPT violation work, and the
  regs/sregs/msrs/irq/memory uAPI is wired. AMD-V (`svm/`) is scaffolded
  (Phase H6 parity is open).
- No device emulation yet — only `HLT`, `VMCALL`, EPT/NPT-violation, `CPUID` and
  `IO` exits (see `HYPERVISOR.md` for the phase plan).
