# kernel/kernel_abi — Rust → C exported entry points

The crate that re-declares the `#[no_mangle]` symbols the C kernel calls into
Rust. Each is a thin thunk onto a safe function in a logic crate.

**Language / build:** Rust crate `kernel_abi` (rlib) · meson directory
`Cact/kernel/kernel_abi`.

## Responsibility

- Export the C ABI surface of the Rust graph, one `extern "C" fn` per symbol.
- Keep every **logic** crate `#![forbid(unsafe_code)]`: `#[no_mangle]` counts as
  unsafe to the lint, and `forbid` cannot be overridden by an inner `allow`, so
  the attribute is confined to this one crate.

## Layout

| Path | Role |
|------|------|
| `src/lib.rs` | crate root; the `#[no_mangle]` thunks |
| `src/crypto.rs` | crypto-related C entry points |
| `src/drm.rs` | DRM/KMS C entry points |
| `src/mm.rs` | memory C entry points |
| `src/net.rs` | network C entry points |
| `src/sched.rs` | scheduler/task C entry points |
| `src/sync.rs` | locking C entry points |
| `src/vfs.rs` | VFS C entry points |
| `src/wireless.rs` | 802.11 C entry points |

## Interfaces

- **Exports:** the `hv_*` vCPU/memory entry points (`hv_get_regs`, `hv_set_regs`,
  `hv_get_sregs`, `hv_set_sregs`, `hv_get_msrs`, `hv_set_msrs`, `hv_inject_irq`,
  `hv_add_memory_region`, `hv_del_memory_region`) are the ones wired here today;
  the other modules group the C entry points of their subsystem.
- **C side includes:** `hypervisor.h` (`cact_chv_*` structs).

## Dependencies

- **Calls into:** the logic crates (`cact_hv`, `cact_mm`, `cact_net`, `cact_drm`,
  `sched`, `cact_sync`, `cact_vfs`, `cact_crypto`, `cact80211`) via
  `kernel_link`.
- **Pulled into `kernel.bin`** by `cact_kernel` (`kernel/kernel_link`).

## State & gaps

- The crate exists purely to hold `#[no_mangle]`; adding a C-callable Rust entry
  point means adding a thunk here plus its prototype in the matching C header.
