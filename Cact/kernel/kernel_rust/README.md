# kernel/kernel_rust — safe Rust ↔ C interface (the one `unsafe` crate)

Declares every C symbol the Rust kernel code calls (`printk`, VFS, the ELF
loader, APIC, memory helpers, …) and wraps each in a safe Rust API. It is a
leaf: it depends on no other crate in the Rust graph, and every other crate
depends on it.

**Language / build:** Rust crate `kernel_rust` (rlib) · meson directory
`Cact/kernel/kernel_rust` · the graph's single `unsafe` crate.

## Responsibility

- Be the **only** crate allowed to contain `unsafe` — so the entire rest of the
  Rust graph can be `#![forbid(unsafe_code)]`.
- Hold the graph's single `#[global_allocator]` (`galloc.rs`) and the `alloc`
  plumbing (`Box`, `Vec`, …).
- Expose safe wrappers for C kernel facilities: console/log, per-CPU state,
  context frames, user-copy, devfs, elf, eventfd, fs, net, sync, acpi, cpu,
  frame/mm, intrusive queues.

## Layout

| Path | Role |
|------|------|
| `src/sys.rs` | raw `extern "C"` declarations |
| `src/galloc.rs` | global allocator over the kernel heap |
| `src/cell.rs`, `src/ptr.rs` | safe abstractions over volatile/raw pointers |
| `src/console.rs`, `src/sync.rs`, `src/cpu.rs`, `src/context.rs` | console, locks, per-CPU, context frames |
| `src/mem.rs`, `src/mm.rs`, `src/frame.rs` | allocator/memory/frame helpers |
| `src/user.rs`, `src/fs.rs`, `src/vfs.rs`, `src/devfs.rs`, `src/elf.rs`, `src/eventfd.rs`, `src/net.rs`, `src/acpi.rs` | C-service bindings |
| `src/lib.rs` | crate root and safety lints |

## Interfaces

- **Consumed by:** every Rust crate in the graph (`cact_mm`, `sched`,
  `cact_sync`, `cact_vfs`, `cact_net`, `cact_crypto`, `cact_drm`, `cact80211`,
  `cact_hv`, `kernel_abi`).
- **Safety lints:** `deny(unsafe_op_in_unsafe_fn, unused_unsafe,
  clippy::undocumented_unsafe_blocks, clippy::missing_safety_doc,
  static_mut_refs, improper_ctypes*, invalid_reference_casting, …)`.

## Dependencies

- **Calls into:** the C kernel directly (only here).
- **Called by:** all kernel Rust crates.

## State & gaps

- Keeping `unsafe` in exactly one leaf crate is deliberate: a new C call must be
  added here (as a safe wrapper), not by reaching for `unsafe` in a logic crate.
