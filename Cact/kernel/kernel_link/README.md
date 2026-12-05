# kernel/kernel_link — the single Rust staticlib

The one `staticlib` in the Rust graph. Meson links exactly one archive into
`kernel.bin`; this crate is it. It contains no code of its own — it depends on
the whole graph and re-exports each crate, so every symbol (and every
`#[no_mangle]` entry point) exists exactly once in the final image.

**Language / build:** Rust crate `cact_kernel` (staticlib) · meson directory
`Cact/kernel/kernel_link`.

## Responsibility

- Pull every kernel Rust rlib into one archive so the linker keeps all symbols.
- Be `#![forbid(unsafe_code)]` and never grow code (or `unsafe`) of its own.

## Layout

| Path | Role |
|------|------|
| `src/lib.rs` | `pub use` re-exports of every kernel crate |

## Interfaces

- **Re-exports:** `cact_drm`, `cact_hv`, `cact_mm`, `cact_net`, `cact80211`,
  `cact_vfs`, `kernel_abi`, `kernel_rust`, `sched`.
- **Linked by:** the final meson link step → `kernel.bin` (`libcact_kernel.a`).

## Dependencies

- **Calls into:** every kernel Rust crate (it is the graph's root).
- **Called by:** nothing — it is an archive, not an API.

## State & gaps

- Because each crate is an `rlib`, Rust code calls Rust code with plain `use`;
  `extern "C"` is reserved for the real C kernel. The one `unsafe` crate remains
  `kernel_rust`; `kernel_abi` only holds the `#[no_mangle]` attribute.
