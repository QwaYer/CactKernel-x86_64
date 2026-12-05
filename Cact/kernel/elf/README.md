# kernel/elf — ELF loading, kernel symbols and module verification

Loads static and dynamically-linked user ELFs, maintains the kernel symbol
(ksym) export table that modules resolve against, resolves addresses for crash
traces, and verifies loadable PCI/`cctk` modules (ECDSA P-256 signature + ksym
`vermagic`).

**Language / build:** C · meson directory `Cact/kernel/elf`.

## Responsibility

- `load_elf()` — map a user ELF image into an address space, honour `PT_INTERP`
  (ld.so at its fixed base), and record the brk start.
- Keep the **ksym table** — every symbol a module may import, plus the vermagic
  fingerprint of the running kernel.
- Resolve a faulting address to `symbol+offset` using the task's ELF symtab
  (main binary and shared objects).
- Verify a `.cctk` module's trailing **ECDSA P-256** signature and reject a
  `vermagic` that does not match.

## Layout

| Path | Role |
|------|------|
| `elf.h` | ELF64 structures and loader prototypes |
| `elf_loader.c` | static ELF loader, `PT_INTERP` handling, brk start |
| `ksym.c/.h` | the kernel symbol export table (modules resolve via this) |
| `sym.c/.h` | `sym_resolve_addr()` for crash call traces |
| `mod_image.c/.h` | a module image as loaded from `localbinrepo`/a path |
| `mod_tag.c/.h` | module trailer: ECDSA P-256 verify + vermagic check |

## Interfaces

- **Exports (ksym):** `load_elf`, `elf_load_exec_symtab`, `elf_get_brk_start`,
  and the generic KMS/GEM/connector entry points a GPU module needs
  (`drm_dev_*`, `drm_gem_*`, …).
- **Module contract:** the trailer written by `tools/modsign.py`; the public key
  is compiled in from `Cact/crypto/modsign`.

## Dependencies

- **Calls into:** `cact_crypto` (signature verification), `cact_mm` (mapping),
  `fs/rust_vfs`/`fs/vfs` (locating the file).
- **Called by:** `proc/sched` (`exec`), `drivers/pci` (module loader),
  `kernel/core` (crash dump and sym resolution).

## State & gaps

- The ksym table exports the **generic** KMS/GEM/connector API but **not** the
  DRM property/blob or framebuffer-creation surface, so a full render module
  cannot be written against the current ABI (see `ROADMAP.md`).
