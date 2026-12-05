# Contributing to CactKernel

CactKernel is the ring-0 half of CactOS. It is small on purpose: keep changes
tight, prove them in QEMU, and do not grow the kernel where a userspace service
or a VFS-node ioctl will do.

## Building

Requirements: `clang` with `-m64`, GNU `binutils`, `meson`, `ninja`, `cargo`
(nightly, for the Rust crates), and `grub-mkrescue` + `xorriso` for the ISO.

```sh
meson setup build-meson --cross-file cross/x86_64-cact-clang.ini
ninja -C build-meson            # kernel.bin + cact.iso
ninja -C build-meson iso-full   # cact-full.iso, with localbinrepo.img
ninja -C build-meson clean
ninja -C build-meson rust-clean
```

Run the result with `./run_qemu.sh` — it picks `build-meson/cact-full.iso`,
then `build-meson/cact.iso`; override with `CACT_ISO`.

## Ground rules

1. **The trap ABI is fixed at 15 syscalls.** New functionality is a VFS-node
   ioctl, not a new syscall: add the command and its argument struct to
   `Cact/kernel/core/syscall/ioctl_abi.h`. `syscalls.h` and CactLibc's
   `include/syscall.h` must stay byte-for-byte identical; after a change,
   rebuild libc and re-link every user ELF.
2. **Keep the kernel minimal.** Services own their files and directories and
   configuration lives in `/etc`. Do not add kernel code just to make a
   userspace path writable — fix the program instead.
3. **Drivers register interrupts through `msidev_register()`** (MSI-X when the
   device offers it, otherwise a single MSI message). Out-of-tree modules must
   not touch the PIC.
4. **Ring-0 modules are built without SSE/MMX** (`-mno-sse -mno-sse2 -mno-mmx`)
   so the compiler cannot clobber a user process's FPU state.
5. **Modules are signed.** A `.cctk` carries an **ECDSA P-256** signature plus a
   ksym-ABI `vermagic` in its trailer, appended by `tools/modsign.py` via
   `tools/cact_sign.py`; the private key is generated on demand with
   `tools/gen_module_keys.py` (and never committed — only the derived public
   key is compiled into the kernel). The loader verifies the signature and
   rejects a vermagic that does not match the running kernel.

## Testing

Host-side unit tests for pure logic (PMM math, MLFQ policy, energy model, CPUID
topology, VFS helpers) live in **`../Kernel-Unit-Tests-for-Cact`** — run
`cargo test` there; each module is `#[path]`-included from the real kernel source
so the tests cannot drift.

End to end, the gate is a headless boot: **`ninja -C build-meson check`** boots
`CactBridge-x86_64/build/cact-non-gui.iso` under QEMU with no display, checks the
ksym vermagic against the signer, greps COM1, and exits non-zero on any
failure. Reboot after any userspace change: `/bin` and `/sbin` come from the
localbinrepo image, not the working tree. Kernel output goes to COM1, which
`run_qemu.sh` wires to `-serial stdio`.

## Style

Match the surrounding file. Cross-file C symbols carry a `cact_`/`sys_` prefix;
anything the C side calls from Rust is `#[no_mangle] extern "C"`. Comments
explain *why* a line exists — the constraint or hardware quirk — not what it
does. Commit messages may be in Russian or English; state what changed and why,
and note how you verified it.

## License

By contributing you agree that your work is licensed under the repository's
**GPLv3 or later** (see [`LICENSE`](LICENSE)).

Every source file carries an SPDX header. CactOS's own code is
`SPDX-License-Identifier: GPL-3.0-or-later`, `Copyright (C) 2026 CactOS Project`;
vendored third-party code keeps its upstream identifier. The vendored trees are
upstream *pruned and patched*, never edited in place, and refreshed from their
remotes with [`tools/vendor_sync.py`](tools/vendor_sync.py)
(`check` is read-only; `update` refuses a dirty tree). Each tree documents its
upstream ref, its local edits and its overrides next to the code:

* [`Cact/crypto/vendor/UPSTREAM.md`](Cact/crypto/vendor/UPSTREAM.md) — rustls / rustls-pki-types / rustls-webpki
* [`Cact/drivers/zstd/UPSTREAM.md`](Cact/drivers/zstd/UPSTREAM.md) — zstd (from the Linux kernel)
* [`Cact/drivers/gpu/drm/uapi/UPSTREAM.md`](Cact/drivers/gpu/drm/uapi/UPSTREAM.md) — DRM uapi headers (MIT)
* [`Cact/drivers/acpi/PLATFORM.md`](Cact/drivers/acpi/PLATFORM.md) — which ACPI platform layer is actually compiled

Do not edit a vendored file in place except to re-add a stripped licence header;
otherwise it stops being diffable against upstream.
