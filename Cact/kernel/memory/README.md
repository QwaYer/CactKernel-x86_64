# kernel/memory — physical/virtual memory manager

Owns the physical frame allocator, the paging/VMM layer, page-fault handling
(COW, demand-zero), `mmap`/`brk`, `memfd`, shared memory, swap and the slab
allocator. The implementation lives in the Rust crate `cact_mm`; this directory
holds the C-facing headers, the `mm.asm` primitives and the crate itself.

**Language / build:** C headers + Rust crate `cact_mm`
(`kernel/memory/rust_mm`) · meson directories `Cact/kernel/memory` and
`Cact/kernel/memory/rust_mm`.

## Responsibility

- **PMM** — one bitmap + per-frame refcounts, sized from the Multiboot2 map, so
  every usable frame below the PCI hole *and* above 4 GiB is managed. Frames and
  device MMIO are reached through the **direct map** (`0xFFFF_8000_0000_0000`).
- **VMM** — 4-level page tables, `vmm_map`/`vmm_unmap`/`vmm_get_phys`,
  `vmm_create_address_space`, `vmm_p2v`/`vmm_v2p`, PAT setup.
- **Faults** — `#PF` handling: copy-on-write, demand-zero, swap-in markers.
- **User memory** — `mmap`/`munmap`/`mprotect`, `brk`, `memfd`, SysV SHM.
- **Swap** — opt-in; the I/O callbacks install at boot but nothing swaps until a
  swap partition is found.
- **Allocators** — `kalloc` (single frames) plus the slab allocator and the
  `kmalloc`/`kfree` heap.

## Layout

| Path | Role |
|------|------|
| `memory.h` | window constants (`HEAP_*`, `MAP_*`, `RESERVED_END`, `SLAB_*`) and prototypes |
| `mmap.h`, `shm.h`, `proc_mm.h` | user `mmap` table, SysV SHM, per-process tracker |
| `page_fault.h`, `slab.h`, `swap.h`, `zpool.h`, `zswap.h`, `oom.h`, `pat.h` | subsystem C headers |
| `mm.asm` | low-level CR/paging helpers |
| `rust_mm/` | the `cact_mm` crate: `pmm.rs`, `pmm_math.rs`, `munmap_plan.rs`, `safe.rs`, `ffi.rs`, and `alloc/`, `comp/`, `fault/`, `process/`, `vmm/` |

## Interfaces

- **Exports (ksym, to modules):** `kalloc`, `kmalloc`/`kfree`, `vmm_map`,
  `vmm_get_phys`, `vmm_p2v`/`vmm_v2p`, `vmm_create_address_space`, `vmm_pin_range`
  and `vmm_unpin_frames` (used by the hypervisor memory slots).
- **C ABI:** `rust_mm/src/ffi.rs`; the page/PTE flag macros live in `memory.h`.

## Dependencies

- **Calls into:** `kernel_rust` (the safe C boundary), `cact_sync`.
- **Called by:** `proc/sched` (address spaces, `brk`), `fs/*` (memfd, page
  cache), `drivers/gpu` (GEM backing), `hypervisor` (EPT/NPT backing frames),
  `kernel/core` (boot).

## State & gaps

- The direct map spans one PDPT (512 GiB): RAM cached, device space uncached.
  `pmm::ram_end()` is the effective low-RAM ceiling.
- No **order-N / contiguous** allocator: `kalloc` returns a single frame, which
  is the main blocker for GPU scanout/GTT (see `ROADMAP.md`).
- `vmm_map()` forces `PCD|PWT` for any physical address at/above `ram_end()`, so
  PAT entry 4 (write-combining) is reachable only through the framebuffer
  helper, not a general `vmm_map_wc()`.
