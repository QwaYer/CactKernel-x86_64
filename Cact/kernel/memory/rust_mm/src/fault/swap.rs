// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Swap backing store: slot bitmap, clock hand, and C callbacks for block read/write.
//!
//! Encodes swapped-out PTEs with `PAGE_SWAPPED`; cooperates with the page-fault path.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::ffi::*;
use crate::pmm::{kalloc, free_page};
use crate::safe::{lock_acquire, lock_release, kprint_str, kprint_int, klog_msg, flush_tlb};
use crate::vmm::paging::{p2v, v2p};
use kernel_rust::cell::KCell;
use kernel_rust::ptr;

use super::swap_pte;
use super::zswap;

pub type SwapSlot = u32;
pub type SwapReadFn = Option<extern "C" fn(u32, *mut u8, u32) -> i32>;
pub type SwapWriteFn = Option<extern "C" fn(u32, *const u8, u32) -> i32>;

static G_READ: KCell<SwapReadFn> = KCell::new(None);
static G_WRITE: KCell<SwapWriteFn> = KCell::new(None);
static G_BITMAP: KCell<[u8; SWAP_BITMAP_SIZE as usize]> = KCell::new([0u8; SWAP_BITMAP_SIZE as usize]);
static G_TOTAL_SLOTS: KCell<u32> = KCell::new(0);
static G_ENABLED: KCell<i32> = KCell::new(0);
static G_STATS: KCell<SwapStats> = KCell::new(SwapStats {
    total_slots: 0,
    used_slots: 0,
    pages_swapped_out: 0,
    pages_swapped_in: 0,
    swap_failures: 0,
});
static G_SWAP_LOCK: KCell<IrqSpinlock> = KCell::new(IrqSpinlock::new());
/// Clock hand for the eviction scan: `(segment, virtual address)`.  Segment 0
/// sweeps the low user range; segment `i` (1..=`MMAP_MAX_REGIONS`) sweeps the
/// process's mmap region `i-1` when it lies in the window above 4 GiB (see
/// [`clock_next`]).  Only advanced by `swap_evict_page`; a torn read across CPUs
/// merely restarts the scan earlier.
static G_CLOCK_SEG: KCell<u32> = KCell::new(0);
static G_CLOCK_VA: KCell<u64> = KCell::new(USER_SPACE_START as u64);

/// The next candidate virtual address for a reclaim clock hand `(seg, va)`,
/// advancing the hand past it.  Segment 0 sweeps the low user range
/// (`[USER_SPACE_START, USER_STACK_TOP)`: the heap, the stack and any low
/// anonymous mapping).  Segment `i` (1..=`MMAP_MAX_REGIONS`) sweeps the calling
/// process's mmap region `i-1` when it lies in the window above 4 GiB.  The
/// window is visited region by region, never swept linearly, so a 96 TiB window
/// costs nothing to skip.
pub(crate) fn clock_next(seg: &mut u32, va: &mut u64) -> u64 {
    loop {
        if *seg == 0 {
            if *va < USER_SPACE_START as u64 {
                *va = USER_SPACE_START as u64;
            }
            if *va < USER_STACK_TOP as u64 {
                let v = *va;
                *va += PAGE_SIZE as u64;
                return v;
            }
            *seg = 1;
            *va = 0;
            continue;
        }
        if *seg as usize > MMAP_MAX_REGIONS {
            *seg = 0;
            *va = USER_SPACE_START as u64;
            continue;
        }
        // `MMAP_MAX_REGIONS` bounds the region index.
        let proc = crate::vmm::stats::current_proc();
        if !proc.is_null() {
            let tbl = ptr::as_ref(proc).mmap_table;
            if !tbl.is_null() {
                let r = &ptr::as_ref(tbl).regions[(*seg - 1) as usize];
                // Only window regions are swept here; the low range (segment 0)
                // already covers low addresses, so a low region would be visited
                // twice.
                if r.is_used != 0 && r.base >= MMAP_BASE {
                    let end = r.base.saturating_add(r.length);
                    if *va < r.base {
                        *va = r.base;
                    }
                    if *va < end {
                        let v = *va;
                        *va += PAGE_SIZE as u64;
                        return v;
                    }
                }
            }
        }
        *seg += 1;
        *va = 0;
    }
}

fn bitmap_alloc() -> SwapSlot {
    // `G_TOTAL_SLOTS` is written once by `swap_init` at boot; `bitmap_alloc`
    // itself is only called while holding `G_SWAP_LOCK`.
    let total = G_TOTAL_SLOTS.get();
    // The slot bitmap and the used-slot counter are mutated together under
    // `G_SWAP_LOCK`, held by every caller of `bitmap_alloc`.
    G_BITMAP.with(|bm| {
        G_STATS.with(|stats| {
            for i in 0..total {
                if bm[(i / 8) as usize] & (1u8 << (i % 8)) == 0 {
                    bm[(i / 8) as usize] |= 1u8 << (i % 8);
                    stats.used_slots += 1;
                    return i;
                }
            }
            u32::MAX
        })
    })
}

fn bitmap_free(slot: SwapSlot) {
    // `G_TOTAL_SLOTS` read; `bitmap_free` callers hold `G_SWAP_LOCK`.
    let total = G_TOTAL_SLOTS.get();
    if slot >= total {
        return;
    }
    // The slot bitmap and the used-slot counter are mutated together under
    // `G_SWAP_LOCK`.
    G_BITMAP.with(|bm| {
        G_STATS.with(|stats| {
            if bm[(slot / 8) as usize] & (1u8 << (slot % 8)) != 0 {
                bm[(slot / 8) as usize] &= !(1u8 << (slot % 8));
                if stats.used_slots > 0 {
                    stats.used_slots -= 1;
                }
            }
        })
    });
}

fn slot_to_lba(slot: SwapSlot) -> u32 {
    SWAP_DATA_START_LBA + slot * (PAGE_SIZE / 512)
}

fn swap_encode_pte(slot: SwapSlot) -> u64 {
    swap_pte::encode_device(slot)
}

fn swap_decode_pte(pte: u64) -> SwapSlot {
    swap_pte::decode(pte)
}

pub fn swap_pte_is_swapped(pte: u64) -> bool {
    swap_pte::is_swapped(pte)
}

pub fn swap_is_enabled() -> bool {
    // `G_ENABLED` is written once by `swap_init` during boot and only read
    // afterwards, so it is effectively immutable.
    G_ENABLED.get() != 0
}

/// Install the backing-store I/O callbacks and leave swap **disabled**.
///
/// Swap used to size itself to `SWAP_MAX_SLOTS` and turn itself on here, which
/// made a diskless boot advertise a swap area (and page against whatever device
/// answered the LBA reads).  Capacity now comes from a real swap partition, via
/// `swap_enable`.
pub extern "C" fn swap_init(
    read_fn: extern "C" fn(u32, *mut u8, u32) -> i32,
    write_fn: extern "C" fn(u32, *const u8, u32) -> i32,
) -> i32 {
    // Boot-time `swap_init`: single-threaded, no other swap user yet.
    G_READ.set(Some(read_fn));
    G_WRITE.set(Some(write_fn));

    G_BITMAP.with(|bm| bm.fill(0));
    // Zero the stats block at boot time; a fresh, all-zero `SwapStats`.
    G_STATS.with(|s| ptr::write_bytes(s, 0, 1));
    // No capacity until a backing device is attached.
    G_TOTAL_SLOTS.set(0);

    irq_spinlock_init(G_SWAP_LOCK.as_ptr());
    // Stays off; set last so no reader can see `G_ENABLED` before the tables
    // above are initialised.
    G_ENABLED.set(0);

    // Boot-time, single-threaded: initialise the zswap front-end's own lock so
    // the first `zswap_enable` from /dev/zmem cannot race it.
    zswap::zswap_early_init();
    0
}

/// Attach a backing store holding `slots` pages and turn swap on.
///
/// Rejects a zero slot count and a missing I/O callback, so swap cannot be
/// turned on without a device behind it.
pub extern "C" fn swap_enable(slots: u32) -> i32 {
    if slots == 0 {
        return -1;
    }
    // `G_READ`/`G_WRITE` are set once by `swap_init` and never changed.
    if G_READ.get().is_none() || G_WRITE.get().is_none() {
        return -1;
    }
    let total = if slots > SWAP_MAX_SLOTS { SWAP_MAX_SLOTS } else { slots };

    lock_acquire(G_SWAP_LOCK.as_ptr());
    G_STATS.with(|stats| {
        // Resetting the bitmap is only correct while nothing is swapped out:
        // slots still held by swapped-out pages must stay reserved across a
        // device re-attach (a rescan drops and recreates the partition), or a
        // later fault-in would read whatever page took the slot.
        if stats.used_slots == 0 {
            G_BITMAP.with(|bm| bm.fill(0));
        }
        stats.total_slots = total;
        stats.swap_failures = 0;
    });
    lock_release(G_SWAP_LOCK.as_ptr());

    // `G_TOTAL_SLOTS` bounds `bitmap_alloc`; published before enabling so no
    // swapper can see capacity with a stale slot count.
    G_TOTAL_SLOTS.set(total);
    // Restart the eviction clock hand on a new backing store.
    G_CLOCK_SEG.set(0);
    G_CLOCK_VA.set(USER_SPACE_START as u64);
    // Enabling, last, so no concurrent reader sees `G_ENABLED` set before the
    // tables above are ready.
    G_ENABLED.set(1);
    0
}

/// Detach the backing store: swap stops advertising capacity and refuses new
/// evictions.  The slot bitmap and its counters are kept on purpose — the slots
/// held by swapped-out pages stay reserved, so re-attaching the (or another)
/// device cannot hand them to a new page.
pub extern "C" fn swap_disable() {
    // Only the enable flag and the advertised capacity change; the slot bitmap,
    // its counters and the slot *bound* stay put.
    G_ENABLED.set(0);
    // `G_STATS.total_slots` is the *advertised* capacity; `used_slots` is
    // deliberately left alone.
    //
    // `G_TOTAL_SLOTS` itself is deliberately NOT cleared: it bounds `read_slot`
    // and `bitmap_free`, and the `swapoff` migration (which runs immediately
    // after this, via `swap_migrate_begin`) still has to read and release the
    // slots that were in use.  Zeroing it made every migration read fail its own
    // bound check (`slot >= 0` is always true once the bound is gone), so
    // `swapoff` could never fault a page back in — it reported -ENOMEM with RAM
    // to spare.
    G_STATS.with(|stats| stats.total_slots = 0);
}

pub extern "C" fn swap_is_enabled_ffi() -> i32 {
    // `G_ENABLED` is immutable after `swap_init`.
    G_ENABLED.get()
}

/// `out_slot` is null or points to a writable `SwapSlot` valid for the call,
/// and `phys_addr` is a page-aligned **physical** frame address (a PTE's frame,
/// as `swap.h` documents) — the backing-store callback reads the page, so the
/// address is translated through the direct map before the call.
pub extern "C" fn swap_out_page(phys_addr: u64, out_slot: *mut SwapSlot) -> i32 {
    // `G_ENABLED` is immutable after `swap_init`.
    if G_ENABLED.get() == 0 {
        return -1;
    }
    if !phys_addr.is_multiple_of(PAGE_SIZE as u64) {
        return -1;
    }

    lock_acquire(G_SWAP_LOCK.as_ptr());
    let slot = bitmap_alloc();
    lock_release(G_SWAP_LOCK.as_ptr());

    if slot == u32::MAX {
        // `G_STATS.swap_failures` — a diagnostic counter; this increment is not
        // taken under `G_SWAP_LOCK` and is not serialised across CPUs, but a lost
        // count is harmless.
        G_STATS.with(|stats| stats.swap_failures += 1);
        klog_msg(LOG_WARN, c"swap out failed: no free slots".as_ptr() as *const u8);
        return -1;
    }

    let lba = slot_to_lba(slot);
    // `G_WRITE` callback pointer is set once at boot and left unchanged.
    let write_fn = G_WRITE.get();
    let write_fn = match write_fn {
        Some(f) => f,
        None => return -1,
    };
    // Call the C-provided write function; `phys_addr` is a physical address, so
    // the page it reads is the direct-map alias.
    let rc = write_fn(lba, p2v(phys_addr) as *const u8, PAGE_SIZE / 512);
    if rc != 0 {
        lock_acquire(G_SWAP_LOCK.as_ptr());
        bitmap_free(slot);
        lock_release(G_SWAP_LOCK.as_ptr());
        // `G_STATS.swap_failures` — unlocked diagnostic counter, see above.
        G_STATS.with(|stats| stats.swap_failures += 1);
        return -1;
    }

    // `G_STATS.pages_swapped_out` — unlocked diagnostic counter, see above.
    G_STATS.with(|stats| stats.pages_swapped_out += 1);
    // `out_slot` is a valid pointer provided by the caller.
    ptr::write(out_slot, slot);
    0
}

/// Read `slot` into the frame at `phys_addr` **without** releasing the slot.
///
/// The fault path and a `swapoff` migration both read a page in this way and
/// only then claim its PTE with a compare-exchange, releasing the slot exactly
/// once — by the winner.  Reading and releasing in one step (as this used to)
/// would let the two free the same slot twice, or read one already reused.
fn read_slot(slot: SwapSlot, phys_addr: u64) -> i32 {
    // `G_TOTAL_SLOTS` immutable after boot init; slot reads are validated
    // against it.
    if slot >= G_TOTAL_SLOTS.get() {
        return -1;
    }
    if !phys_addr.is_multiple_of(PAGE_SIZE as u64) {
        return -1;
    }

    let lba = slot_to_lba(slot);
    // `G_READ` callback pointer is set once at boot and left unchanged.
    let read_fn = G_READ.get();
    let read_fn = match read_fn {
        Some(f) => f,
        None => return -1,
    };
    // Call the C-provided read function; `phys_addr` is a physical address, so
    // the page it fills is the direct-map alias.
    let rc = read_fn(lba, p2v(phys_addr) as *mut u8, PAGE_SIZE / 512);
    if rc != 0 {
        // `G_STATS.swap_failures` — unlocked diagnostic counter, see above.
        G_STATS.with(|stats| stats.swap_failures += 1);
        return -1;
    }
    // `G_STATS.pages_swapped_in` — unlocked diagnostic counter, see above.
    G_STATS.with(|stats| stats.pages_swapped_in += 1);
    0
}

/// Fill the frame at physical address `phys_addr` from swap slot `slot` (see
/// `swap_out_page` for why the address is physical and how the callback's
/// buffer is derived from it).
pub extern "C" fn swap_in_page(slot: SwapSlot, phys_addr: u64) -> i32 {
    if !swap_is_enabled() {
        return -1;
    }
    if read_slot(slot, phys_addr) != 0 {
        return -1;
    }
    lock_acquire(G_SWAP_LOCK.as_ptr());
    bitmap_free(slot);
    lock_release(G_SWAP_LOCK.as_ptr());
    0
}

pub extern "C" fn swap_free_slot(slot: SwapSlot) {
    // `G_ENABLED` immutable after boot init.
    if G_ENABLED.get() == 0 {
        return;
    }
    lock_acquire(G_SWAP_LOCK.as_ptr());
    bitmap_free(slot);
    lock_release(G_SWAP_LOCK.as_ptr());
}

/// Set while a `swapoff` migration is walking address spaces.
///
/// `kalloc` skips its reclaim (eviction and OOM-kill) while it is set: the walk
/// holds `scheduler_lock`, and both of those can take it again — a nested
/// acquisition would deadlock.  It also stops new pages being evicted out from
/// under the migration.
static SWAPOFF: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

/// True while a `swapoff` migration runs; `kalloc` skips its reclaim instead of
/// recursing into a lock the migration holds (see [`SWAPOFF`]).
pub fn swapoff_in_progress() -> bool {
    SWAPOFF.load(Ordering::Acquire) != 0
}

/// Begin a `swapoff` migration: stop accepting new evictions and mark the walk
/// in progress.  Returns 0, or -1 when a migration is already running.
pub extern "C" fn swap_migrate_begin() -> i32 {
    if SWAPOFF
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return -1;
    }
    swap_disable();
    0
}

/// End a `swapoff` migration.
pub extern "C" fn swap_migrate_end() {
    SWAPOFF.store(0, Ordering::Release);
}

/// Fault every device-swapped page of `pd` back into RAM and release its slots.
/// Pool-backed (`PAGE_ZSWAP`) entries are left alone — the pool does not depend
/// on the device.  Returns 0 when everything migrated, or -1 when a frame could
/// not be had (the caller then leaves swap attached).
///
/// `pd` is null or a live page directory that stays alive for the call: the
/// caller holds `scheduler_lock`, so the owning task cannot exit underneath it.
pub extern "C" fn swap_migrate_pd(pd: *mut u64) -> i32 {
    if pd.is_null() {
        return 0;
    }
    // The low user range (heap, stack, low anonymous mappings).
    let mut va = USER_SPACE_START as u64;
    while va < USER_STACK_TOP as u64 {
        if swap_migrate_page(pd, va) != 0 {
            return -1;
        }
        va += PAGE_SIZE as u64;
    }
    // The mmap window above 4 GiB, region by region — never swept linearly.
    let proc = crate::vmm::stats::current_proc();
    if !proc.is_null() {
        let tbl = ptr::as_ref(proc).mmap_table;
        if !tbl.is_null() {
            for i in 0..MMAP_MAX_REGIONS {
                let r = &ptr::as_ref(tbl).regions[i];
                if r.is_used == 0 || r.base < MMAP_BASE {
                    continue;
                }
                let end = r.base.saturating_add(r.length);
                let mut va = r.base;
                while va < end {
                    if swap_migrate_page(pd, va) != 0 {
                        return -1;
                    }
                    va += PAGE_SIZE as u64;
                }
            }
        }
    }
    0
}

/// Migrate one device-swapped page back into RAM.  Returns 0, or -1 when a
/// frame could not be had (the caller then leaves swap attached).
fn swap_migrate_page(pd: *mut u64, va: u64) -> i32 {
    // `pd` is a live page map and the walk only reads it.
    let w = crate::vmm::paging::walk(pd, va, false, false);
    if w.pte_entry.is_null() {
        return 0;
    }
    let entry = w.pte_entry as *mut AtomicU64;
    // `entry` points at one live atomic PTE.
    let pte = ptr::as_ref(entry).load(Ordering::Acquire);
    if swap_pte::is_swapped(pte) && !swap_pte::in_zswap(pte) {
        let slot = swap_pte::decode(pte);
        let frame = kalloc();
        if frame.is_null() {
            return -1;
        }
        // Read the page in *without* releasing the slot, then claim the PTE:
        // whoever wins the compare-exchange releases the slot, so a racing fault
        // and this pass free it exactly once.
        if read_slot(slot, v2p(frame)) != 0 {
            free_page(frame);
            return -1;
        }
        let new_pte = (v2p(frame) & !0xFFF)
            | (pte & ((PAGE_RW | PAGE_USER) as u64))
            | PAGE_PRESENT as u64;
        // `entry` points at one live atomic PTE.
        let won = ptr::as_ref(entry)
            .compare_exchange(pte, new_pte, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if won {
            lock_acquire(G_SWAP_LOCK.as_ptr());
            bitmap_free(slot);
            lock_release(G_SWAP_LOCK.as_ptr());
        } else {
            // A racing fault restored this page first: drop our frame and let it
            // own the slot.
            free_page(frame);
        }
        flush_tlb(va);
    }
    0
}

/// Release every slot still marked used.  Only for the `swapoff` path, after
/// [`swap_migrate_pd`] has run over every live address space: a slot still
/// allocated then has no PTE left to name it (its owner is gone), so the device
/// can be handed over clean.
pub extern "C" fn swap_release_slots() {
    lock_acquire(G_SWAP_LOCK.as_ptr());
    // `G_BITMAP` is mutated under `G_SWAP_LOCK`.
    G_BITMAP.with(|bm| {
        for b in bm.iter_mut() {
            *b = 0;
        }
    });
    // `G_STATS.used_slots` is cleared with the bitmap, under `G_SWAP_LOCK`.
    G_STATS.with(|stats| stats.used_slots = 0);
    lock_release(G_SWAP_LOCK.as_ptr());
}

/// Non-zero while an eviction is running on some CPU.
///
/// Eviction allocates (the zswap pool's blobs, zram's page store), and under
/// memory pressure that allocation runs `kalloc`'s own reclaim, which would
/// re-enter eviction — and a second pass can pick the very page being evicted,
/// freeing its frame twice.  A disk-backed swap never allocated here, so this
/// only became reachable once zswap/zram (heap-backed) were in play.
static EVICT_BUSY: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

/// True while an eviction is in progress; `kalloc` uses it to skip its own
/// reclaim attempt instead of recursing (see [`EVICT_BUSY`]).
pub fn eviction_in_progress() -> bool {
    EVICT_BUSY.load(Ordering::Acquire) != 0
}

/// `pd` is null or a valid page directory whose user PTEs the caller is allowed
/// to mutate; the caller must not race another page-table walker.
pub extern "C" fn swap_evict_page(pd: *mut u64) -> i32 {
    // Refuse a nested/concurrent eviction: see `EVICT_BUSY`.
    if EVICT_BUSY.fetch_add(1, Ordering::AcqRel) != 0 {
        EVICT_BUSY.fetch_sub(1, Ordering::AcqRel);
        return -1;
    }
    // Forwarded to the caller's contract.
    let rc = swap_evict_page_inner(pd);
    EVICT_BUSY.fetch_sub(1, Ordering::AcqRel);
    rc
}

/// `pd` is null or a valid page directory whose user PTEs the caller is allowed
/// to mutate; the caller must not race another page-table walker.
fn swap_evict_page_inner(pd: *mut u64) -> i32 {
    // Evicting is possible with a swap device, with the zswap pool, or with both.
    if pd.is_null() || (!swap_is_enabled() && !zswap::zswap_is_enabled()) {
        return -1;
    }

    let mut iterations: u32 = 0;
    let max_iter: u32 = 2 * 1024 * 992;

    // Clock hand: segment 0 sweeps the low range, segments 1.. walk the mmap
    // window's regions (see `clock_next`) — so a 96 TiB window is never swept
    // linearly.  `G_CLOCK_SEG`/`G_CLOCK_VA` are only advanced here.
    let mut seg = G_CLOCK_SEG.get();
    let mut va = G_CLOCK_VA.get();

    while iterations < max_iter {
        iterations += 1;

        // The next candidate address.  Resolved below through the real
        // four-level walk (reading only), so the scan follows exactly the tables
        // the CPU walks rather than assuming a two-level layout.
        let cand = clock_next(&mut seg, &mut va);

        // `pd` is the caller's live page map and the walk only reads it.
        let w = crate::vmm::paging::walk(pd, cand, false, false);
        if w.pte_entry.is_null() {
            continue;
        }
        let pte_entry = w.pte_entry as *mut AtomicU64;
        // `pte_entry` points at one live atomic PTE; a relaxed load is a single
        // atomic access, so no torn value can be observed.
        let pte = ptr::as_ref(pte_entry).load(Ordering::Relaxed);
        if pte & PAGE_PRESENT as u64 == 0
            || swap_pte_is_swapped(pte)
            || pte & PAGE_USER as u64 == 0
        {
            continue;
        }
        if pte & PTE_ACCESSED as u64 != 0 {
            // Second chance: give an accessed page another lap and clear
            // Accessed so the next pass sees it as a candidate.  `pte_entry`
            // points at one live atomic PTE; the fetch_and is a single atomic
            // RMW, so no torn value is seen.
            ptr::as_ref(pte_entry).fetch_and(!(PTE_ACCESSED as u64), Ordering::AcqRel);
            flush_tlb(cand);
            continue;
        }
        let phys = pte & !0xFFF;
        // A frame with more than one reference is either pinned (a guest's
        // memory, via `vmm_pin_range`) or COW-shared with another mapping.
        // Evicting it would move a frame someone still owns, so skip it and keep
        // scanning.
        if crate::pmm::page_ref_get(p2v(phys) as *const u8) > 1 {
            continue;
        }
        // Only an anonymous page may be evicted: a file-backed or shared-memory
        // page's frame belongs to the page cache / an shm object, and freeing
        // one from here corrupts that owner (under pressure this faulted in
        // `file_unref`).  `current_proc()` is the running task's `ProcMeta` (or
        // null, which classifies the address as anonymous).
        if !crate::vmm::stats::va_is_anonymous(crate::vmm::stats::current_proc(), cand) {
            continue;
        }
        // Prefer the compressed pool — it costs no device I/O.  A page the pool
        // refuses (full) falls back to the device, after one writeback attempt
        // when zswap writeback is on.
        let mut encoded: Option<u64> = None;
        if let Some(handle) = zswap::zswap_store(phys) {
            encoded = Some(swap_pte::encode_zswap(handle));
        } else {
            if swap_is_enabled() {
                // `pd` is the caller's live page directory; the writeback walk
                // only touches its own user PTEs.
                zswap::zswap_try_writeback(pd);
                if let Some(handle) = zswap::zswap_store(phys) {
                    encoded = Some(swap_pte::encode_zswap(handle));
                }
            }
            if encoded.is_none() && swap_is_enabled() {
                let mut slot: SwapSlot = 0;
                // `phys` is the page-aligned frame selected by the scan and
                // `slot` a live local.
                if swap_out_page(phys, &mut slot) == 0 {
                    encoded = Some(swap_encode_pte(slot));
                }
            }
        }
        let Some(encoded) = encoded else {
            // Nowhere to put the page (pool full and no device to fall back to):
            // leave it resident rather than lose it.
            return -1;
        };

        let mut new_pte = encoded;
        new_pte |= (pte & ((PAGE_RW | PAGE_USER) as u64)) & !(PAGE_PRESENT as u64);
        // `pte_entry` is the live PTE for `cand`; the store publishes the
        // swapped-out entry.
        ptr::as_ref(pte_entry).store(new_pte, Ordering::Release);

        flush_tlb(cand);

        // The frame is live and PMM-managed; this call releases exactly one
        // reference to it.  The scan read the frame's physical address out of
        // the PTE, so it goes through `p2v` to reach the allocator's VA contract.
        free_page(p2v(phys) as *mut u8);

        // Save the clock hand after a successful eviction; best-effort scan
        // position shared between CPUs, see above.
        G_CLOCK_SEG.set(seg);
        G_CLOCK_VA.set(va);
        return 0;
    }

    G_CLOCK_SEG.set(seg);
    G_CLOCK_VA.set(va);
    klog_msg(LOG_WARN, c"swap evict failed: no candidate page".as_ptr() as *const u8);
    -1
}

/// `pd` is null or a valid page directory whose user PTEs the caller is allowed
/// to mutate; the caller must not race another page-table walker.
pub extern "C" fn swap_handle_fault(pd: *mut u64, fault_addr: u64) -> i32 {
    if pd.is_null() {
        return -1;
    }

    let page_va = fault_addr & !0xFFF;

    // `pd` is a live page map and the walk only reads it (`create` false), so
    // nothing is allocated or mutated.
    let w = crate::vmm::paging::walk(pd, page_va, false, false);
    if w.pte_entry.is_null() {
        return -1;
    }
    // The page table exists, so the walk found one: the entry the swap markers
    // live in.
    let pte_entry = w.pte_entry as *mut AtomicU64;
    // `pte_entry` points at one live atomic PTE; an acquire load is a single
    // atomic access.
    let pte = ptr::as_ref(pte_entry).load(Ordering::Acquire);

    if !swap_pte_is_swapped(pte) {
        return -1;
    }

    let slot = swap_decode_pte(pte);
    // A `PAGE_ZSWAP` entry names a pool handle; everything else is a device slot.
    let from_pool = swap_pte::in_zswap(pte);

    let mut phys = kalloc();
    if phys.is_null() {
        // `pd` is a valid page directory (checked at entry); eviction only
        // touches that directory's own user PTEs.
        if swap_evict_page(pd) != 0 {
            return -1;
        }
        phys = kalloc();
        if phys.is_null() {
            return -1;
        }
    }

    // Read the page in *without* releasing the backing store, then claim the
    // PTE: whoever wins the compare-exchange releases it, so a second fault on
    // this page (or a `swapoff` migration) cannot free a slot twice, nor read
    // one that has just been reused.
    let read_ok = if from_pool {
        zswap::load_keep(slot, v2p(phys))
    } else {
        read_slot(slot, v2p(phys)) == 0
    };
    if !read_ok {
        // The frame is live and PMM-managed; this releases exactly one reference to it.
        free_page(phys);
        return -1;
    }

    let old_flags = pte & ((PAGE_RW | PAGE_USER) as u64);
    let new_pte = (v2p(phys) & !0xFFF) | old_flags | PAGE_PRESENT as u64;
    // `pte_entry` points at one live atomic PTE.
    let won = ptr::as_ref(pte_entry)
        .compare_exchange(pte, new_pte, Ordering::AcqRel, Ordering::Acquire)
        .is_ok();
    if won {
        if from_pool {
            zswap::free_handle(slot);
        } else {
            lock_acquire(G_SWAP_LOCK.as_ptr());
            bitmap_free(slot);
            lock_release(G_SWAP_LOCK.as_ptr());
        }
    } else {
        // Another context (a second fault on this page, or a swapoff migration)
        // restored it first: drop our frame — the mapping is present now.
        free_page(phys);
    }
    flush_tlb(page_va);
    0
}

pub extern "C" fn swap_get_stats() -> SwapStats {
    // Read-only snapshot of the swap counters for the C caller.
    G_STATS.get()
}

pub extern "C" fn swap_print_stats() {
    // Read-only snapshot of the swap counters for printing.
    let stats = G_STATS.get();
    kprint_str(c"[SWAP] === Swap Statistics ===\n".as_ptr() as *const u8);
    kprint_str(c"  total_slots:       ".as_ptr() as *const u8);
    kprint_int(stats.total_slots as i32);
    kprint_str(c"\n".as_ptr() as *const u8);
    kprint_str(c"  used_slots:        ".as_ptr() as *const u8);
    kprint_int(stats.used_slots as i32);
    kprint_str(c"\n".as_ptr() as *const u8);
    kprint_str(c"  pages_swapped_out: ".as_ptr() as *const u8);
    kprint_int(stats.pages_swapped_out as i32);
    kprint_str(c"\n".as_ptr() as *const u8);
    kprint_str(c"  pages_swapped_in:  ".as_ptr() as *const u8);
    kprint_int(stats.pages_swapped_in as i32);
    kprint_str(c"\n".as_ptr() as *const u8);
    kprint_str(c"  swap_failures:     ".as_ptr() as *const u8);
    kprint_int(stats.swap_failures as i32);
    kprint_str(c"\n".as_ptr() as *const u8);
}
