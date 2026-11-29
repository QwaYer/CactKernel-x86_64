// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Pure physical-memory math: page/address conversion, bitmap indexing, region
//! clipping and the RAM/MMIO boundary computation.
//!
//! No hardware access, no globals and no FFI, so this module is the single
//! source of truth for the PMM's arithmetic and is unit-tested on the host by
//! `Kernel-Unit-Tests-for-Cact/` (P2.1).  `pmm.rs` calls into it; nothing here
//! may reference `crate::`.

/// Physical page size (4 KiB).
pub const PAGE_SIZE: u32 = 4096;

/// Page index -> physical address.
#[inline]
pub const fn page_to_addr(idx: u64) -> u64 {
    idx * PAGE_SIZE as u64
}

/// Physical address -> page index (floor).
#[inline]
pub const fn addr_to_page(addr: u64) -> u64 {
    addr / PAGE_SIZE as u64
}

/// Byte offset of `idx` inside the free-frame bitmap.
#[inline]
pub const fn bitmap_byte(idx: u64) -> usize {
    (idx / 8) as usize
}

/// Bit mask of `idx` inside its bitmap byte.
#[inline]
pub const fn bitmap_mask(idx: u64) -> u8 {
    1u8 << (idx % 8)
}

/// Clip a physical region `[base, base+len)` to `[.., limit)`.  Returns the
/// clipped `(base, end)`, or `None` when the region has no bytes below `limit`.
pub fn clip_to_limit(base: u64, len: u64, limit: u64) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    let end = base.saturating_add(len).min(limit);
    if base >= end {
        return None;
    }
    Some((base, end))
}

/// Half-open page range `[first, last)` covering `[base, end)`.  `first` is
/// rounded up to a page boundary, `last` down; callers must skip the region
/// when `first >= last`.
pub fn aligned_page_range(base: u64, end: u64) -> (u64, u64) {
    let mask = PAGE_SIZE as u64 - 1;
    let first_addr = (base + mask) & !mask;
    let last_addr = end & !mask;
    (addr_to_page(first_addr), addr_to_page(last_addr))
}

/// Page-aligned top of available RAM from the boot map's highest usable end
/// address.  Returns `None` when there is nothing usable (caller keeps its
/// default boundary), `Some(re)` otherwise, with `re` clamped below `limit` and
/// never below `reserved_end`.
pub fn ram_end_from_candidate(candidate: u64, reserved_end: u64, limit: u64) -> Option<u64> {
    if candidate == 0 {
        return None;
    }
    let mask = PAGE_SIZE as u64 - 1;
    let mut re = (candidate + mask) & !mask;
    if re >= limit {
        re = limit - PAGE_SIZE as u64;
    }
    if re >= reserved_end {
        Some(re)
    } else {
        None
    }
}

/// Base VA of the fixed kernel MMIO windows (ACPI temp map, PCIe ECAM): the
/// greater of the RAM top and the PCI hole, rounded up to 2 MiB.  Keeping it at
/// or above `PCI_HOLE_START` (= `USER_STACK_TOP`) puts the windows in the shared
/// kernel half, clear of every user mapping.
pub const fn mmio_window_base(ram_end: u64, hole_start: u64) -> u64 {
    const ALIGN: u64 = 2 * 1024 * 1024;
    let base = if ram_end > hole_start { ram_end } else { hole_start };
    (base + (ALIGN - 1)) & !(ALIGN - 1)
}

/// True when physical address `phys` is *device space* rather than memory.
///
/// Device space is the hole between the top of low RAM (`ram_end`) and the
/// 4 GiB boundary, plus everything at or above the top of RAM (`ram_top`) —
/// which is where firmware places the 64-bit BAR window once it remaps RAM past
/// 4 GiB.  The direct map installs exactly these pages uncached, so a device
/// register read is never served from cache and a RAM page is never forced
/// through to a device.  A machine with no RAM above the hole passes
/// `ram_top == low_mem_end`, and then everything from `ram_end` up is device
/// space.
pub const fn is_device_space(phys: u64, ram_end: u64, ram_top: u64, low_mem_end: u64) -> bool {
    phys >= ram_end && (phys < low_mem_end || phys >= ram_top)
}
