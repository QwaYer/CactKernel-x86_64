// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Generic inode address space: a per-file page cache any filesystem can use.
//!
//! An address space is identified by `(owner, ino)` — the filesystem instance
//! (`node->priv`, stable across lookups) plus the inode number — *not* by the
//! `vfs_node_t` pointer, which some filesystems (ext4) allocate per walk.
//!
//! Objects are memfd page arrays, so a `MAP_SHARED` mmap of the file maps the
//! same frames read()/write() use.  A filesystem with its own backing store
//! (ext4) registers raw read/write callbacks: pages are cold-populated from
//! the store on first read and written through on write (and flushed from the
//! mapping on munmap).  A RAM filesystem (tmpfs) registers no callbacks — the
//! page array *is* the storage.

use core::ffi::{c_char, c_void};
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

const AS_MAX: usize = 128;
/// Initial page count the per-object mirror bitmaps cover (4 MiB); they are
/// grown from the heap on demand, so an object is not limited to this.  The old
/// fixed `AS_MAX_PAGES = 1024` silently stopped tracking anything past 4 MiB —
/// and on the populate path it stopped *filling* those pages entirely.
const AS_PAGES_INITIAL: usize = 1024;
const PAGE: usize = 4096;
/// Ceiling on one object's mirror bitmaps: a sanity bound on the growable
/// per-object arrays (the PMM itself is sized from the boot map at run time).
const AS_PAGES_MAX: usize = cact_mm::PMM_MAX_FRAMES as usize;

/// Bytes a bitmap describing `pages` pages occupies.
#[inline]
const fn bitmap_bytes(pages: usize) -> usize {
    (pages + 7) / 8
}

/// Raw backing I/O: read/write `size` bytes at file offset `off` for
/// `(owner, ino)`.  Returns the byte count, or negative on error.
pub type BackingFn = extern "C" fn(*mut c_void, u32, u64, u32, *mut c_char) -> i32;

struct AddrSpace {
    used:    bool,
    owner:   *mut c_void,
    ino:     u32,
    mfd:     i32,
    size:    u64,
    /// Pages the two bitmaps below can describe (0 until the first growth).
    cap_pages: u32,
    /// `kmalloc`'d "page is populated" bitmap (`bitmap_bytes(cap_pages)` bytes).
    present: *mut u8,
    /// `kmalloc`'d "page needs write-back" bitmap, same size as `present`.
    dirty:   *mut u8,
    rfn:     Option<BackingFn>,
    wfn:     Option<BackingFn>,
}

const AS_EMPTY: AddrSpace = AddrSpace {
    used:    false,
    owner:   ptr::null_mut(),
    ino:     0,
    mfd:     0,
    size:    0,
    cap_pages: 0,
    present: ptr::null_mut(),
    dirty:   ptr::null_mut(),
    rfn:     None,
    wfn:     None,
};

static mut AS: [AddrSpace; AS_MAX] = [AS_EMPTY; AS_MAX];
static AS_COUNT: AtomicUsize = AtomicUsize::new(0);
// Lightweight counters (objects live, page populates, page flushes).
static AS_OBJECTS: AtomicU32 = AtomicU32::new(0);
static AS_POPULATES: AtomicU32 = AtomicU32::new(0);
static AS_FLUSHES: AtomicU32 = AtomicU32::new(0);

/// Base pointer of the address-space table (`addr_of!` on the whole static is
/// safe; indexing a `static mut` element inside `addr_of!` is not).
#[inline]
fn as_table() -> *mut AddrSpace {
    core::ptr::addr_of!(AS) as *mut AddrSpace
}

/// # Safety
///
/// `bm` must point to a bitmap covering page index `i`.
#[inline]
fn bit(bm: *const u8, i: usize) -> bool {
    // per the caller contract the byte holding bit `i` is in bounds.
     kernel_rust::ptr::read(kernel_rust::ptr::add(bm, i / 8)) & (1 << (i % 8)) != 0 
}

/// # Safety
///
/// `bm` must point to a bitmap covering page index `i`.
#[inline]
fn set_bit(bm: *mut u8, i: usize) {
    // per the caller contract the byte holding bit `i` is in bounds.
     let p = kernel_rust::ptr::add(bm, i / 8);
    kernel_rust::ptr::write(p, kernel_rust::ptr::read(p) | (1 << (i % 8)));
}

/// # Safety
///
/// `bm` must point to a bitmap covering page index `i`.
#[inline]
fn clear_bit(bm: *mut u8, i: usize) {
    // per the caller contract the byte holding bit `i` is in bounds.
     let p = kernel_rust::ptr::add(bm, i / 8);
    kernel_rust::ptr::write(p, kernel_rust::ptr::read(p) & !(1 << (i % 8)));
}

/// Make sure `a`'s mirror bitmaps can describe `need_pages` pages, growing both
/// from the heap (and preserving what they already record).  Returns false when
/// the growth is impossible; the caller then simply does not track those pages.
fn ensure_bits(a: &mut AddrSpace, need_pages: usize) -> bool {
    if !a.present.is_null() && need_pages <= a.cap_pages as usize {
        return true;
    }
    let mut cap = if a.cap_pages == 0 { AS_PAGES_INITIAL } else { a.cap_pages as usize };
    while cap < need_pages {
        cap = core::cmp::min(cap.saturating_mul(2), AS_PAGES_MAX);
    }
    if cap < need_pages {
        return false;
    }
    let bytes = bitmap_bytes(cap);
    let new_present = cact_mm::kmalloc(bytes);
    let new_dirty = cact_mm::kmalloc(bytes);
    if new_present.is_null() || new_dirty.is_null() {
        // Each non-null block was just allocated here and is owned here.
        if !new_present.is_null() { cact_mm::kfree(new_present); }
        if !new_dirty.is_null() { cact_mm::kfree(new_dirty); }
        return false;
    }
    // both new blocks are `bitmap_bytes(cap)`-byte `kmalloc` allocations
    // (checked non-null), the old ones are this object's own (or null) and hold
    // `bitmap_bytes(cap_pages)` bytes each; the copy stays inside both, and the
    // old blocks are released exactly once as they are replaced.
    
        kernel_rust::ptr::write_bytes(new_present, 0, bytes);
        kernel_rust::ptr::write_bytes(new_dirty, 0, bytes);
        if !a.present.is_null() {
            let old = bitmap_bytes(a.cap_pages as usize);
            kernel_rust::ptr::copy_nonoverlapping(a.present, new_present, old.min(bytes));
            cact_mm::kfree(a.present);
        }
        if !a.dirty.is_null() {
            let old = bitmap_bytes(a.cap_pages as usize);
            kernel_rust::ptr::copy_nonoverlapping(a.dirty, new_dirty, old.min(bytes));
            cact_mm::kfree(a.dirty);
        }
    
    a.present = new_present;
    a.dirty = new_dirty;
    a.cap_pages = cap as u32;
    true
}

fn as_of(owner: *mut c_void, ino: u32) -> *mut AddrSpace {
    // fixed static table; linear scan / reuse / append.
    
        let f = as_find(owner, ino);
        if !f.is_null() {
            return f;
        }
        // Reuse a slot an earlier `vfs_as_release` cleared, so the table is
        // bounded by the objects *alive* rather than by every object ever made
        // (a shm or /tmp workload that creates and drops objects in a loop
        // would otherwise exhaust AS_MAX permanently).
        let mut idx = AS_COUNT.load(Ordering::Relaxed);
        for i in 0..AS_COUNT.load(Ordering::Relaxed) {
            if !kernel_rust::ptr::as_ref(kernel_rust::ptr::add(as_table(), i)).used {
                idx = i;
                break;
            }
        }
        if idx == AS_COUNT.load(Ordering::Relaxed) && AS_COUNT.load(Ordering::Relaxed) >= AS_MAX {
            return ptr::null_mut();
        }
        let h = kernel_rust::fs::memfd_create(ptr::null(), 0, 0);
        if h <= 0 {
            return ptr::null_mut();
        }
        kernel_rust::fs::memfd_ref(h);
        let a = kernel_rust::ptr::as_mut(kernel_rust::ptr::add(as_table(), idx));
        a.used = true;
        a.owner = owner;
        a.ino = ino;
        a.mfd = h;
        a.size = 0;
        a.cap_pages = 0;
        a.present = ptr::null_mut();
        a.dirty = ptr::null_mut();
        a.rfn = None;
        a.wfn = None;
        if idx == AS_COUNT.load(Ordering::Relaxed) {
            AS_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        AS_OBJECTS.fetch_add(1, Ordering::Relaxed);
        kernel_rust::ptr::add(as_table(), idx)
    
}

/// Find an existing address space without creating one.
fn as_find(owner: *mut c_void, ino: u32) -> *mut AddrSpace {
    // fixed static table; linear scan.
    
        for i in 0..AS_COUNT.load(Ordering::Relaxed) {
            let a = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(as_table(), i));
            if a.used && a.owner == owner && a.ino == ino {
                return kernel_rust::ptr::add(as_table(), i);
            }
        }
    
    ptr::null_mut()
}

/// Register the raw backing read/write callbacks for `(owner, ino)`.
pub fn vfs_as_set_backing(
    owner: *mut c_void,
    ino: u32,
    rfn: Option<BackingFn>,
    wfn: Option<BackingFn>,
) {
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return;
    }
    // `a` is a live table entry.
    
        kernel_rust::ptr::as_mut(a).rfn = rfn;
        kernel_rust::ptr::as_mut(a).wfn = wfn;
    
}

/// Set the logical file size (grows the backing memfd as needed).
pub fn vfs_as_setsize(owner: *mut c_void, ino: u32, size: u64) {
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return;
    }
    // `a` is live.
    
        if size > kernel_rust::ptr::as_ref(a).size {
            let cur = kernel_rust::fs::memfd_size(kernel_rust::ptr::as_ref(a).mfd);
            if (size as i64) > cur {
                kernel_rust::fs::memfd_truncate(kernel_rust::ptr::as_ref(a).mfd, size);
            }
        }
        kernel_rust::ptr::as_mut(a).size = size;
    
}

/// Current logical size, or -1.
pub fn vfs_as_size(owner: *mut c_void, ino: u32) -> i64 {
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return -1;
    }
    // `a` is live.
     kernel_rust::ptr::as_ref(a).size as i64 
}

/// Populate any missing pages of `[off, off+size)` from the backing read.
fn populate(a: *mut AddrSpace, off: u64, size: u32) {
    // `a` is live; the memfd and frames stay alive under no eviction.
    
        let h = kernel_rust::ptr::as_ref(a).mfd;
        let first = (off as usize) / PAGE;
        let last = ((off + size as u64 - 1) as usize) / PAGE;
        // Pages past the bitmap can only be re-populated every time (never
        // skipped as present), which keeps reads correct at any file size.
        let tracked = ensure_bits(kernel_rust::ptr::as_mut(a), last + 1);
        for p in first..=last {
            if tracked && bit(kernel_rust::ptr::as_ref(a).present, p) {
                continue;
            }
            if let Some(rfn) = kernel_rust::ptr::as_ref(a).rfn {
                // Ensure the frame exists, then let the filesystem fill it.
                let need = ((p + 1) * PAGE) as u64;
                if (need as i64) > kernel_rust::fs::memfd_size(h) {
                    kernel_rust::fs::memfd_truncate(h, need);
                }
                let page = kernel_rust::fs::memfd_get_page(h, p as u32);
                if !page.is_null() {
                    rfn(kernel_rust::ptr::as_ref(a).owner, kernel_rust::ptr::as_ref(a).ino, (p * PAGE) as u64, PAGE as u32, page as *mut c_char);
                }
            }
            if tracked {
                set_bit(kernel_rust::ptr::as_ref(a).present, p);
            }
            AS_POPULATES.fetch_add(1, Ordering::Relaxed);
        }
    
}

pub fn vfs_as_read(
    owner: *mut c_void,
    ino: u32,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    if size == 0 {
        return 0;
    }
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return -1;
    }
    // `a` is live.
    let fsz = { kernel_rust::ptr::as_ref(a).size };
    if off >= fsz {
        return 0;
    }
    let n = if (size as u64) > fsz - off { (fsz - off) as u32 } else { size };
     populate(a, off, n) ;
    // `a` is live and `buf` is the caller's buffer.
     kernel_rust::fs::memfd_read(kernel_rust::ptr::as_ref(a).mfd, off, buf as *mut u8, n) 
}

pub fn vfs_as_write(
    owner: *mut c_void,
    ino: u32,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    if size == 0 {
        return 0;
    }
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return -1;
    }
    // `a` is live.
    let w = { kernel_rust::fs::memfd_write(kernel_rust::ptr::as_ref(a).mfd, off, buf as *const u8, size) };
    if w <= 0 {
        return w;
    }
    let end = off + w as u64;
    // `a` is live; mark the touched pages present + dirty.
    
        if end > kernel_rust::ptr::as_ref(a).size {
            kernel_rust::ptr::as_mut(a).size = end;
        }
        let first = (off as usize) / PAGE;
        let last = ((end - 1) as usize) / PAGE;
        // A page the bitmaps cannot describe is simply left untracked; the write
        // itself already went through the memfd.
        let tracked = ensure_bits(kernel_rust::ptr::as_mut(a), last + 1);
        if tracked {
            for p in first..=last {
                set_bit(kernel_rust::ptr::as_ref(a).present, p);
                set_bit(kernel_rust::ptr::as_ref(a).dirty, p);
            }
        }
        // Write through to the backing store so normal write() is durable.
        if let Some(wfn) = kernel_rust::ptr::as_ref(a).wfn {
            let r = wfn(kernel_rust::ptr::as_ref(a).owner, kernel_rust::ptr::as_ref(a).ino, off, w as u32, buf);
            if r == w && tracked {
                for p in first..=last {
                    clear_bit(kernel_rust::ptr::as_ref(a).dirty, p);
                }
            }
        }
    
    w
}

pub fn vfs_as_truncate(owner: *mut c_void, ino: u32, length: u64) -> i32 {
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return -1;
    }
    // `a` is live.
    
        // No fixed size ceiling here: the memfd behind the object grows to
        // whatever `MEMFD_PAGES_MAX` (the PMM's own frame ceiling) allows.
        if length > kernel_rust::ptr::as_ref(a).size {
            kernel_rust::fs::memfd_truncate(kernel_rust::ptr::as_ref(a).mfd, length);
        } else {
            kernel_rust::fs::memfd_truncate(kernel_rust::ptr::as_ref(a).mfd, length);
        }
        kernel_rust::ptr::as_mut(a).size = length;
    
    0
}

/// Flush the pages of `[off, off+size)` to the backing store (if any).
pub fn vfs_as_flush(owner: *mut c_void, ino: u32, off: u64, size: u64) {
    let a = { as_find(owner, ino) };
    if a.is_null() {
        return;
    }
    // `a` is live.
    
        let wfn = match kernel_rust::ptr::as_ref(a).wfn {
            Some(f) => f,
            None => return,
        };
        let fsz = kernel_rust::ptr::as_ref(a).size;
        if off >= fsz || size == 0 {
            return;
        }
        let end = core::cmp::min(off + size, fsz);
        let first = (off as usize) / PAGE;
        let last = ((end - 1) as usize) / PAGE;
        for p in first..=last {
            if p >= kernel_rust::ptr::as_ref(a).cap_pages as usize || !bit(kernel_rust::ptr::as_ref(a).present, p) {
                continue;
            }
            let page_off = (p * PAGE) as u64;
            let chunk = core::cmp::min(PAGE as u64, fsz - page_off) as u32;
            let page = kernel_rust::fs::memfd_get_page(kernel_rust::ptr::as_ref(a).mfd, p as u32);
            if !page.is_null() {
                wfn(kernel_rust::ptr::as_ref(a).owner, kernel_rust::ptr::as_ref(a).ino, page_off, chunk, page as *mut c_char);
            }
            clear_bit(kernel_rust::ptr::as_ref(a).dirty, p);
            AS_FLUSHES.fetch_add(1, Ordering::Relaxed);
        }
    
}

/// Flush every dirty page of every address space (call at unmount / shutdown).
pub fn vfs_as_flush_all() {
    // fixed static table; flush is idempotent per object.
    
        for i in 0..AS_COUNT.load(Ordering::Relaxed) {
            let a = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(as_table(), i));
            if a.used && a.wfn.is_some() && a.size > 0 {
                vfs_as_flush(a.owner, a.ino, 0, a.size);
            }
        }
    
}

/// Report `[live objects, page populates, page flushes, capacity]`.
pub fn vfs_as_stats(out: *mut u32) {
    if out.is_null() {
        return;
    }
    // `out` has 4 writable words.
    
        kernel_rust::ptr::write(out, AS_OBJECTS.load(Ordering::Relaxed));
        kernel_rust::ptr::write(kernel_rust::ptr::add(out, 1), AS_POPULATES.load(Ordering::Relaxed));
        kernel_rust::ptr::write(kernel_rust::ptr::add(out, 2), AS_FLUSHES.load(Ordering::Relaxed));
        kernel_rust::ptr::write(kernel_rust::ptr::add(out, 3), AS_MAX as u32);
    
}

/// Resolve mmap backing: the address space's memfd handle.
pub fn vfs_as_backing(
    owner: *mut c_void,
    ino: u32,
    off: u32,
    _len: u32,
    backing: *mut i32,
    obj_off: *mut u32,
) -> i32 {
    if backing.is_null() || obj_off.is_null() {
        return -1;
    }
    let a = { as_of(owner, ino) };
    if a.is_null() {
        return -1;
    }
    // out-pointers non-null; `a` live.
    
        kernel_rust::ptr::write(backing, kernel_rust::ptr::as_ref(a).mfd);
        kernel_rust::ptr::write(obj_off, off);
    
    0
}

/// Flush then release the address space for `(owner, ino)`.
pub fn vfs_as_release(owner: *mut c_void, ino: u32) {
    // fixed static table.
    
        for i in 0..AS_COUNT.load(Ordering::Relaxed) {
            let a = kernel_rust::ptr::as_mut(kernel_rust::ptr::add(as_table(), i));
            if a.used && a.owner == owner && a.ino == ino {
                if a.wfn.is_some() && a.size > 0 {
                    vfs_as_flush(owner, ino, 0, a.size);
                }
                if a.mfd > 0 {
                    kernel_rust::fs::memfd_close(a.mfd);
                    a.mfd = 0;
                }
                // The mirror bitmaps belong to this entry; give them back so a
                // later object reusing the slot starts clean.
                if !a.present.is_null() {
                    cact_mm::kfree(a.present);
                    a.present = ptr::null_mut();
                }
                if !a.dirty.is_null() {
                    cact_mm::kfree(a.dirty);
                    a.dirty = ptr::null_mut();
                }
                a.cap_pages = 0;
                a.used = false;
                a.owner = ptr::null_mut();
                a.ino = 0;
                a.size = 0;
                a.rfn = None;
                a.wfn = None;
                if AS_OBJECTS.load(Ordering::Relaxed) > 0 { AS_OBJECTS.fetch_sub(1, Ordering::Relaxed); }
                return;
            }
        }
    
}
