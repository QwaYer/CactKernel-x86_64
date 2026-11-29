// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Superblock metadata: per-filesystem-type statfs numbers.
//!
//! A filesystem registers its numbers once at init
//! ([`vfs_sb_register`]); `statfs` on a path finds the mount that backs it,
//! looks the filesystem type up here, and fills a `cact_statfs_t`.  Numbers
//! default to a RAM-filesystem profile (block size 4096, name length 255, zero
//! block/inode counts) when a type never registers — pseudo filesystems report
//! zero blocks, exactly as they do on Linux.

use core::ffi::c_char;
use core::sync::atomic::{AtomicUsize, Ordering};

const SB_MAX: usize = 16;

#[repr(C)]
struct SbEntry {
    used:   bool,
    fstype: [c_char; 32],
    bsize:  u32,
    blocks: u32,
    bfree:  u32,
    bavail: u32,
    files:  u32,
    ffree:  u32,
}

const SB_EMPTY: SbEntry = SbEntry {
    used:   false,
    fstype: [0; 32],
    bsize:  0,
    blocks: 0,
    bfree:  0,
    bavail: 0,
    files:  0,
    ffree:  0,
};

static mut SB: [SbEntry; SB_MAX] = [SB_EMPTY; SB_MAX];
static SB_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Base pointer of the superblock registry (`addr_of!` on the whole static is
/// safe; indexing a `static mut` element inside `addr_of!` is not).
#[inline]
fn sb_table() -> *mut SbEntry {
    core::ptr::addr_of!(SB) as *mut SbEntry
}

#[inline]
fn cstr_eq(a: *const c_char, b: *const c_char) -> bool {
    let mut i = 0isize;
    // both are NUL-terminated C strings.
    
        loop {
            let ca = kernel_rust::ptr::read(kernel_rust::ptr::offset(a, i));
            let cb = kernel_rust::ptr::read(kernel_rust::ptr::offset(b, i));
            if ca != cb {
                return false;
            }
            if ca == 0 {
                return true;
            }
            i += 1;
        }
    
}

#[inline]
fn copy_name(dst: *mut c_char, src: *const c_char) {
    let mut i = 0usize;
    // `src` is NUL-terminated; `dst` has 32 bytes, we stop at 31.
    
        while i + 1 < 32 && kernel_rust::ptr::read(kernel_rust::ptr::add(src, i)) != 0 {
            kernel_rust::ptr::write(kernel_rust::ptr::add(dst, i), kernel_rust::ptr::read(kernel_rust::ptr::add(src, i)));
            i += 1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(dst, i), 0);
    
}

/// Register (or update) a filesystem type's statfs numbers.  Called at FS init.
pub fn vfs_sb_register(
    fstype: *const c_char,
    bsize: u32,
    blocks: u32,
    bfree: u32,
    bavail: u32,
    files: u32,
    ffree: u32,
) {
    if fstype.is_null() {
        return;
    }
    // single-threaded init-time registry.
    
        for i in 0..SB_COUNT.load(Ordering::Relaxed) {
            let e = kernel_rust::ptr::as_mut(kernel_rust::ptr::add(sb_table(), i));
            if e.used && cstr_eq(e.fstype.as_ptr(), fstype) {
                e.bsize = bsize;
                e.blocks = blocks;
                e.bfree = bfree;
                e.bavail = bavail;
                e.files = files;
                e.ffree = ffree;
                return;
            }
        }
        if SB_COUNT.load(Ordering::Relaxed) < SB_MAX {
            let e = kernel_rust::ptr::as_mut(kernel_rust::ptr::add(sb_table(), SB_COUNT.load(Ordering::Relaxed)));
            e.used = true;
            copy_name(e.fstype.as_mut_ptr(), fstype);
            e.bsize = bsize;
            e.blocks = blocks;
            e.bfree = bfree;
            e.bavail = bavail;
            e.files = files;
            e.ffree = ffree;
            SB_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    
}

/// Fill a 6-word profile (bsize, blocks, bfree, bavail, files, ffree) for a
/// filesystem type.  Returns false and leaves `out` untouched when the type has
/// not registered (the caller then uses the RAM-filesystem defaults).
pub fn sb_lookup(fstype: *const c_char, out: *mut u32) -> bool {
    if fstype.is_null() || out.is_null() {
        return false;
    }
    // init-time-written registry, read-only here.
    
        for i in 0..SB_COUNT.load(Ordering::Relaxed) {
            let e = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(sb_table(), i));
            if e.used && cstr_eq(e.fstype.as_ptr(), fstype) {
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, 0), e.bsize);
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, 1), e.blocks);
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, 2), e.bfree);
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, 3), e.bavail);
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, 4), e.files);
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, 5), e.ffree);
                return true;
            }
        }
    
    false
}
