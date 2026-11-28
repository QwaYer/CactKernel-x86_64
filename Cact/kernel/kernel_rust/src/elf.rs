// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Safe wrappers for the kernel's ELF loader (`Cact/kernel/elf`).  The loader
//! builds a user image into the caller's page directory and records its frames
//! in the caller's page tracker; both cross here as opaque pointers, as does the
//! interpreter-layout struct the caller owns.

use core::ffi::c_void;

use crate::sys;

/// Load the ELF at NUL-terminated `path` into page directory `pd`, recording
/// its frames in `tracker`.  Returns the entry point, or null on failure.
pub fn load(path: *const u8, pd: *mut u64, tracker: *mut c_void) -> *mut c_void {
    // SAFETY: `path` is NUL-terminated and `pd`/`tracker` are the caller's live
    // address space and page tracker, which the loader fills in.
    unsafe { sys::load_elf(path, pd, tracker) }
}

/// Load the ELF at `path` together with its dynamic interpreter.  `info` is the
/// caller's interpreter-layout out-struct.
pub fn load_interp(
    path: *const u8,
    interp_path: *const u8,
    pd: *mut u64,
    tracker: *mut c_void,
    info: *mut c_void,
) -> *mut c_void {
    // SAFETY: both paths are NUL-terminated and `pd`/`tracker`/`info` are the
    // caller's live objects the loader writes.
    unsafe { sys::load_elf_interp(path, interp_path, pd, tracker, info) }
}

/// Read the `PT_INTERP` path of the ELF at `path` into `out` (bounded by
/// `out_max`).  Returns the path length or a negative error.
pub fn interp_path(path: *const u8, out: *mut u8, out_max: i32) -> i32 {
    // SAFETY: `path` is NUL-terminated and `out` writable for `out_max` bytes.
    unsafe { sys::elf_get_interp_path(path, out, out_max) }
}

/// The `brk` start recorded for the executed ELF's `node`.
pub fn brk_start(node: *mut c_void) -> u64 {
    // SAFETY: `node` is a live VFS node the caller owns.
    unsafe { sys::elf_get_brk_start(node) }
}

/// Load the exec symbol table of the ELF at `path` into process `proc`.
pub fn load_exec_symtab(path: *const u8, proc: *mut c_void) {
    // SAFETY: `path` is NUL-terminated and `proc` the caller's live process
    // object the symbol table is attached to.
    unsafe { sys::elf_load_exec_symtab(path, proc) };
}
