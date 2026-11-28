// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Safe wrappers for the VFS core helpers a driver node's hooks call
//! (`Cact/fs/vfs`).  The node layouts themselves are the driver crate's own
//! mirrors and cross here opaquely.

use core::ffi::c_void;

use crate::sys;

/// Fill the generic `cact_stat_t` fields from `node`.  `node` is the node whose
/// ops table carries the calling `stat` hook, and `buf` a writable stat struct
/// of the caller's own layout.
pub fn fill_stat(node: *mut c_void, buf: *mut c_void) {
    // SAFETY: both are live objects owned by the calling VFS hook.
    unsafe { sys::vfs_fill_stat(node, buf) };
}

/// Read `size` bytes at `off` from `node` into `buf` (`read_vfs`), returning the
/// byte count (or a negative error).  Used by the demand-paging path to fault a
/// file-backed page in.
pub fn read(node: *mut c_void, off: u64, size: u32, buf: *mut u8) -> i32 {
    // SAFETY: `node` is a live VFS node and `buf` a writable buffer of `size`
    // bytes, which is the contract the C reader upholds.
    unsafe { sys::read_vfs(node, off, size, buf) }
}

/// Resolve an fd + mmap offset to a shared backing object (`vfs_mmap_resolve`).
/// Returns 0 and writes the object handle + in-object byte offset when the fd is
/// backed (memfd, DRM GEM, …); < 0 when it is not.
pub fn mmap_resolve(
    fd: i32,
    off: u64,
    len: u32,
    backing_out: *mut i32,
    obj_off_out: *mut u32,
) -> i32 {
    // SAFETY: `backing_out`/`obj_off_out` are live out-parameters the C routine
    // writes only on success.
    unsafe { sys::vfs_mmap_resolve(fd, off, len, backing_out, obj_off_out) }
}

/// Flush a file-backed mapping's page-cache range back to its filesystem
/// (`vfs_as_flush_fd`).
pub fn as_flush_fd(fd: i32, off: u32, size: u32) {
    // SAFETY: `fd`/`off`/`size` name a live mapping the caller owns; no pointers
    // cross.
    unsafe { sys::vfs_as_flush_fd(fd, off, size) };
}

/// Walk `path` (NUL-terminated) from `root`, without following a final symlink
/// (`vfs_walk_path`).  Returns the node, or null with `errno` set.
pub fn walk_path(root: *mut c_void, path: *const u8) -> *mut c_void {
    // SAFETY: `root` is a live VFS node and `path` a NUL-terminated string.
    unsafe { sys::vfs_walk_path(root, path) }
}

/// Walk `path` from `root`, following the final symlink (`vfs_walk_path_follow`).
/// Returns the node, or null with the errno written to `err_out`.
pub fn walk_path_follow(root: *mut c_void, path: *const u8, err_out: *mut i32) -> *mut c_void {
    // SAFETY: `root` is a live node, `path` NUL-terminated, and `err_out` a live
    // `i32` the C routine writes only on failure.
    unsafe { sys::vfs_walk_path_follow(root, path, err_out) }
}

/// Check `node` against permission mask `perm` (`vfs_check_perm`); nonzero =
/// allowed.
pub fn check_perm(node: *mut c_void, perm: u32) -> i32 {
    // SAFETY: `node` is a live VFS node; `perm` is a plain mask.
    unsafe { sys::vfs_check_perm(node, perm) }
}

/// Drop a reference to VFS node `node` (`close_vfs`).
pub fn close(node: *mut c_void) {
    // SAFETY: `node` is a live node the caller holds a reference to.
    unsafe { sys::close_vfs(node) };
}

/// Take a reference to VFS node `node` (`open_vfs`).
pub fn open(node: *mut c_void) {
    // SAFETY: `node` is a live node the caller holds a reference to.
    unsafe { sys::open_vfs(node) };
}

/// Take a reference to open file object `f` (`file_ref`); returns `f`.
pub fn file_ref(f: *mut c_void) -> *mut c_void {
    // SAFETY: `f` is a live open file object.
    unsafe { sys::file_ref(f) }
}

/// Drop a reference to open file object `f` (`file_unref`); returns the new
/// reference count.
pub fn file_unref(f: *mut c_void) -> i32 {
    // SAFETY: `f` is a live open file object the caller holds a reference to.
    unsafe { sys::file_unref(f) }
}

/// The kernel's VFS root node pointer (`vfs_root`, a C global).
pub fn root() -> *mut c_void {
    // SAFETY: `vfs_root` is a C global; `addr_of!` reads it without forming a
    // reference, so no `static mut` reference is created.
    unsafe { core::ptr::addr_of!(sys::vfs_root).read() }
}
