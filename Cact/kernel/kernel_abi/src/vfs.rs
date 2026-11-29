// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! The VFS core's exported C ABI (`Cact/fs/vfs/vfs.h`, `pipe.h`): every
//! `#[no_mangle]` entry point the C filesystems, the syscall layer and the
//! scheduler's `extern` bind to.  Each is a thin thunk onto a `pub fn` of the
//! same name in `cact_vfs`, so the symbol names stay byte-for-byte identical
//! while the attribute Rust counts as `unsafe` lives only here.
//!
//! The `vfs_root` global's storage also moves here (`#[export_name]` keeps the
//! C name); `cact_vfs` reads it through `kernel_rust::vfs::root()`.

#![allow(unsafe_code)] // for `#[no_mangle]` only; the bodies are plain calls

use core::ffi::{c_char, c_void};

use cact_vfs::abi::{CactStat, CactStatfs, CactStatx, File, VfsDirent, VfsNode};
use cact_vfs::addr::BackingFn;

/// Global VFS root (`vfs_node_t *vfs_root`), set by the first mount
/// (`mntfs.c`).  The storage lives here so `cact_vfs` carries no `#[no_mangle]`.
#[no_mangle]
pub static mut vfs_root: *mut c_void = core::ptr::null_mut();

// ── Mount tree / path resolution (vfs.rs) ───────────────────────────────

#[no_mangle]
pub extern "C" fn vfs_init() {
    cact_vfs::vfs::vfs_init()
}

#[no_mangle]
pub extern "C" fn vfs_mount(host: *mut VfsNode, name: *const c_char, target: *mut VfsNode) -> i32 {
    cact_vfs::vfs::vfs_mount(host, name, target)
}

#[no_mangle]
pub extern "C" fn vfs_mount_ex(
    host: *mut VfsNode,
    name: *const c_char,
    target: *mut VfsNode,
    fstype: *const c_char,
) -> i32 {
    cact_vfs::vfs::vfs_mount_ex(host, name, target, fstype)
}

#[no_mangle]
pub extern "C" fn vfs_umount(host: *mut VfsNode, name: *const c_char) -> i32 {
    cact_vfs::vfs::vfs_umount(host, name)
}

#[no_mangle]
pub extern "C" fn vfs_walk_path(start: *mut VfsNode, path: *const c_char) -> *mut VfsNode {
    cact_vfs::vfs::vfs_walk_path(start, path)
}

#[no_mangle]
pub extern "C" fn vfs_walk_path_follow(
    start: *mut VfsNode,
    path: *const c_char,
    err_out: *mut i32,
) -> *mut VfsNode {
    cact_vfs::vfs::vfs_walk_path_follow(start, path, err_out)
}

#[no_mangle]
pub extern "C" fn finddir_vfs(dir: *mut VfsNode, name: *const c_char) -> *mut VfsNode {
    cact_vfs::vfs::finddir_vfs(dir, name)
}

#[no_mangle]
pub extern "C" fn vfs_lookup_child(
    dir: *mut VfsNode,
    name: *const c_char,
    follow: i32,
) -> *mut VfsNode {
    cact_vfs::vfs::vfs_lookup_child(dir, name, follow)
}

#[no_mangle]
pub extern "C" fn vfs_render_mounts(buf: *mut c_char, cap: i32) -> i32 {
    cact_vfs::vfs::vfs_render_mounts(buf, cap)
}

#[no_mangle]
pub extern "C" fn listdir_vfs(dir: *mut VfsNode) {
    cact_vfs::vfs::listdir_vfs(dir)
}

#[no_mangle]
pub extern "C" fn vfs_fill_statfs(node: *mut VfsNode, buf: *mut CactStatfs) {
    cact_vfs::vfs::vfs_fill_statfs(node, buf)
}

// ── Node lifetime / symlinks / links (vfs.rs) ───────────────────────────

#[no_mangle]
pub extern "C" fn vfs_node_ref(node: *mut VfsNode) {
    cact_vfs::vfs::vfs_node_ref(node)
}

#[no_mangle]
pub extern "C" fn vfs_node_unref(node: *mut VfsNode) {
    cact_vfs::vfs::vfs_node_unref(node)
}

#[no_mangle]
pub extern "C" fn vfs_symlink_alloc(target: *const c_char, target_len: u32) -> *mut VfsNode {
    cact_vfs::vfs::vfs_symlink_alloc(target, target_len)
}

#[no_mangle]
pub extern "C" fn vfs_readlink_node(node: *mut VfsNode, buf: *mut c_char, bufsz: u32) -> i32 {
    cact_vfs::vfs::vfs_readlink_node(node, buf, bufsz)
}

#[no_mangle]
pub extern "C" fn vfs_symlink(
    dir: *mut VfsNode,
    name: *const c_char,
    target: *const c_char,
) -> i32 {
    cact_vfs::vfs::vfs_symlink(dir, name, target)
}

#[no_mangle]
pub extern "C" fn vfs_link(
    dir: *mut VfsNode,
    name: *const c_char,
    target_node: *mut VfsNode,
) -> i32 {
    cact_vfs::vfs::vfs_link(dir, name, target_node)
}

#[no_mangle]
pub extern "C" fn vfs_rename_at(
    olddir: *mut VfsNode,
    oldname: *const c_char,
    newdir: *mut VfsNode,
    newname: *const c_char,
) -> i32 {
    cact_vfs::vfs::vfs_rename_at(olddir, oldname, newdir, newname)
}

#[no_mangle]
pub extern "C" fn vfs_unlink(dir: *mut VfsNode, name: *const c_char) -> i32 {
    cact_vfs::vfs::vfs_unlink(dir, name)
}

// ── Generic I/O dispatch (ops.rs) ───────────────────────────────────────

#[no_mangle]
pub extern "C" fn vfs_as_flush_fd(fd: i32, off: u32, size: u32) {
    cact_vfs::ops::vfs_as_flush_fd(fd, off, size)
}

#[no_mangle]
pub extern "C" fn read_vfs(node: *mut VfsNode, off: u64, size: u32, buf: *mut c_char) -> i32 {
    cact_vfs::ops::read_vfs(node, off, size, buf)
}

#[no_mangle]
pub extern "C" fn write_vfs(node: *mut VfsNode, off: u64, size: u32, buf: *mut c_char) -> i32 {
    cact_vfs::ops::write_vfs(node, off, size, buf)
}

#[no_mangle]
pub extern "C" fn open_vfs(node: *mut VfsNode) {
    cact_vfs::ops::open_vfs(node)
}

#[no_mangle]
pub extern "C" fn close_vfs(node: *mut VfsNode) {
    cact_vfs::ops::close_vfs(node)
}

#[no_mangle]
pub extern "C" fn ioctl_vfs(node: *mut VfsNode, cmd: u32, arg: *mut c_void) -> i32 {
    cact_vfs::ops::ioctl_vfs(node, cmd, arg)
}

#[no_mangle]
pub extern "C" fn read_file_vfs(f: *mut File, off: u64, size: u32, buf: *mut c_char) -> i32 {
    cact_vfs::ops::read_file_vfs(f, off, size, buf)
}

#[no_mangle]
pub extern "C" fn write_file_vfs(f: *mut File, off: u64, size: u32, buf: *mut c_char) -> i32 {
    cact_vfs::ops::write_file_vfs(f, off, size, buf)
}

#[no_mangle]
pub extern "C" fn ioctl_file_vfs(f: *mut File, cmd: u32, arg: *mut c_void) -> i32 {
    cact_vfs::ops::ioctl_file_vfs(f, cmd, arg)
}

#[no_mangle]
pub extern "C" fn poll_file_vfs(f: *mut File, events: u32) -> i32 {
    cact_vfs::ops::poll_file_vfs(f, events)
}

#[no_mangle]
pub extern "C" fn vfs_mmap_resolve(
    fd: i32,
    off: u64,
    len: u32,
    backing_out: *mut i32,
    obj_off_out: *mut u32,
) -> i32 {
    cact_vfs::ops::vfs_mmap_resolve(fd, off, len, backing_out, obj_off_out)
}

#[no_mangle]
pub extern "C" fn readdir_vfs(dir: *mut VfsNode, index: u32) -> *mut VfsDirent {
    cact_vfs::ops::readdir_vfs(dir, index)
}

#[no_mangle]
pub extern "C" fn create_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    cact_vfs::ops::create_vfs(dir, name)
}

#[no_mangle]
pub extern "C" fn delete_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    cact_vfs::ops::delete_vfs(dir, name)
}

#[no_mangle]
pub extern "C" fn mkdir_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    cact_vfs::ops::mkdir_vfs(dir, name)
}

#[no_mangle]
pub extern "C" fn rmdir_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    cact_vfs::ops::rmdir_vfs(dir, name)
}

#[no_mangle]
pub extern "C" fn rename_vfs(
    dir: *mut VfsNode,
    oldname: *const c_char,
    newname: *const c_char,
) -> i32 {
    cact_vfs::ops::rename_vfs(dir, oldname, newname)
}

#[no_mangle]
pub extern "C" fn vfs_check_perm(node: *mut VfsNode, perm: u32) -> i32 {
    cact_vfs::ops::vfs_check_perm(node, perm)
}

#[no_mangle]
pub extern "C" fn truncate_vfs(node: *mut VfsNode, length: u64) -> i32 {
    cact_vfs::ops::truncate_vfs(node, length)
}

#[no_mangle]
pub extern "C" fn chmod_vfs(node: *mut VfsNode, mode: u32) -> i32 {
    cact_vfs::ops::chmod_vfs(node, mode)
}

#[no_mangle]
pub extern "C" fn chown_vfs(node: *mut VfsNode, uid: u32, gid: u32) -> i32 {
    cact_vfs::ops::chown_vfs(node, uid, gid)
}

#[no_mangle]
pub extern "C" fn mknod_vfs(
    dir: *mut VfsNode,
    name: *const c_char,
    mode: u32,
    dev: u32,
) -> i32 {
    cact_vfs::ops::mknod_vfs(dir, name, mode, dev)
}

#[no_mangle]
pub extern "C" fn stat_vfs(node: *mut VfsNode, buf: *mut CactStat) -> i32 {
    cact_vfs::ops::stat_vfs(node, buf)
}

#[no_mangle]
pub extern "C" fn poll_vfs(node: *mut VfsNode, events: u32) -> i32 {
    cact_vfs::ops::poll_vfs(node, events)
}

// ── dcache (dcache.rs) ──────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn vfs_set_nocache(node: *mut VfsNode) {
    cact_vfs::dcache::vfs_set_nocache(node)
}

// ── file descriptions / path canonicalisation / stat (file.rs) ──────────

#[no_mangle]
pub extern "C" fn file_alloc(node: *mut VfsNode) -> *mut File {
    cact_vfs::file::file_alloc(node)
}

#[no_mangle]
pub extern "C" fn file_free(f: *mut File) {
    cact_vfs::file::file_free(f)
}

#[no_mangle]
pub extern "C" fn file_ref(f: *mut File) -> *mut File {
    cact_vfs::file::file_ref(f)
}

#[no_mangle]
pub extern "C" fn file_unref(f: *mut File) -> i32 {
    cact_vfs::file::file_unref(f)
}

#[no_mangle]
pub extern "C" fn vfs_make_abs(path: *const c_char, abs: *mut c_char, abs_max: i32) {
    cact_vfs::file::vfs_make_abs(path, abs, abs_max)
}

#[no_mangle]
pub extern "C" fn vfs_resolve_path(path: *const c_char) -> *mut VfsNode {
    cact_vfs::file::vfs_resolve_path(path)
}

#[no_mangle]
pub extern "C" fn vfs_resolve_parent_follow(
    path: *const c_char,
    basename_out: *mut c_char,
    basename_max: i32,
) -> *mut VfsNode {
    cact_vfs::file::vfs_resolve_parent_follow(path, basename_out, basename_max)
}

#[no_mangle]
pub extern "C" fn vfs_resolve_parent(
    path: *const c_char,
    basename_out: *mut c_char,
    basename_max: i32,
) -> *mut VfsNode {
    cact_vfs::file::vfs_resolve_parent(path, basename_out, basename_max)
}

#[no_mangle]
pub extern "C" fn vfs_type_to_mode(type_: u32) -> u32 {
    cact_vfs::file::vfs_type_to_mode(type_)
}

#[no_mangle]
pub extern "C" fn vfs_fill_stat(node: *mut VfsNode, buf: *mut CactStat) {
    cact_vfs::file::vfs_fill_stat(node, buf)
}

#[no_mangle]
pub extern "C" fn vfs_fill_statx(node: *mut VfsNode, buf: *mut CactStatx) {
    cact_vfs::file::vfs_fill_statx(node, buf)
}

#[no_mangle]
pub extern "C" fn vfs_strlcpy(dst: *mut c_char, src: *const c_char, max: i32) {
    cact_vfs::file::vfs_strlcpy(dst, src, max)
}

// ── superblock statfs registry (sb.rs) ──────────────────────────────────

#[no_mangle]
pub extern "C" fn vfs_sb_register(
    fstype: *const c_char,
    bsize: u32,
    blocks: u32,
    bfree: u32,
    bavail: u32,
    files: u32,
    ffree: u32,
) {
    cact_vfs::sb::vfs_sb_register(fstype, bsize, blocks, bfree, bavail, files, ffree)
}

// ── pipes (pipe.rs) ─────────────────────────────────────────────────────

#[no_mangle]
pub extern "C" fn pipe_create(pipefd: *mut *mut VfsNode, flags: i32) -> i32 {
    cact_vfs::pipe::pipe_create(pipefd, flags)
}

#[no_mangle]
pub extern "C" fn vfs_pipe_set_nonblock(node: *mut VfsNode, on: i32) {
    cact_vfs::pipe::vfs_pipe_set_nonblock(node, on)
}

// ── generic inode address space / page cache (addr.rs) ──────────────────

#[no_mangle]
pub extern "C" fn vfs_as_set_backing(
    owner: *mut c_void,
    ino: u32,
    rfn: Option<BackingFn>,
    wfn: Option<BackingFn>,
) {
    cact_vfs::addr::vfs_as_set_backing(owner, ino, rfn, wfn)
}

#[no_mangle]
pub extern "C" fn vfs_as_setsize(owner: *mut c_void, ino: u32, size: u64) {
    cact_vfs::addr::vfs_as_setsize(owner, ino, size)
}

#[no_mangle]
pub extern "C" fn vfs_as_size(owner: *mut c_void, ino: u32) -> i64 {
    cact_vfs::addr::vfs_as_size(owner, ino)
}

#[no_mangle]
pub extern "C" fn vfs_as_read(
    owner: *mut c_void,
    ino: u32,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    cact_vfs::addr::vfs_as_read(owner, ino, off, size, buf)
}

#[no_mangle]
pub extern "C" fn vfs_as_write(
    owner: *mut c_void,
    ino: u32,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    cact_vfs::addr::vfs_as_write(owner, ino, off, size, buf)
}

#[no_mangle]
pub extern "C" fn vfs_as_truncate(owner: *mut c_void, ino: u32, length: u64) -> i32 {
    cact_vfs::addr::vfs_as_truncate(owner, ino, length)
}

#[no_mangle]
pub extern "C" fn vfs_as_flush(owner: *mut c_void, ino: u32, off: u64, size: u64) {
    cact_vfs::addr::vfs_as_flush(owner, ino, off, size)
}

#[no_mangle]
pub extern "C" fn vfs_as_flush_all() {
    cact_vfs::addr::vfs_as_flush_all()
}

#[no_mangle]
pub extern "C" fn vfs_as_stats(out: *mut u32) {
    cact_vfs::addr::vfs_as_stats(out)
}

#[no_mangle]
pub extern "C" fn vfs_as_backing(
    owner: *mut c_void,
    ino: u32,
    off: u32,
    len: u32,
    backing: *mut i32,
    obj_off: *mut u32,
) -> i32 {
    cact_vfs::addr::vfs_as_backing(owner, ino, off, len, backing, obj_off)
}

#[no_mangle]
pub extern "C" fn vfs_as_release(owner: *mut c_void, ino: u32) {
    cact_vfs::addr::vfs_as_release(owner, ino)
}
