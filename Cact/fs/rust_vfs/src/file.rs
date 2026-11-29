// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! File-description objects, path resolution and stat helpers, ported from
//! `Cact/fs/vfs/vfs_file.c`.
//!
//! `file_alloc`/`file_free` own the `file_t` lifecycle (per-open state, shared
//! by `dup()`); the `vfs_resolve_*` family canonicalises a path against
//! `current_task->proc->cwd` and walks it through the Rust core; the `*_vfs`
//! stat helpers format the 4-word buffer C expects.

use core::ffi::c_char;
use core::mem::size_of;
use core::ptr;

use cact_sync::{ProcMeta, TaskStruct};

use crate::abi::*;
use crate::vfs::{strlcpy, vfs_walk_path_follow};

// ── current process access ──────────────────────────────────────────────

/// `current_task->proc`, or null when there is no running task.
fn current_proc() -> *mut ProcMeta {
    // the scheduler's per-CPU accessor returns this CPU's live task or
    // null; a non-null task's `proc` is either null or an owned `ProcMeta`.
    
        let t = kernel_rust::sync::current_task() as *mut TaskStruct;
        if t.is_null() {
            return ptr::null_mut();
        }
        kernel_rust::ptr::as_ref(t).proc
    
}

// ── file description lifecycle ──────────────────────────────────────────

pub fn file_alloc(node: *mut VfsNode) -> *mut File {
    if node.is_null() {
        return ptr::null_mut();
    }
    // `kmalloc` returns a block of exactly `size_of::<File>()` bytes or
    // null; we fully initialise it before returning it to the caller.
    let f = cact_mm::kmalloc(size_of::<File>()) as *mut File;
    if f.is_null() {
        kernel_rust::console::printk(b"vfs: cannot allocate file\n\0".as_ptr());
        return ptr::null_mut();
    }
    
        kernel_rust::ptr::as_mut(f).node = node;
        kernel_rust::ptr::as_mut(f).offset = 0;
        kernel_rust::ptr::as_mut(f).flags = 0;
        kernel_rust::ptr::as_mut(f).cloexec = 0;
        kernel_rust::ptr::as_mut(f).refcount = 1;
        kernel_rust::ptr::as_mut(f).priv_ = ptr::null_mut();
    

    // node->ops->open(node)
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if !ops.is_null() {
        if let Some(open) = { kernel_rust::ptr::as_ref(ops).open } {
             open(node) ;
        }
    }

    // Per-open node state (DRM client, …): one instance per open(), shared by
    // dup()ed descriptors because they share this file_t.
    let fops = { kernel_rust::ptr::as_ref(node).fops } as *mut VfsFileOps;
    if !fops.is_null() {
        if let Some(open) = { kernel_rust::ptr::as_ref(fops).open } {
             open(node, f) ;
        }
    }
    f
}

pub fn file_free(f: *mut File) {
    if f.is_null() {
        return;
    }
    // `f` is a live file description owned by the caller.
    
        let node = kernel_rust::ptr::as_ref(f).node;
        if !node.is_null() {
            let fops = kernel_rust::ptr::as_ref(node).fops as *mut VfsFileOps;
            if !fops.is_null() {
                if let Some(release) = kernel_rust::ptr::as_ref(fops).release {
                    release(node, f);
                }
            }
            let ops = kernel_rust::ptr::as_ref(node).ops;
            if !ops.is_null() {
                if let Some(close) = kernel_rust::ptr::as_ref(ops).close {
                    close(node);
                }
            }
        }
        cact_mm::kfree(f as *mut u8);
    
}

pub fn file_ref(f: *mut File) -> *mut File {
    if !f.is_null() {
         kernel_rust::ptr::as_mut(f).refcount += 1 ;
    }
    f
}

pub fn file_unref(f: *mut File) -> i32 {
    if f.is_null() {
        return -1;
    }
    // `f` is a live file description.
    
        if kernel_rust::ptr::as_ref(f).refcount == 0 {
            return -1;
        }
        kernel_rust::ptr::as_mut(f).refcount -= 1;
        if kernel_rust::ptr::as_ref(f).refcount == 0 {
            file_free(f);
            return 0;
        }
        kernel_rust::ptr::as_ref(f).refcount as i32
    
}

// ── Path canonicalisation and resolution ────────────────────────────────

pub fn vfs_make_abs(path: *const c_char, abs: *mut c_char, abs_max: i32) {
    // `path` is NUL-terminated, `abs` has `abs_max` writable bytes, and
    // `current_proc`'s `cwd` is a 256-byte NUL-terminated buffer.
    
        let max = abs_max as usize;
        let mut p = 0usize;
        if kernel_rust::ptr::read(path) != b'/' as c_char {
            let proc = current_proc();
            if !proc.is_null() {
                let cwd = &kernel_rust::ptr::as_ref(proc).cwd;
                let mut i = 0usize;
                while i < cwd.len() && cwd[i] != 0 && p < max - 2 {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(abs, p), cwd[i] as c_char);
                    p += 1;
                    i += 1;
                }
                if p > 0 && kernel_rust::ptr::read(kernel_rust::ptr::add(abs, p - 1)) != b'/' as c_char {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(abs, p), b'/' as c_char);
                    p += 1;
                }
            }
        }
        let mut i = 0usize;
        while kernel_rust::ptr::read(kernel_rust::ptr::add(path, i)) != 0 && p < max - 1 {
            kernel_rust::ptr::write(kernel_rust::ptr::add(abs, p), kernel_rust::ptr::read(kernel_rust::ptr::add(path, i)));
            p += 1;
            i += 1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(abs, p), 0);
    
}

/// Canonicalise an absolute path: collapse `/./`, resolve `/../`, remove
/// duplicated slashes.
fn canon_abs(path: *const c_char, out: *mut c_char, out_max: i32) {
    // writes stay within the 512-byte `abs`/`out` buffers and the
    // fixed-size segment tables.
    
        let mut abs = [0 as c_char; 512];
        vfs_make_abs(path, abs.as_mut_ptr(), 512);

        let mut seg_start = [0i32; 128];
        let mut seg_len = [0i32; 128];
        let mut nseg = 0usize;
        let base = abs.as_ptr();
        let mut s = base;
        while kernel_rust::ptr::read(s) != 0 {
            while kernel_rust::ptr::read(s) == b'/' as c_char {
                s = kernel_rust::ptr::add(s, 1);
            }
            if kernel_rust::ptr::read(s) == 0 {
                break;
            }
            let seg = s;
            let mut slen = 0usize;
            while kernel_rust::ptr::read(s) != 0 && kernel_rust::ptr::read(s) != b'/' as c_char {
                s = kernel_rust::ptr::add(s, 1);
                slen += 1;
            }
            if slen == 1 && kernel_rust::ptr::read(seg) == b'.' as c_char {
                continue;
            }
            // ".." is kept as an ordinary segment: the walker resolves it
            // against the physical parent (mounts and symlinks included),
            // rather than collapsing it lexically here.
            if nseg >= 128 {
                break;
            }
            seg_start[nseg] = (seg as usize - base as usize) as i32;
            seg_len[nseg] = slen as i32;
            nseg += 1;
        }

        let max = out_max as usize;
        let mut p = 0usize;
        let mut i = 0usize;
        while i < nseg && p < max - 2 {
            kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), b'/' as c_char);
            p += 1;
            let mut j = 0usize;
            while j < seg_len[i] as usize && p < max - 1 {
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), abs[seg_start[i] as usize + j]);
                p += 1;
                j += 1;
            }
            i += 1;
        }
        if p == 0 {
            kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), b'/' as c_char);
            p += 1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), 0);
    
}

pub fn vfs_resolve_path(path: *const c_char) -> *mut VfsNode {
    if path.is_null() || { current_proc() }.is_null() {
        return ptr::null_mut();
    }
    // `abs` is a 512-byte stack buffer; the walk follows the result.
    
        let mut abs = [0 as c_char; 512];
        canon_abs(path, abs.as_mut_ptr(), 512);
        vfs_walk_path_follow(
            kernel_rust::vfs::root() as *mut VfsNode,
            abs.as_ptr(),
            ptr::null_mut(),
        )
    
}

pub fn vfs_resolve_parent_follow(
    path: *const c_char,
    basename_out: *mut c_char,
    basename_max: i32,
) -> *mut VfsNode {
    let proc = { current_proc() };
    if path.is_null() || proc.is_null() {
        return ptr::null_mut();
    }

    // `abs` is a 512-byte stack buffer; basename copy is bounded by
    // `basename_max`; `cwd` is a 256-byte NUL-terminated buffer.
    
        let mut abs = [0 as c_char; 512];
        canon_abs(path, abs.as_mut_ptr(), 512);

        let mut last_slash: i32 = -1;
        let mut i = 0usize;
        while kernel_rust::ptr::read(kernel_rust::ptr::add(abs.as_ptr(), i)) != 0 {
            if kernel_rust::ptr::read(kernel_rust::ptr::add(abs.as_ptr(), i)) == b'/' as c_char {
                last_slash = i as i32;
            }
            i += 1;
        }

        let bmax = basename_max as usize;
        if last_slash <= 0 {
            let bn = if last_slash == 0 {
                kernel_rust::ptr::add(abs.as_ptr(), 1)
            } else {
                path
            };
            let mut k = 0usize;
            while kernel_rust::ptr::read(kernel_rust::ptr::add(bn, k)) != 0 && k + 1 < bmax {
                kernel_rust::ptr::write(kernel_rust::ptr::add(basename_out, k), kernel_rust::ptr::read(kernel_rust::ptr::add(bn, k)));
                k += 1;
            }
            kernel_rust::ptr::write(kernel_rust::ptr::add(basename_out, k), 0);
            if last_slash == 0 {
                return kernel_rust::vfs::root() as *mut VfsNode;
            }
            return vfs_walk_path_follow(
                kernel_rust::vfs::root() as *mut VfsNode,
                kernel_rust::ptr::as_ref(proc).cwd.as_ptr() as *const c_char,
                ptr::null_mut(),
            );
        }

        let bn = kernel_rust::ptr::add(abs.as_ptr(), last_slash as usize + 1);
        let mut k = 0usize;
        while kernel_rust::ptr::read(kernel_rust::ptr::add(bn, k)) != 0 && k + 1 < bmax {
            kernel_rust::ptr::write(kernel_rust::ptr::add(basename_out, k), kernel_rust::ptr::read(kernel_rust::ptr::add(bn, k)));
            k += 1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(basename_out, k), 0);

        let mut parent_path = [0 as c_char; 512];
        let ls = last_slash as usize;
        let mut j = 0usize;
        while j < ls && j < 511 {
            parent_path[j] = abs[j];
            j += 1;
        }
        parent_path[ls] = 0;
        vfs_walk_path_follow(
            kernel_rust::vfs::root() as *mut VfsNode,
            parent_path.as_ptr(),
            ptr::null_mut(),
        )
    
}

pub fn vfs_resolve_parent(
    path: *const c_char,
    basename_out: *mut c_char,
    basename_max: i32,
) -> *mut VfsNode {
     vfs_resolve_parent_follow(path, basename_out, basename_max) 
}

// ── stat helpers ────────────────────────────────────────────────────────

pub fn vfs_type_to_mode(type_: u32) -> u32 {
    match type_ {
        VFS_FILE => 0x8000,        // S_IFREG
        VFS_DIRECTORY => 0x4000,   // S_IFDIR
        VFS_CHARDEVICE => 0x2000,  // S_IFCHR
        VFS_BLOCKDEVICE => 0x6000, // S_IFBLK
        VFS_PIPE => 0x1000,        // S_IFIFO
        VFS_SYMLINK => 0xA000,     // S_IFLNK
        _ => 0,
    }
}

pub fn vfs_fill_stat(node: *mut VfsNode, buf: *mut CactStat) {
    // `node` is live and `buf` points to a writable `cact_stat_t`.
    
        kernel_rust::ptr::as_mut(buf).inode = kernel_rust::ptr::as_ref(node).inode;
        // st_mode is "type bits | rwxrwxrwx" (vfs.h) — include the permission
        // bits, which the original dropped, so `stat`/`ls -l` show them.
        kernel_rust::ptr::as_mut(buf).mode = vfs_type_to_mode(kernel_rust::ptr::as_ref(node).type_) | (kernel_rust::ptr::as_ref(node).mode & 0o777);
        kernel_rust::ptr::as_mut(buf).size = kernel_rust::ptr::as_ref(node).size;
        kernel_rust::ptr::as_mut(buf).type_ = kernel_rust::ptr::as_ref(node).type_;
        // No device number by default: CactOS has no device-number namespace,
        // and only a device node that cares (the DRM nodes, through their
        // `ops->stat`) reports one.
        kernel_rust::ptr::as_mut(buf).rdev = 0;
    
}

/// Wall-clock seconds since the Unix epoch, 0 when the RTC gave no date.
fn now_epoch_secs() -> u64 {
    kernel_rust::net::rtc_epoch_sec()
}

/// Fill the rich `cact_statx_t` from a node.
pub fn vfs_fill_statx(node: *mut VfsNode, buf: *mut CactStatx) {
    if node.is_null() || buf.is_null() {
        return;
    }
    let now = now_epoch_secs();
    // `node` and `buf` are live; every field is a plain integer.
    
        kernel_rust::ptr::as_mut(buf).ino = kernel_rust::ptr::as_ref(node).inode;
        kernel_rust::ptr::as_mut(buf).mode = vfs_type_to_mode(kernel_rust::ptr::as_ref(node).type_) | (kernel_rust::ptr::as_ref(node).mode & 0o777);
        kernel_rust::ptr::as_mut(buf).nlink = kernel_rust::ptr::as_ref(node).refcount;
        kernel_rust::ptr::as_mut(buf).uid = kernel_rust::ptr::as_ref(node).uid;
        kernel_rust::ptr::as_mut(buf).gid = kernel_rust::ptr::as_ref(node).gid;
        kernel_rust::ptr::as_mut(buf).size = kernel_rust::ptr::as_ref(node).size;
        kernel_rust::ptr::as_mut(buf).blksize = 4096;
        kernel_rust::ptr::as_mut(buf).blocks = (kernel_rust::ptr::as_ref(node).size.div_ceil(512)) as u32;
        // The VFS does not yet track per-inode times, so report the wall clock;
        // nonzero so `ls -l` / `stat` show a real time instead of 1970.
        kernel_rust::ptr::as_mut(buf).atime = now;
        kernel_rust::ptr::as_mut(buf).mtime = now;
        kernel_rust::ptr::as_mut(buf).ctime = now;
        kernel_rust::ptr::as_mut(buf).type_ = kernel_rust::ptr::as_ref(node).type_;
        kernel_rust::ptr::as_mut(buf).rdev = 0;
    
}

pub fn vfs_strlcpy(dst: *mut c_char, src: *const c_char, max: i32) {
    // forwarded to the shared helper, which writes at most `max` bytes.
     strlcpy(dst, src, max as usize) ;
}
