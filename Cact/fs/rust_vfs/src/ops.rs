// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Generic VFS operation wrappers, ported from `Cact/fs/vfs/vfs_ops.c`.
//!
//! These are the entry points the C syscall layer and the C filesystems call:
//! plain I/O, the file-aware (per-open `fops`) variants, directory ops, the
//! POSIX permission check, the `truncate/chmod/...` dispatch and the mmap
//! backing resolver.  Dispatch is a plain table call on the node's `vfs_ops_t`.

use core::ffi::{c_char, c_void};
use core::ptr;

use cact_sync::TaskStruct;

use crate::abi::*;
use crate::file::vfs_fill_stat;
use crate::vfs::finddir_vfs;

/// Flush a file-backed mapping's page-cache range, called on munmap.  Resolves
/// the fd to its node and flushes `(node->priv, node->inode)`.
pub fn vfs_as_flush_fd(fd: i32, off: u32, size: u32) {
    if fd < 0 {
        return;
    }
    // reads the current task's fd table and the node behind the fd.
    
        let t = kernel_rust::sync::current_task() as *mut TaskStruct;
        if t.is_null() {
            return;
        }
        let proc = kernel_rust::ptr::as_ref(t).proc;
        if proc.is_null() {
            return;
        }
        let fds = kernel_rust::ptr::as_ref(proc).fds;
        if fds.is_null() {
            return;
        }
        let files = fds as *mut *mut File;
        let f = kernel_rust::ptr::read(kernel_rust::ptr::add(files, fd as usize));
        if f.is_null() {
            return;
        }
        let node = kernel_rust::ptr::as_ref(f).node;
        if node.is_null() {
            return;
        }
        crate::addr::vfs_as_flush(kernel_rust::ptr::as_ref(node).priv_, kernel_rust::ptr::as_ref(node).inode, off as u64, size as u64);
    
}

/// Must match `MAX_FD` in task.h.
const MAX_FD: i32 = 256;

// ── Generic I/O dispatch ────────────────────────────────────────────────

pub fn read_vfs(
    node: *mut VfsNode,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    if node.is_null() {
        return -1;
    }
    // `node->ops` is null or a live ops table.
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).read } {
        Some(read) => { read(node, off, size, buf) },
        None => -1,
    }
}

pub fn write_vfs(
    node: *mut VfsNode,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    if node.is_null() {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).write } {
        Some(write) => { write(node, off, size, buf) },
        None => -1,
    }
}

pub fn open_vfs(node: *mut VfsNode) {
    if node.is_null() {
        return;
    }
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if !ops.is_null() {
        if let Some(open) = { kernel_rust::ptr::as_ref(ops).open } {
             open(node) ;
        }
    }
}

pub fn close_vfs(node: *mut VfsNode) {
    if node.is_null() {
        return;
    }
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if !ops.is_null() {
        if let Some(close) = { kernel_rust::ptr::as_ref(ops).close } {
             close(node) ;
        }
    }
}

pub fn ioctl_vfs(node: *mut VfsNode, cmd: u32, arg: *mut c_void) -> i32 {
    if node.is_null() {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).ioctl } {
        Some(ioctl) => { ioctl(node, cmd, arg) },
        None => -1,
    }
}

// ── File-aware wrappers ─────────────────────────────────────────────────
//
// A node with fops keeps per-open state in file_t.priv; the syscall layer
// reaches it through these wrappers.  Nodes without fops behave exactly as
// the node-level wrappers above.

pub fn read_file_vfs(
    f: *mut File,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    if f.is_null() || { kernel_rust::ptr::as_ref(f).node }.is_null() {
        return -1;
    }
    // `f` and its node are live.
    
        let node = kernel_rust::ptr::as_ref(f).node;
        let fops = kernel_rust::ptr::as_ref(node).fops as *mut VfsFileOps;
        if !fops.is_null() {
            if let Some(read) = kernel_rust::ptr::as_ref(fops).read {
                return read(node, kernel_rust::ptr::as_ref(f).priv_, off, size, buf);
            }
        }
        read_vfs(node, off, size, buf)
    
}

pub fn write_file_vfs(
    f: *mut File,
    off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    if f.is_null() || { kernel_rust::ptr::as_ref(f).node }.is_null() {
        return -1;
    }
    
        let node = kernel_rust::ptr::as_ref(f).node;
        let fops = kernel_rust::ptr::as_ref(node).fops as *mut VfsFileOps;
        if !fops.is_null() {
            if let Some(write) = kernel_rust::ptr::as_ref(fops).write {
                return write(node, kernel_rust::ptr::as_ref(f).priv_, off, size, buf);
            }
        }
        write_vfs(node, off, size, buf)
    
}

pub fn ioctl_file_vfs(f: *mut File, cmd: u32, arg: *mut c_void) -> i32 {
    if f.is_null() || { kernel_rust::ptr::as_ref(f).node }.is_null() {
        return -1;
    }
    
        let node = kernel_rust::ptr::as_ref(f).node;
        let fops = kernel_rust::ptr::as_ref(node).fops as *mut VfsFileOps;
        if !fops.is_null() {
            if let Some(ioctl) = kernel_rust::ptr::as_ref(fops).ioctl {
                return ioctl(node, kernel_rust::ptr::as_ref(f).priv_, cmd, arg);
            }
        }
        ioctl_vfs(node, cmd, arg)
    
}

pub fn poll_file_vfs(f: *mut File, events: u32) -> i32 {
    if f.is_null() || { kernel_rust::ptr::as_ref(f).node }.is_null() {
        return 0;
    }
    
        let node = kernel_rust::ptr::as_ref(f).node;
        let fops = kernel_rust::ptr::as_ref(node).fops as *mut VfsFileOps;
        if !fops.is_null() {
            if let Some(poll) = kernel_rust::ptr::as_ref(fops).poll {
                return poll(node, kernel_rust::ptr::as_ref(f).priv_, events);
            }
        }
        poll_vfs(node, events)
    
}

// Resolve an open fd + mapping offset to the shared backing object that holds
// the bytes, if the node has one.  `do_mmap` uses this to install the object's
// own frames instead of copying the file through read().
//
// Two sources, in order:
//   1. node->ops->mmap_backing — self-describing nodes (a DRM card node
//      handing out GEM buffers at faked mmap offsets, …).
//   2. memfd — a memfd maps its own storage, so the object offset is the
//      file offset.
// Returns 0 with *backing_out > 0 on success, -1 when nothing backs the fd.
pub fn vfs_mmap_resolve(
    fd: i32,
    off: u64,
    len: u32,
    backing_out: *mut i32,
    obj_off_out: *mut u32,
) -> i32 {
    if backing_out.is_null() || obj_off_out.is_null() {
        return -1;
    }
    // both out-pointers are non-null and writable.
    
        kernel_rust::ptr::write(backing_out, 0);
        kernel_rust::ptr::write(obj_off_out, 0);
    
    if fd < 0 || fd >= MAX_FD {
        return -1;
    }
    // The object models these hooks speak to (memfd, tmpfs, DRM GEM) address
    // their contents with a 32-bit offset; a mapping offset that does not fit
    // is left unbacked, so do_mmap() takes its private read() path, which
    // carries the full 64-bit offset rather than truncating it here.
    if off > u32::MAX as u64 {
        return -1;
    }
    let off = off as u32;
    // the scheduler accessor returns this CPU's task or null; `proc`
    // and its `fds` table are owned by that task.
    
        let t = kernel_rust::sync::current_task() as *mut TaskStruct;
        if t.is_null() {
            return -1;
        }
        let proc = kernel_rust::ptr::as_ref(t).proc;
        if proc.is_null() {
            return -1;
        }
        let fds = kernel_rust::ptr::as_ref(proc).fds;
        if fds.is_null() {
            return -1;
        }
        // `task_fd_table_t.files` is the first member (offset 0); read it as a
        // raw pointer array so the differing Rust/C mirror type is irrelevant.
        let files = fds as *mut *mut File;
        let f = kernel_rust::ptr::read(kernel_rust::ptr::add(files, fd as usize));
        if f.is_null() {
            return -1;
        }
        let node = kernel_rust::ptr::as_ref(f).node;
        if node.is_null() {
            return -1;
        }

        let ops = kernel_rust::ptr::as_ref(node).ops;
        if !ops.is_null() {
            if let Some(mmap_backing) = kernel_rust::ptr::as_ref(ops).mmap_backing {
                let rc = mmap_backing(node, off, len, backing_out, obj_off_out);
                if rc == 0 && kernel_rust::ptr::read(backing_out) > 0 {
                    return 0;
                }
                kernel_rust::ptr::write(backing_out, 0);
            }
        }

        let h = kernel_rust::fs::memfd_node_handle(node as *mut c_void);
        if h > 0 {
            kernel_rust::ptr::write(backing_out, h);
            kernel_rust::ptr::write(obj_off_out, off);
            return 0;
        }
        -1
    
}

// ── Directory operations ────────────────────────────────────────────────

pub fn readdir_vfs(dir: *mut VfsNode, index: u32) -> *mut VfsDirent {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return ptr::null_mut();
    }
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return ptr::null_mut();
    }
    match { kernel_rust::ptr::as_ref(ops).readdir } {
        Some(readdir) => { readdir(dir, index) },
        None => ptr::null_mut(),
    }
}

pub fn create_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).create } {
        Some(create) => {
            let ret = { create(dir, name) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            ret
        }
        None => -1,
    }
}

pub fn delete_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).delete } {
        Some(delete) => {
            let ret = { delete(dir, name) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            ret
        }
        None => -1,
    }
}

pub fn mkdir_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).mkdir } {
        Some(mkdir) => {
            let ret = { mkdir(dir, name) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            ret
        }
        None => -1,
    }
}

pub fn rmdir_vfs(dir: *mut VfsNode, name: *const c_char) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).rmdir } {
        Some(rmdir) => {
            let ret = { rmdir(dir, name) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            ret
        }
        None => -1,
    }
}

pub fn rename_vfs(
    dir: *mut VfsNode,
    oldname: *const c_char,
    newname: *const c_char,
) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return -1;
    }
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return -1;
    }
    match { kernel_rust::ptr::as_ref(ops).rename } {
        Some(rename) => {
            let ret = { rename(dir, oldname, newname) };
            if ret == 0 {
                
                    crate::dcache::invalidate(dir, oldname);
                    crate::dcache::invalidate(dir, newname);
                
            }
            ret
        }
        None => -1,
    }
}

// ── Permissions ─────────────────────────────────────────────────────────

// POSIX rwx permission check.
// NOTE: this is a TOCTOU window — the node's mode/uid/gid or the current task's
// credentials could change between the check and the VFS operation.  Callers
// should hold vfs_mutex (or equivalent) across check + operation.
pub fn vfs_check_perm(node: *mut VfsNode, perm: u32) -> i32 {
    if node.is_null() {
        return -1;
    }
    // `node` is a live VfsNode.
    
        let mode = kernel_rust::ptr::as_ref(node).mode;

        // No mode set → allow everything.
        if mode == 0 {
            return 0;
        }

        let t = kernel_rust::sync::current_task() as *mut TaskStruct;
        // Kernel tasks bypass permission checks.
        if t.is_null() || kernel_rust::ptr::as_ref(t).is_kernel != 0 {
            return 0;
        }

        let proc = kernel_rust::ptr::as_ref(t).proc;
        // Root (euid=0) bypasses permission checks.
        if !proc.is_null() && kernel_rust::ptr::as_ref(proc).euid == 0 {
            return 0;
        }

        let shift = if !proc.is_null() && kernel_rust::ptr::as_ref(proc).euid == kernel_rust::ptr::as_ref(node).uid {
            6 // owner
        } else if !proc.is_null() && kernel_rust::ptr::as_ref(proc).egid == kernel_rust::ptr::as_ref(node).gid {
            3 // group
        } else {
            0 // other
        };

        let allowed = (mode >> shift) & 0x07;
        if (allowed & perm) == perm {
            0
        } else {
            -1
        }
    
}

// ── truncate / chmod / chown / mknod / stat / poll / lseek ──────────────

pub fn truncate_vfs(node: *mut VfsNode, length: u64) -> i32 {
    if node.is_null() {
        return -1;
    }
    // `node` is live.
    
        let ops = kernel_rust::ptr::as_ref(node).ops;
        if !ops.is_null() {
            if let Some(truncate) = kernel_rust::ptr::as_ref(ops).truncate {
                return truncate(node, length);
            }
        }
        kernel_rust::ptr::as_mut(node).size = length;
        0
    
}

pub fn chmod_vfs(node: *mut VfsNode, mode: u32) -> i32 {
    if node.is_null() {
        return -1;
    }
    
        let ops = kernel_rust::ptr::as_ref(node).ops;
        if !ops.is_null() {
            if let Some(chmod) = kernel_rust::ptr::as_ref(ops).chmod {
                return chmod(node, mode);
            }
        }
        kernel_rust::ptr::as_mut(node).mode = mode & 0o777;
        0
    
}

pub fn chown_vfs(node: *mut VfsNode, uid: u32, gid: u32) -> i32 {
    if node.is_null() {
        return -1;
    }
    
        let ops = kernel_rust::ptr::as_ref(node).ops;
        if !ops.is_null() {
            if let Some(chown) = kernel_rust::ptr::as_ref(ops).chown {
                return chown(node, uid, gid);
            }
        }
        if uid != u32::MAX {
            kernel_rust::ptr::as_mut(node).uid = uid;
        }
        if gid != u32::MAX {
            kernel_rust::ptr::as_mut(node).gid = gid;
        }
        0
    
}

pub fn mknod_vfs(
    dir: *mut VfsNode,
    name: *const c_char,
    mode: u32,
    dev: u32,
) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY || name.is_null() {
        return -1;
    }
    
        let ops = kernel_rust::ptr::as_ref(dir).ops;
        if !ops.is_null() {
            if let Some(mknod) = kernel_rust::ptr::as_ref(ops).mknod {
                return mknod(dir, name, mode, dev);
            }
        }
        if ops.is_null() {
            return -1;
        }
        let create = match kernel_rust::ptr::as_ref(ops).create {
            Some(create) => create,
            None => return -1,
        };
        let ret = create(dir, name);
        if ret < 0 {
            return -1;
        }
        let node = finddir_vfs(dir, name);
        if node.is_null() {
            return -1;
        }
        if (mode & 0xF000) == 0x2000 {
            kernel_rust::ptr::as_mut(node).type_ = VFS_CHARDEVICE;
        } else if (mode & 0xF000) == 0x6000 {
            kernel_rust::ptr::as_mut(node).type_ = VFS_BLOCKDEVICE;
        }
        kernel_rust::ptr::as_mut(node).mode = mode & 0o777;
        0
    
}

pub fn stat_vfs(node: *mut VfsNode, buf: *mut CactStat) -> i32 {
    if node.is_null() || buf.is_null() {
        return -1;
    }
    // `node` is live and `buf` points to a writable `cact_stat_t`.
    
        let ops = kernel_rust::ptr::as_ref(node).ops;
        if !ops.is_null() {
            if let Some(stat) = kernel_rust::ptr::as_ref(ops).stat {
                return stat(node, buf);
            }
        }
        vfs_fill_stat(node, buf);
        0
    
}

pub fn poll_vfs(node: *mut VfsNode, events: u32) -> i32 {
    if node.is_null() {
        return VFS_POLLNVAL as i32;
    }
    // `node` is live.
    
        let ops = kernel_rust::ptr::as_ref(node).ops;
        if !ops.is_null() {
            if let Some(poll) = kernel_rust::ptr::as_ref(ops).poll {
                return poll(node, events);
            }
        }
        // Default: regular files and dirs are always ready.
        let mut revents = 0u32;
        if events & VFS_POLLIN != 0 {
            revents |= VFS_POLLIN;
        }
        if events & VFS_POLLOUT != 0 {
            revents |= VFS_POLLOUT;
        }
        revents as i32
    
}
