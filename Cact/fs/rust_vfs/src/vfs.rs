// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! The VFS core, ported from `Cact/fs/vfs/vfs.c` (plus `listdir_vfs` from
//! `vfs_ops.c`).
//!
//! This owns the mount table, the synthetic-symlink pool, node reference
//! counting and path resolution.  It calls back into the C filesystems through
//! their `vfs_ops_t` (`walk`, `listdir`, `symlink`, …), so every existing
//! filesystem — in tree or a loadable `.cctk` module — keeps working unchanged.
//!
//! Behaviour is a 1:1 port of the C code it replaces; the only structural
//! difference is that the dentry cache and inode/superblock layers are added on
//! top in later stages without changing these symbols or struct layouts.

use core::ffi::{c_char, c_void};
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use cact_sync::mutex_t;

use crate::abi::*;

/// Maximum directory depth tracked while resolving `..` physically.
const MAX_PATH_DEPTH: usize = 64;

// ── Globals ─────────────────────────────────────────────────────────────
//
// The `vfs_root` global's storage lives in `kernel_abi` (the C symbol); reads
// go through `kernel_rust::vfs::root()`.

const SYMLINK_ENTRY_INIT: VfsSymlinkEntry = VfsSymlinkEntry {
    node: VfsNode {
        name:     [0; 128],
        type_:    0,
        size:     0,
        inode:    0,
        refcount: 0,
        mode:     0,
        uid:      0,
        gid:      0,
        ops:      ptr::null_mut(),
        fops:     ptr::null_mut(),
        priv_:    ptr::null_mut(),
    },
    target:  [0; VFS_SYMLINK_TARGET_MAX],
    in_use: 0,
};

static mut SYMLINK_POOL: [VfsSymlinkEntry; VFS_SYMLINK_POOL_SIZE] =
    [SYMLINK_ENTRY_INIT; VFS_SYMLINK_POOL_SIZE];

const MOUNT_INIT: VfsMount = VfsMount {
    host:   ptr::null_mut(),
    target: ptr::null_mut(),
    name:   [0; 128],
    fstype: [0; 32],
};

static mut MOUNT_TABLE: [VfsMount; VFS_MOUNT_MAX] = [MOUNT_INIT; VFS_MOUNT_MAX];
static MOUNT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Base pointer of the static mount table (`addr_of!` on the whole static is
/// safe; indexing a `static mut` element inside `addr_of!` is not).
#[inline]
fn mount_table() -> *mut VfsMount { core::ptr::addr_of!(MOUNT_TABLE) as *mut VfsMount }
#[inline]
fn symlink_pool() -> *mut VfsSymlinkEntry { core::ptr::addr_of!(SYMLINK_POOL) as *mut VfsSymlinkEntry }

// Sleeping mutexes.  `MaybeUninit` because the C-facing `mutex_t` is initialised
// by `vfs_init` (which also runs the scheduler-aware setup), not const.
static mut VFS_MUTEX: MaybeUninit<mutex_t> = MaybeUninit::uninit();
static mut SYMLINK_MUTEX: MaybeUninit<mutex_t> = MaybeUninit::uninit();

#[inline]
fn vfs_mutex() -> *mut mutex_t {
    // A single static object, initialised once in `vfs_init` and never moved;
    // the pointer is valid and aligned for the object's whole lifetime.
    ptr::addr_of_mut!(VFS_MUTEX) as *mut mutex_t
}

#[inline]
fn symlink_mutex() -> *mut mutex_t {
    // see `vfs_mutex`.
    ptr::addr_of_mut!(SYMLINK_MUTEX) as *mut mutex_t
}

// ── Small helpers ───────────────────────────────────────────────────────

#[inline]
fn streq(a: *const c_char, b: *const c_char) -> bool {
    let mut i = 0isize;
    loop {
        // callers pass NUL-terminated C strings; `i` only advances
        // while the bytes match and neither side has hit its terminator.
        let ca = { kernel_rust::ptr::read(kernel_rust::ptr::offset(a, i)) };
        let cb = { kernel_rust::ptr::read(kernel_rust::ptr::offset(b, i)) };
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
pub(crate) fn strlcpy(dst: *mut c_char, src: *const c_char, max: usize) {
    if max == 0 {
        return;
    }
    let mut i = 0usize;
    // `dst` has `max` writable bytes and `src` is NUL-terminated; the
    // loop writes at most `max - 1` bytes and then the terminator.
    
        while i + 1 < max && kernel_rust::ptr::read(kernel_rust::ptr::add(src, i)) != 0 {
            kernel_rust::ptr::write(kernel_rust::ptr::add(dst, i), kernel_rust::ptr::read(kernel_rust::ptr::add(src, i)));
            i += 1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(dst, i), 0);
    
}

/// Borrow the `refcount` word as an atomic.  `AtomicU32` shares layout with the
/// plain `u32` field, and every access to it goes through this atomic.
#[inline]
fn refcnt(node: *mut VfsNode) -> &'static AtomicU32 {
    kernel_rust::ptr::atomic_u32(&kernel_rust::ptr::as_ref(node).refcount)
}

// ── Mount table ─────────────────────────────────────────────────────────

fn lookup_mount(host: *mut VfsNode, name: *const c_char) -> *mut VfsNode {
    // `MOUNT_COUNT <= VFS_MOUNT_MAX` is maintained by `vfs_mount`/
    // `vfs_umount`, so every index is in bounds.
    
        for i in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
            let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), i));
            if m.host == host && streq(m.name.as_ptr(), name) {
                return m.target;
            }
        }
    
    ptr::null_mut()
}

/// Resolve one path segment (mount point first, then the dcache, then the
/// filesystem's `walk`).
fn walk_one(dir: *mut VfsNode, name: *const c_char) -> *mut VfsNode {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return ptr::null_mut();
    }

    // Mount points are resolved through the mount table every time so their
    // per-walk reference semantics are unchanged; they are never cached.
     cact_sync::mutex_lock(vfs_mutex()) ;
    let m = { lookup_mount(dir, name) };
    if !m.is_null() {
        vfs_node_ref(m);
    }
     cact_sync::mutex_unlock(vfs_mutex()) ;
    if !m.is_null() {
        if  kernel_rust::ptr::as_ref(m).type_  == VFS_DIRECTORY {
             crate::dcache::set_parent(m, dir) ;
        }
        return m;
    }

    // Positive lookups are cached; a miss falls through to the filesystem.
    let cached = { crate::dcache::lookup(dir, name) };
    if !cached.is_null() {
        return cached;
    }

    // `dir->ops` is either null or a live `vfs_ops_t` owned by the
    // filesystem; `walk` is one of its method slots.
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if !ops.is_null() {
        if let Some(walk) = { kernel_rust::ptr::as_ref(ops).walk } {
            let child = { walk(dir, name) };
            if !child.is_null() {
                if  kernel_rust::ptr::as_ref(child).type_  == VFS_DIRECTORY {
                     crate::dcache::set_parent(child, dir) ;
                }
                 crate::dcache::insert(dir, name, child) ;
            }
            return child;
        }
    }
    ptr::null_mut()
}

// every public entry point below takes the node pointers it dereferences
// as arguments from C code that owns them (or from the internal walkers, which
// only ever hand back live nodes).
pub fn vfs_init() {
    
        cact_sync::mutex_init(vfs_mutex());
        cact_sync::mutex_init(symlink_mutex());
        MOUNT_COUNT.store(0, Ordering::Relaxed);
        crate::dcache::reset();
        kernel_rust::console::printk(b"vfs: mount table + symlinks ready\n\0".as_ptr());
    
}

pub fn vfs_mount(
    host: *mut VfsNode,
    name: *const c_char,
    target: *mut VfsNode,
) -> i32 {
     vfs_mount_ex(host, name, target, ptr::null()) 
}

/// As [`vfs_mount`], but records the filesystem type name for `/proc/mounts`.
pub fn vfs_mount_ex(
    host: *mut VfsNode,
    name: *const c_char,
    target: *mut VfsNode,
    fstype: *const c_char,
) -> i32 {
    if host.is_null() || name.is_null() || target.is_null() {
        return -1;
    }
     cact_sync::mutex_lock(vfs_mutex()) ;
    if  MOUNT_COUNT.load(Ordering::Relaxed)  >= VFS_MOUNT_MAX {
         cact_sync::mutex_unlock(vfs_mutex()) ;
        return -1;
    }
    if !{ lookup_mount(host, name) }.is_null() {
         cact_sync::mutex_unlock(vfs_mutex()) ;
        return -1; // duplicate mount
    }
    // `MOUNT_COUNT < VFS_MOUNT_MAX`, so the slot is in bounds.
    
        let slot = kernel_rust::ptr::as_mut(kernel_rust::ptr::add(mount_table(), MOUNT_COUNT.load(Ordering::Relaxed)));
        slot.host = host;
        slot.target = target;
        strlcpy(slot.name.as_mut_ptr(), name, 128);
        if fstype.is_null() {
            slot.fstype[0] = 0;
        } else {
            strlcpy(slot.fstype.as_mut_ptr(), fstype, 32);
        }
        MOUNT_COUNT.fetch_add(1, Ordering::Relaxed);
        cact_sync::mutex_unlock(vfs_mutex());
    
    0
}

pub fn vfs_umount(host: *mut VfsNode, name: *const c_char) -> i32 {
     cact_sync::mutex_lock(vfs_mutex()) ;
    // indices stay below `MOUNT_COUNT <= VFS_MOUNT_MAX`.
    
        for i in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
            let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), i));
            if m.host == host && streq(m.name.as_ptr(), name) {
                MOUNT_COUNT.fetch_sub(1, Ordering::Relaxed);
                kernel_rust::ptr::write(
                    kernel_rust::ptr::add(mount_table(), i),
                    kernel_rust::ptr::read(kernel_rust::ptr::add(
                        mount_table(),
                        MOUNT_COUNT.load(Ordering::Relaxed),
                    )),
                );
                cact_sync::mutex_unlock(vfs_mutex());
                return 0;
            }
        }
        cact_sync::mutex_unlock(vfs_mutex());
    
    -1
}

// ── Path resolution ─────────────────────────────────────────────────────

pub fn vfs_walk_path(start: *mut VfsNode, path: *const c_char) -> *mut VfsNode {
    let fallback = if start.is_null() {
        kernel_rust::vfs::root() as *mut VfsNode
    } else {
        start
    };
    if path.is_null() {
        return fallback;
    }
    let mut cur = fallback;
    if cur.is_null() {
        return ptr::null_mut();
    }

    // Directory stack so `..` resolves to the physical parent (mounts included)
    // rather than lexically.
    let mut stack = [ptr::null_mut::<VfsNode>(); MAX_PATH_DEPTH];
    let mut depth = 0usize;
    stack[depth] = cur;
    depth += 1;

    // `path` is a NUL-terminated C string; `p` only advances within it.
    
        let mut p = path;
        while kernel_rust::ptr::read(p) != 0 && !cur.is_null() {
            while kernel_rust::ptr::read(p) == b'/' as c_char {
                p = kernel_rust::ptr::add(p, 1);
            }
            if kernel_rust::ptr::read(p) == 0 {
                break;
            }
            let mut seg = [0 as c_char; 128];
            let mut si = 0usize;
            while kernel_rust::ptr::read(p) != 0 && kernel_rust::ptr::read(p) != b'/' as c_char && si < 127 {
                seg[si] = kernel_rust::ptr::read(p);
                si += 1;
                p = kernel_rust::ptr::add(p, 1);
            }
            if kernel_rust::ptr::read(p) != 0 && kernel_rust::ptr::read(p) != b'/' as c_char {
                return ptr::null_mut();
            }
            seg[si] = 0;
            if si == 1 && seg[0] == b'.' as c_char {
                continue;
            }
            if si == 2 && seg[0] == b'.' as c_char && seg[1] == b'.' as c_char {
                if depth > 1 {
                    depth -= 1;
                }
                cur = stack[depth - 1];
                continue;
            }
            let node = walk_one(cur, seg.as_ptr());
            if node.is_null() {
                return ptr::null_mut();
            }
            if kernel_rust::ptr::as_ref(node).type_ == VFS_DIRECTORY && depth < MAX_PATH_DEPTH {
                stack[depth] = node;
                depth += 1;
            }
            cur = node;
        }
    
    cur
}

pub fn finddir_vfs(dir: *mut VfsNode, name: *const c_char) -> *mut VfsNode {
    if name.is_null() {
        return ptr::null_mut();
    }
    // "." and ".." have no filesystem entry; resolve them here so the final
    // component of a dirfd-relative lookup (e.g. stat("/usr/bin/..")) works.
    
        if kernel_rust::ptr::read(name) == b'.' as c_char && kernel_rust::ptr::read(kernel_rust::ptr::add(name, 1)) == 0 {
            return dir;
        }
        if kernel_rust::ptr::read(name) == b'.' as c_char && kernel_rust::ptr::read(kernel_rust::ptr::add(name, 1)) == b'.' as c_char && kernel_rust::ptr::read(kernel_rust::ptr::add(name, 2)) == 0 {
            let p = crate::dcache::parent_of(dir);
            return if p.is_null() { dir } else { p };
        }
        walk_one(dir, name)
    
}

/// Resolve a single dirfd-relative name; when `follow` is non-zero and the
/// result is a symlink, follow it (relative targets resolve from `dir`).
pub fn vfs_lookup_child(
    dir: *mut VfsNode,
    name: *const c_char,
    follow: i32,
) -> *mut VfsNode {
    let node = { finddir_vfs(dir, name) };
    if node.is_null() || follow == 0 {
        return node;
    }
    if  kernel_rust::ptr::as_ref(node).type_  != VFS_SYMLINK {
        return node;
    }
    // `node` is a live symlink; `target` is a bounded local buffer.
    
        let mut target = [0 as c_char; VFS_SYMLINK_TARGET_MAX];
        let len = vfs_readlink_node(node, target.as_mut_ptr(), VFS_SYMLINK_TARGET_MAX as u32);
        if len <= 0 {
            return ptr::null_mut();
        }
        let base = if target[0] == b'/' as c_char {
            kernel_rust::vfs::root() as *mut VfsNode
        } else {
            dir
        };
        let mut err = 0i32;
        walk_path_follow(base, target.as_ptr(), &mut err)
    
}

// ── Symlink pool ────────────────────────────────────────────────────────

pub fn vfs_symlink_alloc(
    target: *const c_char,
    target_len: u32,
) -> *mut VfsNode {
    if target.is_null() {
        return ptr::null_mut();
    }
     cact_sync::mutex_lock(symlink_mutex()) ;
    // `SYMLINK_POOL` is a static array; `i` is in bounds.
    
        for i in 0..VFS_SYMLINK_POOL_SIZE {
            let e = kernel_rust::ptr::as_mut(kernel_rust::ptr::add(symlink_pool(), i));
            if e.in_use != 0 {
                continue;
            }
            e.in_use = 1;
            e.node.type_ = VFS_SYMLINK;
            e.node.refcount = 1;
            e.node.ops = ptr::null_mut();
            e.node.inode = 0;
            e.node.mode = 0o777; // lrwxrwxrwx, like Linux
            e.node.name[0] = 0;

            let copy_len = core::cmp::min(target_len as usize, VFS_SYMLINK_TARGET_MAX - 1);
            let mut j = 0usize;
            while j < copy_len {
                e.target[j] = kernel_rust::ptr::read(kernel_rust::ptr::add(target, j));
                j += 1;
            }
            e.target[j] = 0;
            e.node.size = copy_len as u64;
            e.node.priv_ = e.target.as_mut_ptr() as *mut c_void;

            cact_sync::mutex_unlock(symlink_mutex());
            return ptr::addr_of_mut!(e.node);
        }
        cact_sync::mutex_unlock(symlink_mutex());
    
    ptr::null_mut()
}

pub fn vfs_readlink_node(
    node: *mut VfsNode,
    buf: *mut c_char,
    bufsz: u32,
) -> i32 {
    if node.is_null() || { kernel_rust::ptr::as_ref(node).type_ } != VFS_SYMLINK || buf.is_null() || bufsz == 0 {
        return -1;
    }
    // `node->ops` is null or a live ops table; if it implements
    // `readlink`, hand the request to the filesystem.
    let ops = { kernel_rust::ptr::as_ref(node).ops };
    if !ops.is_null() {
        if let Some(readlink) = { kernel_rust::ptr::as_ref(ops).readlink } {
            return readlink(node, buf, bufsz);
        }
    }
    // synthetic symlinks store the target pointer in `node->priv`;
    // `bufsz` bounds how much of that NUL-terminated string is copied.
    
        let target = kernel_rust::ptr::as_ref(node).priv_ as *const c_char;
        if target.is_null() {
            return -1;
        }
        let mut len = 0u32;
        while len + 1 < bufsz && kernel_rust::ptr::read(kernel_rust::ptr::add(target, len as usize)) != 0 {
            kernel_rust::ptr::write(kernel_rust::ptr::add(buf, len as usize), kernel_rust::ptr::read(kernel_rust::ptr::add(target, len as usize)));
            len += 1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(buf, len as usize), 0);
        len as i32
    
}

/// Follow-symlink path walk with a directory stack, so `..` resolves to the
/// physical parent (crossing mounts and following symlinks) exactly as Linux
/// does.  Symlink targets are re-injected into the path and re-walked; the
/// link counter bounds nesting.
fn walk_path_follow(
    start: *mut VfsNode,
    path: *const c_char,
    err: *mut i32,
) -> *mut VfsNode {
    let base = if start.is_null() { kernel_rust::vfs::root() as *mut VfsNode } else { start };
    if path.is_null() {
        return base;
    }
    if base.is_null() {
        return ptr::null_mut();
    }

    let mut stack = [ptr::null_mut::<VfsNode>(); MAX_PATH_DEPTH];
    let mut depth = 0usize;
    stack[depth] = base;
    depth += 1;
    let mut cur = base;
    let mut links = 0i32;

    // Reroute buffers for symlink expansion.  A two-entry ring is enough: each
    // reroute fills the buffer that the current `p` does *not* point into.
    let mut bufs = [[0 as c_char; 544]; 2];
    let mut buf_sel = 0usize;

    // `path` is NUL-terminated; every buffer write is bounds-checked.
    
        let mut p = path;
        while kernel_rust::ptr::read(p) != 0 && !cur.is_null() {
            while kernel_rust::ptr::read(p) == b'/' as c_char {
                p = kernel_rust::ptr::add(p, 1);
            }
            if kernel_rust::ptr::read(p) == 0 {
                break;
            }

            let mut seg = [0 as c_char; 128];
            let mut si = 0usize;
            while kernel_rust::ptr::read(p) != 0 && kernel_rust::ptr::read(p) != b'/' as c_char && si < 127 {
                seg[si] = kernel_rust::ptr::read(p);
                si += 1;
                p = kernel_rust::ptr::add(p, 1);
            }
            if kernel_rust::ptr::read(p) != 0 && kernel_rust::ptr::read(p) != b'/' as c_char {
                kernel_rust::ptr::write(err, ENAMETOOLONG);
                return ptr::null_mut();
            }
            seg[si] = 0;

            if si == 1 && seg[0] == b'.' as c_char {
                continue;
            }
            if si == 2 && seg[0] == b'.' as c_char && seg[1] == b'.' as c_char {
                if depth > 1 {
                    depth -= 1;
                }
                cur = stack[depth - 1];
                continue;
            }

            let node = walk_one(cur, seg.as_ptr());
            if node.is_null() {
                return ptr::null_mut();
            }

            if kernel_rust::ptr::as_ref(node).type_ == VFS_SYMLINK {
                if links >= VFS_SYMLINK_MAX_DEPTH {
                    kernel_rust::ptr::write(err, ELOOP);
                    return ptr::null_mut();
                }
                links += 1;

                let mut target = [0 as c_char; VFS_SYMLINK_TARGET_MAX];
                let len =
                    vfs_readlink_node(node, target.as_mut_ptr(), VFS_SYMLINK_TARGET_MAX as u32);
                if len <= 0 {
                    return ptr::null_mut();
                }

                let idx = buf_sel;
                buf_sel ^= 1;
                let dst = bufs[idx].as_mut_ptr();
                let mut w = 0usize;
                let mut t = 0usize;
                while target[t] != 0 && w + 1 < 544 {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(dst, w), target[t]);
                    w += 1;
                    t += 1;
                }
                if w + 1 < 544 && (w == 0 || kernel_rust::ptr::read(kernel_rust::ptr::add(dst, w - 1)) != b'/' as c_char) {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(dst, w), b'/' as c_char);
                    w += 1;
                }
                let mut q = 0usize;
                while kernel_rust::ptr::read(kernel_rust::ptr::add(p, q)) != 0 && w + 1 < 544 {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(dst, w), kernel_rust::ptr::read(kernel_rust::ptr::add(p, q)));
                    w += 1;
                    q += 1;
                }
                kernel_rust::ptr::write(kernel_rust::ptr::add(dst, w), 0);

                if kernel_rust::ptr::read(dst) == b'/' as c_char {
                    // Absolute target: restart from the root.
                    cur = kernel_rust::vfs::root() as *mut VfsNode;
                    stack[0] = kernel_rust::vfs::root() as *mut VfsNode;
                    depth = 1;
                }
                // A relative target resolves from the directory that holds the
                // link, which is the current `cur` (unchanged).
                p = bufs[idx].as_ptr();
                continue;
            }

            if kernel_rust::ptr::as_ref(node).type_ == VFS_DIRECTORY && depth < MAX_PATH_DEPTH {
                stack[depth] = node;
                depth += 1;
            }
            cur = node;
        }
    

    if  kernel_rust::ptr::read(err)  != 0 {
        return ptr::null_mut();
    }
    cur
}

pub fn vfs_walk_path_follow(
    start: *mut VfsNode,
    path: *const c_char,
    err_out: *mut i32,
) -> *mut VfsNode {
    let mut err = 0i32;
    let result = { walk_path_follow(start, path, &mut err) };
    if !err_out.is_null() {
         kernel_rust::ptr::write(err_out, err );
    }
    result
}

// ── Node lifetime ───────────────────────────────────────────────────────

pub fn vfs_node_ref(node: *mut VfsNode) {
    if !node.is_null() {
         refcnt(node) .fetch_add(1, Ordering::AcqRel);
    }
}

pub fn vfs_node_unref(node: *mut VfsNode) {
    if node.is_null() {
        return;
    }
    // `node` is a live `VfsNode` supplied by a caller holding a
    // reference; the atomic keeps the decrement race-free.
    let cell = { refcnt(node) };
    let old = cell.fetch_sub(1, Ordering::AcqRel);
    if old == 0 {
        cell.fetch_add(1, Ordering::AcqRel);
        return;
    }
    if old == 1 && { kernel_rust::ptr::as_ref(node).type_ } == VFS_SYMLINK {
         cact_sync::mutex_lock(symlink_mutex()) ;
        // a symlink node is the first field of its pool entry, so the
        // node pointer *is* the entry pointer; range-check before writing.
        
            let base = ptr::addr_of_mut!(SYMLINK_POOL) as *mut VfsSymlinkEntry;
            let end = kernel_rust::ptr::add(base, VFS_SYMLINK_POOL_SIZE);
            let entry = node as *mut VfsSymlinkEntry;
            if entry >= base && entry < end {
                kernel_rust::ptr::as_mut(entry).in_use = 0;
            }
            cact_sync::mutex_unlock(symlink_mutex());
        
    }
}

// ── Links and unlink ────────────────────────────────────────────────────

pub fn vfs_symlink(
    dir: *mut VfsNode,
    name: *const c_char,
    target: *const c_char,
) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY || name.is_null() || target.is_null()
    {
        return -1;
    }
    // `dir->ops` is null or a live ops table.
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if !ops.is_null() {
        if let Some(symlink) = { kernel_rust::ptr::as_ref(ops).symlink } {
            return symlink(dir, name, target);
        }
    }

    // `target` is NUL-terminated; measure it before copying.
    let tlen = {
        let mut n = 0usize;
        while kernel_rust::ptr::read(kernel_rust::ptr::add(target, n)) != 0 {
            n += 1;
        }
        n
    };

    let sym = { vfs_symlink_alloc(target, tlen as u32) };
    if sym.is_null() {
        return -1;
    }
    // `sym` is a freshly allocated pool node with a writable name field.
     strlcpy(kernel_rust::ptr::as_mut(sym).name.as_mut_ptr(), name, 128) ;

    let ret = { vfs_mount(dir, name, sym) };
    if ret != 0 {
         vfs_node_unref(sym) ;
    }
    ret
}

pub fn vfs_link(
    dir: *mut VfsNode,
    name: *const c_char,
    target_node: *mut VfsNode,
) -> i32 {
    if dir.is_null()
        || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY
        || name.is_null()
        || target_node.is_null()
    {
        return -1;
    }
    // `dir->ops` is null or a live ops table.
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if ops.is_null() {
        return -1;
    }
    // The filesystem owns inode lifetime: a hard link is one more directory
    // entry pointing at the same inode, and the filesystem tracks the count.
    // The VFS does not touch `vnode.refcount` here (it would double-count).
    match { kernel_rust::ptr::as_ref(ops).link } {
        Some(link) => {
            let ret = { link(dir, name, target_node) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            ret
        }
        None => -1,
    }
}

/// Cross-directory rename.  Same directory delegates to the filesystem's
/// `rename`; across directories a regular file is moved by linking it under the
/// new name and unlinking the old one (atomic: this kernel has no scheduling
/// point between the two steps), and a directory is moved through the
/// filesystem's `rename2` op when it provides one (else -EINVAL).  Existing
/// targets are refused with -EEXIST.
pub fn vfs_rename_at(
    olddir: *mut VfsNode,
    oldname: *const c_char,
    newdir: *mut VfsNode,
    newname: *const c_char,
) -> i32 {
    const EEXIST: i32 = 17;
    const EINVAL: i32 = 22;

    if olddir.is_null() || newdir.is_null() || oldname.is_null() || newname.is_null() {
        return -EINVAL;
    }
    if olddir == newdir {
        return crate::ops::rename_vfs(olddir, oldname, newname);
    }

    let node = { finddir_vfs(olddir, oldname) };
    if node.is_null() {
        return -2; // ENOENT
    }
    if !{ finddir_vfs(newdir, newname) }.is_null() {
        return -EEXIST;
    }
    // Prefer the filesystem's two-directory rename for any type: it is the
    // only way to move a directory (no link+unlink for dirs), and filesystems
    // like ext4 have no link/unlink op at all.
    let ops = { kernel_rust::ptr::as_ref(olddir).ops };
    if !ops.is_null() {
        if let Some(f) = { kernel_rust::ptr::as_ref(ops).rename2 } {
            let ret = { f(olddir, oldname, newdir, newname) };
            if ret == 0 {
                 crate::dcache::invalidate(olddir, oldname) ;
                 crate::dcache::invalidate(newdir, newname) ;
            }
            return ret;
        }
    }
    if  kernel_rust::ptr::as_ref(node).type_  == VFS_DIRECTORY {
        return -EINVAL; // no subtree move without a rename2 op
    }

    let lret = { vfs_link(newdir, newname, node) };
    if lret != 0 {
        return lret;
    }
    let uret = { vfs_unlink(olddir, oldname) };
    if uret != 0 {
        // Roll back so a failed move leaves the tree unchanged.
         vfs_unlink(newdir, newname) ;
        return uret;
    }
    0
}

pub fn vfs_unlink(dir: *mut VfsNode, name: *const c_char) -> i32 {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY || name.is_null() {
        return -1;
    }

    // A name shadowed by a mount is removed by unmounting.
     cact_sync::mutex_lock(vfs_mutex()) ;
    let mut mounted = ptr::null_mut();
    // indices stay below `MOUNT_COUNT <= VFS_MOUNT_MAX`.
    
        for i in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
            let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), i));
            if m.host == dir && streq(m.name.as_ptr(), name) {
                mounted = m.target;
                if !mounted.is_null() {
                    vfs_node_ref(mounted);
                }
                break;
            }
        }
        cact_sync::mutex_unlock(vfs_mutex());
    

    if !mounted.is_null() && { kernel_rust::ptr::as_ref(mounted).type_ } == VFS_SYMLINK {
        let ret = { vfs_umount(dir, name) };
         vfs_node_unref(mounted) ;
        return ret;
    }
    if !mounted.is_null() {
         vfs_node_unref(mounted) ;
    }

    // `dir->ops` is null or a live ops table.  The filesystem frees the
    // inode itself when the last link (and any open handle) goes away.
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if !ops.is_null() {
        if let Some(unlink) = { kernel_rust::ptr::as_ref(ops).unlink } {
            let ret = { unlink(dir, name) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            return ret;
        }
        if let Some(delete) = { kernel_rust::ptr::as_ref(ops).delete } {
            let ret = { delete(dir, name) };
            if ret == 0 {
                 crate::dcache::invalidate(dir, name) ;
            }
            return ret;
        }
    }
    -1
}

// ── Directory listing (was `listdir_vfs` in vfs_ops.c) ──────────────────

pub fn listdir_vfs(dir: *mut VfsNode) {
    if dir.is_null() || { kernel_rust::ptr::as_ref(dir).type_ } != VFS_DIRECTORY {
        return;
    }
    // `dir->ops` is null or a live ops table.
    let ops = { kernel_rust::ptr::as_ref(dir).ops };
    if !ops.is_null() {
        if let Some(listdir) = { kernel_rust::ptr::as_ref(ops).listdir } {
             listdir(dir) ;
        }
    }

     cact_sync::mutex_lock(vfs_mutex()) ;
    // indices stay below `MOUNT_COUNT <= VFS_MOUNT_MAX`.
    
        for i in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
            let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), i));
            if m.host == dir {
                kernel_rust::console::printk(b"  \0".as_ptr());
                kernel_rust::console::printk(m.name.as_ptr() as *const u8);
                kernel_rust::console::printk(b"/\n\0".as_ptr());
            }
        }
        cact_sync::mutex_unlock(vfs_mutex());
    
}

// ── Mount-tree rendering (/proc/mounts) ─────────────────────────────────

/// Build the mount path of the filesystem rooted at `host` into `out`.
/// Walks up the mount tree (a mount's `host` may itself be another mount's
/// target) so `/usr/bin` is reconstructed as `usrfs` → `binfs`.
fn mount_host_path(host: *mut VfsNode, out: *mut c_char, max: usize, depth: i32) -> usize {
    if host.is_null() || host == kernel_rust::vfs::root() as *mut VfsNode || depth > 16 {
        if max > 0 {
             kernel_rust::ptr::write(out, 0 );
        }
        return 0;
    }
    // indices stay below `MOUNT_COUNT <= VFS_MOUNT_MAX`.
    
        for j in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
            let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), j));
            if m.target == host {
                let n = mount_host_path(m.host, out, max, depth + 1);
                let mut p = n;
                if p + 1 < max {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), b'/' as c_char);
                    p += 1;
                }
                let mut k = 0usize;
                while m.name[k] != 0 && p + 1 < max {
                    kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), m.name[k]);
                    p += 1;
                    k += 1;
                }
                kernel_rust::ptr::write(kernel_rust::ptr::add(out, p), 0);
                return p;
            }
        }
        if max > 0 {
            kernel_rust::ptr::write(out, 0);
        }
    
    0
}

/// Append a NUL-terminated C string to `(dst, cap)` at offset `p`; returns the
/// new offset.  Never writes past `cap - 1` bytes.
fn append_cstr(dst: *mut c_char, cap: usize, p: usize, s: *const c_char) -> usize {
    if cap == 0 {
        return p;
    }
    let mut p = p;
    let mut i = 0usize;
    // `s` is NUL-terminated and `dst` has `cap` writable bytes.
    
        while kernel_rust::ptr::read(kernel_rust::ptr::add(s, i)) != 0 && p + 1 < cap {
            kernel_rust::ptr::write(kernel_rust::ptr::add(dst, p), kernel_rust::ptr::read(kernel_rust::ptr::add(s, i)));
            p += 1;
            i += 1;
        }
    
    p
}

/// Render the mount tree as /proc/mounts lines ("<src> <path> <fstype> rw 0 0").
/// Our mounts have no backing device, so `<src>` repeats the filesystem type.
/// Returns the number of bytes written (excluding the trailing NUL).
pub fn vfs_render_mounts(buf: *mut c_char, cap: i32) -> i32 {
    if buf.is_null() || cap <= 0 {
        return 0;
    }
    let cap = cap as usize;
    let mut p = 0usize;
    // every helper bounds its writes by `cap`.
    
        for i in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
            let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), i));

            // Synthetic symlinks are stored as mounts internally; they are not
            // real mounts and must not appear in /proc/mounts.
            if !m.target.is_null() && kernel_rust::ptr::as_ref(m.target).type_ == VFS_SYMLINK {
                continue;
            }

            let mut path = [0 as c_char; 256];
            let mut pl = mount_host_path(m.host, path.as_mut_ptr(), 256, 0);
            if pl + 1 < 256 {
                kernel_rust::ptr::write(kernel_rust::ptr::add(path.as_mut_ptr(), pl), b'/' as c_char);
                pl += 1;
            }
            let mut k = 0usize;
            while m.name[k] != 0 && pl + 1 < 256 {
                kernel_rust::ptr::write(kernel_rust::ptr::add(path.as_mut_ptr(), pl), m.name[k]);
                pl += 1;
                k += 1;
            }
            kernel_rust::ptr::write(kernel_rust::ptr::add(path.as_mut_ptr(), pl), 0);

            let src = if m.fstype[0] != 0 {
                m.fstype.as_ptr()
            } else {
                b"none\0".as_ptr() as *const c_char
            };

            p = append_cstr(buf, cap, p, src);
            p = append_cstr(buf, cap, p, b" \0".as_ptr() as *const c_char);
            p = append_cstr(buf, cap, p, path.as_ptr());
            p = append_cstr(buf, cap, p, b" \0".as_ptr() as *const c_char);
            p = append_cstr(buf, cap, p, src);
            p = append_cstr(buf, cap, p, b" rw,relatime 0 0\n\0".as_ptr() as *const c_char);
        }
        if p < cap {
            kernel_rust::ptr::write(kernel_rust::ptr::add(buf, p), 0);
        }
    
    p as i32
}

// ── statfs ──────────────────────────────────────────────────────────────

#[inline]
fn type_hash(name: *const c_char) -> u32 {
    let mut h: u32 = 5381;
    let mut i = 0usize;
    // `name` is a NUL-terminated C string.
    
        let mut c = kernel_rust::ptr::read(name);
        while c != 0 {
            h = h.wrapping_mul(33).wrapping_add(c as u8 as u32);
            i += 1;
            c = kernel_rust::ptr::read(kernel_rust::ptr::add(name, i));
        }
    
    h
}

/// Filesystem type of the mount that backs `node`: walk up the physical parent
/// chain (via the dcache parent table) until a node is a mount target.
fn mount_fstype_of(node: *mut VfsNode) -> *const c_char {
    let mut cur = node;
    let mut guard = 0;
    while !cur.is_null() && guard < 64 {
         cact_sync::mutex_lock(vfs_mutex()) ;
        let mut found: *const c_char = ptr::null();
        // indices stay below `MOUNT_COUNT <= VFS_MOUNT_MAX`.
        
            for i in 0..MOUNT_COUNT.load(Ordering::Relaxed) {
                let m = kernel_rust::ptr::as_ref(kernel_rust::ptr::add(mount_table(), i));
                if m.target == cur {
                    found = m.fstype.as_ptr();
                    break;
                }
            }
            cact_sync::mutex_unlock(vfs_mutex());
        
        if !found.is_null() {
            return found;
        }
        let p = { crate::dcache::parent_of(cur) };
        if p.is_null() || p == cur {
            break;
        }
        cur = p;
        guard += 1;
    }
    ptr::null()
}

/// Fill a `cact_statfs_t` for the filesystem containing `node`.
pub fn vfs_fill_statfs(node: *mut VfsNode, buf: *mut CactStatfs) {
    if buf.is_null() {
        return;
    }
    // `buf` is a live 32-byte out-struct; `mount_fstype_of` reads the
    // static mount table under `vfs_mutex`.
    
        let fst = mount_fstype_of(node);
        let name = if fst.is_null() {
            b"none\0".as_ptr() as *const c_char
        } else {
            fst
        };
        kernel_rust::ptr::as_mut(buf).f_type = type_hash(name);
        kernel_rust::ptr::as_mut(buf).f_namelen = 255;

        let mut prof = [0u32; 6];
        if crate::sb::sb_lookup(name, prof.as_mut_ptr()) {
            kernel_rust::ptr::as_mut(buf).f_bsize = prof[0];
            kernel_rust::ptr::as_mut(buf).f_blocks = prof[1];
            kernel_rust::ptr::as_mut(buf).f_bfree = prof[2];
            kernel_rust::ptr::as_mut(buf).f_bavail = prof[3];
            kernel_rust::ptr::as_mut(buf).f_files = prof[4];
            kernel_rust::ptr::as_mut(buf).f_ffree = prof[5];
        } else {
            // RAM-filesystem profile (pseudo filesystems report zero blocks).
            kernel_rust::ptr::as_mut(buf).f_bsize = 4096;
            kernel_rust::ptr::as_mut(buf).f_blocks = 0;
            kernel_rust::ptr::as_mut(buf).f_bfree = 0;
            kernel_rust::ptr::as_mut(buf).f_bavail = 0;
            kernel_rust::ptr::as_mut(buf).f_files = 0;
            kernel_rust::ptr::as_mut(buf).f_ffree = 0;
        }
    
}
