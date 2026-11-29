// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Pipes, ported from `Cact/fs/pipe/pipe.c` and corrected.
//!
//! The C original double-counted open ends (`pipe_create` set both counters to
//! 1 *and* `file_alloc`'s `open()` incremented them again), so neither
//! `read_open` nor `write_open` ever reached zero — EOF on the read end and
//! EPIPE/SIGPIPE on the write end never fired, and the `pipe_t` (plus its two
//! node wrappers) leaked on every close.
//!
//! Here the accounting is clean: `open()`/`close()` own the open-end counters,
//! `p.ref_count` counts live node wrappers (freed with the pipe when it hits
//! zero), and a node's `refcount` is its open count.  Behaviour otherwise
//! matches the original (ring buffer, blocking via `sched_sleep_ticks`,
//! `-EAGAIN` when non-blocking, SIGPIPE to the writer).
//!
//! Registration stays in C: devfs registers `/dev/pipe` and its ioctl calls
//! [`pipe_create`].

use core::ffi::{c_char, c_void};
use core::mem::size_of;
use core::ptr;

use cact_sync::{mutex_t, TaskStruct};

use crate::abi::*;

const PIPE_BUF_SIZE: usize = 4096;
const PIPE_MAGIC: u32 = 0x5049_5045; // "PIPE"
const PIPE_O_NONBLOCK: i32 = 0x0800;
const EAGAIN: i32 = 11;
const EPIPE: i32 = 32;
const SIGPIPE: u32 = 16; // 1 << 4, matches task.h

struct Pipe {
    magic:      u32,
    buf:        [u8; PIPE_BUF_SIZE],
    read_pos:   u32,
    write_pos:  u32,
    len:        u32,
    flags:      i32,
    write_open: i32,
    read_open:  i32,
    ref_count:  i32, // live vfs_node wrappers
    lock:       mutex_t,
}

#[inline]
fn pipe_of(node: *mut VfsNode) -> *mut Pipe {
     kernel_rust::ptr::as_ref(node).priv_ as *mut Pipe 
}

#[inline]
fn node_is_write(node: *mut VfsNode) -> bool {
     kernel_rust::ptr::as_ref(node).inode == 1 
}

// ── Node ops ────────────────────────────────────────────────────────────

extern "C" fn pipe_node_read(
    node: *mut VfsNode,
    _off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    let p = { pipe_of(node) };
     pipe_read(p, size, buf) 
}

extern "C" fn pipe_node_write(
    node: *mut VfsNode,
    _off: u64,
    size: u32,
    buf: *mut c_char,
) -> i32 {
    let p = { pipe_of(node) };
     pipe_write(p, size, buf) 
}

extern "C" fn pipe_node_open(node: *mut VfsNode) {
    let p = { pipe_of(node) };
    if p.is_null() || { kernel_rust::ptr::as_ref(p).magic } != PIPE_MAGIC {
        return;
    }
    // `node` is a live pipe node; the mutex guards the counters.
    
        kernel_rust::ptr::as_mut(node).refcount += 1;
        cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);
        if node_is_write(node) {
            kernel_rust::ptr::as_mut(p).write_open += 1;
        } else {
            kernel_rust::ptr::as_mut(p).read_open += 1;
        }
        cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
    
}

extern "C" fn pipe_node_close(node: *mut VfsNode) {
    let p = { pipe_of(node) };

    // Already force-destroyed: just release the wrapper.
    if p.is_null() || { kernel_rust::ptr::as_ref(p).magic } != PIPE_MAGIC {
        
            if kernel_rust::ptr::as_ref(node).refcount <= 1 {
                cact_mm::kfree(node as *mut u8);
            } else {
                kernel_rust::ptr::as_mut(node).refcount -= 1;
            }
        
        return;
    }

    // `p` is a live pipe; counters are under the pipe lock.
    let should_free = {
        cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);
        if node_is_write(node) {
            if kernel_rust::ptr::as_ref(p).write_open > 0 {
                kernel_rust::ptr::as_mut(p).write_open -= 1;
            }
        } else if kernel_rust::ptr::as_ref(p).read_open > 0 {
            kernel_rust::ptr::as_mut(p).read_open -= 1;
        }
        kernel_rust::ptr::as_mut(p).ref_count -= 1;
        let f = kernel_rust::ptr::as_ref(p).ref_count == 0;
        if f {
            kernel_rust::ptr::as_mut(p).magic = 0;
        }
        cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
        f
    };

    if should_free {
        
            cact_mm::kfree(p as *mut u8);
            kernel_rust::ptr::as_mut(node).priv_ = ptr::null_mut();
        
    }

    // release the node wrapper (its `refcount` is its open count).
    
        if kernel_rust::ptr::as_ref(node).refcount <= 1 {
            cact_mm::kfree(node as *mut u8);
        } else {
            kernel_rust::ptr::as_mut(node).refcount -= 1;
        }
    
}

extern "C" fn pipe_node_poll(node: *mut VfsNode, events: u32) -> i32 {
    let p = { pipe_of(node) };
    if p.is_null() || { kernel_rust::ptr::as_ref(p).magic } != PIPE_MAGIC {
        return VFS_POLLERR as i32;
    }
    let is_wr = { node_is_write(node) };
    // live pipe; readiness read under the pipe lock.
    
        let mut revents = 0u32;
        cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);
        if is_wr {
            if events & VFS_POLLOUT != 0 && kernel_rust::ptr::as_ref(p).len < PIPE_BUF_SIZE as u32 {
                revents |= VFS_POLLOUT;
            }
            if kernel_rust::ptr::as_ref(p).read_open == 0 {
                revents |= VFS_POLLERR;
            }
        } else {
            if events & VFS_POLLIN != 0 && kernel_rust::ptr::as_ref(p).len > 0 {
                revents |= VFS_POLLIN;
            }
            if kernel_rust::ptr::as_ref(p).write_open == 0 && kernel_rust::ptr::as_ref(p).len == 0 {
                revents |= VFS_POLLHUP;
            }
        }
        cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
        revents as i32
    
}

static PIPE_OPS: VfsOps = VfsOps {
    read:  Some(pipe_node_read),
    write: Some(pipe_node_write),
    open:  Some(pipe_node_open),
    close: Some(pipe_node_close),
    walk: None,
    readdir: None,
    listdir: None,
    create: None,
    delete: None,
    mkdir: None,
    rmdir: None,
    rename: None,
    symlink: None,
    link: None,
    unlink: None,
    readlink: None,
    ioctl: None,
    mmap_backing: None,
    truncate: None,
    chmod: None,
    chown: None,
    mknod: None,
    stat: None,
    poll: Some(pipe_node_poll),
    lseek: None,
    rename2: None,
};

// ── Core read/write ─────────────────────────────────────────────────────

fn pipe_read(p: *mut Pipe, size: u32, buffer: *mut c_char) -> i32 {
    if p.is_null() || { kernel_rust::ptr::as_ref(p).magic } != PIPE_MAGIC || buffer.is_null() || size == 0 {
        return -1;
    }
    let nonblock = { kernel_rust::ptr::as_ref(p).flags } & PIPE_O_NONBLOCK != 0;

    // POSIX: a blocking read hands back as soon as *some* data is available and
    // waits only while the pipe is empty.  Waiting for the caller's whole
    // buffer (as this did) made any producer that writes and then stays alive —
    // `producer | grep`, a status pipe — look hung: the reader never returned
    // bytes, so nothing downstream ever ran.
    loop {
        // live pipe; state read/copied under the pipe lock.
        
            cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);

            if kernel_rust::ptr::as_ref(p).len == 0 {
                if kernel_rust::ptr::as_ref(p).write_open == 0 {
                    cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
                    return 0; // EOF
                }
                if nonblock {
                    cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
                    return -EAGAIN;
                }
                cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
                kernel_rust::sync::sleep_ticks(1);
                if !kernel_rust::user::validate_user_ptr(buffer as *const c_void, 1) {
                    return -1;
                }
                continue;
            }

            let chunk = if size < kernel_rust::ptr::as_ref(p).len { size } else { kernel_rust::ptr::as_ref(p).len };
            let to_end = PIPE_BUF_SIZE as u32 - kernel_rust::ptr::as_ref(p).read_pos;
            if chunk <= to_end {
                kernel_rust::ptr::copy_nonoverlapping(
kernel_rust::ptr::add(                    kernel_rust::ptr::as_ref(p).buf.as_ptr(), kernel_rust::ptr::as_ref(p).read_pos as usize),
                    buffer as *mut u8,
                    chunk as usize,
                );
            } else {
                kernel_rust::ptr::copy_nonoverlapping(
kernel_rust::ptr::add(                    kernel_rust::ptr::as_ref(p).buf.as_ptr(), kernel_rust::ptr::as_ref(p).read_pos as usize),
                    buffer as *mut u8,
                    to_end as usize,
                );
                kernel_rust::ptr::copy_nonoverlapping(
                    kernel_rust::ptr::as_ref(p).buf.as_ptr(),
kernel_rust::ptr::add(                    buffer as *mut u8, to_end as usize),
                    (chunk - to_end) as usize,
                );
            }
            kernel_rust::ptr::as_mut(p).read_pos = (kernel_rust::ptr::as_ref(p).read_pos + chunk) % PIPE_BUF_SIZE as u32;
            kernel_rust::ptr::as_mut(p).len -= chunk;

            cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
            return chunk as i32;
        
    }
}

fn pipe_write(p: *mut Pipe, size: u32, buffer: *mut c_char) -> i32 {
    if p.is_null() || { kernel_rust::ptr::as_ref(p).magic } != PIPE_MAGIC || buffer.is_null() || size == 0 {
        return -1;
    }

    // Reader already gone → EPIPE before entering the loop.
    // live pipe.
    
        cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);
        if kernel_rust::ptr::as_ref(p).read_open == 0 {
            cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
            let t = kernel_rust::sync::current_task() as *mut TaskStruct;
            if !t.is_null() {
                kernel_rust::sync::task_signal(kernel_rust::ptr::as_ref(t).pid, SIGPIPE);
            }
            return -EPIPE;
        }
        cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
    

    let nonblock = { kernel_rust::ptr::as_ref(p).flags } & PIPE_O_NONBLOCK != 0;
    let mut written: u32 = 0;

    while written < size {
        // live pipe; state read/copied under the pipe lock.
        
            cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);

            if kernel_rust::ptr::as_ref(p).read_open == 0 {
                cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
                let t = kernel_rust::sync::current_task() as *mut TaskStruct;
                if !t.is_null() {
                    kernel_rust::sync::task_signal(kernel_rust::ptr::as_ref(t).pid, SIGPIPE);
                }
                return if written > 0 { written as i32 } else { -EPIPE };
            }

            if kernel_rust::ptr::as_ref(p).len as usize == PIPE_BUF_SIZE {
                if nonblock {
                    cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
                    return if written > 0 { written as i32 } else { -EAGAIN };
                }
                cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
                kernel_rust::sync::sleep_ticks(1);
                if !kernel_rust::user::validate_user_ptr(
                    kernel_rust::ptr::add(buffer, written as usize) as *const c_void,
                    1,
                ) {
                    return if written > 0 { written as i32 } else { -1 };
                }
                continue;
            }

            let want = size - written;
            let space = PIPE_BUF_SIZE as u32 - kernel_rust::ptr::as_ref(p).len;
            let chunk = if want < space { want } else { space };
            let to_end = PIPE_BUF_SIZE as u32 - kernel_rust::ptr::as_ref(p).write_pos;
            if chunk <= to_end {
                kernel_rust::ptr::copy_nonoverlapping(
                    kernel_rust::ptr::add(buffer, written as usize) as *const u8,
kernel_rust::ptr::add(                    kernel_rust::ptr::as_mut(p).buf.as_mut_ptr(), kernel_rust::ptr::as_ref(p).write_pos as usize),
                    chunk as usize,
                );
            } else {
                kernel_rust::ptr::copy_nonoverlapping(
                    kernel_rust::ptr::add(buffer, written as usize) as *const u8,
kernel_rust::ptr::add(                    kernel_rust::ptr::as_mut(p).buf.as_mut_ptr(), kernel_rust::ptr::as_ref(p).write_pos as usize),
                    to_end as usize,
                );
                kernel_rust::ptr::copy_nonoverlapping(
                    kernel_rust::ptr::add(kernel_rust::ptr::add(buffer, written as usize) as *const u8, to_end as usize),
                    kernel_rust::ptr::as_mut(p).buf.as_mut_ptr(),
                    (chunk - to_end) as usize,
                );
            }
            kernel_rust::ptr::as_mut(p).write_pos = (kernel_rust::ptr::as_ref(p).write_pos + chunk) % PIPE_BUF_SIZE as u32;
            kernel_rust::ptr::as_mut(p).len += chunk;
            written += chunk;

            cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
        
    }
    written as i32
}

// ── Node / pipe construction ────────────────────────────────────────────

fn make_node(p: *mut Pipe, name: *const c_char, is_write: u32) -> *mut VfsNode {
    // kmalloc returns a zeroable block of `size_of::<VfsNode>()` or null.
    let n = cact_mm::kmalloc(size_of::<VfsNode>()) as *mut VfsNode;
    if n.is_null() {
        return ptr::null_mut();
    }
    
        kernel_rust::ptr::write_bytes(n as *mut u8, 0, size_of::<VfsNode>());

        let mut i = 0usize;
        while kernel_rust::ptr::read(kernel_rust::ptr::add(name, i)) != 0 && i < 127 {
            kernel_rust::ptr::as_mut(n).name[i] = kernel_rust::ptr::read(kernel_rust::ptr::add(name, i));
            i += 1;
        }
        kernel_rust::ptr::as_mut(n).name[i] = 0;

        kernel_rust::ptr::as_mut(n).type_ = VFS_PIPE;
        kernel_rust::ptr::as_mut(n).size = PIPE_BUF_SIZE as u64;
        kernel_rust::ptr::as_mut(n).inode = is_write; // 0 = read end, 1 = write end
        kernel_rust::ptr::as_mut(n).refcount = 0; // open count; file_alloc's open() bumps it
        kernel_rust::ptr::as_mut(n).ops = ptr::addr_of!(PIPE_OPS) as *mut VfsOps;
        kernel_rust::ptr::as_mut(n).priv_ = p as *mut c_void;

        cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);
        kernel_rust::ptr::as_mut(p).ref_count += 1;
        cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
    
    n
}

/// Create an anonymous pipe; fills `pipefd` with the read and write nodes.
pub fn pipe_create(pipefd: *mut *mut VfsNode, flags: i32) -> i32 {
    // `pipefd` is a caller-provided two-element array.
    let p = cact_mm::kmalloc(size_of::<Pipe>()) as *mut Pipe;
    if p.is_null() {
        return -1;
    }
    // fresh block; fully initialised before it is published.
    
        kernel_rust::ptr::write_bytes(p as *mut u8, 0, size_of::<Pipe>());
        kernel_rust::ptr::as_mut(p).magic = PIPE_MAGIC;
        kernel_rust::ptr::as_mut(p).flags = flags;
        cact_sync::mutex_init(&mut kernel_rust::ptr::as_mut(p).lock);

        let r = make_node(p, b"pipe:r\0".as_ptr() as *const c_char, 0);
        if r.is_null() {
            cact_mm::kfree(p as *mut u8);
            return -1;
        }
        let w = make_node(p, b"pipe:w\0".as_ptr() as *const c_char, 1);
        if w.is_null() {
            cact_mm::kfree(r as *mut u8);
            cact_mm::kfree(p as *mut u8);
            return -1;
        }
        kernel_rust::ptr::write(kernel_rust::ptr::add(pipefd, 0), r);
        kernel_rust::ptr::write(kernel_rust::ptr::add(pipefd, 1), w);
    
    0
}

/// Propagate `O_NONBLOCK` into the shared pipe state (called from
/// `sys_fcntl(F_SETFL)`; the original accepted the flag but ignored it).
pub fn vfs_pipe_set_nonblock(node: *mut VfsNode, on: i32) {
    let p = { pipe_of(node) };
    if p.is_null() || { kernel_rust::ptr::as_ref(p).magic } != PIPE_MAGIC {
        return;
    }
    // live pipe; `flags` is a plain word guarded by the pipe lock.
    
        cact_sync::mutex_lock(&mut kernel_rust::ptr::as_mut(p).lock);
        if on != 0 {
            kernel_rust::ptr::as_mut(p).flags |= PIPE_O_NONBLOCK;
        } else {
            kernel_rust::ptr::as_mut(p).flags &= !PIPE_O_NONBLOCK;
        }
        cact_sync::mutex_unlock(&mut kernel_rust::ptr::as_mut(p).lock);
    
}
