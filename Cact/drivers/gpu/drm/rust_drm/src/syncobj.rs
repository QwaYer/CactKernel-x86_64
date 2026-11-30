// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Syncobj: the fence objects a client waits on and signals.
//!
//! Two flavours, fixed at creation as in Linux: a **binary** object has one
//! signalled bit, a **timeline** object has a point that only moves forward.
//! An exported object becomes an fd backed by a small VFS node that polls
//! readable once the object is signalled — the sync-file shape, so a client can
//! hand the fd to another process (or to `poll()`).
//!
//! This kernel has no fence objects, so an object's *state* is all a fence would
//! carry: signalled/not for a binary object, the point reached for a timeline
//! one.  Everything fence-shaped is expressed in those terms:
//!
//!   * `TRANSFER` moves that state between objects (a signalled source into a
//!     signalled binary destination, or a point the destination has reached);
//!   * `EVENTFD` registers an eventfd to be incremented once, when the object
//!     reaches a point — the registration holds the eventfd open, so it works
//!     even if the registering process closed the fd (or died) meanwhile;
//!   * `WAIT_FOR_SUBMIT` on a transfer waits for the source to reach that state,
//!     which here is the same instant the point becomes signalled.  Nothing in
//!     the kernel produces points on its own, so the wait is the bounded poll
//!     the `WAIT` ioctls already use, not an interruptible fence wait.
//!
//! The remaining inexpressible corner is a point that is *submitted but
//! pending*: `WAIT_AVAILABLE` and its absence are therefore indistinguishable
//! here, and an object never holds a fence it has not reached.

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::{c_int, c_void};

use kernel_rust::eventfd;
use kernel_rust::fs::alloc_fd;
use kernel_rust::mem::kfree;
use kernel_rust::ptr;
use kernel_rust::sync::sleep_ticks;
use kernel_rust::user;

use crate::ffi::drm_copy_in;
use crate::gem::lock_ptr;
use crate::structs::{DrmDevice, DrmFile, Syncobj, SyncobjEventfdEntry};
use crate::syncobj_state::SyncState;
use crate::vfs::{File, VfsFileOps, VfsNode, VFS_CHARDEVICE, VFS_POLLERR, VFS_POLLIN};

/* ── uapi (uapi/drm.h) ──────────────────────────────────────────────────── */

#[repr(C)]
struct SyncobjCreate {
    handle: u32,
    flags: u32,
}

#[repr(C)]
struct SyncobjDestroy {
    handle: u32,
    pad: u32,
}

#[repr(C)]
struct SyncobjHandle {
    handle: u32,
    flags: u32,
    fd: i32,
    pad: u32,
}

#[repr(C)]
struct SyncobjArray {
    handles: u64,
    count_handles: u32,
    pad: u32,
}

#[repr(C)]
struct SyncobjWait {
    handles: u64,
    timeout_nsec: i64,
    count_handles: u32,
    flags: u32,
    first_signaled: u32,
    pad: u32,
    deadline_nsec: u64,
}

#[repr(C)]
struct SyncobjTimelineWait {
    handles: u64,
    points: u64,
    timeout_nsec: i64,
    count_handles: u32,
    flags: u32,
    first_signaled: u32,
    pad: u32,
    deadline_nsec: u64,
}

#[repr(C)]
struct SyncobjTimelineArray {
    handles: u64,
    points: u64,
    count_handles: u32,
    flags: u32,
}

#[repr(C)]
struct SyncobjTransfer {
    src_handle: u32,
    dst_handle: u32,
    src_point: u64,
    dst_point: u64,
    flags: u32,
    pad: u32,
}

#[repr(C)]
struct SyncobjEventfd {
    handle: u32,
    flags: u32,
    point: u64,
    fd: i32,
    pad: u32,
}

const _: () = assert!(core::mem::size_of::<SyncobjCreate>() == 8);
const _: () = assert!(core::mem::size_of::<SyncobjDestroy>() == 8);
const _: () = assert!(core::mem::size_of::<SyncobjHandle>() == 16);
const _: () = assert!(core::mem::offset_of!(SyncobjHandle, fd) == 8);
const _: () = assert!(core::mem::size_of::<SyncobjArray>() == 16);
const _: () = assert!(core::mem::size_of::<SyncobjWait>() == 40);
const _: () = assert!(core::mem::offset_of!(SyncobjWait, first_signaled) == 24);
const _: () = assert!(core::mem::offset_of!(SyncobjWait, deadline_nsec) == 32);
const _: () = assert!(core::mem::size_of::<SyncobjTimelineWait>() == 48);
const _: () = assert!(core::mem::size_of::<SyncobjTimelineArray>() == 24);
const _: () = assert!(core::mem::offset_of!(SyncobjTimelineArray, points) == 8);
const _: () = assert!(core::mem::size_of::<SyncobjTransfer>() == 32);
const _: () = assert!(core::mem::offset_of!(SyncobjTransfer, src_point) == 8);
const _: () = assert!(core::mem::offset_of!(SyncobjTransfer, flags) == 24);
const _: () = assert!(core::mem::size_of::<SyncobjEventfd>() == 24);
const _: () = assert!(core::mem::offset_of!(SyncobjEventfd, point) == 8);
const _: () = assert!(core::mem::offset_of!(SyncobjEventfd, fd) == 16);

const fn drm_iowr(nr: u32, size: u32) -> u32 {
    (3u32 << 30) | (0x64u32 << 8) | nr | (size << 16)
}
const DRM_IOCTL_SYNCOBJ_CREATE: u32 = drm_iowr(0xBF, 8);
const DRM_IOCTL_SYNCOBJ_DESTROY: u32 = drm_iowr(0xC0, 8);
const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD: u32 = drm_iowr(0xC1, 16);
const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE: u32 = drm_iowr(0xC2, 16);
const DRM_IOCTL_SYNCOBJ_WAIT: u32 = drm_iowr(0xC3, 40);
const DRM_IOCTL_SYNCOBJ_RESET: u32 = drm_iowr(0xC4, 16);
const DRM_IOCTL_SYNCOBJ_SIGNAL: u32 = drm_iowr(0xC5, 16);
const DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT: u32 = drm_iowr(0xCA, 48);
const DRM_IOCTL_SYNCOBJ_QUERY: u32 = drm_iowr(0xCB, 24);
const DRM_IOCTL_SYNCOBJ_TRANSFER: u32 = drm_iowr(0xCC, 32);
const DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL: u32 = drm_iowr(0xCD, 24);
const DRM_IOCTL_SYNCOBJ_EVENTFD: u32 = drm_iowr(0xCF, 24);

const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
/// The ABI value for a timeline object; the vendored `uapi/drm.h` predates the
/// macro, but libdrm sends it.
const DRM_SYNCOBJ_CREATE_TYPE_TIMELINE: u32 = 1 << 1;
const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE: u32 = 1 << 0;
const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE: u32 = 1 << 0;
const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;
const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE: u32 = 1 << 2;

/* A wait is bounded: 100 Hz ticks, so 30 is about 300 ms. */
const SYNC_WAIT_MAX_TICKS: u32 = 30;
const MAX_SYNCOBJ_HANDLES: usize = 64;

/* ── what an exported fd's node points at ───────────────────────────────── */

#[repr(C)]
struct SyncFileRef {
    dev: *mut DrmDevice,
    id: u32,
    /// Set for an object the *device* created for its own fence (a submission's
    /// out-fence, `fence_export_fd`): it has no client handle, so the fd is the
    /// only thing that names it and closing it is what frees the object.
    driver_owned: bool,
}

/// Is the object the sync-file fd stands for done?  A binary object is done when
/// its bit is set, a timeline object when it has reached a point at all — which
/// is what `reached(0)` asks for, so the exported fd becomes readable for a
/// timeline object too (it used to poll the binary bit, which a timeline object
/// never sets).
fn syncobj_signaled(dev: *mut DrmDevice, id: u32) -> bool {
    // `dev` is the caller's live device; this finds the object by id.
    let o = ptr::as_ref(dev).find_syncobj(id);
    if o.is_null() {
        return false;
    }
    // `o` is the live object named by `id`; this reads its state.
    state_of(o).reached(0)
}

extern "C" fn sync_file_poll(node: *mut VfsNode, _priv_: *mut c_void, _events: u32) -> c_int {
    // devfs passes one of our own nodes, so this `priv_` read is in bounds.
    let r = ptr::as_ref(node).priv_ as *mut SyncFileRef;
    if r.is_null() {
        return VFS_POLLERR as c_int;
    }
    // `r` is the live export record this node owns; this reads its device.
    let dev = ptr::as_ref(r).dev;
    // As above — the syncobj id it names.
    let id = ptr::as_ref(r).id;
    if syncobj_signaled(dev, id) {
        VFS_POLLIN as c_int
    } else {
        0
    }
}

/// A sync file is waited on, not read — as on Linux.
extern "C" fn sync_file_read(
    _node: *mut VfsNode,
    _priv_: *mut c_void,
    _off: u64,
    _size: u32,
    _buf: *mut u8,
) -> c_int {
    -22
}

extern "C" fn sync_file_ioctl(
    _node: *mut VfsNode,
    _priv_: *mut c_void,
    _cmd: u32,
    _arg: *mut c_void,
) -> c_int {
    -22
}

/// Closing the fd drops the export record, so the fd can no longer be imported.
extern "C" fn sync_file_release(node: *mut VfsNode, _f: *mut File) {
    // devfs passes one of our own nodes, so this `priv_` read is in bounds.
    let r = ptr::as_ref(node).priv_ as *mut SyncFileRef;
    if r.is_null() {
        return;
    }
    // `r` is the live export record this node owns; this reads its device.
    let dev = ptr::as_ref(r).dev;
    // As above — the syncobj id it names.
    let id = ptr::as_ref(r).id;
    if !dev.is_null() {
        // `dev` is the live device; this drops the export record for `node`.
        ptr::as_mut(dev).sync_fds.retain(|&(_, sid, n)| !(n == node && sid == id));
        // A device-owned fence had no handle: this fd was the only name for the
        // object, so closing it is what frees the object.
        if ptr::as_ref(r).driver_owned {
            // `dev` is the live device that owns the object.
            ptr::as_mut(dev).syncobj_destroy(id);
        }
    }
    // `r` was allocated by `kmalloc` and is owned by this node.
    kfree(r as *mut u8);
    // Clearing the node's private pointer after the free.
    ptr::as_mut(node).priv_ = core::ptr::null_mut();
}

static mut SYNC_FILE_FOPS: VfsFileOps = VfsFileOps {
    read: Some(sync_file_read),
    write: None,
    ioctl: Some(sync_file_ioctl),
    poll: Some(sync_file_poll),
    open: None,
    release: Some(sync_file_release),
};

/* ── per-file handles ───────────────────────────────────────────────────── */

fn handle_of(file: *mut DrmFile, id: u32) -> u32 {
    // `file` is the caller's open client; `next_syncobj_handle` only moves
    // forward, so the handle minted here is never a live key already, and this
    // borrow is exclusive for the mint.
    let file = ptr::as_mut(file);
    file.next_syncobj_handle += 1;
    let h = file.next_syncobj_handle;
    file.syncobjs.insert(h, id);
    h
}

fn object_of(file: *mut DrmFile, handle: u32) -> *mut Syncobj {
    if file.is_null() || handle == 0 {
        return core::ptr::null_mut();
    }
    // `file` is non-null (checked above) and belongs to the caller, so this
    // handle-map lookup is in bounds.
    let id = match ptr::as_ref(file).syncobjs.get(&handle) {
        Some(&id) => id,
        None => return core::ptr::null_mut(),
    };
    // `file` is the live client; this reads the device that minted the id.
    let dev = ptr::as_ref(file).dev;
    // `dev` is that live device and it created the id, so `find_syncobj`
    // only returns a live object or null.
    ptr::as_ref(dev).find_syncobj(id)
}

fn read_u32s(ptr: u64, out: &mut [u32]) -> bool {
    if out.is_empty() {
        return true;
    }
    let user = ptr as u32 as usize as *const c_void;
    if user.is_null() {
        return false;
    }
    let bytes = (out.len() * 4) as u32;
    // `user` is a non-null userspace pointer and `bytes` is exactly the size
    // of `out`; the kernel's range check guards it.
    if !user::validate_user_ptr(user, bytes) {
        return false;
    }
    // the range check above passed, so `user` is a readable userspace range
    // of `bytes` bytes and `out` is a writable buffer of that size.
    user::copy_from_user(out.as_mut_ptr() as *mut c_void, user, bytes)
}

fn read_u64s(ptr: u64, out: &mut [u64]) -> bool {
    if out.is_empty() {
        return true;
    }
    let user = ptr as u32 as usize as *const c_void;
    if user.is_null() {
        return false;
    }
    let bytes = (out.len() * 8) as u32;
    // `user` is a non-null userspace pointer and `bytes` is exactly the size
    // of `out`; the kernel's range check guards it.
    if !user::validate_user_ptr(user, bytes) {
        return false;
    }
    // the range check above passed, so `user` is a readable userspace range
    // of `bytes` bytes and `out` is a writable buffer of that size.
    user::copy_from_user(out.as_mut_ptr() as *mut c_void, user, bytes)
}

fn write_u64s(ptr: u64, src: &[u64]) -> bool {
    if src.is_empty() {
        return true;
    }
    let user = ptr as u32 as usize as *mut c_void;
    if user.is_null() {
        return false;
    }
    crate::ffi::drm_put_raw(user, src.as_ptr() as *const c_void, (src.len() * 8) as u32) == 0
}

/// How many 10 ms ticks a wait may spin for.
fn wait_ticks(timeout_nsec: i64) -> u32 {
    if timeout_nsec <= 0 {
        return SYNC_WAIT_MAX_TICKS; // "no timeout": still bounded, never endless
    }
    let t = (timeout_nsec / 10_000_000) as u32 + 1;
    if t > SYNC_WAIT_MAX_TICKS {
        SYNC_WAIT_MAX_TICKS
    } else {
        t
    }
}

/* ── fence state, in this kernel's terms ────────────────────────────────── */

/// Read an object's observable state.  The rules over it live in
/// [`crate::syncobj_state`], away from the device state.
///
/// `o` is a live syncobj.
fn state_of(o: *mut Syncobj) -> SyncState {
    // the caller's contract is `o` being live; one field read per block.
    let o = ptr::as_ref(o);
    let timeline = o.timeline;
    // as above.
    let signaled = o.signaled;
    // as above.
    let point = o.point;
    SyncState {
        timeline,
        signaled,
        point,
    }
}

/// Write back the half of the state that moves.  The flavour is fixed at
/// creation, so it is never written back.
///
/// `o` is a live syncobj and `st` describes it (a state read from it, or one
/// whose [`SyncState::advance`]/[`SyncState::take_transfer`] has run).
fn set_state(o: *mut Syncobj, st: SyncState) {
    // the caller's contract is `o` being live; one field write per block.
    let o = ptr::as_mut(o);
    o.signaled = st.signaled;
    // as above.
    o.point = st.point;
}

/// `drm_syncobj_find_fence()` in this kernel's terms: 0 when the state `handle`
/// carries at `point` is there, negative errno otherwise — `-ENOENT` for an
/// unknown handle, `-EINVAL` while the state is not there (Linux: a NULL fence)
/// or for a point on an object that has none, `-ETIME` for a `WAIT_FOR_SUBMIT`
/// wait that ran out.
///
/// Only `WAIT_FOR_SUBMIT` may be asked for, as on Linux.  Nothing in the kernel
/// produces points by itself, so waiting for one is the bounded poll the `WAIT`
/// ioctls use rather than an interruptible fence wait.
///
/// `file` is an open client.
fn find_state(file: *mut DrmFile, handle: u32, point: u64, flags: u32) -> c_int {
    if flags & !DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT != 0 {
        return -22;
    }
    // the caller's contract is `file` being an open client.
    let o = object_of(file, handle);
    if o.is_null() {
        return -2; // -ENOENT
    }
    // A binary object has no points, so a non-zero one is a bad argument — as on
    // Linux, where the sequence lookup on a non-chain fence fails.
    // `o` is the live object resolved above.
    if !state_of(o).takes_point(point) {
        return -22;
    }
    let wait = flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT != 0;
    let mut ticks = wait_ticks(0);
    loop {
        // `o` is the live object resolved above; the state is re-read
        // because another client can move it while this one waits.
        if state_of(o).reached(point) {
            return 0;
        }
        if !wait {
            return -22;
        }
        if ticks == 0 {
            return -62; // -ETIME
        }
        ticks -= 1;
        // `sleep_ticks` suspends the calling task for one tick.
        sleep_ticks(1);
    }
}

/* ── the driver-facing fence pair (a GPU module's execbuf in/out fence) ─── */
/*
 * A GPU module has no fence objects either, so the two fence questions its
 * submission asks — "wait for what this client's syncobj stands for" and "make
 * this client's syncobj stand for my completed work" — are the same two
 * operations the SYNCOBJ_* ioctls perform, on the *client's own* handles.  The
 * driver resolves them here rather than through an ioctl because it holds the
 * client's `DrmFile` and the handle the client passed in the execbuf flags.
 */

/// Wait until the state `handle` carries at `point` is there, the way
/// `DRM_IOCTL_SYNCOBJ_WAIT` waits: `point == 0` on a binary object is "any
/// state" (its signalled bit), and on a timeline object any point it has
/// reached.  Returns 0, or `-ENOENT` for an unknown handle, `-EINVAL` for a
/// point on an object that has none, `-ETIME` when the bounded wait runs out.
/// `timeout_nsec <= 0` means "no timeout", still bounded — as above, nothing in
/// this kernel produces a point on its own, so a wait is a poll.
pub fn syncobj_wait_handle(
    file: *mut DrmFile,
    handle: u32,
    point: u64,
    timeout_nsec: i64,
) -> c_int {
    if file.is_null() {
        return -22;
    }
    // `object_of`'s contract: `file` is the caller's open client.
    let o = object_of(file, handle);
    if o.is_null() {
        return -2; // -ENOENT
    }
    // `o` is the live object; a binary object has no points, so a non-zero one
    // is a bad argument — as on Linux, where the sequence lookup fails.
    if !state_of(o).takes_point(point) {
        return -22;
    }
    let mut ticks = wait_ticks(timeout_nsec);
    loop {
        // `o` is the live object; the state is re-read because another client
        // can move it while this one waits.
        if state_of(o).reached(point) {
            return 0;
        }
        if ticks == 0 {
            return -62; // -ETIME
        }
        ticks -= 1;
        // `sleep_ticks` suspends the calling task for one tick.
        sleep_ticks(1);
    }
}

/// Wait until the state the exported sync-file `fd` stands for is there — the
/// in-fence half of a submission (`I915_EXEC_FENCE_IN` / `_SUBMIT`), which the
/// execbuf uapi carries as a sync_file **fd**, not a handle.
///
/// The fd must be one this device exported (a client's `SYNCOBJ_HANDLE_TO_FD`,
/// or the driver's own `fence_export_fd`); `-EINVAL` when it is not — which is
/// the errno the execbuf uapi documents for "the sync_file fd cannot be found".
/// `timeout_nsec <= 0` means "no timeout", still bounded (a wait here is a poll:
/// nothing in this kernel produces a point on its own).
///
/// `file` is an open client.
pub fn syncobj_wait_fd(file: *mut DrmFile, fd: c_int, timeout_nsec: i64) -> c_int {
    if file.is_null() {
        return -22;
    }
    // `file` is the caller's live client; this reads its device.
    let dev = ptr::as_ref(file).dev;
    if dev.is_null() {
        return -22;
    }
    let mut id = 0u32;
    // `dev` is the live device; this borrow of its exported-fd table is
    // consumed by the scan.
    let sync_fds = &ptr::as_ref(dev).sync_fds;
    for &(efd, sid, _) in sync_fds.iter() {
        if efd == fd {
            id = sid;
            break;
        }
    }
    if id == 0 {
        return -22; // not a sync file this device exported
    }
    // `dev` is the live device that owns the id, so this finds the live object
    // or null.
    let o = ptr::as_ref(dev).find_syncobj(id);
    if o.is_null() {
        return -22;
    }
    let mut ticks = wait_ticks(timeout_nsec);
    loop {
        // `o` is the live object; the state is re-read because another client
        // can move it while this one waits.
        if state_of(o).reached(0) {
            return 0;
        }
        if ticks == 0 {
            return -62; // -ETIME
        }
        ticks -= 1;
        // `sleep_ticks` suspends the calling task for one tick.
        sleep_ticks(1);
    }
}

/// Move the client's syncobj `handle` forward — the out-fence half of a
/// submission.
///
/// `point == 0` is the driver's "this fence is now complete": a binary object's
/// bit is set, a timeline object moves on to its next point (`reached(0)` then
/// holds for anyone waiting on it, which is how a later execbuf or KMS flip
/// takes it as an in-fence).  A non-zero `point` moves a timeline object to
/// that point and is `-EINVAL` on a binary one.  Returns 0, or `-ENOENT` for an
/// unknown handle.
pub fn syncobj_signal_handle(file: *mut DrmFile, handle: u32, point: u64) -> c_int {
    if file.is_null() {
        return -22;
    }
    // `object_of`'s contract: `file` is the caller's open client.
    let o = object_of(file, handle);
    if o.is_null() {
        return -2; // -ENOENT
    }
    let mut st = state_of(o);
    if point != 0 {
        // A point belongs to a timeline object; a binary one has none.
        if !st.takes_point(point) {
            return -22;
        }
        st.advance(point);
    } else if st.timeline {
        st.advance(st.point + 1);
    } else {
        st.signal();
    }
    // `o` is the live object; this reads its id, for the registrations waiting
    // on it.
    let id = ptr::as_ref(o).id;
    // `o` is the live object; writing back the state that moved.
    set_state(o, st);
    // A signal is the moment a registered eventfd (and an exported sync-file
    // fd) can fire.
    // `file` is the caller's open client; this reads its device.
    let dev = ptr::as_ref(file).dev;
    if !dev.is_null() {
        // `eventfd_reap`'s contract: `dev` is that live device.
        eventfd_reap(dev, id, true);
    }
    0
}

/* ── the sync-file fd ───────────────────────────────────────────────────── */

/// Publish the object `id` as a new fd of the sync-file shape and return it (a
/// negative errno on failure).  An object already exported hands back the same
/// fd, as on Linux.  `driver_owned` marks an object the device made for its own
/// fence (see [`SyncFileRef`]), which the fd's release then frees.
///
/// `dev` is a live device and `id` one of its objects.
fn export_fd(dev: *mut DrmDevice, id: u32, driver_owned: bool) -> c_int {
    // `dev` is the live device; this borrow of its exported-fd table is
    // consumed by the scan.
    let sync_fds = &ptr::as_ref(dev).sync_fds;
    for &(fd, sid, _) in sync_fds.iter() {
        if sid == id {
            return fd;
        }
    }

    let node = cact_mm::kmalloc(core::mem::size_of::<VfsNode>()) as *mut VfsNode;
    if node.is_null() {
        return -12;
    }
    // `node` is the fresh `kmalloc` node just checked non-null, so zeroing
    // one `VfsNode` covers exactly that allocation.
    ptr::write_bytes(node, 0, 1);
    {
        // `node` is the fresh, exclusively-owned node; this borrow is
        // consumed by the field stores below.
        let node = ptr::as_mut(node);
        // `node.name` is a zeroed 128-byte array and the literal is
        // NUL-terminated, so copying it names the node as `copy_cstr` did.
        let name = b"syncobj\0";
        ptr::copy_nonoverlapping(name.as_ptr(), node.name.as_mut_ptr(), name.len());
        node.ntype = VFS_CHARDEVICE;
        node.fops = core::ptr::addr_of_mut!(SYNC_FILE_FOPS);
    }

    let r = cact_mm::kmalloc(core::mem::size_of::<SyncFileRef>()) as *mut SyncFileRef;
    if r.is_null() {
        // `node` is the un-published node allocated above.
        kfree(node as *mut u8);
        return -12;
    }
    {
        // `r` is the fresh, exclusively-owned export record; this borrow is
        // consumed by the field stores below.
        let r_ref = ptr::as_mut(r);
        r_ref.dev = dev;
        r_ref.id = id;
        r_ref.driver_owned = driver_owned;
    }
    // `node` is the live node; storing its private export record.
    ptr::as_mut(node).priv_ = r as *mut c_void;

    // `node` is the live node to install as the new fd's file.
    let fd = alloc_fd(node as *mut c_void);
    if fd < 0 {
        // `r` and `node` were allocated above and not published.
        kfree(r as *mut u8);
        // As above.
        kfree(node as *mut u8);
        return -24; // -EMFILE
    }
    // `dev` is the live device; recording the new export under the lock-free
    // per-device table the other paths also touch.
    ptr::as_mut(dev).sync_fds.push((fd, id, node));
    fd
}

/// The device's own fence, as an fd the client can hold or hand to another
/// ioctl/process — `I915_EXEC_FENCE_OUT`'s primitive.
///
/// The object is created **already signalled**: the driver calls this once the
/// submission it stands for is done (this driver finishes every submission
/// before execbuf returns), so a fence signalled here states exactly that.  It
/// has no client handle — the fd is its only name, and closing the fd frees it.
/// Returns 0 with `*fd_out` set, or a negative errno.
pub fn fence_export_fd(dev: *mut DrmDevice, fd_out: *mut c_int) -> c_int {
    if dev.is_null() || fd_out.is_null() {
        return -22;
    }
    // `dev` is the caller's live device; this creates the completed binary
    // object on it.
    let id = ptr::as_mut(dev).syncobj_create(false, true, 0);
    // `dev` is the live device; this publishes the object as an fd.
    let fd = export_fd(dev, id, true);
    if fd < 0 {
        // Nothing else names the object, so failing to publish it frees it.
        ptr::as_mut(dev).syncobj_destroy(id);
        return fd;
    }
    // `fd_out` is the caller's out parameter.
    ptr::write(fd_out, fd);
    0
}

/* ── eventfd registrations ──────────────────────────────────────────────── */

/// Add a registration under the device lock, so it cannot be lost against a
/// concurrent reap (which takes the list out from under the same lock).
///
/// `dev` is a live device.
fn eventfd_register(dev: *mut DrmDevice, entry: SyncobjEventfdEntry) {
    // `dev` is live; the lock word belongs to it.
    let lock = lock_ptr(dev);
    // `lock` is the device's lock; nothing is called out to under it.
    ptr::as_mut(lock).acquire();
    // `dev` is live; the registration list is the device's own.
    ptr::as_mut(dev).syncobj_ev_fds.push(entry);
    // `lock` is the device's lock, held since the acquire above.
    ptr::as_mut(lock).release();
}

/// Release every pending registration of a device that is being torn down,
/// without signalling any (nothing can be signalled then).
///
/// `dev` is a live device in the middle of `drm_dev_unregister`.
pub(crate) fn eventfd_drop_all(dev: *mut DrmDevice) {
    if dev.is_null() {
        return;
    }
    // `dev` is live; the lock word belongs to it.
    let lock = lock_ptr(dev);
    // `lock` is the device's lock and nothing else holds it here; the
    // eventfds are released after the release below.
    ptr::as_mut(lock).acquire();
    // `dev` is live; taking the list leaves an empty one behind.
    let entries = core::mem::take(&mut ptr::as_mut(dev).syncobj_ev_fds);
    // `lock` is the device's lock, held since the acquire above.
    ptr::as_mut(lock).release();

    for e in entries {
        // `e.node` is the reference the registration held, and it is not used again.
        eventfd::node_put(e.node as *mut c_void);
    }
}

/// Reap the eventfd registrations waiting on `id`: the ones whose object has now
/// reached their point are incremented once, and with `notify` false (the object
/// is going away) the ones still waiting are released without being signalled —
/// as Linux frees the entries of a syncobj it is freeing.  Registrations on
/// other objects are left alone.
///
/// The list is walked under the device lock so two signalers cannot both take
/// the same entry, and the eventfd is incremented outside it, because that path
/// takes a mutex.
///
/// `dev` is a live device.
fn eventfd_reap(dev: *mut DrmDevice, id: u32, notify: bool) {
    if dev.is_null() {
        return;
    }
    // `dev` is live; the lock word belongs to it.
    let lock = lock_ptr(dev);
    // `lock` is the device's lock and nothing else holds it here; the
    // mutex that `eventfd_node_signal` takes is only reached after the release
    // below, so no sleep happens under it.
    ptr::as_mut(lock).acquire();

    // The object may be gone: a destroyed object has had its registrations
    // reaped already, but a device teardown can race a signaler, so the lookup
    // is allowed to fail.
    // `dev` is live; only a live object or null comes back.
    let o = ptr::as_ref(dev).find_syncobj(id);
    // `dev` is live; taking the list leaves an empty one behind, so no
    // borrow outlives this statement.
    let old = core::mem::take(&mut ptr::as_mut(dev).syncobj_ev_fds);
    let mut keep: Vec<SyncobjEventfdEntry> = Vec::with_capacity(old.len());
    // The eventfds to release, and whether each is to be signalled on the way out.
    let mut done: Vec<(*mut VfsNode, bool)> = Vec::new();
    for e in old {
        if e.id != id {
            keep.push(e); // another object's registration
            continue;
        }
        let reached = !o.is_null()
            // the guard above left a live object in `o`.
            && state_of(o).reached(e.point);
        if notify && reached {
            done.push((e.node, true));
        } else if notify && !o.is_null() {
            keep.push(e); // still waiting for its object
        } else {
            done.push((e.node, false)); // the object is not there any more
        }
    }
    // `dev` is live; the list goes back under the lock, so a concurrent
    // registration cannot be lost.
    ptr::as_mut(dev).syncobj_ev_fds = keep;
    // `lock` is the device's lock, held since the acquire above.
    ptr::as_mut(lock).release();

    for (node, signalled) in done {
        if signalled {
            // `node` is an eventfd this device holds a reference to.
            let _ = eventfd::node_signal(node as *mut c_void, 1);
        }
        // `node` is the reference the registration just dropped held, and it is
        // not used again.
        eventfd::node_put(node as *mut c_void);
    }
}

/* ── ioctls ─────────────────────────────────────────────────────────────── */

pub fn syncobj_ioctl_create(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjCreate { handle: 0, flags: 0 };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_CREATE, arg, 8) != 0 {
        return -22;
    }
    if req.flags & !(DRM_SYNCOBJ_CREATE_SIGNALED | DRM_SYNCOBJ_CREATE_TYPE_TIMELINE) != 0 {
        return -22;
    }
    // `file` is the caller's live client (checked non-null above); this reads
    // its device pointer.
    let dev = ptr::as_ref(file).dev;
    if dev.is_null() {
        return -22;
    }
    let timeline = req.flags & DRM_SYNCOBJ_CREATE_TYPE_TIMELINE != 0;
    let signaled = !timeline && req.flags & DRM_SYNCOBJ_CREATE_SIGNALED != 0;
    // `dev` is the live device; this creates a syncobj on it.
    let id = ptr::as_mut(dev).syncobj_create(timeline, signaled, 0);
    // `handle_of`'s contract: `file` is the caller's open client.
    req.handle = handle_of(file, id);
    crate::ffi::drm_copy_out(arg, &req as *const _ as *const c_void, 8)
}

pub fn syncobj_ioctl_destroy(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjDestroy { handle: 0, pad: 0 };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_DESTROY, arg, 8) != 0 {
        return -22;
    }
    // `file` is the caller's live client (checked non-null above); this
    // removes the handle from its map.
    let id = match ptr::as_mut(file).syncobjs.remove(&req.handle) {
        Some(id) => id,
        None => return -2, // -ENOENT
    };
    // The object goes away when the last handle to it does.
    // As above — checking whether any other handle still names the id.
    let still_held = ptr::as_ref(file).syncobjs.values().any(|&v| v == id);
    if !still_held {
        // `file` is the live client; this reads its device.
        let dev = ptr::as_ref(file).dev;
        if !dev.is_null() {
            // Registrations waiting on this object go with it, unsignalled.
            // `eventfd_reap`'s contract: `dev` is that live device.
            eventfd_reap(dev, id, false);
            // `dev` is the live device that owns the object.
            ptr::as_mut(dev).syncobj_destroy(id);
        }
    }
    0
}

pub fn syncobj_ioctl_handle_to_fd(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjHandle {
        handle: 0,
        flags: 0,
        fd: -1,
        pad: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, arg, 16) != 0
    {
        return -22;
    }
    if req.flags & !DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE != 0 {
        return -22;
    }
    // `file` is the caller's live client (checked non-null above); this reads
    // its device pointer.
    let dev = ptr::as_ref(file).dev;
    if dev.is_null() {
        return -22;
    }
    // `object_of`'s contract: `file` is the caller's open client.
    let obj = object_of(file, req.handle);
    if obj.is_null() {
        return -2;
    }
    // `obj` is the live object; this reads its id.
    let id = ptr::as_ref(obj).id;

    // `dev` is the live device; this publishes the object as an fd, reusing the
    // one it was already exported as, as on Linux.
    let fd = export_fd(dev, id, false);
    if fd < 0 {
        return fd;
    }
    req.fd = fd;
    crate::ffi::drm_copy_out(arg, &req as *const _ as *const c_void, 16)
}

pub fn syncobj_ioctl_fd_to_handle(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjHandle {
        handle: 0,
        flags: 0,
        fd: -1,
        pad: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, arg, 16) != 0
    {
        return -22;
    }
    if req.flags & !DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE != 0 {
        return -22;
    }
    // `file` is the caller's live client (checked non-null above); this reads
    // its device pointer.
    let dev = ptr::as_ref(file).dev;
    if dev.is_null() {
        return -22;
    }
    let mut id = 0u32;
    // `dev` is the live device; this borrow of its exported-fd table is
    // consumed by the scan.
    let sync_fds = &ptr::as_ref(dev).sync_fds;
    for &(fd, sid, _) in sync_fds.iter() {
        if fd == req.fd {
            id = sid;
            break;
        }
    }
    if id == 0 {
        return -22; // not a sync file this device exported
    }
    // `handle_of`'s contract: `file` is the caller's open client.
    req.handle = handle_of(file, id);
    crate::ffi::drm_copy_out(arg, &req as *const _ as *const c_void, 16)
}

pub fn syncobj_ioctl_signal(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    syncobj_set(file, arg, DRM_IOCTL_SYNCOBJ_SIGNAL, true)
}

pub fn syncobj_ioctl_reset(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    syncobj_set(file, arg, DRM_IOCTL_SYNCOBJ_RESET, false)
}

/// SIGNAL and RESET differ only in the value they store.
fn syncobj_set(file: *mut DrmFile, arg: *mut c_void, cmd: u32, on: bool) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjArray {
        handles: 0,
        count_handles: 0,
        pad: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, cmd, arg, 16) != 0 {
        return -22;
    }
    let n = req.count_handles as usize;
    if n == 0 || n > MAX_SYNCOBJ_HANDLES {
        return -22;
    }
    let mut handles: Vec<u32> = vec![0u32; n];
    // `read_u32s`'s contract: `req.handles` is the user array and `handles`
    // has exactly `n` elements.
    if !read_u32s(req.handles, &mut handles) {
        return -14;
    }
    for h in handles {
        // `object_of`'s contract: `file` is the caller's open client.
        let o = object_of(file, h);
        if o.is_null() {
            return -2;
        }
        // `o` is the live object; this reads its flavour.
        if state_of(o).timeline {
            return -22; // use the timeline ioctls for a timeline object
        }
        // As above — its id, for the registrations waiting on it.
        let id = ptr::as_ref(o).id;
        // `o` is the live object; this reads its state.
        let mut st = state_of(o);
        if on {
            st.signal();
        } else {
            st.reset();
        }
        // As above — writing back the bit that moved.
        set_state(o, st);
        if on {
            // A signal is the moment a registered eventfd can fire.
            // `file` is the caller's open client; this reads its device.
            let dev = ptr::as_ref(file).dev;
            // `eventfd_reap`'s contract: `dev` is that live device.
            eventfd_reap(dev, id, true);
        }
    }
    0
}

/// `DRM_IOCTL_SYNCOBJ_TRANSFER` — move the source's state onto the destination.
///
/// The destination chooses the shape: `dst_point != 0` means a timeline
/// destination, whose point moves to `dst_point` exactly as a
/// `TIMELINE_SIGNAL` there would; `dst_point == 0` means a binary destination,
/// which becomes signalled.  A destination of the other flavour is `-EINVAL`,
/// and so is a source that has not reached the state being asked for — this
/// kernel holds no pending fences, so there is nothing else a transfer could
/// put on the destination.
pub fn syncobj_ioctl_transfer(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjTransfer {
        src_handle: 0,
        dst_handle: 0,
        src_point: 0,
        dst_point: 0,
        flags: 0,
        pad: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_TRANSFER, arg, 32) != 0 {
        return -22;
    }
    if req.pad != 0 {
        return -22;
    }
    // The source must carry the state that is being moved.
    // `find_state`'s contract: `file` is an open client.
    let rc = find_state(file, req.src_handle, req.src_point, req.flags);
    if rc != 0 {
        return rc;
    }
    // `object_of`'s contract: `file` is the caller's open client.
    let dst = object_of(file, req.dst_handle);
    if dst.is_null() {
        return -2; // -ENOENT
    }
    // `dst` is the live destination; this reads its state.
    let mut st = state_of(dst);
    if st.take_transfer(req.dst_point).is_err() {
        return -22; // a point belongs to a timeline object, the bit to a binary one
    }
    // `dst` is the live destination; only the fields the transfer moved
    // are written back.
    set_state(dst, st);
    // `dst` is the live destination; this reads its id for the reap.
    let id = ptr::as_ref(dst).id;
    // `file` is the caller's open client; this reads its device.
    let dev = ptr::as_ref(file).dev;
    // `eventfd_reap`'s contract: `dev` is that live device, and the
    // destination just changed.
    eventfd_reap(dev, id, true);
    0
}

pub fn syncobj_ioctl_wait(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjWait {
        handles: 0,
        timeout_nsec: 0,
        count_handles: 0,
        flags: 0,
        first_signaled: 0,
        pad: 0,
        deadline_nsec: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_WAIT, arg, 40) != 0 {
        return -22;
    }
    let n = req.count_handles as usize;
    if n == 0 || n > MAX_SYNCOBJ_HANDLES {
        return -22;
    }
    let all = req.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0;

    let mut handles: Vec<u32> = vec![0u32; n];
    // `read_u32s`'s contract: `req.handles` is the user array and `handles`
    // has exactly `n` elements.
    if !read_u32s(req.handles, &mut handles) {
        return -14;
    }
    let mut objs: Vec<*mut Syncobj> = Vec::with_capacity(n);
    for &h in handles.iter() {
        // `object_of`'s contract: `file` is the caller's open client.
        let o = object_of(file, h);
        if o.is_null() {
            return -2;
        }
        // `o` is the live object; this reads its flavour.
        if state_of(o).timeline {
            return -22; // timeline objects use TIMELINE_WAIT
        }
        objs.push(o);
    }

    let mut ticks = wait_ticks(req.timeout_nsec);
    loop {
        let mut done = 0usize;
        let mut first = 0u32;
        for (i, &o) in objs.iter().enumerate() {
            // `o` is a live object collected above; a binary object is
            // done exactly when its bit is set, which is what `reached(0)` asks.
            if state_of(o).reached(0) {
                done += 1;
                if first == 0 {
                    first = i as u32;
                }
            }
        }
        let satisfied = if all { done == n } else { done > 0 };
        if satisfied {
            req.first_signaled = first;
            break;
        }
        if ticks == 0 {
            return -62; // -ETIME
        }
        ticks -= 1;
        // `sleep_ticks` suspends the calling task for one tick.
        sleep_ticks(1);
    }
    crate::ffi::drm_copy_out(arg, &req as *const _ as *const c_void, 40)
}

pub fn syncobj_ioctl_timeline_signal(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjTimelineArray {
        handles: 0,
        points: 0,
        count_handles: 0,
        flags: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, arg, 24) != 0
    {
        return -22;
    }
    let n = req.count_handles as usize;
    if n == 0 || n > MAX_SYNCOBJ_HANDLES {
        return -22;
    }
    let mut handles: Vec<u32> = vec![0u32; n];
    let mut points: Vec<u64> = vec![0u64; n];
    // `read_u32s`'s contract: `req.handles` is the user array and `handles`
    // has exactly `n` elements.
    if !read_u32s(req.handles, &mut handles) {
        return -14;
    }
    // `read_u64s`'s contract: `req.points` is the user array and `points` has
    // exactly `n` elements.
    if !read_u64s(req.points, &mut points) {
        return -14;
    }
    for i in 0..n {
        // `object_of`'s contract: `file` is the caller's open client.
        let o = object_of(file, handles[i]);
        if o.is_null() {
            return -2;
        }
        // `o` is the live object; this reads its state.
        let mut st = state_of(o);
        if !st.timeline {
            return -22;
        }
        // A timeline point only moves forward — and when it does not, nothing
        // registered on this object can have become ready.
        if st.advance(points[i]) {
            // As above — writing back the point that moved.
            set_state(o, st);
            // As above — its id, for the registrations waiting on it.
            let id = ptr::as_ref(o).id;
            // `file` is the caller's open client; this reads its device.
            let dev = ptr::as_ref(file).dev;
            // `eventfd_reap`'s contract: `dev` is that live device.
            eventfd_reap(dev, id, true);
        }
    }
    0
}

pub fn syncobj_ioctl_query(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjTimelineArray {
        handles: 0,
        points: 0,
        count_handles: 0,
        flags: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_QUERY, arg, 24) != 0 {
        return -22;
    }
    let n = req.count_handles as usize;
    if n == 0 || n > MAX_SYNCOBJ_HANDLES {
        return -22;
    }
    let mut handles: Vec<u32> = vec![0u32; n];
    // `read_u32s`'s contract: `req.handles` is the user array and `handles`
    // has exactly `n` elements.
    if !read_u32s(req.handles, &mut handles) {
        return -14;
    }
    let mut points: Vec<u64> = vec![0u64; n];
    for i in 0..n {
        // `object_of`'s contract: `file` is the caller's open client.
        let o = object_of(file, handles[i]);
        if o.is_null() {
            return -2;
        }
        // `o` is the live object; this reads its flavour.
        if !state_of(o).timeline {
            return -22;
        }
        // `o` is the live object; this reads the point to report.
        points[i] = state_of(o).point;
    }
    // `write_u64s`'s contract: `req.points` is the user array and `points`
    // has exactly `n` elements.
    if !write_u64s(req.points, &points) {
        return -14;
    }
    0
}

pub fn syncobj_ioctl_timeline_wait(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjTimelineWait {
        handles: 0,
        points: 0,
        timeout_nsec: 0,
        count_handles: 0,
        flags: 0,
        first_signaled: 0,
        pad: 0,
        deadline_nsec: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, arg, 48) != 0
    {
        return -22;
    }
    let n = req.count_handles as usize;
    if n == 0 || n > MAX_SYNCOBJ_HANDLES {
        return -22;
    }
    let all = req.flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL != 0;

    let mut handles: Vec<u32> = vec![0u32; n];
    let mut points: Vec<u64> = vec![0u64; n];
    // `read_u32s`'s contract: `req.handles` is the user array and `handles`
    // has exactly `n` elements.
    if !read_u32s(req.handles, &mut handles) {
        return -14;
    }
    // `read_u64s`'s contract: `req.points` is the user array and `points` has
    // exactly `n` elements.
    if !read_u64s(req.points, &mut points) {
        return -14;
    }
    let mut objs: Vec<*mut Syncobj> = Vec::with_capacity(n);
    for &h in handles.iter() {
        // `object_of`'s contract: `file` is the caller's open client.
        let o = object_of(file, h);
        if o.is_null() {
            return -2;
        }
        // `o` is the live object; this reads its flavour.
        if !state_of(o).timeline {
            return -22;
        }
        objs.push(o);
    }

    let mut ticks = wait_ticks(req.timeout_nsec);
    loop {
        let mut done = 0usize;
        let mut first = 0u32;
        for (i, &o) in objs.iter().enumerate() {
            // The wait asks for a point the object has reached, and `points[i] == 0`
            // means "no particular point" — so this compares the raw point rather
            // than going through `reached()`, whose 0 means "any point at all"
            // (the fence-shaped question a transfer and an eventfd ask).
            // `o` is a live object collected above; this reads its point.
            if state_of(o).point >= points[i] {
                done += 1;
                if first == 0 {
                    first = i as u32;
                }
            }
        }
        let satisfied = if all { done == n } else { done > 0 };
        if satisfied {
            req.first_signaled = first;
            break;
        }
        if ticks == 0 {
            return -62; // -ETIME
        }
        ticks -= 1;
        // `sleep_ticks` suspends the calling task for one tick.
        sleep_ticks(1);
    }
    crate::ffi::drm_copy_out(arg, &req as *const _ as *const c_void, 48)
}

/// `DRM_IOCTL_SYNCOBJ_EVENTFD` — have `fd` incremented by one when the syncobj
/// reaches `point`.
///
/// `fd` must be an eventfd (`-EBADF` when it is not open, `-EINVAL` when it is
/// not an eventfd); the registration keeps it open by reference, so signalling
/// works even if the registering process has closed that fd in the meantime.
/// A registration on a state that is already there fires inside this call, so
/// the caller never observes "registered but never signalled" for an object
/// that had already got there.
///
/// `WAIT_AVAILABLE` is accepted and has no effect: a point that exists is a
/// point that is signalled here, so waiting for availability and waiting for
/// the signal are the same wait.
pub fn syncobj_ioctl_eventfd(file: *mut DrmFile, arg: *mut c_void) -> c_int {
    if file.is_null() {
        return -22;
    }
    let mut req = SyncobjEventfd {
        handle: 0,
        flags: 0,
        point: 0,
        fd: -1,
        pad: 0,
    };
    if drm_copy_in(&mut req as *mut _ as *mut c_void, DRM_IOCTL_SYNCOBJ_EVENTFD, arg, 24) != 0 {
        return -22;
    }
    if req.pad != 0 {
        return -22;
    }
    if req.flags & !DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE != 0 {
        return -22;
    }
    // `object_of`'s contract: `file` is the caller's open client.
    let o = object_of(file, req.handle);
    if o.is_null() {
        return -2; // -ENOENT
    }
    // `o` is the live object; this reads its state, which decides whether
    // `req.point` is a fair question to ask of it.
    if !state_of(o).takes_point(req.point) {
        return -22; // a point belongs to a timeline object
    }
    // As above — its id, which is what a registration is keyed on.
    let id = ptr::as_ref(o).id;

    let mut node: *mut VfsNode = core::ptr::null_mut();
    // `node_get` looks `req.fd` up in the calling task's table and, on success,
    // hands back a reference this device now owns.
    let rc = eventfd::node_get(req.fd, &mut node as *mut *mut VfsNode as *mut *mut c_void);
    if rc != 0 {
        return rc;
    }

    // `file` is the caller's open client; this reads its device.
    let dev = ptr::as_ref(file).dev;
    if dev.is_null() {
        // `node` is the reference just taken and nothing else owns it yet.
        eventfd::node_put(node as *mut c_void);
        return -22;
    }
    // `dev` is the live device; the registration goes on under the device
    // lock, so a concurrent reap cannot drop it.
    eventfd_register(
        dev,
        SyncobjEventfdEntry {
            id,
            point: req.point,
            node,
        },
    );
    // An object that has already reached the point fires right here; otherwise
    // the entry stays until a SIGNAL/TIMELINE_SIGNAL/TRANSFER moves it.
    // `eventfd_reap`'s contract: `dev` is that live device.
    eventfd_reap(dev, id, true);
    0
}
