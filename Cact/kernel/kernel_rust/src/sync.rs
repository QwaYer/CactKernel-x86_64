// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Kernel synchronization primitives — the lock types themselves, plus the
//! scheduler/console plumbing the higher-level primitives need.
//!
//! A ticketless spinlock (`pause` while spinning) and its IRQ-saving variant are
//! inherently `unsafe`: they execute asm and hand out interior mutability.  They
//! live here, in the graph's one `unsafe` crate; the sleeping mutexes and
//! semaphores built on top of them live in `cact_sync`, which re-exports these
//! types and calls this crate instead of carrying `unsafe` of its own.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::cpu;
use crate::sys;

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct spinlock_t {
    pub locked: AtomicU32,
}

impl spinlock_t {
    pub const fn new() -> Self {
        Self { locked: AtomicU32::new(0) }
    }

    pub fn init(&mut self) {
        self.locked.store(0, Ordering::Relaxed);
    }

    pub fn acquire(&mut self) {
        loop {
            if self
                .locked
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            while self.locked.load(Ordering::Relaxed) != 0 {
                cpu::pause();
            }
        }
    }

    pub fn release(&mut self) {
        self.locked.store(0, Ordering::Release);
    }
}

impl Default for spinlock_t {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct irq_spinlock_t {
    pub spin:        spinlock_t,
    pub saved_flags: u32,
}

impl irq_spinlock_t {
    pub const fn new() -> Self {
        Self {
            spin:        spinlock_t::new(),
            saved_flags: 0,
        }
    }

    pub fn init(&mut self) {
        self.spin.init();
        self.saved_flags = 0;
    }

    pub fn acquire(&mut self) {
        let flags = cpu::eflags_read();
        cpu::interrupts_disable();
        self.spin.acquire();
        self.saved_flags = flags;
    }

    pub fn release(&mut self) {
        let flags = self.saved_flags;
        self.spin.release();
        if flags & (1 << 9) != 0 {
            cpu::interrupts_enable();
        }
    }
}

impl Default for irq_spinlock_t {
    fn default() -> Self {
        Self::new()
    }
}

/// A kernel IRQ-saving spinlock usable from a `static`: `lock()`/`unlock()` take
/// `&self` (interior mutability), so a guard type can hold one without `static
/// mut`.
#[repr(C)]
pub struct IrqLock(UnsafeCell<irq_spinlock_t>);

// SAFETY: every access goes through `lock`/`unlock`, which serialize on the inner
// IRQ-saving spinlock.
unsafe impl Sync for IrqLock {}

impl IrqLock {
    pub const fn new() -> Self {
        IrqLock(UnsafeCell::new(irq_spinlock_t::new()))
    }

    /// Acquire the lock (not recursive); interrupts are disabled until `unlock`.
    pub fn lock(&self) {
        // SAFETY: the caller takes the lock; the `&mut` to the inner lock is
        // consumed by `acquire` and no other thread holds it.
        unsafe { (*self.0.get()).acquire() }
    }

    /// Release the lock, restoring interrupts if they were enabled on acquire.
    pub fn unlock(&self) {
        // SAFETY: the matching release for `lock`.
        unsafe { (*self.0.get()).release() }
    }
}

impl Default for IrqLock {
    fn default() -> Self {
        Self::new()
    }
}

/// IRQ-safe spinlock `Mutex` with a `Deref`/`DerefMut` guard — the small lock
/// for leaf kernel state that is touched from several contexts (the crypto
/// crate's CSPRNG).  Distinct from [`mutex_t`](crate::sync), the
/// scheduler-cooperating sleeping mutex: this one never sleeps, so it is safe
/// from interrupt context.
pub struct Mutex<T: ?Sized> {
    lock: IrqLock,
    data: UnsafeCell<T>,
}

// SAFETY: `Mutex` hands its `T` to whichever task holds the lock, and the
// `UnsafeCell` is reachable only through a guard taken while `lock` is held, so
// `T: Send` is enough to move the whole cell.
unsafe impl<T: Send + ?Sized> Send for Mutex<T> {}
// SAFETY: `&Mutex<T>` exposes `T` only through `lock()`, which serialises every
// access on the IRQ-saving spinlock, so sharing needs only `T: Send`.
unsafe impl<T: Send + ?Sized> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    pub const fn new(t: T) -> Self {
        Mutex {
            lock: IrqLock::new(),
            data: UnsafeCell::new(t),
        }
    }

    /// Acquire the lock; interrupts are disabled until the returned guard drops.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.lock.lock();
        MutexGuard { mutex: self }
    }
}

/// Exclusive access to a [`Mutex`]'s value; unlocks the mutex on drop.
pub struct MutexGuard<'a, T: ?Sized> {
    mutex: &'a Mutex<T>,
}

impl<T: ?Sized> Deref for MutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard exists only while `mutex.lock` is held, so no other
        // task holds a `&`/`&mut` to `data`, and the borrow cannot outlive the
        // guard.
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T: ?Sized> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: `&mut self` proves this guard is the unique accessor and the
        // mutex is still locked, so no other task can alias `data`.
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T: ?Sized> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        self.mutex.lock.unlock();
    }
}

// ---- scheduler/console plumbing used by the sync primitives ---------------

/// Yield the CPU to the scheduler (`schedule`).
pub fn schedule_yield() {
    // SAFETY: `schedule` is the scheduler entry point supplied by `sched`; it
    // takes no arguments and may be called from any task context.
    unsafe { sys::schedule() }
}

/// State-aware wake (unlinks a Sleeping task from the sleep queue first).
/// Requires the scheduler lock to be held by the caller.
pub fn mlfq_wake_locked(task: *mut c_void) {
    // SAFETY: caller holds the scheduler lock (documented precondition) and
    // passes a task pointer that the scheduler owns.
    unsafe { sys::sched_mlfq_wake_task_locked(task) }
}

/// The task running on the calling CPU, as an opaque pointer (possibly null).
pub fn current_task() -> *mut c_void {
    // SAFETY: `cact_current_task_get` is the scheduler's per-CPU accessor; it
    // takes no arguments and returns this CPU's live running-task pointer.
    unsafe { sys::cact_current_task_get() }
}

/// Sleep the calling task for `ticks` 100 Hz timer ticks.  Must be called from
/// task (not interrupt) context, which the DRM blocking paths are.
pub fn sleep_ticks(ticks: u32) {
    // SAFETY: `sched_sleep_ticks` is the scheduler's sleep entry point; the
    // caller guarantees task context.
    unsafe { sys::sched_sleep_ticks(ticks) };
}

/// `&'static mut` to the global scheduler IRQ spinlock.
///
/// # Safety
///
/// `scheduler_lock` is a single kernel object; callers must ensure at most one
/// live `&mut` by always pairing with the real lock acquire/release protocol
/// from `sched`.
pub fn scheduler_lock() -> &'static mut irq_spinlock_t {
    // SAFETY: `SCHEDULER_LOCK` is a single object that is never moved or freed,
    // so the pointer is valid and aligned for `'static`.  The caller contract
    // (see # Safety) ensures at most one live `&mut` at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(SCHEDULER_LOCK) }
}

// ---- scheduler signal / reap services (proc/task.h) -----------------------

/// Queue a signal for `pid` with the default source (`SI_USER`).
pub fn task_signal(pid: u32, signal: u32) {
    // SAFETY: `task_signal` takes its arguments by value and locks internally.
    unsafe { sys::task_signal(pid, signal) };
}

/// Queue a signal for `pid` and record its source (`si_code`) and fault address.
pub fn task_signal_code(pid: u32, signal: u32, code: u32, addr: u64) {
    // SAFETY: as in `task_signal`; all arguments are by value.
    unsafe { sys::task_signal_code(pid, signal, code, addr) };
}

/// Queue a signal for `pid` assuming the caller already holds the scheduler lock.
pub fn task_signal_locked(pid: u32, signal: u32) {
    // SAFETY: the caller contract is holding the scheduler lock (which the C
    // routine relies on); arguments are by value.
    unsafe { sys::task_signal_locked(pid, signal) };
}

/// Apply `t`'s pending signals' dispositions (terminate on default, leave a user
/// handler pending for delivery).
pub fn task_handle_signals(t: *mut c_void) {
    // SAFETY: `t` is a live task pointer the caller owns.
    unsafe { sys::task_handle_signals(t) };
}

/// Reap a zombie task (`task_reap`); takes the scheduler lock internally.
pub fn task_reap() {
    // SAFETY: `task_reap` takes no arguments and locks internally.
    unsafe { sys::task_reap() };
}

/// The scheduler's global task-list head (may be null).
pub fn task_list_head() -> *mut c_void {
    // SAFETY: `TASK_LIST_HEAD` is this crate's own global; `addr_of!` reads it
    // without forming a reference, so no `static mut` reference is created.
    unsafe { core::ptr::addr_of!(TASK_LIST_HEAD).read() }
}

/// Overwrite the scheduler's global task-list head.
pub fn set_task_list_head(head: *mut c_void) {
    // SAFETY: `TASK_LIST_HEAD` is this crate's own global; writes to it are
    // serialised by the scheduler lock the caller holds.
    unsafe { core::ptr::addr_of_mut!(TASK_LIST_HEAD).write(head) };
}

// ---- scheduler-owned C globals --------------------------------------------
//
// The scheduler's global state C sees by name (`task.h` declares all three).
// The storage lives here, in the graph's one `unsafe` crate, so `sched` needs
// no `#[no_mangle]` of its own; `#[export_name]` keeps the C symbol name.

/// Global task-list head, the C `task_list_head` symbol.
#[export_name = "task_list_head"]
static mut TASK_LIST_HEAD: *mut c_void = core::ptr::null_mut();

/// Next pid to hand out, the C `next_pid` symbol.
#[export_name = "next_pid"]
pub static mut NEXT_PID: u32 = 1;

/// Read the next-pid counter (`next_pid`).
pub fn next_pid() -> u32 {
    // SAFETY: `NEXT_PID` is this crate's own global; a by-value read under the
    // scheduler lock the caller holds.
    unsafe { core::ptr::addr_of!(NEXT_PID).read() }
}

/// Overwrite the next-pid counter (called once at boot).
pub fn set_next_pid(v: u32) {
    // SAFETY: as above; callers serialise on the scheduler lock or run at boot.
    unsafe { core::ptr::addr_of_mut!(NEXT_PID).write(v) };
}

/// Reserve and return the next pid, advancing the counter.
pub fn alloc_pid() -> u32 {
    let p = next_pid();
    set_next_pid(p.wrapping_add(1));
    p
}

/// Wake up to `count` waiters on the futex word `uaddr` in address space `pd`.
pub fn futex_wake_addr(pd: *mut u64, uaddr: *mut u32, count: i32) -> i32 {
    // SAFETY: `pd` is a live address space and `uaddr` a valid word in it; the
    // C routine keys the wake on `(pd, uaddr)` and does not dereference `uaddr`.
    unsafe { sys::cact_futex_wake_addr(pd, uaddr, count) }
}

/// The scheduler's global IRQ spinlock, the C `scheduler_lock` symbol.
#[export_name = "scheduler_lock"]
pub static mut SCHEDULER_LOCK: irq_spinlock_t = irq_spinlock_t::new();
