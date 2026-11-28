// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Signal delivery, sigaction/sigprocmask syscall support, and alarm/itimer
//! bookkeeping.

use crate::mlfq;
use crate::sync::{irq_spinlock_acquire, irq_spinlock_release};
use crate::timer_wheel;
use crate::task::{
    find_task_by_pid, task_list_head, TaskStruct, TaskState, SCHEDULER_LOCK,
    KERNEL_BASE, NSIG, SIGALRM, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGINT, SIGKILL,
    SIGPIPE, SIGQUIT, SIGSEGV, SIGTERM, SIGSTOP, SIGWINCH, SIG_DFL, SIG_IGN, SIG_UNCATCHABLE,
};

/// # Safety
///
/// Must be called from kernel context with `SCHEDULER_LOCK` free.
pub fn task_kill(pid: u32) {
    // SAFETY: Delegates to `task_signal`, which takes `SCHEDULER_LOCK` itself.

        if pid == 0 { return; }
        task_signal(pid, SIGKILL);

}

/// # Safety
///
/// Must be called from kernel context with `SCHEDULER_LOCK` free.
pub fn task_signal(pid: u32, signal: u32) {
    // `SCHEDULER_LOCK` is the scheduler's global spinlock; the caller must not hold it.
    irq_spinlock_acquire(&raw mut SCHEDULER_LOCK);
    // SAFETY: `task_signal_locked` requires `SCHEDULER_LOCK`, which is held here.
    task_signal_locked(pid, signal);
    // the lock was acquired above.
    irq_spinlock_release(&raw mut SCHEDULER_LOCK);
}

/// Send `signal` to `pid` carrying `value` — POSIX's `sigqueue()`.  The value is
/// kept with the pending signal (`signal_value`) and read back as `si_value` by
/// a `sigwaitinfo()`/`sigtimedwait()` or an `SA_SIGINFO` handler.  A second
/// `sigqueue` for a signal that is already pending does not queue another
/// instance, which is what POSIX asks of non-realtime signals.
///
/// # Safety
///
/// Must be called from kernel context with `SCHEDULER_LOCK` free.
pub fn task_signal_value(pid: u32, signal: u32, value: u32) {
    // `SCHEDULER_LOCK` is the scheduler's global spinlock; the caller must not hold it.
    irq_spinlock_acquire(&raw mut SCHEDULER_LOCK);
    // SAFETY: `find_task_by_pid` walks the task list, which the lock makes stable.
    let t = find_task_by_pid(pid);
    if !t.is_null() {
        // SAFETY: `t` is a live task found by pid.
        let p =  kernel_rust::ptr::as_ref(t).proc;
        if !p.is_null() {
            // SAFETY: `p` is that task's live `ProcMeta`; the lock is held.
            kernel_rust::ptr::as_mut(p).signal_value = value;
        }
    }
    // SAFETY: `task_signal_locked` requires `SCHEDULER_LOCK`, held here, and
    // tolerates a pid that names no task (it simply finds nothing).
    task_signal_locked(pid, signal);
    // the lock was acquired above.
    irq_spinlock_release(&raw mut SCHEDULER_LOCK);
}

/// Non-zero when the *current* task has a signal that is pending and not blocked
/// by its mask — i.e. one that will be delivered as soon as this task returns to
/// userspace.
///
/// Blocking syscalls (socket read/write) poll this and return `-EINTR` instead
/// of sleeping on.  Signals are only acted on when a task reaches userspace or
/// the scheduler, so without this a task stuck in a blocking `read()` could not
/// be killed with Ctrl+C at all.
///
/// Safe wrapper over [`task_signal_pending_current`]: the current task's pending
/// signal word (`0` when no task is running).  Callable from the syscall path.
pub fn signal_pending_current() -> u32 {
    // SAFETY: the caller is in task context with `SCHEDULER_LOCK` free.
    task_signal_pending_current()
}

/// # Safety
///
/// Must be called from a task context with `SCHEDULER_LOCK` free (it only reads).
pub fn task_signal_pending_current() -> u32 {
    let t = crate::task::current_task();
    if t.is_null() {
        return 0;
    }
    // SAFETY: `t` is the live current task (non-null checked above).
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    if proc_ptr.is_null() {
        return 0;
    }
    // SAFETY: `proc_ptr` is the live `ProcMeta` of the current task.
    let p =  kernel_rust::ptr::as_ref(proc_ptr);
    p.pending_signals & !p.signal_mask
}

/// # Safety
///
/// Must be called with `SCHEDULER_LOCK` held.
pub fn task_signal_locked(pid: u32, signal: u32) {
    // SAFETY: `task_list_head` is a scheduler-owned global, read with the caller's
    // `SCHEDULER_LOCK` held (see # Safety).
    let head = task_list_head();
    if head.is_null() || pid == 0 {
        return;
    }

    let t = find_task_by_pid(pid);
    if t.is_null() {
        return;
    }

    // SAFETY: `t` is a live task found in the task list (non-null checked above).
    let p =  kernel_rust::ptr::as_ref(t).proc;
    // SAFETY: `p` is that task's live `ProcMeta`.
    kernel_rust::ptr::as_mut(p).pending_signals |= signal;

    if signal & (SIGKILL | SIGSTOP) != 0 {
        // SAFETY: `t` is live; the caller holds `SCHEDULER_LOCK`.
        mlfq::mlfq_wake_task_locked(t);
        return;
    }

    // SAFETY: `t` is live.
    let t_state =  kernel_rust::ptr::as_ref(t).state;
    if signal & SIGCONT != 0 && matches!(t_state, TaskState::Stopped) {
        // SAFETY: `t` is live; the caller holds `SCHEDULER_LOCK`.
        mlfq::mlfq_wake_task_locked(t);
        return;
    }

    // SAFETY: `p` is the live `ProcMeta` of `t`.
    let in_sigsuspend =  kernel_rust::ptr::as_ref(p).in_sigsuspend;
    // SAFETY: `p` is live.
    let intr_wait =  kernel_rust::ptr::as_ref(p).intr_wait;
    // SAFETY: `p` is live.
    let signal_mask =  kernel_rust::ptr::as_ref(p).signal_mask;
    // SAFETY: `p` is live.
    let sigwait_set =  kernel_rust::ptr::as_ref(p).sigwait_set;
    // SAFETY: `t` is live.
    let t_state =  kernel_rust::ptr::as_ref(t).state;
    // A sigwait() waiter wants a signal from *its* set, and POSIX has it block
    // those signals first — so the test is against the set, not the mask: the
    // waiter consumes the signal instead of having it delivered to a handler.
    let sigwait_hit = (sigwait_set & signal) != 0;
    if (sigwait_hit
        || ((in_sigsuspend != 0 || intr_wait != 0) && (signal & !signal_mask) != 0))
        && matches!(t_state, TaskState::Sleeping)
    {
        // A Sleeping task is parked either in the blocked queue or — when it
        // sleeps with a deadline — in the timer wheel, and only
        // `mlfq_wake_task_locked` unlinks it from whichever holds it.  Removing
        // from the blocked queue alone would leave a wheel-parked task Ready
        // while still chained in the wheel: its next `sched_park_prev` would
        // re-insert it and overwrite `wait_next`, cross-linking two slots.
        // SAFETY: `t` is live; the caller holds `SCHEDULER_LOCK`.
        mlfq::mlfq_wake_task_locked(t);
    }
}

/// Send `signal` to every task whose process group is `pgid` — the console's
/// foreground job.  POSIX delivers ^C/^\ /^Z/size-change to the foreground
/// process *group*, which is what makes the signal reach a whole pipeline
/// rather than just its last member.
///
/// # Safety
///
/// Must be called from a task context with `SCHEDULER_LOCK` free.
pub fn task_signal_pgid(pgid: u32, signal: u32) {
    if pgid == 0 {
        return;
    }
    // `SCHEDULER_LOCK` is the scheduler's global spinlock; the caller must not hold it.
    irq_spinlock_acquire(&raw mut SCHEDULER_LOCK);
    // SAFETY: `task_list_head` is a scheduler-owned global, read under `SCHEDULER_LOCK`.
    let mut t = task_list_head();
    while !t.is_null() {
        // SAFETY: `t` is a live task on the list.
        let next =  kernel_rust::ptr::as_ref(t).next;
        // SAFETY: `t` is live, so its `proc` field is in bounds.
        let tp =  kernel_rust::ptr::as_ref(t).proc;
        if !tp.is_null() {
            // SAFETY: `tp` is that task's live `ProcMeta`.
            let t_pgid =  kernel_rust::ptr::as_ref(tp).pgid;
            if t_pgid == pgid {
                // SAFETY: `t` is live.
                let t_pid =  kernel_rust::ptr::as_ref(t).pid;
                // SAFETY: `t` is live and the lock is held.
                task_signal_locked(t_pid, signal);
            }
        }
        t = next;
    }
    // the lock was acquired above.
    irq_spinlock_release(&raw mut SCHEDULER_LOCK);
}

/// Send `signal` to every task of the calling task's thread group except
/// `except_pid` (normally the caller).  Used by `exit()` to take the whole
/// process down when one thread exits.
///
/// # Safety
///
/// Must be called from a task context with `SCHEDULER_LOCK` free.
pub fn task_signal_group(except_pid: u32, signal: u32) {
    let cur = crate::task::current_task();
    if cur.is_null() {
        return;
    }
    // SAFETY: `cur` is the live current task (non-null checked above), so its `proc` field is in
    // bounds.
    let cur_proc =  kernel_rust::ptr::as_ref(cur).proc;
    if cur_proc.is_null() {
        return;
    }
    // SAFETY: `cur_proc` is that task's live `ProcMeta`.
    let tgid =  kernel_rust::ptr::as_ref(cur_proc).tgid;

    // `SCHEDULER_LOCK` is the scheduler's global spinlock; the caller must not hold it.
    irq_spinlock_acquire(&raw mut SCHEDULER_LOCK);
    // SAFETY: `task_list_head` is a scheduler-owned global, read under `SCHEDULER_LOCK`.
    let mut t = task_list_head();
    while !t.is_null() {
        // SAFETY: `t` is a live task on the list.
        let next =  kernel_rust::ptr::as_ref(t).next;
        // SAFETY: `t` is live, so its `proc` field is in bounds.
        let tp =  kernel_rust::ptr::as_ref(t).proc;
        if !tp.is_null() {
            // SAFETY: `tp` is that task's live `ProcMeta`.
            let t_tgid =  kernel_rust::ptr::as_ref(tp).tgid;
            // SAFETY: `t` is live.
            let t_pid =  kernel_rust::ptr::as_ref(t).pid;
            if t_pid != except_pid && t_tgid == tgid {
                // SAFETY: `t` is live and the lock is held.
                task_signal_locked(t_pid, signal);
            }
        }
        t = next;
    }
    // the lock was acquired above.
    irq_spinlock_release(&raw mut SCHEDULER_LOCK);
}

/// # Safety
///
/// `t` must be null or a live `TaskStruct`; must be called from kernel context.
pub fn task_handle_signals(t: *mut TaskStruct) {
    if t.is_null() {
        return;
    }
    // SAFETY: `t` is the live task being delivered to (see # Safety).
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    if proc_ptr.is_null() {
        return;
    }
    // SAFETY: `proc_ptr` is that task's live `ProcMeta`; this runs in the task's own context and
    // the reference is not live across the `handle_signal_bit` calls at the end.
    let p =  kernel_rust::ptr::as_mut(proc_ptr);

    if p.pending_signals == 0 {
        return;
    }

    if p.in_sigsuspend != 0 {
        p.signal_mask   = p.saved_signal_mask;
        p.in_sigsuspend = 0;
    }

    if p.pending_signals & SIGKILL != 0 {
        p.pending_signals = 0;
        let parent_pid = p.parent_pid;
        // Publish a thread's death to its joiner (clear_child_tid) before it
        // stops running; a no-op for a process leader.  `p`'s borrow ends above.
        // SAFETY: `t` is the live task being delivered to; this is its context.
        crate::task::clear_child_tid_on_exit(t);
        // SAFETY: signalling the parent requires `SCHEDULER_LOCK`, held by the caller.
        task_signal_locked(parent_pid, SIGCHLD);
        // Same invariant as the terminating-signal path below: a task killed by
        // SIGKILL also never runs `sched_task_exit`, so its file descriptions
        // (pipe/socket ends) have to go away here or they linger until reap.
        // SAFETY: `t` is the live task being killed.
        crate::task::release_fds_on_death(t);
        // SAFETY: `t` is live.
        kernel_rust::ptr::as_mut(t).state = TaskState::Zombie;
        return;
    }

    if p.pending_signals & SIGSTOP != 0 {
        p.pending_signals &= !SIGSTOP;
        // SAFETY: `t` is live.
        kernel_rust::ptr::as_mut(t).state = TaskState::Stopped;
        // SAFETY: `t` is live.
        notify_parent_of_stop(t);
        // SAFETY: yields the CPU; the scheduler's lock protocol is respected by `schedule`.
        crate::mlfq::schedule();
        return;
    }

    let deliverable = p.pending_signals & !p.signal_mask;
    if deliverable == 0 {
        return;
    }

    handle_signal_bit(t, deliverable, SIGTERM,  1,  true);
    handle_signal_bit(t, deliverable, SIGCONT,  3,  false);
    // SIGPIPE: writing to a pipe/socket whose read end is gone kills the writer
    // by default.  It was missing from this table, so the bit was set by
    // `pipe_write`/`unix_sock` and then never acted on (and never cleared) —
    // a writer kept looping on its own `-EPIPE` instead of dying.
    handle_signal_bit(t, deliverable, SIGPIPE,  4,  true);
    handle_signal_bit(t, deliverable, SIGALRM,  5,  true);
    handle_signal_bit(t, deliverable, SIGCHLD,  6,  false);
    handle_signal_bit(t, deliverable, SIGFPE,   7,  true);
    handle_signal_bit(t, deliverable, SIGSEGV,  8,  true);
    handle_signal_bit(t, deliverable, SIGWINCH, 9,  false);
    handle_signal_bit(t, deliverable, SIGHUP,   10, true);
    handle_signal_bit(t, deliverable, SIGINT,   11, true);
    handle_signal_bit(t, deliverable, SIGQUIT,  12, true);
}

/// A stopped child must be reported to its parent or `waitpid(…, WUNTRACED)`
/// would sleep forever: the child is not a zombie, so nothing else wakes it.
fn notify_parent_of_stop(t: *mut TaskStruct) {
    if t.is_null() {
        return;
    }
    // SAFETY: `t` is live (non-null checked above), so its `proc` field is in bounds.
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    if proc_ptr.is_null() {
        return;
    }
    // SAFETY: `proc_ptr` is that task's live `ProcMeta`; the reference is not live across the
    // calls below, which never touch this task's own proc.
    let parent_pid =  kernel_rust::ptr::as_ref(proc_ptr).parent_pid;

    // `SCHEDULER_LOCK` is the scheduler's global spinlock; this runs with it free.
    irq_spinlock_acquire(&raw mut SCHEDULER_LOCK);
    if parent_pid != 0 {
        // SAFETY: signalling the parent requires the lock, which is held here.
        task_signal_locked(parent_pid, SIGCHLD);
        let parent = find_task_by_pid(parent_pid);
        if !parent.is_null() {
            // SAFETY: `parent` is a live task (non-null checked here).
            let parent_state =  kernel_rust::ptr::as_ref(parent).state;
            if matches!(parent_state, TaskState::Waiting) {
                // Only queue a parked parent; a still-running one is left Ready
                // and its own park step queues it.
                let parent_parked = mlfq::mlfq_remove_from_sleep(parent);
                // SAFETY: `parent` is live.
                kernel_rust::ptr::as_mut(parent).state = TaskState::Ready;
                if parent_parked {
                    // SAFETY: `parent` is live.
                    let pri =  kernel_rust::ptr::as_ref(parent).priority;
                    // SAFETY: `parent` is live and the lock is held.
                    mlfq::mlfq_enqueue_locked(parent, pri);
                }
            }
        }
    }
    // the lock was acquired above.
    irq_spinlock_release(&raw mut SCHEDULER_LOCK);
}

fn handle_signal_bit(
    t:          *mut TaskStruct,
    deliverable: u32,
    sig:        u32,
    handler_idx: usize,
    term_by_default: bool,
) {
    if t.is_null() {
        return;
    }
    if deliverable & sig == 0 {
        return;
    }
    // SAFETY: `t` is non-null (checked by the caller) and, per `task_handle_signals`' contract,
    // is the live task currently being delivered to.
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    // SAFETY: `t` is that live task.
    let t_state =  kernel_rust::ptr::as_ref(t).state;
    if matches!(t_state, TaskState::Zombie) {
        return;
    }
    // SAFETY: `proc_ptr` is that task's live `ProcMeta`; the reference is not live across the
    // `task_signal_locked` call at the end.
    let p =  kernel_rust::ptr::as_mut(proc_ptr);

    p.pending_signals &= !sig;
    let handler = p.signal_handlers[handler_idx];

    if sig == SIGCONT {
        // SAFETY: `t` is live.
        let t_state =  kernel_rust::ptr::as_ref(t).state;
        if matches!(t_state, TaskState::Sleeping) {
            // SAFETY: `t` is live.
            kernel_rust::ptr::as_mut(t).state = TaskState::Ready;
        }
        return;
    }

    if sig == SIGCHLD || sig == SIGWINCH {
        if handler != SIG_DFL as u64 && handler != SIG_IGN as u64 {
            p.pending_signals |= sig;
        }
        return;
    }

    // A signal with a user handler is not acted on here — it is *delivered*, and
    // that happens in deliver_pending_signal() on the way back to userspace,
    // which builds the frame and then clears the bit.  Clearing it here without
    // delivering is what made every custom handler unreachable (Ctrl-C into a
    // userspace handler included): the bit was gone before the syscall return.
    if handler != SIG_DFL as u64 && handler != SIG_IGN as u64 {
        p.pending_signals |= sig;
        return;
    }

    if term_by_default {
        let parent_pid = p.parent_pid;
        // Publish a thread's death to any joiner even on an abnormal exit
        // (SIGSEGV/SIGINT/...), or pthread_join() would sleep forever.
        // SAFETY: `t` is the live task being delivered to; this is its context.
        crate::task::clear_child_tid_on_exit(t);
        // SAFETY: signalling the parent requires `SCHEDULER_LOCK`, held by the caller.
        task_signal_locked(parent_pid, SIGCHLD);
        // A terminating signal ends the whole process, not just this thread:
        // kill the rest of the group so blocked joiners/workers do not survive.
        // SAFETY: `t` is live.
        let t_pid =  kernel_rust::ptr::as_ref(t).pid;
        // SAFETY: `t_pid` is this live task's pid; `task_signal_group` takes the
        // scheduler lock itself (the caller holds none).
        task_signal_group(t_pid, SIGKILL);
        // A task killed by a signal never runs `sched_task_exit`, so its file
        // descriptions have to be released here too: otherwise the pipe/socket
        // ends it held stay open until its parent reaps it, which is exactly what
        // wedges `A | B` when ^C kills only the far end of the pipeline.  Done
        // before the Zombie transition so a `waitpid()` cannot reap the task
        // while the release is still running.
        // SAFETY: `t` is the live task being terminated.
        crate::task::release_fds_on_death(t);
        // SAFETY: `t` is live.
        kernel_rust::ptr::as_mut(t).state = TaskState::Zombie;
    }
}

/// # Safety
///
/// `t` must be null or a live `TaskStruct`; must be called from kernel context.
pub fn task_sigaction(
    t:       *mut TaskStruct,
    signum:  u32,
    handler: u64,
    flags:   u32,
    mask:    u32,
) -> i32 {
    if t.is_null() {
        return -1;
    }
    // SAFETY: `t` is live (non-null checked above), so its `proc` field is in bounds.
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    if proc_ptr.is_null() || signum >= NSIG as u32 || signum == 0 {
        return -1;
    }

    // A handler must be a user address: below KERNEL_BASE, or in the mmap window
    // above 4 GiB — never the kernel's MMIO window in between.
    const MMAP_BASE_U: u64 = 0x1_0000_0000;
    const MMAP_LIMIT_U: u64 = 0x6000_0000_0000;
    let handler_ok = handler < KERNEL_BASE as u64
        || (handler >= MMAP_BASE_U && handler < MMAP_LIMIT_U);
    if handler != SIG_DFL as u64 && handler != SIG_IGN as u64 && !handler_ok {
        return -1;
    }

    if (1u32 << signum) & SIG_UNCATCHABLE != 0 {
        return -1;
    }

    // SAFETY: `proc_ptr` is the task's live `ProcMeta`; `signum` was bounded against `NSIG`
    // above, so the handler write is in bounds.
    let p =  kernel_rust::ptr::as_mut(proc_ptr);
    p.signal_handlers[signum as usize] = handler;
    // The disposition's flags travel with the handler so delivery can honour
    // SA_ONSTACK (see deliver_pending_signal).
    p.signal_flags[signum as usize] = if handler <= SIG_IGN as u64 { 0 } else { flags };
    // ...and so is the set the disposition asks to have blocked while it runs.
    p.signal_masks[signum as usize] = if handler <= SIG_IGN as u64 { 0 } else { mask };
    0
}

/// # Safety
///
/// `t` must be null or a live `TaskStruct`; `set`/`oldset` must be null or point to a live
/// `u32`.
pub fn task_sigprocmask(
    t:      *mut TaskStruct,
    how:    i32,
    set:    *const u32,
    oldset: *mut u32,
) -> i32 {
    if t.is_null() {
        return -1;
    }
    // SAFETY: `t` is live (non-null checked above), so its `proc` field is in bounds.
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    if proc_ptr.is_null() {
        return -1;
    }
    // SAFETY: `proc_ptr` is the task's live `ProcMeta`.
    let p =  kernel_rust::ptr::as_mut(proc_ptr);
    if !oldset.is_null() {
        // SAFETY: `oldset` is non-null (checked here) and points to a live `u32` (caller
        // contract).
        *kernel_rust::ptr::as_mut(oldset) = p.signal_mask;
    }
    if set.is_null() {
        return 0;
    }

    // SAFETY: `set` is non-null (checked above) and points to a live `u32` (caller contract).
    let new_mask =  *kernel_rust::ptr::as_ref(set)  & !SIG_UNCATCHABLE;
    match how {
        0 => p.signal_mask |=  new_mask,
        1 => p.signal_mask &= !new_mask,
        2 => p.signal_mask  =  new_mask,
        _ => return -1,
    }
    0
}

/// # Safety
///
/// Must be called with `SCHEDULER_LOCK` free; it takes the lock itself inside the timer-wheel
/// path.
pub fn task_check_timers() {
    timer_wheel::timer_wheel_tick();
    check_alarm_timers();
}

fn check_alarm_timers() {
    let now = timer_wheel::timer_current_tick();

    // `SCHEDULER_LOCK` is the scheduler's global spinlock; this runs with it free.
    irq_spinlock_acquire(&raw mut SCHEDULER_LOCK);

    // SAFETY: `task_list_head` is a scheduler-owned global, read under `SCHEDULER_LOCK`.
    let mut cur = task_list_head();
    while !cur.is_null() {
        // SAFETY: `cur` is a live task on the task list (the lock is held).
        let next =  kernel_rust::ptr::as_ref(cur).next;
        // SAFETY: `cur` is live, so its `proc` field is in bounds.
        let p =  kernel_rust::ptr::as_ref(cur).proc;
        if p.is_null() {
            cur = next;
            continue;
        }

        // SAFETY: `p` is the live `ProcMeta` of `cur`.
        let alarm_ticks =  kernel_rust::ptr::as_ref(p).alarm_ticks;
        if alarm_ticks != 0 && now >= alarm_ticks {
            // SAFETY: `p` is live.
            kernel_rust::ptr::as_mut(p).alarm_ticks = 0;
            // SAFETY: `p` is live.
            kernel_rust::ptr::as_mut(p).pending_signals |= SIGALRM;
            wake_if_sigsuspend(cur, SIGALRM);
        }

        // SAFETY: `p` is live.
        let itimer_value =  kernel_rust::ptr::as_ref(p).itimer_value;
        if itimer_value != 0 && now >= itimer_value {
            // SAFETY: `p` is live.
            kernel_rust::ptr::as_mut(p).pending_signals |= SIGALRM;
            // SAFETY: `p` is live.
            let itimer_interval =  kernel_rust::ptr::as_ref(p).itimer_interval;
            let next_value = if itimer_interval != 0 {
                now + itimer_interval
            } else {
                0
            };
            // SAFETY: `p` is live.
            kernel_rust::ptr::as_mut(p).itimer_value = next_value;
            wake_if_sigsuspend(cur, SIGALRM);
        }

        cur = next;
    }

    // the lock was acquired above.
    irq_spinlock_release(&raw mut SCHEDULER_LOCK);
}

fn wake_if_sigsuspend(t: *mut TaskStruct, signal: u32) {
    if t.is_null() {
        return;
    }
    // SAFETY: `t` is non-null and a live `TaskStruct` (per the caller), so its `proc` field is in
    // bounds.
    let proc_ptr =  kernel_rust::ptr::as_ref(t).proc;
    // SAFETY: `proc_ptr` is that task's live `ProcMeta`.
    let in_sigsuspend =  kernel_rust::ptr::as_ref(proc_ptr).in_sigsuspend;
    // SAFETY: `t` is live.
    let t_state =  kernel_rust::ptr::as_ref(t).state;
    // SAFETY: `proc_ptr` is live.
    let signal_mask =  kernel_rust::ptr::as_ref(proc_ptr).signal_mask;
    if in_sigsuspend != 0
        && matches!(t_state, TaskState::Sleeping)
        && (signal & !signal_mask) != 0
    {
        // As in `task_signal_locked`: unpark from whichever blocking structure
        // holds the task — the blocked queue or the timer wheel.
        // SAFETY: `t` is live and the caller holds `SCHEDULER_LOCK`.
        mlfq::mlfq_wake_task_locked(t);
    }
}
