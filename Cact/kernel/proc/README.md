# kernel/proc — tasks, threads and the MLFQ scheduler

Defines the task/thread model and context switch (C) and implements the
scheduler, threading, futex and the energy/SMP glue in Rust (the `sched` crate).

**Language / build:** C (`task.h`, `task.asm`) + Rust crate `sched`
(`kernel/proc/sched`) · meson directories `Cact/kernel/proc` and
`Cact/kernel/proc/sched`.

## Responsibility

- Define `struct task_struct` (80 bytes; `esp` at offset 0 so `task.asm` can
  switch on the task pointer directly) and `proc_metadata_t` (`ProcMeta`).
- Model a **process as a thread group** sharing `proc_shared_t` (`ProcShared`):
  address space, fd table and mmap table are shared by pointer.
- Run the **4-level MLFQ** with per-CPU run queues, work stealing and a
  cross-runqueue balancer.
- Own threads (`CACT_PROCCTL_THREAD_CREATE`), raw `futex`, `%gs` TLS, and the
  `clear_child_tid` join.
- Keep the sleep queue, alarms/`setitimer` and the timer wheel.
- Drive the energy governor and AP placement (see `kernel/energy`, `kernel/smp`).

## Layout

| Path | Role |
|------|------|
| `task.h` | task/thread structs, signal frame, MLFQ levels, `MAX_FD`, prototypes |
| `task.asm` | `switch_to()` context switch |
| `sched/src/` | `mlfq.rs`/`mlfq_policy.rs`/`mlfq_map.rs`, `task.rs` and `task_*.rs` (create/exec/fork/signal/sigreturn/thread), `percpu.rs`, `balance.rs`/`balance_policy.rs`/`placement.rs`, `cpu_topo.rs`/`topology.rs`, `cstate.rs`/`energy*.rs`/`decision.rs`/`monitor.rs`, `timer_wheel.rs`, `smp.rs`, `ffi.rs` |

## Interfaces

- **Exports (C ABI):** `task_init()`, `create_task()`, `create_elf_task()`,
  `task_fork()`, `task_exec()`, `task_kill()`/`task_signal*()`, `schedule()`,
  `init_scheduler()`, `sched_create_thread()`, `sched_set_tls()`,
  `proc_futex()`, `cact_current_task_slot()`, plus the `ready_queue`/
  `sleep_queue`/`zombie_queue`/`wait_queue` symbols.
- **Time:** `task_check_timers()`, `mlfq_wake_task()`.

## Dependencies

- **Calls into:** `cact_mm`, `cact_sync`, `kernel_rust`, `cpudev`, `gdt`,
  `memory`, `elf` (exec/loader).
- **Called by:** `kernel/core` (boot, syscalls), every blocking primitive.

## State & gaps

- There is **no CPU-affinity API** (only the kernel places tasks); the balancer
  moves at most one task per tick and does not weigh the destination queue depth;
  a woken task is queued on the waker's core.
- `WORKERS_RUN_TASKS` can be flipped off to fall back to BSP-only execution when
  bisecting an SMP problem.
