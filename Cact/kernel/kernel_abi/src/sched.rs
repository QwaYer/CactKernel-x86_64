// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! `sched`'s exported C ABI: every `#[no_mangle]` entry point the C side calls
//! into the scheduler.  Each is a thin thunk onto the `pub fn` of the same name
//! in `sched`, so the ABI stays byte-for-byte identical while the attribute Rust
//! counts as `unsafe` lives only here.

use core::ffi::c_void;
use sched::task::TaskStruct;
use sched::task::ProcShared;
use sched::ffi::ContextFrame;
use sched::ffi::ProcPageTracker;

#[no_mangle]
pub extern "C" fn energy_balance_init() -> i32 {
    sched::balance::energy_balance_init()
}
#[no_mangle]
pub extern "C" fn energy_balance_imbalance_permille() -> u32 {
    sched::balance::energy_balance_imbalance_permille()
}
#[no_mangle]
pub extern "C" fn energy_balance_migrate(src: u32, dst: u32, pid: u32) -> i32 {
    sched::balance::energy_balance_migrate(src, dst, pid)
}
#[no_mangle]
pub extern "C" fn energy_balance_tick() {
    sched::balance::energy_balance_tick()
}
#[no_mangle]
pub extern "C" fn cpu_topo_init() {
    sched::cpu_topo::cpu_topo_init()
}
#[no_mangle]
pub extern "C" fn cpu_topo_valid() -> i32 {
    sched::cpu_topo::cpu_topo_valid()
}
#[no_mangle]
pub extern "C" fn cpu_topo_package(cpu: u32) -> u32 {
    sched::cpu_topo::cpu_topo_package(cpu)
}
#[no_mangle]
pub extern "C" fn cpu_topo_core(cpu: u32) -> u32 {
    sched::cpu_topo::cpu_topo_core(cpu)
}
#[no_mangle]
pub extern "C" fn cpu_topo_siblings(_cpu: u32) -> u32 {
    sched::cpu_topo::cpu_topo_siblings(_cpu)
}
#[no_mangle]
pub extern "C" fn cpu_topo_cpu_cores(_cpu: u32) -> u32 {
    sched::cpu_topo::cpu_topo_cpu_cores(_cpu)
}
#[no_mangle]
pub extern "C" fn cpu_topo_threads_per_core() -> u32 {
    sched::cpu_topo::cpu_topo_threads_per_core()
}
#[no_mangle]
pub extern "C" fn cpu_topo_packages() -> u32 {
    sched::cpu_topo::cpu_topo_packages()
}
#[no_mangle]
pub extern "C" fn energy_cstate_configure(state: u32,
    available: i32,
    latency_us: u32,
    mwait_hint: i32,) -> i32 {
    sched::cstate::energy_cstate_configure(state, available, latency_us, mwait_hint)
}
#[no_mangle]
pub extern "C" fn energy_cstate_init() -> i32 {
    sched::cstate::energy_cstate_init()
}
#[no_mangle]
pub extern "C" fn energy_cstate_available(state: u32) -> i32 {
    sched::cstate::energy_cstate_available(state)
}
#[no_mangle]
pub extern "C" fn energy_cstate_latency_us(state: u32) -> u32 {
    sched::cstate::energy_cstate_latency_us(state)
}
#[no_mangle]
pub extern "C" fn energy_cstate_min_residency_us(state: u32) -> u32 {
    sched::cstate::energy_cstate_min_residency_us(state)
}
#[no_mangle]
pub extern "C" fn energy_cstate_wakeup_energy(state: u32) -> u32 {
    sched::cstate::energy_cstate_wakeup_energy(state)
}
#[no_mangle]
pub extern "C" fn energy_cstate_cache_harm_energy(state: u32) -> u32 {
    sched::cstate::energy_cstate_cache_harm_energy(state)
}
#[no_mangle]
pub extern "C" fn energy_cstate_enter(cpu: u32, state: u32) -> i32 {
    sched::cstate::energy_cstate_enter(cpu, state)
}
#[no_mangle]
pub extern "C" fn energy_cstate_idle(cpu: u32) -> i32 {
    sched::cstate::energy_cstate_idle(cpu)
}
#[no_mangle]
pub extern "C" fn energy_ipi_init() -> i32 {
    sched::cstate::energy_ipi_init()
}
#[no_mangle]
pub extern "C" fn energy_ipi_halt_worker(cpu: u32) -> i32 {
    sched::cstate::energy_ipi_halt_worker(cpu)
}
#[no_mangle]
pub extern "C" fn energy_ipi_wake_worker(cpu: u32) -> i32 {
    sched::cstate::energy_ipi_wake_worker(cpu)
}
#[no_mangle]
pub extern "C" fn energy_ipi_halt_handle() {
    sched::cstate::energy_ipi_halt_handle()
}
#[no_mangle]
pub extern "C" fn energy_ipi_wake_handle() {
    sched::cstate::energy_ipi_wake_handle()
}
#[no_mangle]
pub extern "C" fn energy_ipi_halt_sent(cpu: u32) -> u32 {
    sched::cstate::energy_ipi_halt_sent(cpu)
}
#[no_mangle]
pub extern "C" fn energy_ipi_halt_recv(cpu: u32) -> u32 {
    sched::cstate::energy_ipi_halt_recv(cpu)
}
#[no_mangle]
pub extern "C" fn energy_ipi_wake_sent(cpu: u32) -> u32 {
    sched::cstate::energy_ipi_wake_sent(cpu)
}
#[no_mangle]
pub extern "C" fn energy_ipi_wake_recv(cpu: u32) -> u32 {
    sched::cstate::energy_ipi_wake_recv(cpu)
}
#[no_mangle]
pub extern "C" fn energy_decision_work_cycles(queue_len: u32, ipl: u32) -> u64 {
    sched::decision::energy_decision_work_cycles(queue_len, ipl)
}
#[no_mangle]
pub extern "C" fn energy_decision_benefit(queue_len: u32, ipl: u32) -> u64 {
    sched::decision::energy_decision_benefit(queue_len, ipl)
}
#[no_mangle]
pub extern "C" fn energy_decision_cost(state: u32) -> u64 {
    sched::decision::energy_decision_cost(state)
}
#[no_mangle]
pub extern "C" fn energy_decision_should_wake(state: u32,
    queue_len: u32,
    ipl: u32,
    load_permille: u32,
    trend: i32,) -> i32 {
    sched::decision::energy_decision_should_wake(state, queue_len, ipl, load_permille, trend)
}
#[no_mangle]
pub extern "C" fn energy_decision_should_sleep(load_permille: u32, idle_ms: u32) -> i32 {
    sched::decision::energy_decision_should_sleep(load_permille, idle_ms)
}
#[no_mangle]
pub extern "C" fn energy_decision_tick() {
    sched::decision::energy_decision_tick()
}
#[no_mangle]
pub extern "C" fn energy_decision_init() -> i32 {
    sched::decision::energy_decision_init()
}
#[no_mangle]
pub extern "C" fn energy_core_manage() {
    sched::decision::energy_core_manage()
}
#[no_mangle]
pub extern "C" fn energy_init() -> i32 {
    sched::energy::energy_init()
}
#[no_mangle]
pub extern "C" fn energy_core_count_present() -> u32 {
    sched::energy::energy_core_count_present()
}
#[no_mangle]
pub extern "C" fn energy_core_count_online() -> u32 {
    sched::energy::energy_core_count_online()
}
#[no_mangle]
pub extern "C" fn energy_master_cpu() -> u32 {
    sched::energy::energy_master_cpu()
}
#[no_mangle]
pub extern "C" fn energy_core_lapic_id(cpu: u32) -> u32 {
    sched::energy::energy_core_lapic_id(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_role(cpu: u32) -> u32 {
    sched::energy::energy_core_role(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_cstate(cpu: u32) -> u32 {
    sched::energy::energy_core_cstate(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_is_idle(cpu: u32) -> i32 {
    sched::energy::energy_core_is_idle(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_is_present(cpu: u32) -> i32 {
    sched::energy::energy_core_is_present(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_is_online(cpu: u32) -> i32 {
    sched::energy::energy_core_is_online(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_is_master(cpu: u32) -> i32 {
    sched::energy::energy_core_is_master(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_is_worker(cpu: u32) -> i32 {
    sched::energy::energy_core_is_worker(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_idle_since_tick(cpu: u32) -> u32 {
    sched::energy::energy_core_idle_since_tick(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_set_cstate(cpu: u32, state_value: u32) -> i32 {
    sched::energy::energy_core_set_cstate(cpu, state_value)
}
#[no_mangle]
pub extern "C" fn energy_core_mark_idle(cpu: u32) {
    sched::energy::energy_core_mark_idle(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_mark_busy(cpu: u32) {
    sched::energy::energy_core_mark_busy(cpu)
}
#[no_mangle]
pub extern "C" fn energy_core_online(cpu: u32, lapic_id: u32) -> i32 {
    sched::energy::energy_core_online(cpu, lapic_id)
}
#[no_mangle]
pub extern "C" fn energy_core_offline(cpu: u32) {
    sched::energy::energy_core_offline(cpu)
}
#[no_mangle]
pub extern "C" fn sched_ctxt_count() -> u64 {
    sched::mlfq::sched_ctxt_count()
}
#[no_mangle]
pub extern "C" fn sched_mlfq_enqueue_locked(task: *mut TaskStruct, level: u32) {
    sched::mlfq::sched_mlfq_enqueue_locked(task, level)
}
#[no_mangle]
pub extern "C" fn sched_park_prev(prev: *mut TaskStruct) {
    sched::mlfq::sched_park_prev(prev)
}
#[no_mangle]
pub extern "C" fn schedule() {
    sched::mlfq::schedule()
}
#[no_mangle]
pub extern "C" fn on_timer_tick() {
    sched::mlfq::on_timer_tick()
}
#[no_mangle]
pub extern "C" fn mlfq_wake_task(task: *mut TaskStruct) {
    sched::mlfq::mlfq_wake_task(task)
}
#[no_mangle]
pub extern "C" fn sched_mlfq_wake_task_locked(task: *mut TaskStruct) {
    sched::mlfq::sched_mlfq_wake_task_locked(task)
}
#[no_mangle]
pub extern "C" fn energy_mlfq_cap_for_level(level: u32) -> u32 {
    sched::mlfq_map::energy_mlfq_cap_for_level(level)
}
#[no_mangle]
pub extern "C" fn energy_mlfq_runqueue_cap() -> u32 {
    sched::mlfq_map::energy_mlfq_runqueue_cap()
}
#[no_mangle]
pub extern "C" fn energy_mlfq_idle_target(cpu: u32) -> u32 {
    sched::mlfq_map::energy_mlfq_idle_target(cpu)
}
#[no_mangle]
pub extern "C" fn energy_monitor_take_help(cpu: u32) -> i32 {
    sched::monitor::energy_monitor_take_help(cpu)
}
#[no_mangle]
pub extern "C" fn energy_monitor_init() -> i32 {
    sched::monitor::energy_monitor_init()
}
#[no_mangle]
pub extern "C" fn energy_monitor_load_avg(cpu: u32) -> u32 {
    sched::monitor::energy_monitor_load_avg(cpu)
}
#[no_mangle]
pub extern "C" fn energy_monitor_cpu_utilization(cpu: u32) -> u32 {
    sched::monitor::energy_monitor_cpu_utilization(cpu)
}
#[no_mangle]
pub extern "C" fn energy_monitor_trend(cpu: u32) -> i32 {
    sched::monitor::energy_monitor_trend(cpu)
}
#[no_mangle]
pub extern "C" fn energy_monitor_energy_budget(cpu: u32) -> u32 {
    sched::monitor::energy_monitor_energy_budget(cpu)
}
#[no_mangle]
pub extern "C" fn energy_monitor_charge_energy(cpu: u32, amount: u32) {
    sched::monitor::energy_monitor_charge_energy(cpu, amount)
}
#[no_mangle]
pub extern "C" fn energy_monitor_refill_budget(cpu: u32) {
    sched::monitor::energy_monitor_refill_budget(cpu)
}
#[no_mangle]
pub extern "C" fn cact_current_task_slot() -> *mut *mut TaskStruct {
    sched::percpu::cact_current_task_slot()
}
#[no_mangle]
pub extern "C" fn cact_current_task_get() -> *mut TaskStruct {
    sched::percpu::cact_current_task_get()
}
#[no_mangle]
pub extern "C" fn cact_fpu_owner_slot() -> *mut *mut TaskStruct {
    sched::percpu::cact_fpu_owner_slot()
}
#[no_mangle]
pub extern "C" fn syscall_set_cpu_esp0(cpu: u32, esp0: u64) {
    sched::percpu::syscall_set_cpu_esp0(cpu, esp0)
}
#[no_mangle]
pub extern "C" fn syscall_set_esp0(esp: u64) {
    sched::percpu::syscall_set_esp0(esp)
}
#[no_mangle]
pub extern "C" fn percpu_gs_init(cpu: u32) {
    sched::percpu::percpu_gs_init(cpu)
}
#[no_mangle]
pub extern "C" fn smp_cpu_online(cpu: u32) -> i32 {
    sched::smp::smp_cpu_online(cpu)
}
#[no_mangle]
pub extern "C" fn smp_ap_entry() -> ! {
    sched::smp::smp_ap_entry()
}
#[no_mangle]
pub extern "C" fn smp_init() -> i32 {
    sched::smp::smp_init()
}
#[no_mangle]
pub extern "C" fn smp_migrate_to_master() {
    sched::smp::smp_migrate_to_master()
}
#[no_mangle]
pub extern "C" fn smp_suspend_workers() -> i32 {
    sched::smp::smp_suspend_workers()
}
#[no_mangle]
pub extern "C" fn smp_resume_workers() {
    sched::smp::smp_resume_workers()
}
#[no_mangle]
pub extern "C" fn sched_boot_complete() {
    sched::smp::sched_boot_complete()
}
#[no_mangle]
pub extern "C" fn smp_self_cpu() -> i32 {
    sched::smp::smp_self_cpu()
}
#[no_mangle]
pub extern "C" fn sched_next_pid() -> u32 {
    sched::task::sched_next_pid()
}
#[no_mangle]
pub extern "C" fn proc_shared_alloc(page_dir: *mut u64) -> *mut ProcShared {
    sched::task::proc_shared_alloc(page_dir)
}
#[no_mangle]
pub extern "C" fn proc_shared_ref(s: *mut ProcShared) {
    sched::task::proc_shared_ref(s)
}
#[no_mangle]
pub extern "C" fn task_init() {
    sched::task::task_init()
}
#[no_mangle]
pub extern "C" fn init_scheduler() -> i32 {
    sched::task::init_scheduler()
}
#[no_mangle]
pub extern "C" fn task_set_state(t:         *mut TaskStruct,
    _old_state: u32,
    new_state:  u32,) {
    sched::task::task_set_state(t, _old_state, new_state)
}
#[no_mangle]
pub extern "C" fn task_park_state(blocked_state: u32) -> i32 {
    sched::task::task_park_state(blocked_state)
}
#[no_mangle]
pub extern "C" fn task_park_sigwait(set: u32) -> u32 {
    sched::task::task_park_sigwait(set)
}
#[no_mangle]
pub extern "C" fn create_task(entry_point: *const c_void) -> *mut TaskStruct {
    sched::task::create_task(entry_point)
}
#[no_mangle]
pub extern "C" fn create_user_task(entry_point: *const c_void) -> *mut TaskStruct {
    sched::task::create_user_task(entry_point)
}
#[no_mangle]
pub extern "C" fn create_task_with_entry(entry:   *const c_void,
    pd:      *mut u64,
    tracker: *mut ProcPageTracker,) -> *mut TaskStruct {
    sched::task::create_task_with_entry(entry, pd, tracker)
}
#[no_mangle]
pub extern "C" fn create_elf_task(path: *const u8) -> *mut TaskStruct {
    sched::task::create_elf_task(path)
}
#[no_mangle]
pub extern "C" fn task_exec(path: *const u8,
    argv: *mut *mut u8,
    envp: *mut *mut u8,
    regs: *mut ContextFrame,) -> i32 {
    sched::task::task_exec(path, argv, envp, regs)
}
#[no_mangle]
pub extern "C" fn task_fork(regs: *mut ContextFrame) -> *mut TaskStruct {
    sched::task::task_fork(regs)
}
#[no_mangle]
pub extern "C" fn sched_task_exit(exit_code: i32) {
    sched::task::sched_task_exit(exit_code)
}
#[no_mangle]
pub extern "C" fn sched_waitpid(target_pid: i32, status: *mut i32, options: i32) -> i32 {
    sched::task::sched_waitpid(target_pid, status, options)
}
#[no_mangle]
pub extern "C" fn task_reap() {
    sched::task::task_reap()
}
#[no_mangle]
pub extern "C" fn task_kill(pid: u32) {
    sched::task::task_kill(pid)
}
#[no_mangle]
pub extern "C" fn task_signal(pid: u32, signal: u32) {
    sched::task::task_signal(pid, signal)
}
#[no_mangle]
pub extern "C" fn task_signal_value(pid: u32, signal: u32, value: u32) {
    sched::task::task_signal_value(pid, signal, value)
}
#[no_mangle]
pub extern "C" fn task_signal_pending_current() -> u32 {
    sched::task::task_signal_pending_current()
}
#[no_mangle]
pub extern "C" fn task_signal_locked(pid: u32, signal: u32) {
    sched::task::task_signal_locked(pid, signal)
}
#[no_mangle]
pub extern "C" fn task_signal_pgid(pgid: u32, signal: u32) {
    sched::task::task_signal_pgid(pgid, signal)
}
#[no_mangle]
pub extern "C" fn task_signal_group(except_pid: u32, signal: u32) {
    sched::task::task_signal_group(except_pid, signal)
}
#[no_mangle]
pub extern "C" fn task_handle_signals(t: *mut TaskStruct) {
    sched::task::task_handle_signals(t)
}
#[no_mangle]
pub extern "C" fn task_sigaction(t:       *mut TaskStruct,
    signum:  u32,
    handler: u64,
    flags:   u32,
    mask:    u32,) -> i32 {
    sched::task::task_sigaction(t, signum, handler, flags, mask)
}
#[no_mangle]
pub extern "C" fn task_sigprocmask(t:      *mut TaskStruct,
    how:    i32,
    set:    *const u32,
    oldset: *mut u32,) -> i32 {
    sched::task::task_sigprocmask(t, how, set, oldset)
}
#[no_mangle]
pub extern "C" fn task_check_timers() {
    sched::task::task_check_timers()
}
#[no_mangle]
pub extern "C" fn task_setup_sigreturn(t: *mut TaskStruct) {
    sched::task::task_setup_sigreturn(t)
}
#[no_mangle]
pub extern "C" fn sched_create_thread(entry:    *const c_void,
    user_esp: u64,
    tls:      u64,
    set_tid:  u64,
    clr_tid:  u64,) -> i32 {
    sched::task::sched_create_thread(entry, user_esp, tls, set_tid, clr_tid)
}
#[no_mangle]
pub extern "C" fn sched_set_tls(base: u64) -> i32 {
    sched::task::sched_set_tls(base)
}
#[no_mangle]
pub extern "C" fn sched_sleep_ticks(ticks: u32) {
    sched::timer_wheel::sched_sleep_ticks(ticks)
}
