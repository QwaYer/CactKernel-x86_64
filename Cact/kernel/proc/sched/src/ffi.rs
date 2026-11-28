// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! The scheduler's local mirror types and the safe wrappers for the kernel
//! entry points it calls: memory, VMM, ELF, VFS, context switch, APIC/IPI, IDT
//! and GDT.
//!
//! The `extern "C"` surface itself lives in `kernel_rust` (the graph's one
//! `unsafe` crate); every function here is a thin safe forwarder so the
//! scheduler's own modules carry no `unsafe`.  `ContextFrame` matches the
//! interrupt stack frame layout on iret/syscall boundaries.

use core::ffi::c_void;

pub use cact_sync::kernel_types::{
    MmapTable, ProcPageTracker, TaskFdTable, VfsNode,
};

/// Mirror of `struct context_frame` in task.h: what an entry stub leaves on the
/// stack — the fifteen registers (ISR_SAVE in Cact/kernel/core/context.inc
/// pushes them, so the order is fixed), int_no, err_code, and the five slots
/// the CPU pushes itself.
#[repr(C)]
pub struct ContextFrame {
    pub r15:      u64,
    pub r14:      u64,
    pub r13:      u64,
    pub r12:      u64,
    pub rbp:      u64,
    pub rbx:      u64,
    pub r11:      u64,
    pub r10:      u64,
    pub r9:       u64,
    pub r8:       u64,
    pub rax:      u64,
    pub rcx:      u64,
    pub rdx:      u64,
    pub rsi:      u64,
    pub rdi:      u64,
    pub int_no:   u64,
    pub err_code: u64,
    pub rip:      u64,
    pub cs:       u64,
    pub rflags:   u64,
    pub rsp:      u64,
    pub ss:       u64,
}

#[repr(C)]
pub struct InterpInfo {
    pub main_entry:  u32,
    pub main_base:   u32,
    pub main_phdr:   u32,
    pub main_phnum:  u32,
    pub interp_base: u32,
}

// ---------------------------------------------------------------------------
// Safe forwarders — the C ABI itself lives in `kernel_rust`.  Each name and
// signature matches the `extern "C"` declaration it replaced, so the scheduler
// modules call them exactly as before, without `unsafe`.
// ---------------------------------------------------------------------------

// ---- memory ---------------------------------------------------------------
pub fn memory_copy(dst: *mut c_void, src: *const c_void, size: usize) {
    kernel_rust::mem::copy(dst as *mut u8, src as *const u8, size)
}
pub fn memory_set(dst: *mut c_void, val: u8, size: usize) {
    kernel_rust::mem::set(dst as *mut u8, val, size)
}

// ---- console --------------------------------------------------------------
pub fn printk(msg: *const u8) {
    kernel_rust::console::printk(msg)
}
pub fn printk_color(msg: *const u8, color: u32) {
    kernel_rust::console::printk_color(msg, color)
}
pub fn itoa(n: i32, buf: *mut u8) {
    kernel_rust::console::itoa(n, buf)
}
pub fn hex_to_ascii(n: u32, buf: *mut u8) {
    kernel_rust::console::hex_to_ascii(n, buf)
}

// ---- ELF loader -----------------------------------------------------------
pub fn load_elf(path: *const u8, pd: *mut u64, tracker: *mut ProcPageTracker) -> *mut c_void {
    kernel_rust::elf::load(path, pd, tracker as *mut c_void)
}
pub fn load_elf_interp(
    path: *const u8,
    interp_path: *const u8,
    pd: *mut u64,
    tracker: *mut ProcPageTracker,
    info: *mut InterpInfo,
) -> *mut c_void {
    kernel_rust::elf::load_interp(path, interp_path, pd, tracker as *mut c_void, info as *mut c_void)
}
pub fn elf_get_interp_path(path: *const u8, out: *mut u8, out_max: i32) -> i32 {
    kernel_rust::elf::interp_path(path, out, out_max)
}
pub fn elf_get_brk_start(node: *mut VfsNode) -> u64 {
    kernel_rust::elf::brk_start(node as *mut c_void)
}
pub fn elf_load_exec_symtab(path: *const u8, proc: *mut c_void) {
    kernel_rust::elf::load_exec_symtab(path, proc)
}

// ---- VFS ------------------------------------------------------------------
pub fn vfs_walk_path(root: *mut VfsNode, path: *const u8) -> *mut VfsNode {
    kernel_rust::vfs::walk_path(root as *mut c_void, path) as *mut VfsNode
}
pub fn vfs_walk_path_follow(
    root: *mut VfsNode,
    path: *const u8,
    err_out: *mut i32,
) -> *mut VfsNode {
    kernel_rust::vfs::walk_path_follow(root as *mut c_void, path, err_out) as *mut VfsNode
}
pub fn vfs_check_perm(node: *mut VfsNode, perm: u32) -> i32 {
    kernel_rust::vfs::check_perm(node as *mut c_void, perm)
}
pub fn close_vfs(node: *mut VfsNode) {
    kernel_rust::vfs::close(node as *mut c_void)
}
pub fn open_vfs(node: *mut VfsNode) {
    kernel_rust::vfs::open(node as *mut c_void)
}
pub fn file_ref(f: *mut c_void) -> *mut c_void {
    kernel_rust::vfs::file_ref(f)
}
pub fn file_unref(f: *mut c_void) -> i32 {
    kernel_rust::vfs::file_unref(f)
}

// ---- context switch -------------------------------------------------------
pub fn switch_to(old_esp: *mut u64, new_esp: u64) {
    kernel_rust::context::switch_to(old_esp, new_esp)
}
pub fn switch_paging(pd: *mut u64) {
    kernel_rust::context::switch_paging(pd)
}
/// Kernel VA of the kernel-task entry trampoline.
pub fn kernel_trampoline_addr() -> u64 {
    kernel_rust::context::kernel_trampoline_addr()
}
/// Kernel VA of the user-task entry trampoline.
pub fn user_trampoline_addr() -> u64 {
    kernel_rust::context::user_trampoline_addr()
}
/// Kernel VA of the forked-child entry trampoline.
pub fn fork_trampoline_addr() -> u64 {
    kernel_rust::context::fork_trampoline_addr()
}

// ---- APIC / LAPIC timer / IPI ---------------------------------------------
pub fn apic_lapic_id() -> u32 {
    kernel_rust::cpu::apic_lapic_id()
}
pub fn apic_x2apic_mode() -> bool {
    kernel_rust::cpu::apic_x2apic_mode()
}
pub fn apic_send_ipi(dest_lapic: u32, vector: u32) -> i32 {
    kernel_rust::cpu::apic_send_ipi(dest_lapic, vector)
}
pub fn apic_send_init_ipi(dest_lapic: u32) {
    kernel_rust::cpu::apic_send_init_ipi(dest_lapic)
}
pub fn apic_send_sipi(dest_lapic: u32, vector: u32) {
    kernel_rust::cpu::apic_send_sipi(dest_lapic, vector)
}
pub fn apic_ap_online() {
    kernel_rust::cpu::apic_ap_online()
}
pub fn lapic_timer_ticks_per_ms() -> u32 {
    kernel_rust::cpu::lapic_timer_ticks_per_ms()
}
pub fn lapic_timer_start_periodic(ticks_per_ms: u32) {
    kernel_rust::cpu::lapic_timer_start_periodic(ticks_per_ms)
}

// ---- IDT / GDT / TLS ------------------------------------------------------
pub fn set_idt_gate(n: i32, handler: u64) {
    kernel_rust::cpu::set_idt_gate(n, handler)
}
pub fn idt_reload() {
    kernel_rust::cpu::idt_reload()
}
pub fn gdt_flush(gdt_ptr: u64) {
    kernel_rust::cpu::gdt_flush(gdt_ptr)
}
pub fn gdt_write_tls(base: u64) {
    kernel_rust::cpu::gdt_write_tls(base)
}
pub fn gdt_write_gs_base(base: u64) {
    kernel_rust::cpu::gdt_write_gs_base(base)
}
pub fn gdt_load_fs(sel: u16) {
    kernel_rust::cpu::gdt_load_fs(sel)
}

// ---- CPU bring-up primitives ----------------------------------------------
pub fn fpu_global_init() -> i32 {
    kernel_rust::cpu::fpu_global_init()
}
pub fn pat_init() {
    kernel_rust::cpu::pat_init()
}
pub fn cpu_syscall_commit() -> i32 {
    kernel_rust::cpu::cpu_syscall_commit()
}
pub fn cpu_has_monitor() -> i32 {
    kernel_rust::cpu::has_monitor() as i32
}
/// Raw CPUID: leaf/subleaf in, eax/ebx/ecx/edx out.  Used by the topology
/// decode (`crate::cpu_topo`).
pub fn cact_cpuid(
    leaf: u32,
    subleaf: u32,
    eax: *mut u32,
    ebx: *mut u32,
    ecx: *mut u32,
    edx: *mut u32,
) {
    let c = kernel_rust::cpu::cpuid(leaf, subleaf);
    kernel_rust::ptr::write(eax, c.eax);
    kernel_rust::ptr::write(ebx, c.ebx);
    kernel_rust::ptr::write(ecx, c.ecx);
    kernel_rust::ptr::write(edx, c.edx);
}

// ---- ACPI -----------------------------------------------------------------
pub fn acpi_available() -> i32 {
    kernel_rust::acpi::available() as i32
}
/// Read the processor `_CST` package and publish C-states (ACPI cstates.c).
pub fn acpi_cstates_probe() -> i32 {
    kernel_rust::acpi::cstates_probe();
    0
}

/// The kernel's monotonic 100 Hz tick counter (`timer_ticks_get`).
pub fn timer_ticks_get() -> u32 {
    kernel_rust::net::timer_ticks_get()
}

// ---- scheduler-owned globals in the C kernel ------------------------------
/// The kernel page map pointer (`page_directory` symbol).
pub fn page_directory() -> *mut u64 {
    kernel_rust::mm::page_directory()
}
/// Address of the BSP TSS (`tss_entry`).
pub fn tss_entry_ptr() -> *mut TssEntry {
    kernel_rust::context::tss_entry_ptr() as *mut TssEntry
}
/// The kernel's VFS root node pointer (`vfs_root`).
pub fn vfs_root() -> *mut VfsNode {
    kernel_rust::vfs::root() as *mut VfsNode
}
/// The statically assigned `sigreturn` syscall number.
pub fn sys_sigreturn_num() -> u32 {
    kernel_rust::context::sys_sigreturn_num()
}

// ---- string helpers and small CPU primitives ------------------------------
/// # Safety
///
/// `t` must point to a valid, writable `ProcPageTracker`.
#[inline(always)]
pub fn proc_tracker_init(t: *mut ProcPageTracker) {
    let t = kernel_rust::ptr::as_mut(t);
    t.pages    = core::ptr::null_mut();
    t.count    = 0;
    t.capacity = 0;
    t.page_dir = core::ptr::null_mut();
}

/// Clear IF on the calling CPU.
#[inline(always)]
pub fn cli() {
    kernel_rust::cpu::interrupts_disable();
}

/// Set IF on the calling CPU.
#[inline(always)]
pub fn sti() {
    kernel_rust::cpu::interrupts_enable();
}

/// Read RFLAGS (low 32 bits) on the calling CPU.
#[inline(always)]
pub fn read_eflags() -> u32 {
    kernel_rust::cpu::eflags_read()
}

/// Spin-wait backoff hint.
#[inline(always)]
pub fn pause() {
    kernel_rust::cpu::pause();
}

/// Mirror of `struct tss_entry_struct` in gdt.h: the 64-bit TSS, which keeps
/// only the stacks (no saved register image and no `ss0` — the ring-transition
/// stack segment is fixed in long mode).  Packed because the C struct is, so
/// `rsp0` sits at offset 4 as the hardware reads it.
#[repr(C, packed)]
pub struct TssEntry {
    pub reserved0:  u32,
    pub rsp0:       u64,
    pub rsp1:       u64,
    pub rsp2:       u64,
    pub reserved1:  u64,
    pub ist:        [u64; 7],
    pub reserved2:  u64,
    pub reserved3:  u16,
    pub iomap_base: u16,
}

pub const PAGE_PRESENT: u32 = 1 << 0;
pub const PAGE_RW:      u32 = 1 << 1;
pub const PAGE_USER:    u32 = 1 << 2;
pub const PAGE_SIZE:    u32 = 4096;

pub const LOG_OK:    i32 = 0;
pub const LOG_WARN:  i32 = 1;
pub const LOG_ERROR: i32 = 2;
pub const LOG_FAIL:  i32 = 3;

pub const SYSCALL_MECH_INT80:    u32 = 0;
pub const SYSCALL_MECH_SYSENTER: u32 = 1;
pub const SYSCALL_MECH_SYSCALL:  u32 = 2;

pub const KERNEL_BASE: u32 = 0xC000_0000;

#[macro_export]
macro_rules! printk {
    ($s:literal) => {
        $crate::ffi::printk(concat!($s, "\0").as_ptr())
    };
}
