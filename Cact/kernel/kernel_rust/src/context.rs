// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Safe wrappers for the kernel's context switch, the task entry trampolines,
//! and the two scheduler-owned C globals (`tss_entry`, `sys_sigreturn_num`)
//! whose storage lives in the C kernel but whose address or value the scheduler
//! reads.

use core::ffi::c_void;

use crate::sys;

/// Save the calling context's `%rsp` into `*old_esp` and switch to `new_esp`.
pub fn switch_to(old_esp: *mut u64, new_esp: u64) {
    // SAFETY: `old_esp` is a live `u64` slot to receive the saved stack pointer
    // and `new_esp` a stack the caller prepared for the switch.
    unsafe { sys::switch_to(old_esp, new_esp) };
}

/// Load `pd` (the physical address of a top-level page table) as CR3.
pub fn switch_paging(pd: *mut u64) {
    // SAFETY: `pd` names a built address space the caller owns.
    unsafe { sys::switch_paging(pd) };
}

/// Kernel VA of the kernel-task entry trampoline (a new kernel task's `%rip`).
pub fn kernel_trampoline_addr() -> u64 {
    sys::kernel_task_trampoline as unsafe extern "C" fn() as usize as u64
}

/// Kernel VA of the user-task entry trampoline (a new user task's `%rip`).
pub fn user_trampoline_addr() -> u64 {
    sys::user_task_trampoline as unsafe extern "C" fn() as usize as u64
}

/// Kernel VA of the forked-child entry trampoline.
pub fn fork_trampoline_addr() -> u64 {
    sys::fork_task_trampoline as unsafe extern "C" fn() as usize as u64
}

/// Address of the BSP TSS (`tss_entry`, a C global), for the SYSCALL `%rsp0`
/// field and the AP bring-up path.
pub fn tss_entry_ptr() -> *mut c_void {
    // Only the symbol's address is taken, so no `unsafe` is needed.
    core::ptr::addr_of_mut!(sys::tss_entry) as *mut c_void
}

/// The statically assigned `sigreturn` syscall number (`sys_sigreturn_num`).
pub fn sys_sigreturn_num() -> u32 {
    // SAFETY: `sys_sigreturn_num` is a C global; `addr_of!` reads it without
    // forming a reference.
    unsafe { core::ptr::addr_of!(sys::sys_sigreturn_num).read() }
}

/// The linked-in AP trampoline blob (`build/trampoline.bin`), the code an AP
/// runs out of the identity-mapped low page at bring-up.
pub fn trampoline_bin() -> &'static [u8] {
    let start = core::ptr::addr_of!(sys::TRAMPOLINE_BIN_START);
    let end = core::ptr::addr_of!(sys::TRAMPOLINE_BIN_END);
    let len = (end as usize) - (start as usize);
    // SAFETY: the two linker-provided symbols bracket one linked-in blob, so
    // `[start, start + len)` is a live, readable byte range of kernel lifetime.
    unsafe { core::slice::from_raw_parts(start, len) }
}
