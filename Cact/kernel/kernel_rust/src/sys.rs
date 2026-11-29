// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! The raw `extern "C"` surface of the C kernel — every symbol the Rust graph
//! calls.  Nothing here is meant to be called directly: each item is wrapped by
//! a **safe** function in a sibling module ([`crate::console`], [`crate::cpu`],
//! [`crate::mem`]), and that is the whole point of this crate — the `unsafe` of
//! talking to C lives here, once, and the rest of the graph calls the safe
//! wrappers.

use core::ffi::{c_char, c_int, c_void};

use crate::cpu::VmxEptMap;

extern "C" {
    // ---- console --------------------------------------------------------
    pub fn printk(s: *const c_char);
    pub fn printk_color(msg: *const c_char, color: u32);
    pub fn printk_hex(n: u32);
    pub fn itoa(n: i32, buf: *mut u8);
    pub fn hex_to_ascii(n: u32, buf: *mut u8);
    pub fn serial_putc(c: c_char);

    // ---- CPU / MSR / VMX ------------------------------------------------
    pub fn cact_rdmsr(msr: u32) -> u64;
    pub fn cact_wrmsr(msr: u32, value: u64);
    pub fn cact_cpuid(leaf: u32, subleaf: u32, eax: *mut u32, ebx: *mut u32,
                      ecx: *mut u32, edx: *mut u32);
    pub fn cact_vmread(field: u64, value: *mut u64) -> i32;
    pub fn cact_vmwrite(field: u64, value: u64) -> i32;
    pub fn cact_vmclear(phys: u64) -> i32;
    pub fn cact_vmptrld(phys: u64) -> i32;
    pub fn cact_vmx_launch_regs(gprs: *const u64) -> i32;
    pub fn cact_vmx_exit_stub_addr() -> u64;
    pub fn cact_cpu_state_snapshot(out: *mut u64);
    pub fn vmx_host_enable() -> i32;
    pub fn vmx_host_disable();
    pub fn vmx_ept_supported() -> i32;
    pub fn vmx_ept_build(maps: *const VmxEptMap, count: u32) -> u64;
    pub fn vmx_ept_free();
    pub fn vmx_ept_invept_single(eptp: u64) -> i32;

    // ---- memory ---------------------------------------------------------
    pub fn kalloc() -> *mut u8;
    pub fn kfree(ptr: *mut u8);
    pub fn free_page(ptr: *mut u8);
    /// `cact_mm`'s heap entry points, reached over the C ABI by the
    /// `#[global_allocator]` (see [`crate::galloc`]).
    pub fn kmalloc_aligned(size: usize, align: usize) -> *mut u8;
    pub fn krealloc_aligned(ptr: *mut u8, new_size: usize, align: usize) -> *mut u8;
    pub fn vmm_v2p(ptr: *const u8) -> u64;
    pub fn vmm_pin_range(pd: *mut u64, va: u64, size: u64, out_phys: *mut u64) -> i64;
    pub fn vmm_unpin_frames(phys: *const u64, count: u64);

    // ---- kernel services used by the network stack ----------------------
    pub fn timer_ticks_get() -> u32;
    pub fn ktime_get_usec() -> u64;
    pub fn ktime_busy_wait_us(us: u64);
    pub fn rtc_epoch_sec() -> u64;
    pub fn tcp_recv(sock: i32, buf: *mut u8, max_len: u16) -> i32;

    // ---- C-visible state whose storage lives in `kernel_abi` ------------
    pub static mut active_nic: *mut c_void;

    // ---- scheduler services the sync primitives build on ----------------
    // Supplied by the `sched` crate (task context only).  Task pointers cross
    // as `*mut c_void` so this crate stays a leaf that names no task type.
    pub fn schedule();
    pub fn sched_mlfq_wake_task_locked(task: *mut c_void);
    pub fn cact_current_task_get() -> *mut c_void;

    // ---- user-copy / validation services (validate.h) -------------------
    pub fn validate_user_ptr(ptr: *const c_void, size: u32) -> i32;
    pub fn copy_from_user(dst: *mut c_void, src: *const c_void, size: u32) -> i32;
    pub fn copy_to_user(dst: *mut c_void, src: *const c_void, size: u32) -> i32;

    // ---- CPU feature query (cpudev.h) -----------------------------------
    pub fn cpu_has_rdrand() -> i32;

    // ---- devfs character-device registration ----------------------------
    pub fn register_chrdev(
        name: *const c_char,
        flags: u32,
        drv: *mut c_void,
        drv_priv: *mut c_void,
    ) -> *mut c_void;
    pub fn unregister_chrdev(name: *const c_char) -> i32;

    // ---- fs: fd table + shared RAM object (helper.h, memfd.h) -----------
    pub fn alloc_fd(node: *mut c_void) -> c_int;
    pub fn memfd_create(name: *const u8, name_len: u32, flags: c_int) -> c_int;
    pub fn memfd_truncate(handle: c_int, size: u64) -> c_int;
    pub fn memfd_close(handle: c_int) -> c_int;
    pub fn memfd_ref(handle: c_int) -> c_int;
    pub fn memfd_read(handle: c_int, off: u64, buf: *mut u8, size: u32) -> c_int;
    pub fn memfd_write(handle: c_int, off: u64, buf: *const u8, size: u32) -> c_int;
    pub fn memfd_get_page(handle: c_int, idx: u32) -> *mut c_void;
    pub fn memfd_size(handle: c_int) -> i64;
    pub fn memfd_fd_handle(fd: c_int) -> c_int;
    pub fn memfd_vnode_from_handle(handle: c_int, name: *const u8, size: u32) -> *mut c_void;
    pub fn memfd_node_handle(node: *mut c_void) -> c_int;

    // ---- eventfd (fs/eventfd/eventfd.c) ---------------------------------
    pub fn eventfd_node_get(fd: c_int, out: *mut *mut c_void) -> c_int;
    pub fn eventfd_node_put(node: *mut c_void);
    pub fn eventfd_node_signal(node: *mut c_void, n: u64) -> c_int;

    // ---- VFS stat fill (rust_vfs) ---------------------------------------
    pub fn vfs_fill_stat(node: *mut c_void, buf: *mut c_void);

    // ---- page-table walk (kernel/memory/rust_mm) ------------------------
    pub fn vmm_get_phys(pd: *mut u64, va: u64) -> u64;

    // ---- scheduler sleep (proc/sched) -----------------------------------
    pub fn sched_sleep_ticks(ticks: u32);

    // ---- paging primitives (memory.h) -----------------------------------
    pub fn load_page_directory(dir: *mut u64);
    pub fn enable_paging();

    // ---- scheduler signal/reap services (proc/task.h) -------------------
    pub fn task_signal(pid: u32, signal: u32);
    pub fn task_signal_code(pid: u32, signal: u32, code: u32, addr: u64);
    pub fn task_signal_locked(pid: u32, signal: u32);
    pub fn task_handle_signals(t: *mut c_void);
    pub fn task_reap();

    // ---- diagnostics (core/kernel.h) ------------------------------------
    pub fn dump_context_frame(regs: *const c_void, fault_addr: u64, signal: u32);
    // ---- VFS backing store for mmap / demand paging (vfs.h) -------------
    pub fn read_vfs(node: *mut c_void, off: u64, size: u32, buf: *mut u8) -> i32;
    pub fn vfs_mmap_resolve(
        fd: i32,
        off: u64,
        len: u32,
        backing_out: *mut i32,
        obj_off_out: *mut u32,
    ) -> i32;
    pub fn vfs_as_flush_fd(fd: i32, off: u32, size: u32);

    // ---- zstd (drivers/zstd) — the compressed page pool ------------------
    pub fn cact_zstd_compress_bound(src_size: usize) -> usize;
    pub fn cact_zstd_compress(
        level: i32,
        src: *const u8,
        src_size: usize,
        dst: *mut u8,
        dst_capacity: usize,
    ) -> usize;
    pub fn cact_zstd_decompress(
        src: *const u8,
        src_size: usize,
        dst: *mut u8,
        dst_capacity: usize,
    ) -> usize;

    // ---- Multiboot2 command line (multiboot2.h) -------------------------
    pub fn mb2_cmdline_value(key: *const c_char, buf: *mut u8, cap: i32) -> i32;

    // ---- scheduler (`sched`) task/context services ----------------------
    pub fn memory_copy(dst: *mut c_void, src: *const c_void, size: usize);
    pub fn memory_set(dst: *mut c_void, val: u8, size: usize);
    pub fn switch_to(old_esp: *mut u64, new_esp: u64);
    pub fn switch_paging(pd: *mut u64);
    pub fn kernel_task_trampoline();
    pub fn user_task_trampoline();
    pub fn fork_task_trampoline();

    // ---- APIC / LAPIC timer / IPI (apic.h) ------------------------------
    pub fn apic_lapic_id() -> u32;
    pub fn apic_x2apic_mode() -> bool;
    pub fn apic_send_ipi(dest_lapic: u32, vector: u32) -> i32;
    pub fn apic_send_init_ipi(dest_lapic: u32);
    pub fn apic_send_sipi(dest_lapic: u32, vector: u32);
    pub fn apic_ap_online();
    pub fn lapic_timer_ticks_per_ms() -> u32;
    pub fn lapic_timer_start_periodic(ticks_per_ms: u32);
    /// The two C-state IPI ISR stubs (`device_isrs.asm`), taken by address.
    pub fn ipi_halt_isr();
    pub fn ipi_wake_isr();

    // ---- IDT / GDT / TLS (idt.h, gdt.h) ---------------------------------
    pub fn set_idt_gate(n: i32, handler: u64);
    pub fn idt_reload();
    pub fn gdt_flush(gdt_ptr: u64);
    pub fn gdt_write_tls(base: u64);
    pub fn gdt_write_gs_base(base: u64);
    pub fn gdt_load_fs(sel: u16);

    // ---- CPU bring-up primitives (cpu_ops.c) ----------------------------
    pub fn fpu_global_init() -> i32;
    pub fn pat_init();
    pub fn cpu_syscall_commit() -> i32;
    pub fn cpu_has_monitor() -> i32;

    // ---- ACPI services (acpi) -------------------------------------------
    pub fn acpi_available() -> i32;
    pub fn acpi_cstates_probe() -> i32;
    pub fn AcpiGetTable(signature: *const u8, instance: u32, out_table: *mut *mut u8) -> u32;

    // ---- ELF loader (elf.c) ---------------------------------------------
    pub fn load_elf(path: *const u8, pd: *mut u64, tracker: *mut c_void) -> *mut c_void;
    pub fn load_elf_interp(
        path: *const u8,
        interp_path: *const u8,
        pd: *mut u64,
        tracker: *mut c_void,
        info: *mut c_void,
    ) -> *mut c_void;
    pub fn elf_get_interp_path(path: *const u8, out: *mut u8, out_max: i32) -> i32;
    pub fn elf_get_brk_start(node: *mut c_void) -> u64;
    pub fn elf_load_exec_symtab(path: *const u8, proc: *mut c_void);

    // ---- VFS core helpers (vfs.c) ---------------------------------------
    pub fn vfs_walk_path(root: *mut c_void, path: *const u8) -> *mut c_void;
    pub fn vfs_walk_path_follow(
        root: *mut c_void,
        path: *const u8,
        err_out: *mut i32,
    ) -> *mut c_void;
    pub fn vfs_check_perm(node: *mut c_void, perm: u32) -> i32;
    pub fn close_vfs(node: *mut c_void);
    pub fn open_vfs(node: *mut c_void);
    pub fn file_ref(f: *mut c_void) -> *mut c_void;
    pub fn file_unref(f: *mut c_void) -> i32;

    // ---- scheduler-owned globals whose storage lives in the C kernel ----
    /// The BSP `task switch` TSS (`gdt.c`); only its address is used.
    pub static mut tss_entry: u8;
    /// The VFS root node pointer (`vfs.c`).
    pub static mut vfs_root: *mut c_void;
    /// The statically assigned `sigreturn` syscall number.
    pub static sys_sigreturn_num: u32;

    // ---- time / AP bring-up / futex -------------------------------------
    /// The linked-in AP trampoline blob (`build/trampoline.bin`), bracketed by
    /// two linker-provided `_binary_*` symbols.
    #[link_name = "_binary_build_trampoline_bin_start"]
    pub static TRAMPOLINE_BIN_START: u8;
    #[link_name = "_binary_build_trampoline_bin_end"]
    pub static TRAMPOLINE_BIN_END: u8;
    /// Wake waiters on the futex word `uaddr` in address space `pd`.
    pub fn cact_futex_wake_addr(pd: *mut u64, uaddr: *mut u32, count: i32) -> i32;
}
