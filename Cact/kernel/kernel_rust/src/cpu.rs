// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Safe CPU access: MSR reads, CPUID, and the VT-x/VMCS/EPT primitives.  The
//! instructions themselves (in the C/asm kernel) stay unsafe; each wrapper
//! here fixes the pointer plumbing so callers pass plain values and slices.

use crate::sys;

/// One EPT leaf mapping, as `vmx/ept.h` declares it: guest-physical page ->
/// host-physical page with the given permissions.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmxEptMap {
    pub gpa: u64,
    pub hpa: u64,
    pub flags: u32,
}

/// The four CPUID outputs.
#[derive(Clone, Copy)]
pub struct Cpuid {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Read an MSR (`cact_rdmsr`).
pub fn rdmsr(msr: u32) -> u64 {
    // SAFETY: reading a valid MSR has no preconditions; an invalid MSR faults
    // the same way it would for the C caller.
    unsafe { sys::cact_rdmsr(msr) }
}

/// Write an MSR (`cact_wrmsr`).
pub fn wrmsr(msr: u32, value: u64) {
    // SAFETY: writing an MSR is the caller's responsibility — the same one the C
    // `cact_wrmsr` carries; no memory is touched.
    unsafe { sys::cact_wrmsr(msr, value) };
}

/// `CPUID` for `leaf`/`subleaf`.
pub fn cpuid(leaf: u32, subleaf: u32) -> Cpuid {
    let (mut eax, mut ebx, mut ecx, mut edx) = (0u32, 0u32, 0u32, 0u32);
    // SAFETY: the four `&mut` are distinct live `u32`; `cact_cpuid` writes
    // exactly those four out-pointers.
    unsafe { sys::cact_cpuid(leaf, subleaf, &mut eax, &mut ebx, &mut ecx, &mut edx) };
    Cpuid { eax, ebx, ecx, edx }
}

/// `VMREAD` a VMCS field.  Returns the C status (`0` = ok); `out` is left
/// untouched on failure.
pub fn vmread(field: u64, out: &mut u64) -> i32 {
    // SAFETY: `out` is a live `u64`; the caller runs with the VMCS current.
    unsafe { sys::cact_vmread(field, out) }
}

/// `VMWRITE` a VMCS field.  Returns the C status (`0` = ok).
pub fn vmwrite(field: u64, value: u64) -> i32 {
    // SAFETY: the caller runs with the VMCS current.
    unsafe { sys::cact_vmwrite(field, value) }
}

/// `VMCLEAR` the VMCS whose physical address is `phys`.
pub fn vmclear(phys: u64) -> i32 {
    // SAFETY: `phys` names a VMCS region the caller owns.
    unsafe { sys::cact_vmclear(phys) }
}

/// `VMPTRLD` (make current) the VMCS at `phys`.
pub fn vmptrld(phys: u64) -> i32 {
    // SAFETY: `phys` names a VMCS region the caller owns.
    unsafe { sys::cact_vmptrld(phys) }
}

/// `VMLAUNCH` with the given GPR frame (15 entries: RAX..R15).
pub fn vmx_launch_regs(gprs: &[u64]) -> i32 {
    // SAFETY: `gprs` is a live slice; the asm stub reads the 15 it expects.
    unsafe { sys::cact_vmx_launch_regs(gprs.as_ptr()) }
}

/// Guest-linear address of the C/asm VM-exit stub (the VMCS host RIP).
pub fn vmx_exit_stub_addr() -> u64 {
    // SAFETY: no preconditions.
    unsafe { sys::cact_vmx_exit_stub_addr() }
}

/// Snapshot the host's control-register state into `out` (16 entries).
pub fn cpu_state_snapshot(out: &mut [u64]) {
    // SAFETY: the caller passes a 16-entry buffer, which is what the C routine
    // writes.
    unsafe { sys::cact_cpu_state_snapshot(out.as_mut_ptr()) };
}

/// Enter VT-x host mode.  Returns `0` on success.
pub fn vmx_host_enable() -> i32 {
    // SAFETY: no preconditions; the routine does VMXON on this CPU.
    unsafe { sys::vmx_host_enable() }
}

/// Leave VT-x host mode (always paired with [`vmx_host_enable`]).
pub fn vmx_host_disable() {
    // SAFETY: callable whenever host mode may be active; VMXOFF.
    unsafe { sys::vmx_host_disable() };
}

/// Whether EPT is available on this CPU (`0` = no).
pub fn vmx_ept_supported() -> i32 {
    // SAFETY: no preconditions.
    unsafe { sys::vmx_ept_supported() }
}

/// Build the EPT from `maps`; returns the EPTP (`0` on failure).
pub fn vmx_ept_build(maps: &[VmxEptMap]) -> u64 {
    // SAFETY: `maps` is a live slice and the count matches its length.
    unsafe { sys::vmx_ept_build(maps.as_ptr(), maps.len() as u32) }
}

/// Free the current EPT tables.
pub fn vmx_ept_free() {
    // SAFETY: no preconditions.
    unsafe { sys::vmx_ept_free() };
}

/// `INVEPT` (single-context) for the given EPTP.  Returns `0` on success.
pub fn vmx_ept_invept_single(eptp: u64) -> i32 {
    // SAFETY: `eptp` is an EPTP the caller just built.
    unsafe { sys::vmx_ept_invept_single(eptp) }
}

// ---- spin-loop / interrupt-flag primitives used by the sync locks ----------

/// Spin-wait backoff hint (`pause`), issued while a lock spins.
pub fn pause() {
    // SAFETY: `pause` is a hint instruction defined for every x86 CPU this
    // kernel runs on (a plain `rep nop` on parts without SSE2); it touches no
    // memory and no flags, so it cannot corrupt the spin loop.
    unsafe {
        core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
    }
}

/// Clear IF on this CPU (`cli`).
pub fn interrupts_disable() {
    // SAFETY: `cli` only clears IF on the current CPU and writes no memory; the
    // caller is a lock primitive that must run this critical section with
    // maskable interrupts off.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Set IF on this CPU (`sti`).
pub fn interrupts_enable() {
    // SAFETY: `sti` only sets IF on the current CPU and writes no memory; the
    // caller has already restored the lock's saved state and expects interrupts
    // to become enabled.
    unsafe {
        core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Snapshot RFLAGS (the low 32 bits).
pub fn eflags_read() -> u32 {
    // SAFETY: `pushfq` pushes RFLAGS onto the (valid) kernel stack and `pop`
    // reads it back into a register; both are unprivileged and the sequence is
    // stack-balanced, so it only reports the current RFLAGS value.
    unsafe {
        let flags: u64;
        core::arch::asm!("pushfq; pop {}", out(reg) flags, options(nomem, preserves_flags));
        flags as u32
    }
}

// ---- entropy / timing instructions (CSPRNG seeding) ------------------------

/// True when the CPU advertises RDRAND (CPUID leaf 1, ECX bit 30).
pub fn has_rdrand() -> bool {
    // SAFETY: `cpu_has_rdrand` is the kernel's CPUID helper; no preconditions.
    unsafe { sys::cpu_has_rdrand() != 0 }
}

/// One 32-bit RDRAND word, or `None` when the CPU has no RDRAND or the few
/// retries all failed (RDRAND is allowed to signal transient failure).
pub fn rdrand32() -> Option<u32> {
    if !has_rdrand() {
        return None;
    }
    for _ in 0..10 {
        let mut v: u32 = 0;
        // SAFETY: RDRAND was confirmed present by the CPUID check above, and
        // `&mut v` is a valid place for the instruction to write its result.
        let ok = unsafe { core::arch::x86_64::_rdrand32_step(&mut v) };
        if ok == 1 {
            return Some(v);
        }
    }
    None
}

/// Time-stamp counter (`rdtsc`).  Callers harvest the *low* bits as timing
/// jitter, so they take deltas rather than absolute values.
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is readable in ring 0, writes only the two named output
    // registers and touches no memory or flags.
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi,
                         options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | lo as u64
}

// ---- control registers, TLB and paging ------------------------------------

/// Read CR2 — the linear address of the fault that invoked the current `#PF`.
pub fn read_cr2() -> u64 {
    let val: u64;
    // SAFETY: reading CR2 is side-effect-free.
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) val, options(nomem, nostack)) };
    val
}

/// Read CR3 — the **physical** address of the live top-level page table.
///
/// The value is raw: callers that dereference it translate through the direct
/// map first.
pub fn read_cr3() -> u64 {
    let val: u64;
    // SAFETY: reading CR3 is side-effect-free.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) val, options(nomem, nostack)) };
    val
}

/// Invalidate one TLB entry for `vaddr`.
pub fn tlb_flush(vaddr: u64) {
    // SAFETY: INVLPG is safe for any address.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack)) };
}

/// Flush the whole TLB by reloading CR3 with its current value.
pub fn tlb_flush_all() {
    // SAFETY: reloading CR3 with the current value only flushes the TLB.
    unsafe {
        core::arch::asm!(
            "mov rax, cr3",
            "mov cr3, rax",
            out("rax") _,
            options(nostack)
        );
    }
}

/// Install `dir` (a physical PML4 address) as CR3 (`load_page_directory`).
pub fn load_page_directory(dir: *mut u64) {
    // SAFETY: the caller passes a live, correctly built top-level page table.
    unsafe { sys::load_page_directory(dir) };
}

/// Turn on paging (`enable_paging`).
pub fn enable_paging() {
    // SAFETY: the caller has loaded a valid CR3 first.
    unsafe { sys::enable_paging() };
}

/// Park the calling CPU forever in `hlt` — the kernel's panic/unrecoverable
/// parking loop.  A CPU that has nothing left to do halts here (rather than
/// spinning) until a reset or a non-maskable interrupt.
pub fn halt_forever() -> ! {
    loop {
        // SAFETY: `hlt` only halts this CPU until the next interrupt and touches
        // no memory; callers run with maskable interrupts masked, so the CPU
        // stays parked.
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)); }
    }
}

// ---- APIC / LAPIC timer / IPI ---------------------------------------------

/// The calling CPU's LAPIC id (`apic_lapic_id`).
pub fn apic_lapic_id() -> u32 {
    // SAFETY: a leaf helper that reads this CPU's LAPIC id; no pointers cross.
    unsafe { sys::apic_lapic_id() }
}

/// Whether the kernel booted with the x2APIC interface selected.
pub fn apic_x2apic_mode() -> bool {
    // SAFETY: no preconditions; reads the boot-selected APIC mode.
    unsafe { sys::apic_x2apic_mode() }
}

/// Send `vector` as a fixed IPI to the LAPIC `dest_lapic`.  Returns `0` on success.
pub fn apic_send_ipi(dest_lapic: u32, vector: u32) -> i32 {
    // SAFETY: both arguments are plain values; the C side does the ICR/MSR write.
    unsafe { sys::apic_send_ipi(dest_lapic, vector) }
}

/// Send INIT to the LAPIC `dest_lapic` (AP bring-up).
pub fn apic_send_init_ipi(dest_lapic: u32) {
    // SAFETY: `dest_lapic` is a target id; the C side encodes the ICR.
    unsafe { sys::apic_send_init_ipi(dest_lapic) };
}

/// Send a SIPI for `vector` to the LAPIC `dest_lapic` (AP bring-up).
pub fn apic_send_sipi(dest_lapic: u32, vector: u32) {
    // SAFETY: both arguments are plain values; the C side encodes the ICR.
    unsafe { sys::apic_send_sipi(dest_lapic, vector) };
}

/// Mark the calling AP online in the kernel's AP bookkeeping.
pub fn apic_ap_online() {
    // SAFETY: no preconditions; the calling core is the one brought online.
    unsafe { sys::apic_ap_online() };
}

/// BSP-calibrated LAPIC tick rate (ticks per millisecond); `0` before calibration.
pub fn lapic_timer_ticks_per_ms() -> u32 {
    // SAFETY: no preconditions; a value read.
    unsafe { sys::lapic_timer_ticks_per_ms() }
}

/// Arm the calling CPU's LAPIC timer at `ticks_per_ms`, periodic.
pub fn lapic_timer_start_periodic(ticks_per_ms: u32) {
    // SAFETY: `ticks_per_ms` is a plain value; the C side programs this CPU's timer.
    unsafe { sys::lapic_timer_start_periodic(ticks_per_ms) };
}

/// Kernel VA of the IPI_HALT ISR stub (`set_idt_gate` handler argument).
pub fn ipi_halt_isr_addr() -> u64 {
    sys::ipi_halt_isr as unsafe extern "C" fn() as usize as u64
}

/// Kernel VA of the IPI_WAKEUP ISR stub (`set_idt_gate` handler argument).
pub fn ipi_wake_isr_addr() -> u64 {
    sys::ipi_wake_isr as unsafe extern "C" fn() as usize as u64
}

// ---- IDT / GDT / TLS ------------------------------------------------------

/// Point IDT gate `n` at `handler` (a kernel VA).
pub fn set_idt_gate(n: i32, handler: u64) {
    // SAFETY: `n` is a valid gate index and `handler` a live kernel entry point;
    // the C side writes the gate.
    unsafe { sys::set_idt_gate(n, handler) };
}

/// Reload the IDT on the calling CPU.
pub fn idt_reload() {
    // SAFETY: no preconditions; reloads the already-built IDT.
    unsafe { sys::idt_reload() };
}

/// Load the GDT described by `gdt_ptr` (a descriptor-table pointer value).
pub fn gdt_flush(gdt_ptr: u64) {
    // SAFETY: `gdt_ptr` names a built GDT descriptor the caller owns.
    unsafe { sys::gdt_flush(gdt_ptr) };
}

/// Program the calling core's per-task `%fs` base (IA32_FS_BASE).
pub fn gdt_write_tls(base: u64) {
    // SAFETY: writes only this core's FS-base MSR.
    unsafe { sys::gdt_write_tls(base) };
}

/// Program the calling core's per-CPU `%gs` base (IA32_GS_BASE) and clear
/// IA32_KERNEL_GS_BASE, so `swapgs` covers a ring-3 entry/exit.
pub fn gdt_write_gs_base(base: u64) {
    // SAFETY: writes only this core's GS-base MSRs.
    unsafe { sys::gdt_write_gs_base(base) };
}

/// Load `sel` into `%fs` on the calling core.
pub fn gdt_load_fs(sel: u16) {
    // SAFETY: no memory is touched; loads the selector register.
    unsafe { sys::gdt_load_fs(sel) };
}

// ---- CPU bring-up primitives ----------------------------------------------

/// Enable x87+SSE (CR0/CR4) on the calling CPU; returns `0` on success.
pub fn fpu_global_init() -> i32 {
    // SAFETY: no preconditions; programs this CPU's control registers.
    unsafe { sys::fpu_global_init() }
}

/// Program the calling CPU's IA32_PAT MSR.
pub fn pat_init() {
    // SAFETY: no preconditions; writes this CPU's PAT MSR.
    unsafe { sys::pat_init() };
}

/// Program the calling CPU's fast-syscall MSRs (SYSENTER/STAR/FMASK).
pub fn cpu_syscall_commit() -> i32 {
    // SAFETY: no preconditions; writes this CPU's syscall MSRs.
    unsafe { sys::cpu_syscall_commit() }
}

/// Whether the CPU advertises MONITOR/MWAIT (CPUID.01H:ECX bit 3).
pub fn has_monitor() -> bool {
    // SAFETY: no preconditions; a CPUID-derived value.
    unsafe { sys::cpu_has_monitor() != 0 }
}

/// Read the calling CPU's LAPIC-independent index from its `%gs` block (the
/// `self_index` word at `%gs:0`), set by `percpu_gs_init` on every core.
pub fn percpu_self_index() -> u32 {
    let idx: u32;
    // SAFETY: reads `%gs:0` (this CPU's `self_index`) into `idx` and touches no
    // other state; `readonly` says the load does not write memory.
    unsafe {
        core::arch::asm!("mov {0:e}, gs:[0]", out(reg) idx,
                         options(nostack, readonly));
    }
    idx
}

/// Invalidate the TLB entry for `va` on the calling CPU (`invlpg`).
pub fn invalidate_page(va: u64) {
    // SAFETY: `invlpg` reads no memory and only invalidates one TLB entry.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack)); }
}

/// Load task register `sel` (`ltr`) on the calling CPU, installing
/// `sel`'s TSS.
pub fn load_task_register(sel: u16) {
    // SAFETY: `sel` must name a GDT TSS descriptor; reads and writes no memory.
    unsafe { core::arch::asm!("ltr {0:x}", in(reg) sel, options(nomem, nostack)); }
}

/// Read the calling CPU's task-register selector (`str`).
pub fn read_task_register() -> u16 {
    let sel: u16;
    // SAFETY: `str` only copies the current selector into a register.
    unsafe { core::arch::asm!("str {0:x}", out(reg) sel, options(nomem, nostack)); }
    sel
}

/// Halt the calling CPU until the next interrupt (`hlt`).
pub fn halt_once() {
    // SAFETY: `hlt` halts this CPU until an interrupt and touches no memory.
    unsafe { core::arch::asm!("hlt", options(nomem, nostack)); }
}

/// Park the calling CPU forever in a `cli; hlt` loop — an AP with no work.
pub fn park_forever() -> ! {
    loop {
        // SAFETY: masks interrupts and halts this CPU; touches no memory.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)); }
    }
}

/// MONITOR a private, never-written word and `sti; mwait` with hint `hint`
/// (ECX bit 0 requests interrupt-break), so the core wakes only on an
/// interrupt.  Only valid when `has_monitor()`.
pub fn monitor_mwait_idle(hint: u32) {
    let line: u32 = 0;
    // SAFETY: `monitor`/`mwait` only affect this CPU's idle state; the monitored
    // address is a live stack local nothing writes, so MWAIT wakes on an
    // interrupt.
    unsafe {
        core::arch::asm!(
            "monitor",
            in("eax") (&line as *const u32) as u32,
            in("ecx") 0u32,
            in("edx") 0u32,
            options(nostack)
        );
        core::arch::asm!(
            "sti; mwait",
            in("eax") hint,
            in("ecx") 1u32,
            options(nostack)
        );
    }
}

/// Leave the kernel for ring 3: load `pd` into CR3, load the user data
/// selectors, `swapgs`, and `iretq` to `entry` on user stack `sp`.  Never
/// returns.
pub fn enter_user_mode(pd: u64, sp: u64, entry: u64) -> ! {
    // SAFETY: the caller has built `pd`, `sp` and `entry` for the user task;
    // the sequence is the kernel's single ring-3 entry, matching SWAPGS_OUT in
    // context.inc.  `iretq` never returns.
    unsafe {
        core::arch::asm!(
            "mov cr3, {pd}",
            "mov ds, {sel:x}",
            "mov es, {sel:x}",
            "mov fs, {sel:x}",
            "cli",
            "swapgs",
            "push {ss}",
            "push {sp}",
            "push 0x202",
            "push {cs}",
            "push {entry}",
            "iretq",
            pd    = in(reg) pd,
            sel   = in(reg) 0x23u16,
            ss    = in(reg) 0x23u64,
            cs    = in(reg) 0x1Bu64,
            sp    = in(reg) sp,
            entry = in(reg) entry,
            options(noreturn),
        );
    }
}
