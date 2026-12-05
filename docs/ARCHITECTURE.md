# CactKernel/x86_64 — Architecture

A hybrid monolithic kernel for **x86_64** (long mode, higher-half kernel, real
direct map). Low-level code is **C** and **NASM**; the larger subsystems — the
memory manager, scheduler, VFS, network stack, DRM/KMS core, 802.11 engine,
hypervisor model and crypto provider — are **Rust** crates. This document is the
map: the layers, the Rust crate graph, the boot sequence and the syscall/ioctl
ABI model. Each subsystem has its own `README.md`; the index at the bottom links
them all.

> Diagrams are Mermaid and render on GitHub. A self-contained interactive HTML
> version lives at `docs/architecture.html`.

## 1. Layered map

```mermaid
flowchart TB
    subgraph HW["Hardware"]
        CPU["CPU, LAPIC/IOAPIC, timers"]
        RAM["RAM + device MMIO / 64-bit BARs"]
        DEV["PCIe, USB, NVMe/AHCI, NIC, GPU"]
    end

    subgraph LOW["Arch / low level  —  C + NASM"]
        CORE["kernel/core<br/>entry, Multiboot2, boot, IDT/ISR stubs,<br/>syscall entry, ioctl relay, console, klog"]
        CPUDEV["kernel/cpudev<br/>CPUID, MSR/CR primitives"]
        GDT["kernel/gdt<br/>GDT, TSS, TLS"]
        IDT["kernel/idt<br/>IDT gates, FPU/SSE"]
        SMP["kernel/smp<br/>AP trampoline, bring-up"]
    end

    subgraph MEMS["Memory + scheduling  —  Rust"]
        MM["kernel/memory<br/>cact_mm: PMM, VMM, faults, mmap, memfd, slab, swap"]
        PROC["kernel/proc<br/>sched: MLFQ, threads, futex, timer wheel"]
        SYNC["kernel/sync<br/>cact_sync: spinlock, mutex, semaphore"]
        ENERGY["kernel/energy<br/>C-state governor (impl in sched)"]
    end

    subgraph PLAT["Platform drivers  —  C"]
        ACPI["drivers/acpi<br/>ACPICA, APIC, power, S3"]
        PCI["drivers/pci<br/>enum, ECAM, MSI/MSI-X, loader"]
        TIMER["drivers/timer<br/>ktime, LAPIC tick, RTC"]
        BLOCK["drivers/block<br/>blkdev, pagecache, zram"]
        DMI["drivers/dmi"]
        QUIRK["drivers/quirks"]
        INITFS["drivers/initfs<br/>localbinrepo, tarmod"]
        FW["drivers/firmware"]
        ZSTD["drivers/zstd"]
        VIDEO["drivers/video<br/>framebuffer, PSF2"]
        TTY["drivers/tty"]
        INPUT["drivers/input<br/>HID, evdev"]
        USB["drivers/usb<br/>xhci, hid, hub"]
    end

    subgraph GPUD["GPU / DRM"]
        GPU["drivers/gpu<br/>DRM uapi + cact_drm/KMS core"]
    end

    subgraph FSL["Filesystems"]
        RVFS["fs/rust_vfs<br/>cact_vfs core, file, dcache, page cache, pipe"]
        VFS["fs/vfs<br/>devfs, procfs, tmpfs, mntfs, binfs/usrfs overlay"]
        FDTYPE["fs/mqueue, pty, pipe,<br/>memfd, eventfd, timerfd, signalfd, epoll"]
    end

    subgraph NETL["Networking  —  Rust"]
        NET["net/rust_net<br/>cact_net: smoltcp, DNS, fw/conntrack/NAT, TLS/HTTP"]
        WIRE["net/wireless<br/>cact80211 STA engine"]
        SOCK["net/socket, net/protocols"]
    end

    CRYPTO["crypto<br/>cact_crypto: TLS provider, P-256 module verify, CSPRNG"]

    subgraph HV["Hypervisor"]
        HVC["kernel/hypervisor<br/>VMX/EPT, SVM/NPT, cact_hv, /dev/chv"]
    end

    subgraph RUSTLINK["Rust linkage"]
        KR["kernel_rust<br/>the one unsafe crate (safe C boundary)"]
        KABI["kernel_abi<br/>no_mangle C entry points"]
        KLINK["kernel_link<br/>cact_kernel staticlib"]
    end

    subgraph ABIL["ABI"]
        SYSCALLS["syscalls.h — 15 traps"]
        IOCTL["ioctl_abi.h — every relay command"]
    end

    USER["Userspace — libc, shell, drivers (.cctk)"]

    CORE --> CPUDEV
    CORE --> GDT
    CORE --> IDT
    CORE --> SMP
    CORE --> MM
    CORE --> PROC
    CORE --> ACPI
    CORE --> RVFS
    CORE --> NET
    PROC --> MM
    PROC --> SYNC
    PROC --> ENERGY
    MM --> SYNC
    PCI --> MM
    DMI --> QUIRK
    ACPI --> PCI
    ACPI --> TIMER
    FW --> INITFS
    GPU --> MM
    GPU --> PCI
    GPU --> RVFS
    RVFS --> MM
    RVFS --> SYNC
    FDTYPE --> RVFS
    VFS --> RVFS
    NET --> CRYPTO
    NET --> MM
    NET --> SYNC
    WIRE --> NET
    SOCK --> NET
    HVC --> MM
    HVC --> CPUDEV
    HVC --> KABI
    USER --> SYSCALLS
    USER --> IOCTL
    SYSCALLS --> CORE
    IOCTL --> CORE
    KR -.-> MM
    KR -.-> PROC
    KR -.-> RVFS
    KR -.-> NET
    KABI -.-> KLINK
    KLINK -.-> CORE
```

## 2. Rust crate graph

Every kernel Rust crate is an `rlib`, so crates call each other with plain
`use`. Exactly one crate contains `unsafe` (`kernel_rust`); one crate holds the
`#[no_mangle]` C entry points (`kernel_abi`); one crate is the `staticlib` meson
links into `kernel.bin` (`kernel_link`, crate `cact_kernel`).

```mermaid
flowchart TB
    KR["kernel_rust<br/>(leaf, the one unsafe crate)"]
    SYNC["cact_sync<br/>kernel/sync"]
    MM["cact_mm<br/>kernel/memory/rust_mm"]
    SCHED["sched<br/>kernel/proc/sched"]
    VFS["cact_vfs<br/>fs/rust_vfs"]
    CRYPTO["cact_crypto<br/>crypto"]
    DRM["cact_drm<br/>drivers/gpu/drm/rust_drm"]
    NET["cact_net<br/>net/rust_net"]
    WIRE["cact80211<br/>net/wireless"]
    HV["cact_hv<br/>kernel/hypervisor/rust_hv"]
    ABI["kernel_abi"]
    LINK["cact_kernel<br/>kernel_link (staticlib)"]

    SYNC --> KR
    MM --> KR
    MM --> SYNC
    SCHED --> KR
    SCHED --> SYNC
    SCHED --> MM
    VFS --> KR
    VFS --> SYNC
    VFS --> MM
    CRYPTO --> KR
    DRM --> KR
    DRM --> MM
    NET --> KR
    NET --> MM
    NET --> SYNC
    NET --> SCHED
    NET --> CRYPTO
    WIRE --> KR
    WIRE --> SYNC
    WIRE --> NET
    HV --> KR

    ABI --> HV
    ABI --> MM
    ABI --> NET
    ABI --> SYNC
    ABI --> WIRE
    ABI --> CRYPTO
    ABI --> DRM
    ABI --> SCHED
    ABI --> VFS

    LINK --> KR
    LINK --> ABI
    LINK --> MM
    LINK --> HV
    LINK --> SCHED
    LINK --> DRM
    LINK --> NET
    LINK --> WIRE
    LINK --> VFS
```

## 3. Boot sequence

Boot is split into three phases. Phase A runs on the raw boot stack with
interrupts masked; Phase B brings up devices; Phase C is the first real task.

```mermaid
flowchart TB
    A0["Multiboot2 parse<br/>memory map, framebuffer, modules"]
    A1["localbinrepo staging<br/>initfs_modblob_load"]
    A2["fb_init + font_load_boot<br/>GDT, cpudev, FPU/SSE, PMM, VMM, heap, paging ON"]
    A3["slab + page fault, IDT + syscall MSRs, COM1"]
    A4["ACPI (RSDP/MADT/FADT), IOAPIC, power"]
    A5["timekeeping (TSC/PM + LAPIC tick 0xFE), RTC, ksym vermagic"]
    A6["energy governor + CPU topology, smp_init (APs)"]
    A7["msidev, swap, blkdev + partition scan, ECAM, PCI scan, usb_init"]
    A8["pc_init + vfs_init, task_init + init_scheduler"]
    A9["net_init: stack_init, net_poll_task, net_timer_task"]
    A10["sti -> idle task (2 s no-tick watchdog)"]
    B0["kernel_bootstrap_main (first real task)"]
    B1["pcidev_probe_all(); mntfs_init -> mount ext4 (may sleep)"]
    B2["create_elf_task usr/bin/init; console log level -> NOTICE"]

    A0 --> A1 --> A2 --> A3 --> A4 --> A5 --> A6 --> A7 --> A8 --> A9 --> A10
    A10 --> B0 --> B1 --> B2
```

Phases A+B run in `kernel_setup_hardware()`; C is `kernel_bootstrap_main`. The
order matters — e.g. `blkdev_init` precedes the PCI scan so AHCI/NVMe can
register, and `smp_init` runs after the energy governor so APs get their
per-CPU state.

## 4. ABI model: 15 traps + VFS-node ioctls

The kernel traps for exactly **15** syscalls; everything else is a **VFS-node
service** — a process opens a node and issues `ioctl`/`read`/`write` on it. New
functionality is an ioctl range, never a new trap.

```mermaid
flowchart LR
    P["Process"]
    T["15 traps<br/>open close read write ioctl poll<br/>fork exec exit waitpid<br/>brk mmap munmap mprotect sigreturn"]
    N["VFS node<br/>(/proc/self/ctl, /dev/net, /dev/dri/cardN, ...)"]
    R["ioctl range<br/>CACT_*CTL_*"]
    H["subsystem handler"]

    P -->|syscall| T
    P -->|open| N
    P -->|ioctl| R
    R --> N
    N --> H
```

Each `CACT_*CTL_*` range maps to one service:

| Range | Node / service |
|-------|----------------|
| `0x3000` `CACT_FDCTL_*` | any fd — `dup`, `fcntl`, `lseek`, `fstat`, `getdents`, `fsync` |
| `0x3100` `CACT_DIRCTL_*` | a directory fd — path ops (`openat`, `stat`, `rename`, …) |
| `0x3200` `CACT_PROCCTL_*` | `/proc/self/ctl` — ids, signals, timers, threads, `futex`, SysV shm |
| `0x3300` `CACT_SOCKCTL_*` | a socket fd |
| `0x3400` `CACT_NETCTL_*` | `/dev/net` — sockets, ping, DNS, netcfg, ARP, firewall |
| `0x3500` `CACT_SYSCTL_*` | `/dev/sys` (root) — mount, reboot, module load |
| `0x3600` `CACT_PIPECTL_*` | `/dev/pipe` |
| `0x3700` `CACT_CRYPTCTL_*` | `/dev/crypto` |
| `0x3800`–`0x3C00` | `/dev/memfd`, `/dev/eventfd`, `/dev/timerfd`, `/dev/signalfd`, `/dev/epoll` |
| `0x3D00`/`0x3E00` | `/dev/ttyN`, `/dev/ptmx` |
| `0x3F00` `CACT_WLANCTL_*` | `/dev/wlan0` |
| `0x4000` `CACT_MQCTL_*` | a POSIX message-queue fd |
| `0x4100` `CACT_CHVCTL_*` | `/dev/chv` (hypervisor) |
| DRM | `/dev/dri/cardN`, `/dev/dri/renderDN` |

`syscalls.h` and `ioctl_abi.h` are authoritative and must stay byte-for-byte in
sync with the libc's `syscall.h`.

## 5. Subsystem index

Each subsystem's `README.md` carries its own layout, interfaces, dependencies and
known gaps.

### Kernel

| Subsystem | Role |
|-----------|------|
| [`kernel/core`](../Cact/kernel/core/README.md) | boot, exceptions, syscall dispatch, console, klog |
| [`kernel/cpudev`](../Cact/kernel/cpudev/README.md) | CPUID, MSR/CR primitives, fast-syscall MSRs |
| [`kernel/gdt`](../Cact/kernel/gdt/README.md) | GDT, TSS, TLS |
| [`kernel/idt`](../Cact/kernel/idt/README.md) | IDT gates, FPU/SSE bring-up |
| [`kernel/smp`](../Cact/kernel/smp/README.md) | AP bring-up, park/resume for S3 |
| [`kernel/memory`](../Cact/kernel/memory/README.md) | `cact_mm` — PMM, VMM, faults, mmap, memfd, slab, swap |
| [`kernel/proc`](../Cact/kernel/proc/README.md) | `sched` — MLFQ, threads, futex, timer wheel |
| [`kernel/sync`](../Cact/kernel/sync/README.md) | `cact_sync` — spinlock, mutex, semaphore |
| [`kernel/elf`](../Cact/kernel/elf/README.md) | ELF loader, ksym table, module verification |
| [`kernel/energy`](../Cact/kernel/energy/README.md) | C-state governor interface |
| [`kernel/hypervisor`](../Cact/kernel/hypervisor/README.md) | host VMM — VMX/EPT, SVM/NPT, `/dev/chv` |
| [`kernel/kernel_rust`](../Cact/kernel/kernel_rust/README.md) | the one `unsafe` crate (safe C boundary) |
| [`kernel/kernel_abi`](../Cact/kernel/kernel_abi/README.md) | Rust → C `#[no_mangle]` entry points |
| [`kernel/kernel_link`](../Cact/kernel/kernel_link/README.md) | `cact_kernel` staticlib |

### Drivers

| Subsystem | Role |
|-----------|------|
| [`drivers/acpi`](../Cact/drivers/acpi/README.md) | ACPICA, APIC, power, S3 |
| [`drivers/pci`](../Cact/drivers/pci/README.md) | enumeration, ECAM, MSI/MSI-X, module loader |
| [`drivers/quirks`](../Cact/drivers/quirks/README.md) | per-machine workaround blacklist |
| [`drivers/dmi`](../Cact/drivers/dmi/README.md) | SMBIOS board identity |
| [`drivers/block`](../Cact/drivers/block/README.md) | blkdev, page cache, zram |
| [`drivers/timer`](../Cact/drivers/timer/README.md) | ktime, LAPIC tick, RTC |
| [`drivers/initfs`](../Cact/drivers/initfs/README.md) | localbinrepo staging, tar reader |
| [`drivers/firmware`](../Cact/drivers/firmware/README.md) | `request_firmware` / `release_firmware` |
| [`drivers/zstd`](../Cact/drivers/zstd/README.md) | in-kernel zstd decompressor |
| [`drivers/video`](../Cact/drivers/video/README.md) | framebuffer console, PSF2 |
| [`drivers/gpu`](../Cact/drivers/gpu/README.md) | DRM/KMS core (`cact_drm`) |
| [`drivers/tty`](../Cact/drivers/tty/README.md) | virtual terminals, line discipline |
| [`drivers/input`](../Cact/drivers/input/README.md) | USB HID, evdev |
| [`drivers/usb`](../Cact/drivers/usb/README.md) | USB core, xHCI, HID, hub |

### Filesystems

| Subsystem | Role |
|-----------|------|
| [`fs/rust_vfs`](../Cact/fs/rust_vfs/README.md) | VFS core (`cact_vfs`), page cache, pipe |
| [`fs/vfs`](../Cact/fs/vfs/README.md) | C filesystems + localbinrepo overlay |
| [`fs/mqueue`](../Cact/fs/mqueue/README.md) | POSIX message queues |
| [`fs/pty`](../Cact/fs/pty/README.md) | pseudo-terminals |
| [`fs/pipe`](../Cact/fs/pipe/README.md) | `/dev/pipe` node |
| [`fs/memfd`](../Cact/fs/memfd/README.md) | anonymous memory files |
| [`fs/eventfd`](../Cact/fs/eventfd/README.md) | event counters |
| [`fs/timerfd`](../Cact/fs/timerfd/README.md) | timer descriptors |
| [`fs/signalfd`](../Cact/fs/signalfd/README.md) | signal-watching descriptors |
| [`fs/epoll`](../Cact/fs/epoll/README.md) | readiness multiplexing |

### Networking & crypto

| Subsystem | Role |
|-----------|------|
| [`net/rust_net`](../Cact/net/rust_net/README.md) | `cact_net` — the L3+ stack |
| [`net/wireless`](../Cact/net/wireless/README.md) | `cact80211` — 802.11 STA engine |
| [`net/socket`](../Cact/net/socket/README.md) | the socket VFS node type |
| [`net/protocols`](../Cact/net/protocols/README.md) | C protocol metadata headers |
| [`crypto`](../Cact/crypto/README.md) | `cact_crypto` — TLS provider, module verify, CSPRNG |

## See also

- [`README.md`](../README.md) — the full feature reference and build instructions.
- [`ROADMAP.md`](../ROADMAP.md) — what is not done yet.
- [`HYPERVISOR.md`](../HYPERVISOR.md) — the hypervisor phase plan.
- [`CONTRIBUTING.md`](../CONTRIBUTING.md) — ground rules and style.
