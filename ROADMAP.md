# Roadmap

CactOS is a from-scratch **x86_64** hybrid monolithic kernel. This file tracks
what is **not done yet**, so it stays honest: every item is a gap the current
code actually has, not a promise. What already works is described in
[`README.md`](README.md); the architecture map is in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

> Updated 2026-12-05 for the **x86_64** (3.x) line. The previous gap list
> described the retired 32-bit (2.x) kernel and no longer applies — items it
> listed as missing (threads, IPv6, S3, RAM above 4 GiB) are implemented here.

## Networking

- **IPv4 boots unnumbered.** There is no in-kernel DHCP client and no
  compile-time default; userspace sets address / mask / gateway / resolver
  through `CACT_NETCTL_*`, and only then is the interface addressed.
- **IPv6 has only a MAC-derived link-local.** The global/ULA address, its
  prefix, the default route and the resolver are set from userspace; **SLAAC**
  (Router Solicitation/Advertisement) and **stateful DHCPv6** live in
  `dhcpd -6`, which the kernel feeds by exposing a raw ICMPv6 socket (smoltcp
  has no RA client). IPv6 **extension headers are not walked** — a rule with a
  port constraint simply does not match a frame that carries one.
- **No IPv4 fragment reassembly.** smoltcp drops what it cannot reassemble.
- **DNS is A + AAAA only**, with one retransmission: no resolver failover and no
  TCP fallback for truncated answers.
- **HTTP(S)** buffers the whole response with a 1 MiB cap; no redirects, no
  keep-alive and no gzip; DNS + TLS + request share one fixed deadline.
- **Listening sockets** hold a single pending inbound connection — smoltcp has
  no SYN backlog, so a second concurrent connect is refused.
- **Routing is partial.** TCP routes by destination subnet (longest-prefix, then
  the slot with a default route, else slot 0) and UDP pins a socket to one
  interface, but there is no route table beyond connected subnets + one default
  route, and **no FORWARD / routing between interfaces** (NAT applies only to
  flows the box terminates or originates).
- **Wi-Fi is unverified on hardware** — QEMU has no radio and the only target so
  far is the Ralink **RT3070**. The engine is legacy 802.11b/g rates only (no HT,
  no A-MPDU de-aggregation), **WPA2-CCMP is the only cipher** (no WPA3/SAE, no
  TKIP/GCMP), and there is **no AP/softAP role and no 802.11s mesh**.
- **Multiple NICs (up to `NET_NIC_MAX` = 4, plus `lo`)** are supported, but there
  is **no per-interface DHCP**, the **ARP table is shared** (not scoped per
  interface), and **userspace still configures only the primary**.

## Interrupts & drivers

- **MSI-X** is the preferred device interrupt, with a single **MSI** message as
  the fallback (`msidev_register()`); the single-MSI path and per-device MSI-X
  coverage across the whole driver set still need work.
- **GPU / KMS**: the DRM uapi and the KMS core are in-tree
  (Rust `cact_drm` + the `kms` half). **No display driver is in-tree** —
  virtio-gpu and Intel ship out-of-tree — and the **VT/PTY layer has no
  automated test coverage**.

## GPU / Intel (i915) — kernel facilities still missing

There is no in-tree Intel driver; what a port is missing is **kernel facilities**,
not DRM plumbing. Ordered by how hard each gap blocks a port:

- **No order-N / contiguous physical allocator.** `kalloc()` returns a single
  4 KiB frame; scanout and a GTT both assume contiguous, aligned backing.
- **Only `DRM_FORMAT_MOD_LINEAR` is accepted** — every Intel tiling modifier is
  refused, so tiled scanout cannot be described.
- **No general write-combining mapping.** `vmm_map()` forces `PCD|PWT` for any
  physical address at/above the runtime `pmm::ram_end()`, so PAT entry 4 (WC) is
  unreachable for a BAR; the only WC helper is the framebuffer one.
- **No on-demand firmware loader / workqueue.** `request_firmware` can stage a
  blob shipped in the build or present in the VFS, but there is no loader or
  deferral mechanism, so GuC/HuC/DMC blobs have no practical path in.
- **No ACPI OpRegion, `_DSM` or VBT reader**, and **no I2C/DDC/GMBUS or EDID
  parser** — EDID reaches the DRM core only as a driver-supplied blob.
- **No workqueue / tasklet / threaded IRQ** and no kernel timer-callback API;
  ISRs are top-half `void(void)` handlers.
- **No dma-buf / dma-fence** — PRIME is memfd-based and syncobj is software-only.
- **No sysfs/kobject, runtime PM, forcewake, PSR, or IOMMU/DMAR.**
- **No BAR (re)assignment or resource tree** — enumeration sizes BARs correctly
  but trusts whatever firmware programmed.
- **The module ABI is narrower than the full DRM core** — the ksym table exports
  the generic KMS/GEM/connector API but no property/blob or framebuffer
  creation.

## CPU topology: SMP, SMT (Hyper-Threading) & core power

**Closed.** The kernel decodes CPUID leaf `0xB`/`0x1F` into
`package_id`/`core_id`/`smt_sibling_mask`; `/proc/cpuinfo` reports `core id`,
`physical id`, `siblings` and `cpu cores`; placement prefers a fresh physical
core over a sibling of a busy one; deep C-states (C3/C6) are gated on *all*
siblings idle; a whole physical core is parked/offlined as one unit; the
scheduler keeps a ready queue per logical CPU (steal + a per-tick balancer); and
**S3 suspend/resume works** (`acpi_suspend()`, `CACT_REBOOT_SUSPEND`).

**Still open (SMP).** There is **no CPU-affinity API** (the kernel alone places a
task); the balancer moves **at most one task per tick** and does not weigh the
destination's existing queue depth; and a woken task is queued on the **waker's**
core rather than on a chosen one. `WORKERS_RUN_TASKS` can be flipped off to fall
back to BSP-only execution when bisecting an SMP problem.

## Storage & filesystems

- The page cache and **swap** are in place. Swap stays **off until a real swap
  partition is found**: the partition layer attaches an MBR type-`0x82` or a
  Linux-swap-GUID GPT partition during its scan, and a diskless boot never
  advertises or uses swap.
- Cross-directory rename works for files everywhere and for **directories** on
  tmpfs, ext4 and fat32 — the fat32 path is host-tested, the ext4 path is
  build-verified only.
- `statx` timestamps come from the wall clock; the VFS does **not** track
  per-inode times yet.
- AF_UNIX `setsockopt`/`getsockopt` and the abstract namespace are supported.

## Hypervisor

The **Intel** path (VT-x + EPT) is exercised: a 64-bit guest and a 16-bit
real-mode guest run, `CPUID`/`I/O`/`HLT` exits are handled, EPT translation and
the MMIO-hook EPT violation work, and the regs/sregs/msrs/irq/memory uAPI is
wired through `/dev/chv`. Open:

- **AMD-V backend parity** (`svm/`) — scaffolded, not brought to the same set of
  scenarios (Phase H6 in [`HYPERVISOR.md`](HYPERVISOR.md)).
- **Device emulation** — only `HLT`, `VMCALL`, EPT/NPT-violation, `CPUID` and
  `IO` exits; an EPT violation is logged rather than turned into a real MMIO
  emulation.
- **Per-VM device nodes** `/dev/vmm<N>` beyond the single `/dev/chv`.

## ABI & userspace

- The **15-trap** syscall ABI is considered final. New subsystems join as ioctl
  ranges in `ioctl_abi.h` (fd, dir, proc, socket, net, sys, pipe, crypto, memfd,
  eventfd, timerfd, signalfd, epoll, tty, pty, wlan, posixmq, chv), never as new
  traps.
- `syscalls.h` and `ioctl_abi.h` must stay byte-for-byte identical to the libc's
  `syscall.h`; after any ABI change, rebuild libc and re-link every user ELF.
- All repos build with **Meson + Ninja**; the kernel toolchain is `clang -m64`
  freestanding (no libc).

## Versioning & releases

CactOS uses **SemVer**, but a release is a self-describing triple
`(version, arch, module-ABI)`:

- **`MAJOR` = architecture generation.** `2.x` is the final **i686** line;
  `3.x` is the **x86_64** line. The major number only moves on an arch
  generation / ABI-epoch break, never for features, so `2.0.0` is terminal and
  the current line is `3.0.0`.
- **`MINOR`/`PATCH`** are the usual feature / fix levels; pre-releases are
  `-rc.N`.
- **Build metadata carries the machine identity**: `<version>+abi.<vermagic>.x86_64`.
  `<vermagic>` is the module ABI fingerprint the kernel enforces, so the kernel
  banner, `/proc/version` and every `.cctk` agree on one value.
- **Tags** are the plain version: `v3.0.0` (and `v3.0.0-rc.N` before it).

The `meson.build` footer, the boot banner and `/proc/version` print the full
metadata form; `uname -r` reports the plain `MAJOR.MINOR.PATCH`.
