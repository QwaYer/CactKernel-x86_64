# net/rust_net — the L3+ network stack (Rust)

The kernel's whole L3-and-above network stack, implemented in one Rust crate,
`cact_net`, on top of **smoltcp** (Ethernet/ARP/IPv4/IPv6/ICMP/ICMPv6/TCP/UDP)
and vendored **rustls** (TLS 1.3, using the `cact_crypto` provider for
signatures).

**Language / build:** Rust crate `cact_net` · meson directory `Cact/net/rust_net`
· C FFI header `net/rust_net_ffi.h`.

## Responsibility

- One smoltcp `Interface` + `SocketSet` + PHY rings **per NIC slot** (up to
  `NET_NIC_MAX` = 4, plus `lo`), because smoltcp dispatches every socket through
  the interface it is polled with.
- **Dual-stack** addressing: IPv4 (unnumbered at boot; userspace sets it) and
  IPv6 (a link-local derived from the MAC, plus a global/ULA set by userspace).
- **Loopback**: `127.0.0.1/8` (and `::1`) as a second address on every slot, with
  per-slot PHY loopback of frames that involve it.
- TCP/UDP/raw sockets, ARP shadow table, ICMP/ICMPv6 ping, the DNS resolver
  (A + AAAA), the firewall + conntrack + NAT, and the in-kernel HTTP(S) client.

## Layout

| Path | Role |
|------|------|
| `stack.rs`, `iface.rs`, `runtime.rs`, `config.rs` | per-slot stack, interfaces, poll loop, addressing |
| `socket.rs`, `tcp.rs`, `udp.rs`, `raw.rs` | socket types and glue |
| `arp.rs`, `ping.rs`, `dns_resolve.rs` | neighbour table, ping, DNS |
| `fw.rs`, `conntrack.rs` | packet filter and connection tracking / NAT |
| `tls.rs`, `http.rs` | TLS 1.3 and the HTTP(S) client |
| `skb.rs`, `types.rs` | skb buffer and shared types |
| `ffi.rs`, `ffi_kernel.rs` | C ABI (`net_receive_packet`, `net_driver_irq_wake`, …) |

## Interfaces

- **Exports (ksym, to NIC modules):** `net_receive_packet`, `net_driver_irq_wake`;
  the C side is only a thin FFI layer (there is no `net_shim.c`).
- **ioctls:** `CACT_SOCKCTL_*` (`0x3300`, v4 and the additive v6 set `0x3310`+),
  `CACT_NETCTL_*` (`0x3400`) on `/dev/net`.
- **Polling:** `net_poll_task` (woken by NIC RX) and `net_timer_task` (advances
  smoltcp timers without RX).

## Dependencies

- **Calls into:** `kernel_rust`, `cact_mm`, `cact_sync`, `sched`, `cact_crypto`,
  and vendored `rustls`/`rustls-pki-types`/`smoltcp`.
- **Called by:** the syscall layer (`/dev/net`, socket fds), `net_poll`/
  `net_init` in `kernel/core`.

## State & gaps

- IPv4 boots **unnumbered** (no in-kernel DHCP); IPv6 has only a derived
  link-local — global addressing, SLAAC and DHCPv6 live in userspace.
- No IPv4 fragment reassembly, no SYN backlog (one pending inbound connection per
  listener), DNS is A/AAAA with one retransmission and no failover, HTTP responses
  are buffered with a 1 MiB cap and no gzip.
- Routing is by connected subnet + one default route; no FORWARD/routing between
  interfaces.
