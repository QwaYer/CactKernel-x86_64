# net/protocols — C protocol metadata headers

Small C headers that describe the TCP and UDP wire formats and the C-side socket
tables kept for the module ABI. The real stack is Rust (`cact_net`); these
headers are the C-visible metadata.

**Language / build:** C headers · meson not required (headers only).

## Layout

| Path | Role |
|------|------|
| `tcp/tcp.h` | `tcp_header_t`, TCP flags, the `TCP_*` connection states |
| `udp/udp.h` | `udp_header_t`, the `udp_sock` table (`UDP_SOCK_MAX`, `UDP_RX_BUF_SIZE`) |

## Responsibility

- Give C code (drivers, modules, debug paths) the on-wire header layouts and flag
  constants without pulling in the Rust stack.
- Keep the legacy C socket-table shapes that the module ABI referenced, so an
  out-of-tree driver compiled against them still builds.

## Dependencies

- **Includes:** `net/net.h`.
- **Authoritative implementation:** `Cact/net/rust_net` (`cact_net`).

## State & gaps

- These are metadata only: adding a protocol feature means changing the Rust
  stack, not these headers. The sibling directories `net/arp`, `net/ethernet`,
  `net/icmp` and `net/ip` are **empty placeholders** — that logic all lives in
  `cact_net` (`arp.rs`, `stack.rs`, `ping.rs`, `ip`-handling via smoltcp).
