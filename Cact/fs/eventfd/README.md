# fs/eventfd — event counters

A `/dev/eventfd` factory and counter node: read fetches and resets the counter,
write adds to it, and `poll` reports readable while it is non-zero.

**Language / build:** C · meson directory `Cact/fs/eventfd`.

## Responsibility

- Create a counter-backed fd (`eventfd_create_vnode`).
- Provide in-kernel signalling: `eventfd_node_get()` (resolve an fd and take a
  reference, so the caller may hold the eventfd after the fd is closed),
  `eventfd_node_put()`, and `eventfd_node_signal()` (a non-blocking add that
  saturates instead of overflowing).

## Layout

| Path | Role |
|------|------|
| `eventfd.c` | the counter node and the `/dev/eventfd` factory |
| `eventfd.h` | factory + in-kernel reference/signal API |

## Interfaces

- **ioctl:** `CACT_EVENTFDCTL_*` (`0x3900`) on `/dev/eventfd` —
  `eventfd_create`.
- **In-kernel use:** the **DRM syncobj `EVENTFD`** registration increments an
  eventfd once when a sync object reaches a point; the registration holds the
  eventfd open, so it fires even after the registering process closed that fd.

## Dependencies

- **Calls into:** `fs/rust_vfs` (node), `proc/sched` (poll/blocking).
- **Called by:** the syscall layer, `drivers/gpu` (syncobj).

## State & gaps

- An exported/registered eventfd survives the registrant closing its fd — that
  is the point of `eventfd_node_get()`'s extra reference.
