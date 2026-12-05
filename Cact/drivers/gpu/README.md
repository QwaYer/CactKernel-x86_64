# drivers/gpu — DRM/KMS core (uapi + Rust core)

The in-tree DRM/KMS core. The ABI is C (uapi headers + the driver contract
header); the implementation is the Rust crate `cact_drm` (`drm/rust_drm`) plus a
sibling KMS half (`kms/`) pulled in with `#[path]`, since both share
`DrmDevice`/`DrmFile`.

**Language / build:** C uapi headers + Rust crates `cact_drm` (and the `kms`
half) · meson directories `Cact/drivers/gpu`, `.../drm`, `.../rust_drm`.

## Responsibility

- Publish `/dev/dri/cardN` (mode `0600`) and `/dev/dri/renderDN`; the first
  `cardN` open becomes DRM **master** (a render node never does).
- **Device & client model** — `drm_dev_create()` runs the driver's `load()`; each
  `open()` gets its own client (GEM handle table, framebuffers, syncobjs, event
  queue) released in one order on close.
- **KMS** — CRTCs, encoders, connectors (mode list + EDID), planes and
  properties; the full mode/atomic ioctl set.
- **GEM** — objects are **memfd-backed**, which is what makes `mmap`, `fork` and
  PRIME fall out; dumb buffers, flink/open, and `drm_gem_page_phys()`/
  `drm_gem_page_count()` for drivers that programme the device to read an object.
- **Syncobj** — binary and timeline objects (create/destroy, handle↔fd,
  wait/signal, transfer, eventfd); exported objects poll readable once signalled.
- **Vblank & events** — a driver with a real vblank IRQ calls
  `drm_crtc_handle_vblank()`; a driver without one gets modelled vblanks.

## Layout

| Path | Role |
|------|------|
| `drm/drm_drv.h` | `drm_driver_ops_t` — the C contract a display `.cctk` compiles against |
| `drm/uapi/` | `drm.h`, `drm_mode.h`, `drm_ioctl.h`, `drm_fourcc.h`, `drm_types.h` (+ `UPSTREAM.md`) |
| `drm/rust_drm/src/` | `device.rs`, `file.rs`, `gem.rs`, `mode.rs`, `ioctl.rs`, `event.rs`, `syncobj.rs`, `syncobj_state.rs`, `vfs.rs`, `devfs.rs`, `structs.rs`, `ffi.rs` |
| `kms/src/` | the KMS half: `crtc.rs`, `framebuffer.rs`, `atomic.rs`, `mode_object.rs`, `mode_ioctl.rs`, `property.rs`, `mod.rs` |

## Interfaces

- **Exports (ksym, to modules):** `drm_dev_*`, `drm_mode_*_init`,
  `drm_crtc_find`/`drm_connector_*`, `drm_gem_*`, `drm_gem_page_phys`,
  `drm_gem_page_count` — the ~34 entry points a driver needs.
- **ioctls:** the DRM ioctls (`'d'` magic; `drm_mode_*` band `0xA0`–`0xCE`;
  vendor commands from `DRM_COMMAND_BASE`).

## Dependencies

- **Calls into:** `cact_mm` (frames, memfd backing), `kernel_rust`,
  `fs/rust_vfs` (mmap offset resolution), `drivers/pci` (devices).
- **Called by:** the DRM uapi syscalls; out-of-tree display modules
  (virtio-gpu, Intel) bind through `drm_driver_ops_t`.

## State & gaps

- No display driver is in-tree — virtio-gpu/Intel ship as `.cctk` and nothing is
  auto-loaded (`/dev/dri` appears only once userspace loads one).
- Only `DRM_FORMAT_MOD_LINEAR` is accepted; the module ABI exports the generic
  KMS/GEM/connector API but not property/blob or framebuffer creation (see
  `ROADMAP.md`).
