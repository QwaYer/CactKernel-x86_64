# drivers/zstd — in-kernel zstd decompressor

A vendored copy of the Linux kernel's zstd decompressor, used by the firmware
loader (and archive tooling) to expand `.zst` blobs in kernel space.

**Language / build:** C · meson directory `Cact/drivers/zstd`. Vendored from the
Linux kernel — see `UPSTREAM.md` for the upstream ref and local edits.

## Responsibility

- Decompress a whole zstd frame from a buffer into a caller-supplied buffer.
- Provide the xxHash helper zstd needs (`xxhash.c`).

## Layout

| Path | Role |
|------|------|
| `cact_zstd.c/.h` | the kernel-facing decompression entry point |
| `xxhash.c` | vendored xxHash (frame checksum) |
| `UPSTREAM.md` | upstream ref, local edits and overrides |

## Interfaces

- **Exports:** the single-buffer decompression entry used by
  `drivers/firmware`; whole-buffer, single-frame, ≤ 4 GiB.
- Vendored sources are compiled with `-Wno-unused-function`.

## Dependencies

- **Calls into:** `cact_mm` (buffer).
- **Called by:** `drivers/firmware`, and any consumer of a `.zst` archive.

## State & gaps

- Only the decompressor is built, not the compressor. Do not edit the vendored
  files in place (except to re-add a stripped licence header) — that would break
  diffing against upstream.
