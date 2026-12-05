# drivers/video — framebuffer console and PSF2 font

The linear framebuffer console: it renders text into a 32-bpp framebuffer, using
a PSF2 font staged in `localbinrepo`, with a write-combining VRAM mapping plus a
write-back shadow buffer.

**Language / build:** C · meson directory `Cact/drivers/video` (subdirs `fb/`,
`font/`).

## Responsibility

- Initialise the linear framebuffer from the Multiboot2 framebuffer tag and
  render the console (`printk` output, scroll, clear).
- Map VRAM with **PAT write-combining** and keep a **WB shadow** buffer that is
  blitted to the framebuffer, so console output is fast and correct.
- Parse the **PSF2** console font and render glyphs (with optional ×2 scale);
  display the terminal geometry as `terminal_winsize`.
- Record console output into the active VT's scrollback via
  `console_on_write()`.

## Layout

| Path | Role |
|------|------|
| `fb/fb.c`, `fb/fb_text.c` | framebuffer init, text rendering, PAT WC + shadow blit |
| `fb/fb_internal.h` | internal framebuffer state |
| `font/font.c`, `font/font_boot.c` | PSF2 parser and boot-font load |

## Interfaces

- **Exports:** `fb_init()`, `font_load_boot()`, the console rendering used by
  `kernel/core`'s `printk`/`console_puts`.
- **Console node:** the framebuffer is `/dev/fb0`; it is **not** a DRM device.

## Dependencies

- **Calls into:** `kernel/core` (Multiboot2 tag), `drivers/initfs`
  (`/usr/share/consolefont.psf`), `cact_mm` (PAT/WC mapping).
- **Called by:** `kernel/core` (boot phase A steps 3–4, phase B step 4).

## State & gaps

- A missing or broken boot font is a **panic** (the kernel cannot draw a glyph).
- Only 32-bpp linear framebuffers are supported.
