# drivers/input — USB HID keyboard/mouse and evdev

The input layer: USB HID keyboard and mouse plus the **evdev** character devices
(`/dev/input/eventN`) that userspace (libinput/libevdev) reads. PS/2 was removed
in 2.0; input is USB HID only.

**Language / build:** C + NASM · meson directory `Cact/drivers/input` (subdir
`uapi/`).

## Responsibility

- Decode USB HID boot-protocol reports into key/button/axis events.
- Software key repeat (via `SET_IDLE(0)`) and HID indicator LEDs
  (Num/Caps/Scroll).
- Publish **evdev** nodes (`event0` keyboard, `event1` mouse, `event2` tablet),
  with poll/epoll readiness, `st_rdev` (major 13), FF/MT codes and the event
  ioctls that libevdev expects.

## Layout

| Path | Role |
|------|------|
| `keyboard.c/.h` | HID keyboard decode, key repeat, LEDs |
| `mouse.c/.h` | HID mouse/tablet decode |
| `evdev.c/.h` | `/dev/input/eventN` nodes, event queue, poll, ioctls |
| `io.asm` | low-level I/O helpers |
| `uapi/` | the Cact input ABI header (no `linux/input.h`) + `UPSTREAM.md` |

## Interfaces

- **Exports:** the HID report entry points called by `drivers/usb/hid`, and the
  evdev VFS node registration.
- **uapi:** a hand-written input ABI (`BUS_*`, `FF_*`, `MT_TOOL_*`, `input_event`,
  `ff_effect`) so libinput/libevdev build against CactOS headers.

## Dependencies

- **Calls into:** `drivers/usb/hid` (reports), `fs/rust_vfs`/`fs/vfs` (nodes),
  `proc/sched` (blocking reads).
- **Called by:** `drivers/usb` (on HID device bind), the deferred HID tasks in
  `kernel_setup_hardware()`.

## State & gaps

- Input is **USB HID only**; no PS/2, no I2C/HID-over-I2C.
