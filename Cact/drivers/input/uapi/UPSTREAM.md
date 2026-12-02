# CactOS input uapi — provenance

`input.h` and `input-event-codes.h` are **CactOS's own** input (evdev) UAPI
header.  They are the single definition of the evdev wire ABI:

* the devices the kernel exposes as `/dev/input/eventN` write it, and
* the userspace consumers (libevdev, then libinput) read it,

so struct layouts, the `EVIOC*` ioctls and the `EV_*` / `KEY_*` / `BTN_*` /
`REL_*` / `ABS_*` / … codes all live here.

## Why our own header

The sway port's rule is *"никаких linux/input.h"*: the ports must not depend on a
Linux headers package.  The struct layouts and code numbers are the **wire ABI**
— evdev compatibility requires them to match exactly — so they are fixed
(`input_event` is 24 bytes on x86_64, `EVIOCGVERSION` is `0x80044501`, …); the
file itself is authored and owned by CactOS, and the ports include it directly
(via `-isystem`), never `<linux/input.h>`.

## Layout

* `input-event-codes.h` — the event codes (`INPUT_PROP_*`, `EV_*`, `KEY_*`,
  `BTN_*`, `REL_*`, `ABS_*`, `MSC_*`, `SW_*`, `LED_*`, `SND_*`, `REP_*`, `FF_*`,
  `BUS_*`), parsed by libevdev's `make-event-names.py` like the Linux one so the
  codegen needs no change.
* `input.h` — `struct input_event` / `input_id` / `input_absinfo` /
  `input_keymap_entry` / `input_mask`, the `EVIOC*` ioctls (real `_IOC`
  encoding, self-contained) and `EV_VERSION`.

The kernel's private `Cact/drivers/input/evdev.h` includes this header (one
source of truth) and fills `input_event_sec`/`input_event_usec` from its
monotonic tick.
