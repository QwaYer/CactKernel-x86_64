# drivers/usb — USB core, xHCI, HID and hub

The kernel's USB 3.x host stack: the USB core (device/transfer model, driver
table), the **xHCI** host-controller driver, HID and hub class drivers, and the
USB module loader.

**Language / build:** C · meson directory `Cact/drivers/usb` (subdirs `xhci/`,
`hid/`, `hub/`, `loader/`).

## Responsibility

- **USB core** (`usb.c/.h`) — the `usb_hc_t` controller interface, `usb_device_t`
  model, descriptors, address allocation, and the `usb_driver_t` registration
  table (class + optional vendor/device filter).
- **xHCI** (`xhci/`) — host controller: rings, transfers, endpoint configuration,
  root-port hotplug (`xhci.c`, `xhci_dev.c`, `xhci_hw.c`, `xhci_ring.c`,
  `xhci_xfer.c`).
- **HID** (`hid/`) — boot-protocol keyboard/mouse class driver.
- **Hub** (`hub/`) — hub enumeration and downstream-port hotplug.
- **loader** (`loader/`) — loading USB `.cctk` drivers.

## Layout

| Path | Role |
|------|------|
| `usb.c/.h` | core model, transfers, driver registry, `/proc/usb` snapshot |
| `xhci/` | the xHCI host-controller driver |
| `hid/usb_hid.c` | HID class driver |
| `hub/usb_hub.c` | hub class driver |
| `loader/usb_mod.c` | USB module loading |

## Interfaces

- **Exports:** `usb_init()`, `usb_hc_register()`, `usb_driver_register()` /
  `usb_driver_unregister()`, `usb_device_enumerate()`, `usb_device_disconnect()`,
  `usb_get_descriptor()`/`usb_set_address()`/`usb_set_configuration()`,
  `usb_device_count()`/`usb_device_at()` (for `/proc/usb`), and
  `usb_driver_users_since()` (module "Used" count in `/proc/modules`).

## Dependencies

- **Calls into:** `drivers/pci` (device discover, MSI), `cact_mm` (rings/DMA
  buffers), `drivers/quirks` (`QUIRK_XHCI_*`), `proc/sched` (hotplug tasks),
  `drivers/input` (HID reports).
- **Called by:** `kernel/core` (boot phase B step 10; hotplug/key-repeat tasks).

## State & gaps

- Roughly 32 KiB of host stack; root-port and hub hotplug run in dedicated tasks.
  The `bulk_transfer` timeout is caller-owned so a network driver can keep an IN
  almost continuously pending.
