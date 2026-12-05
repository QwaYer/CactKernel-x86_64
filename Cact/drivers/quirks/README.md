# drivers/quirks — per-machine workaround blacklist

The **single** place a hardware workaround is declared. Drivers carry no
machine-specific knowledge: they ask for the quirk bits that apply to the board
or the PCI device, then act on the bits they understand.

**Language / build:** C · meson directory `Cact/drivers/quirks`.

## Responsibility

- Hold one **table** of rows keyed either on SMBIOS board identity (vendor /
  product substrings) or on PCI vendor/device IDs, each mapping to a bitmask of
  quirk bits.
- Resolve the applicable bits: `quirks_for_board()` (OR of matching DMI rows)
  and `quirks_for_pci(vendor, device)` (OR of matching PCI rows).

## Layout

| Path | Role |
|------|------|
| `quirks.c` | the blacklist table and the two lookup functions |
| `quirks.h` | the `QUIRK_*` bit definitions and lookups |

## Interfaces

- **Quirk bits (in use):** `QUIRK_ACPI_DISABLE_OSC` (skip `_OSC`; broken board
  AML), `QUIRK_XHCI_INTEL_HOST`, `QUIRK_XHCI_SPURIOUS_REBOOT`.
- **Exports:** `quirks_for_board()`, `quirks_for_pci()`.

## Dependencies

- **Calls into:** `drivers/dmi` (SMBIOS identity).
- **Called by:** `drivers/acpi` (OSC), `drivers/usb` (xHCI), and any driver that
  needs to know a board quirk.

## State & gaps

- Adding a workaround for a new board — or fixing one whose firmware reports
  itself differently — is a **one-row** change in `quirks.c`; no driver source
  is touched. This is a deliberate invariant.
