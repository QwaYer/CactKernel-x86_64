# drivers/dmi — SMBIOS board identity

Reads the firmware SMBIOS tables to identify the physical board. It only
*reports* identity; what workaround to apply lives in `drivers/quirks`.

**Language / build:** C · meson directory `Cact/drivers/dmi`.

## Responsibility

- Locate and parse SMBIOS: under UEFI, from the **EFI configuration table**;
  otherwise by scanning the **F-segment**. Handles both the 64-bit (`_SM3_`) and
  32-bit (`_SM_`) entry-point structures.
- Expose the system vendor / product / BIOS version strings.
- Answer `dmi_matches(vendor_sub, product_sub)` for callers that care about a
  specific machine.

## Layout

| Path | Role |
|------|------|
| `dmi.c` | one-shot probe, entry-point scan, string extraction |
| `dmi.h` | `dmi_matches()`, the raw identity accessors |

## Interfaces

- **Exports:** `dmi_matches()`, `dmi_vendor_string()`, `dmi_product_string()`,
  `dmi_bios_string()` (each returns a NUL-terminated string living for the
  kernel lifetime, or NULL when no SMBIOS is present). The first call runs the
  one-shot probe, so there is no separate init step.
- **Consumer:** `/proc/dmi` and `drivers/quirks`.

## Dependencies

- **Calls into:** `drivers/acpi/efi_config.c` (the EFI configuration table under
  UEFI), physical-memory access via the direct map.
- **Called by:** `drivers/quirks`, `fs/vfs/procfs` (`/proc/dmi`).

## State & gaps

- Identity is best-effort: a machine with no SMBIOS (or a firmware that hides it)
  simply reports NULL and matches nothing, which is `dmi_matches()` returning 0.
