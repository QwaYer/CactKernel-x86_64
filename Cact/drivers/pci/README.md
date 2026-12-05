# drivers/pci — PCI/PCIe enumeration, MSI/MSI-X and module loading

Scans the PCI bus (legacy config space and **PCIe ECAM**), sizes 64-bit BARs,
runs the **MSI/MSI-X** interrupt pool, keeps the driver table, and loads
out-of-tree PCI `.cctk` modules.

**Language / build:** C · meson directory `Cact/drivers/pci` (includes `enum/`,
`msi/`, `pcie/`, `loader/`, `driver/`).

## Responsibility

- Enumerate PCI/PCIe devices; size BARs (64-bit included); back configuration
  access with ECAM.
- Provide the **MSI/MSI-X** vector pool (`msidev_register()`): MSI-X preferred,
  a single MSI message as fallback. Out-of-tree drivers use this, never the PIC.
- Keep the driver table that binds a module's `struct pci_driver` on
  vendor/device match.
- Load and verify **ET_REL** modules (`kernel/elf/mod_tag.c`: ECDSA P-256 +
  vermagic), from `localbinrepo` or a path.

## Layout

| Path | Role |
|------|------|
| `pci.c`, `pcidev.c/.h` | config-space access, device model, enumeration |
| `enum/` | PCIe ECAM mapping and config-space scan |
| `msi/` | MSI/MSI-X vector pool and `msidev_register()` |
| `pcie/` | PCIe-specific handling |
| `loader/` | `.cctk` module load/relocate |
| `driver/` | driver table / probe matching |

## Interfaces

- **Exports:** `pci` config helpers, `msidev_register()` (Msix/single-MSI),
  `register_pci_driver()`-style hooks, and the module loader entry used by the
  kmod syscalls.
- **Modules:** every out-of-tree NIC/GPU/storage driver registers here.

## Dependencies

- **Calls into:** `kernel/elf` (module image + tag verify), `cact_mm` (MMIO
  direct-map access), `kernel/energy` (IRQ vectors), `drivers/quirks` (device
  quirk bits via `quirks_for_pci()`).
- **Called by:** `kernel/core` (boot phase B step 10), `proc/sched` (kmod
  syscalls).

## State & gaps

- Enumeration sizes BARs but there is **no BAR/resource re-assignment** — it
  trusts firmware. Modules reach MMIO through the direct map, not their own
  `vmm_map`.
- MSI-X is preferred; the single-MSI fallback path and per-device MSI-X coverage
  across the whole driver set is still maturing (see `ROADMAP.md`).
