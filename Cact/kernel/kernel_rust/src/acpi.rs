// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Safe wrappers for the ACPI services the energy governor calls: table
//! availability, the `_CST` C-state probe, and the ACPICA table lookup.

use crate::sys;

/// Whether the firmware provided usable ACPI tables.
pub fn available() -> bool {
    // SAFETY: a value-only helper; no pointers cross.
    unsafe { sys::acpi_available() != 0 }
}

/// Read the platform's `_CST` package and publish C-state characteristics
/// (`acpi_cstates_probe`).  The probe calls back into the caller's
/// `energy_cstate_configure`.
pub fn cstates_probe() {
    // SAFETY: runs single-threaded at boot, after ACPI is initialised.
    unsafe { sys::acpi_cstates_probe() };
}

/// ACPICA `AcpiGetTable`: fetch instance `instance` of the table named by the
/// NUL-terminated `signature` into `out_table`.  Returns `0` (`AE_OK`) on
/// success and writes the raw table pointer.
pub fn get_table(signature: *const u8, instance: u32, out_table: *mut *mut u8) -> u32 {
    // SAFETY: `signature` is NUL-terminated and `out_table` a live out-pointer.
    unsafe { sys::AcpiGetTable(signature, instance, out_table) }
}
