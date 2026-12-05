# net/wireless — in-kernel 802.11 station engine

The Linux-shaped split for Wi-Fi, with the **mac80211-equivalent in the kernel**:
the Rust crate `cact80211` implements the station engine, and a Wi-Fi driver is
reduced to a **dumb radio**.

**Language / build:** Rust crate `cact80211` · meson directory
`Cact/net/wireless` · C contract header `cact80211.h`.

## Responsibility

- **Scan** (channel walk + probe request), open-system **auth/association**, the
  802.11↔802.3 **datapath**, TK/GTK install, a beacon-loss watchdog and
  **software CCMP/AES-128**.
- Register the netdev **`wlan0`** and the **`/dev/wlan0`** chardev
  (`read()` serves the AP list as text).
- Speak **3-address infrastructure** and **4-address repeater/WDS** data frames
  (A3 = destination, A4 = original source; CCMP AAD authenticates A4). EAPOL
  stays 3-address, as in mac80211.

## Layout

| Path | Role |
|------|------|
| `src/hw.rs`, `src/dev.rs` | hardware/driver binding and the netdev device |
| `src/frame.rs`, `src/control.rs` | 802.11 frame build/parse, control path |
| `src/ccmp.rs`, `src/aes.rs` | software CCMP and AES |
| `src/ffi.rs`, `src/lib.rs` | C ABI and crate root |
| `cact80211.h` | the driver contract (`cact80211_hw`, ops `tx`/`config`/`rx_poll`) |

## Interfaces

- **Exports (ksym, to driver modules):** `cact80211_register`,
  `cact80211_unregister`, `cact80211_rx`.
- **ioctl:** `CACT_WLANCTL_*` (`0x3F00`) on `/dev/wlan0` — scan/BSS list,
  connect/disconnect, repeater/WDS (4-address) on/off, TK/GTK install, EAPOL
  in/out, status.
- **Userspace is the WPA2 supplicant:** `wljoin` (4-way over EAPOL) and `wifid`
  (connection lifecycle, turns on repeater/WDS for a repeater uplink).

## Dependencies

- **Calls into:** `cact_net` (registers `wlan0` as a NIC), `cact_sync`,
  `kernel_rust`.
- **Called by:** the current target radio module — Ralink **RT3070**
  (`rt2800usb`, out-of-tree `.cctk`).

## State & gaps

- **Unverified on hardware**: QEMU has no radio, and the only target so far is the
  RT3070. Legacy 802.11b/g rates only (no HT/A-MPDU); WPA2-CCMP is the only
  cipher (no WPA3/SAE, no TKIP/GCMP); no AP/softAP role and no 802.11s mesh.
