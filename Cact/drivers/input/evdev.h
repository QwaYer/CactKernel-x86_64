/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#ifndef EVDEV_H
#define EVDEV_H

#include <stdint.h>
#include "uapi/input.h"

// evdev.h — kernel-internal API for the evdev devices.  The ABI itself
// (struct input_event, EV_*/KEY_*/BTN_*/REL_*/ABS_*, EVIOC*) lives in the
// shared userspace header uapi/input.h; this file adds only the producers the
// USB HID layer calls.

// Register the evdev character devices (/dev/input/eventN).  Called once at
// bring-up from the device bootstrap.
int  evdev_init(void);

// Feed one HID keyboard report.  `keycode`/`prev` are the 6-key arrays of the
// current and previous boot-protocol reports, `modifier`/`prev_mod` their
// modifier bytes.  The function diffs them and emits EV_KEY press/release
// events (plus a trailing SYN_REPORT), so the ASCII/CSI console path in
// usb_hid.c stays exactly as it was.
void evdev_hid_keyboard(const uint8_t keycode[6], const uint8_t prev[6],
                        uint8_t modifier, uint8_t prev_modifier);

// Feed one HID mouse report: relative motion (REL_X/REL_Y), the wheel
// (REL_WHEEL) and the button bits (bit0 left, bit1 right, bit2 middle).
void evdev_hid_mouse(int dx, int dy, uint8_t buttons, int wheel);

// Feed one HID tablet report: absolute position in the 0..32767 the report
// uses (ABS_X/ABS_Y) and the button bits.
void evdev_hid_tablet(uint16_t x, uint16_t y, uint8_t buttons);

#endif
