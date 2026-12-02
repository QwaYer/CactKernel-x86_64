/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#ifndef EVDEV_H
#define EVDEV_H

#include <stdint.h>

// evdev.h — Linux-compatible event device (/dev/input/eventN).
//
// libinput (and through it wlroots) reads input as a stream of fixed-size
// `struct input_event` records and learns what a device can do from EVIOC*
// queries.  This header defines that on-wire layout and the core query
// constants; the kernel side (evdev.c) owns the devices and the event queues.
//
// The layout is exactly Linux's on x86_64: `struct input_event` is 24 bytes
// (two 64-bit time fields, type, code, 32-bit value).  That size is part of the
// ABI — libinput reads one record per read(2) — so the _Static_assert below
// guards it.

struct input_event {
    uint64_t sec;      // seconds since boot (monotonic), as Linux reports it
    uint64_t usec;     // microseconds
    uint16_t type;     // EV_*
    uint16_t code;     // KEY_*/REL_*/ABS_*/...
    int32_t  value;    // 0/1 press/release, or a delta
};

_Static_assert(sizeof(struct input_event) == 24, "input_event must be 24 bytes");

// Event types.
#define EV_SYN 0x00
#define EV_KEY 0x01
#define EV_REL 0x02
#define EV_ABS 0x03
#define EV_MSC 0x04
#define EV_SW  0x05
#define EV_LED 0x11
#define EV_SND 0x12
#define EV_REP 0x14
#define EV_MAX 0x1f

// EV_SYN codes.
#define SYN_REPORT 0

// EV_REL codes.
#define REL_X     0x00
#define REL_Y     0x01
#define REL_WHEEL 0x08
#define REL_MAX   0x0f

// EV_ABS codes.
#define ABS_X   0x00
#define ABS_Y   0x01
#define ABS_MAX 0x3f

// A subset of EV_KEY codes the keyboard/mouse paths can report explicitly (the
// HID usage table in evdev.c carries the rest as literal numbers).
#define KEY_LEFTCTRL   29
#define KEY_LEFTSHIFT  42
#define KEY_LEFTALT    56
#define KEY_LEFTMETA  125
#define KEY_RIGHTCTRL  97
#define KEY_RIGHTSHIFT 54
#define KEY_RIGHTALT  100
#define KEY_RIGHTMETA 126

#define BTN_LEFT   0x110
#define BTN_RIGHT  0x111
#define BTN_MIDDLE 0x112

// Device identity, returned by EVIOCGID.
struct input_id {
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
};

// Axis description, returned by EVIOCGABS.
struct input_absinfo {
    int32_t value;
    int32_t minimum;
    int32_t maximum;
    int32_t fuzz;
    int32_t flat;
    int32_t resolution;
};

// Input property bits (EVIOCGPROP): none for a plain keyboard.
#define INPUT_PROP_MAX 0x1f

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
