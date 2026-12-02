/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#ifndef CACT_INPUT_H
#define CACT_INPUT_H

/*
 * input.h — CactOS input (evdev) UAPI.
 *
 * This is CactOS's own input ABI header: the kernel's /dev/input/eventN devices
 * and the userspace consumers (libevdev, libinput) both speak the evdev wire
 * protocol, and this file is the one place its layout and ioctls are written
 * down.  Ports include it directly (via -isystem) and never take a Linux headers
 * package.
 *
 * The struct layouts are part of the ABI: libevdev reads `struct input_event`
 * one record per read(2), so sizeof(struct input_event) must stay 24 bytes on
 * x86_64.  The event codes themselves live in input-event-codes.h.
 */

#include <stdint.h>
#include <stddef.h>   /* size_t: the ABI's name/_n helpers take it (freestanding-safe) */
#include "input-event-codes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ioctl encoding (Linux _IOC layout; self-contained so the header needs no
 * <sys/ioctl.h> and the kernel can include it too). */
#ifndef _IOC
#define _IOC_NRBITS   8
#define _IOC_TYPEBITS 8
#define _IOC_SIZEBITS 14
#define _IOC_DIRBITS  2
#define _IOC_NRSHIFT   0
#define _IOC_TYPESHIFT (_IOC_NRSHIFT + _IOC_NRBITS)
#define _IOC_SIZESHIFT (_IOC_TYPESHIFT + _IOC_TYPEBITS)
#define _IOC_DIRSHIFT  (_IOC_SIZESHIFT + _IOC_SIZEBITS)
#define _IOC_NONE  0U
#define _IOC_WRITE 1U
#define _IOC_READ  2U
#define _IOC(dir, type, nr, size) \
    (((dir) << _IOC_DIRSHIFT) | ((type) << _IOC_TYPESHIFT) | \
     ((nr) << _IOC_NRSHIFT) | ((size) << _IOC_SIZESHIFT))
#define _IOC_TYPECHECK(t) (sizeof(t))
#define _IO(type, nr)       _IOC(_IOC_NONE, (type), (nr), 0)
#define _IOR(type, nr, s)   _IOC(_IOC_READ, (type), (nr), (_IOC_TYPECHECK(s)))
#define _IOW(type, nr, s)   _IOC(_IOC_WRITE, (type), (nr), (_IOC_TYPECHECK(s)))
#define _IOWR(type, nr, s)  _IOC(_IOC_READ | _IOC_WRITE, (type), (nr), (_IOC_TYPECHECK(s)))
#define _IOC_DIR(nr)  (((nr) >> _IOC_DIRSHIFT)  & ((1 << _IOC_DIRBITS) - 1))
#define _IOC_TYPE(nr) (((nr) >> _IOC_TYPESHIFT) & ((1 << _IOC_TYPEBITS) - 1))
#define _IOC_NR(nr)   (((nr) >> _IOC_NRSHIFT)   & ((1 << _IOC_NRBITS) - 1))
#define _IOC_SIZE(nr) (((nr) >> _IOC_SIZESHIFT) & ((1 << _IOC_SIZEBITS) - 1))
#endif

/*
 * The event record.  The two 64-bit time fields are named so both the kernel
 * (which fills them from its monotonic tick) and libevdev (which reads
 * ev->input_event_sec) agree without a struct timeval hop.
 */
struct input_event {
    uint64_t input_event_sec;
    uint64_t input_event_usec;
    uint16_t type;
    uint16_t code;
    int32_t  value;
};

#define EV_VERSION 0x010001

struct input_id {
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
};

struct input_absinfo {
    int32_t value;
    int32_t minimum;
    int32_t maximum;
    int32_t fuzz;
    int32_t flat;
    int32_t resolution;
};

/* EVIOCGKEYCODE_V2 / EVIOCSKEYCODE_V2 */
#define INPUT_KEYMAP_BY_INDEX (1 << 0)

struct input_keymap_entry {
    uint8_t  flags;
    uint8_t  len;
    uint16_t index;
    uint32_t keycode;
    uint8_t  scancode[32];
};

/* EVIOCGMASK / EVIOCSMASK */
struct input_mask {
    uint32_t type;
    uint32_t codes_size;
    uint64_t codes_ptr;
};

/*
 * Force-feedback effect structures (needed by EVIOCSFF and by libevdev's FF
 * API).  Layout is the evdev ABI.
 */
struct ff_replay {
    uint16_t length;
    uint16_t delay;
};

struct ff_trigger {
    uint16_t button;
    uint16_t interval;
};

struct ff_envelope {
    uint16_t attack_length;
    uint16_t attack_level;
    uint16_t fade_length;
    uint16_t fade_level;
};

struct ff_constant_effect {
    int16_t level;
    struct ff_envelope envelope;
};

struct ff_ramp_effect {
    int16_t start_level;
    int16_t end_level;
    struct ff_envelope envelope;
};

struct ff_condition_effect {
    uint16_t right_saturation;
    uint16_t left_saturation;
    int16_t  right_coeff;
    int16_t  left_coeff;
    uint16_t deadband;
    int16_t  center;
};

struct ff_periodic_effect {
    uint16_t waveform;
    uint16_t period;
    int16_t  magnitude;
    int16_t  offset;
    uint16_t phase;
    struct ff_envelope envelope;
    uint32_t custom_len;
    int16_t *custom_data;
};

struct ff_rumble_effect {
    uint16_t strong_magnitude;
    uint16_t weak_magnitude;
};

struct ff_haptic_effect {
    uint16_t hid_usage;
    uint16_t vendor_id;
    uint8_t  vendor_waveform_page;
    uint16_t intensity;
    uint16_t repeat_count;
    uint16_t retrigger_period;
};

struct ff_effect {
    uint16_t type;
    int16_t  id;
    uint16_t direction;
    struct ff_trigger trigger;
    struct ff_replay replay;
    union {
        struct ff_constant_effect  constant;
        struct ff_ramp_effect      ramp;
        struct ff_periodic_effect  periodic;
        struct ff_condition_effect condition[2];
        struct ff_rumble_effect    rumble;
        struct ff_haptic_effect    haptic;
    } u;
};

#define FF_CNT (FF_MAX + 1)

#define EVIOCGVERSION       _IOR('E', 0x01, int)                 /* driver version */
#define EVIOCGID            _IOR('E', 0x02, struct input_id)     /* device id */
#define EVIOCGREP           _IOR('E', 0x03, unsigned int[2])     /* repeat settings */
#define EVIOCSREP           _IOW('E', 0x03, unsigned int[2])
#define EVIOCGKEYCODE       _IOR('E', 0x04, unsigned int[2])
#define EVIOCGKEYCODE_V2    _IOR('E', 0x04, struct input_keymap_entry)
#define EVIOCSKEYCODE       _IOW('E', 0x04, unsigned int[2])
#define EVIOCSKEYCODE_V2    _IOW('E', 0x04, struct input_keymap_entry)
#define EVIOCGNAME(len)     _IOC(_IOC_READ, 'E', 0x06, len)      /* device name */
#define EVIOCGPHYS(len)     _IOC(_IOC_READ, 'E', 0x07, len)      /* physical location */
#define EVIOCGUNIQ(len)     _IOC(_IOC_READ, 'E', 0x08, len)      /* unique id */
#define EVIOCGPROP(len)     _IOC(_IOC_READ, 'E', 0x09, len)      /* device properties */
#define EVIOCGMTSLOTS(len)  _IOC(_IOC_READ, 'E', 0x0a, len)
#define EVIOCGKEY(len)      _IOC(_IOC_READ, 'E', 0x18, len)      /* global key state */
#define EVIOCGLED(len)      _IOC(_IOC_READ, 'E', 0x19, len)
#define EVIOCGSND(len)      _IOC(_IOC_READ, 'E', 0x1a, len)
#define EVIOCGSW(len)       _IOC(_IOC_READ, 'E', 0x1b, len)
#define EVIOCGBIT(ev, len)  _IOC(_IOC_READ, 'E', 0x20 + (ev), len)
#define EVIOCGABS(abs)      _IOR('E', 0x40 + (abs), struct input_absinfo)
#define EVIOCSABS(abs)      _IOW('E', 0xc0 + (abs), struct input_absinfo)
#define EVIOCSFF            _IOW('E', 0x80, struct ff_effect)
#define EVIOCRMFF           _IOW('E', 0x81, int)
#define EVIOCGEFFECTS       _IOR('E', 0x84, int)
#define EVIOCGRAB           _IOW('E', 0x90, int)                 /* grab/release */
#define EVIOCREVOKE         _IOW('E', 0x91, int)
#define EVIOCGMASK          _IOR('E', 0x92, struct input_mask)
#define EVIOCSMASK          _IOW('E', 0x93, struct input_mask)
#define EVIOCSCLOCKID       _IOW('E', 0xa0, int)

#ifdef __cplusplus
}
#endif

#endif /* CACT_INPUT_H */
