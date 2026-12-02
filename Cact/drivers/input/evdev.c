/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 CactOS Project */

#include "evdev.h"
#include "kernel.h"
#include "klib.h"
#include "task.h"
#include "validate.h"
#include "devfs.h"
#include "tick.h"

extern void sched_sleep_ticks(uint32_t ticks);

#ifndef EINTR
#define EINTR 4
#endif

// evdev.c — Linux-compatible event devices.
//
// libinput reads a device as a stream of `struct input_event` records on
// /dev/input/eventN and enumerates its capabilities with EVIOC* ioctls.  This
// file owns:
//
//   * the event queues and the record layout (one SPSC ring per device, the
//     same lock-free shape keyboard.c/mouse.c use: the HID report handler
//     pushes, a process-context reader pops);
//   * the HID-usage → Linux KEY_* mapping, so the producers only have to
//     report "which usages are down" and the ASCII path is left alone;
//   * the character devices (read + EVIOC*), registered through devfs.
//
// Three devices, matching what the USB HID layer can produce:
//   /dev/input/event0 — keyboard  (EV_KEY)
//   /dev/input/event1 — mouse     (EV_REL + EV_KEY/BTN)
//   /dev/input/event2 — tablet    (EV_ABS + EV_KEY/BTN)
//
// poll(2) readiness (libinput drives its devices through epoll) is the next
// stage; until then reads block, which is enough to exercise them.

// ── HID usage → Linux keycode ──────────────────────────────────────────────
// The boot-protocol keyboard report carries HID usage IDs (0x04 = 'a', …).
// This is Linux's table (drivers/hid/hid-input.c, hid_keyboard[]), with its
// `unk` sentinel folded to 0 so an unmapped usage is simply skipped.
static const uint8_t hid_keyboard[256] = {
    0,   0,   0,   0,  30,  48,  46,  32,  18,  33,  34,  35,  23,  36,  37,  38,
   50,  49,  24,  25,  16,  19,  31,  20,  22,  47,  17,  45,  21,  44,   2,   3,
    4,   5,   6,   7,   8,   9,  10,  11,  28,   1,  14,  15,  57,  12,  13,  26,
   27,  43,  43,  39,  40,  41,  51,  52,  53,  58,  59,  60,  61,  62,  63,  64,
   65,  66,  67,  68,  87,  88,  99,  70, 119, 110, 102, 104, 111, 107, 109, 106,
  105, 108, 103,  69,  98,  55,  74,  78,  96,  79,  80,  81,  75,  76,  77,  71,
   72,  73,  82,  83,  86, 127, 116, 117, 183, 184, 185, 186, 187, 188, 189, 190,
  191, 192, 193, 194, 134, 138, 130, 132, 128, 129, 131, 137, 133, 135, 136, 113,
  115, 114,   0,   0,   0, 121,   0,  89,  93, 124,  92,  94,  95,   0,   0,   0,
  122, 123,  90,  91,  85,   0,   0,   0,   0,   0,   0,   0, 111,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0, 179, 180,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0, 111,   0,   0,   0,   0,   0,   0,   0,
   29,  42,  56, 125,  97,  54, 100, 126, 164, 166, 165, 163, 161, 115, 114, 113,
  150, 158, 159, 128, 136, 177, 178, 176, 142, 152, 173, 140,   0,   0,   0,   0,
};

// HID modifier bit → KEY_* code, in report-byte order.
static const struct { uint8_t bit; uint8_t code; } hid_mods[8] = {
    { 0x01, KEY_LEFTCTRL  }, { 0x02, KEY_LEFTSHIFT }, { 0x04, KEY_LEFTALT  }, { 0x08, KEY_LEFTMETA  },
    { 0x10, KEY_RIGHTCTRL }, { 0x20, KEY_RIGHTSHIFT}, { 0x40, KEY_RIGHTALT }, { 0x80, KEY_RIGHTMETA },
};

// Mouse button bit → BTN_* code (bit0 left, bit1 right, bit2 middle).
static const uint16_t btn_codes[3] = { BTN_LEFT, BTN_RIGHT, BTN_MIDDLE };

// ── Device ─────────────────────────────────────────────────────────────────
#define EVDEV_BUF 256                       /* events; 256 × 24 B = 6 KiB */
#define EVDEV_KEYBITS ((0x2ff / 8) + 1)     /* KEY_MAX = 0x2ff → 96 bytes */
#define EVDEV_EVBITS  ((EV_MAX  / 8) + 1)
#define EVDEV_RELBITS ((REL_MAX / 8) + 1)
#define EVDEV_ABSBITS ((ABS_MAX / 8) + 1)
#define EVDEV_PROPBITS ((INPUT_PROP_MAX / 8) + 1)
#define EVDEV_ABS_MAX 32767                 /* HID tablet reports 0..32767 */

typedef struct evdev_dev {
    struct input_event buf[EVDEV_BUF];
    volatile uint32_t  wr, rd;

    char     name[64];
    uint16_t bustype, vendor, product, version;

    uint8_t  btn_state;                     /* last button bits, for edge events */
    struct input_absinfo abs[ABS_MAX + 1];  /* per-axis description + current value */

    uint8_t  evbits[EVDEV_EVBITS];
    uint8_t  keybits[EVDEV_KEYBITS];
    uint8_t  relbits[EVDEV_RELBITS];
    uint8_t  absbits[EVDEV_ABSBITS];
    uint8_t  propbits[EVDEV_PROPBITS];
} evdev_dev_t;

static evdev_dev_t evdev_kbd;
static evdev_dev_t evdev_mouse;
static evdev_dev_t evdev_tablet;

// The only producer is the HID report handler; the consumer is a process doing
// read(2).  Push is lock-free: the writer never touches `rd` except to test it,
// and the barrier orders the record before the index.
static void evdev_push(evdev_dev_t *d, uint16_t type, uint16_t code, int32_t value) {
    uint32_t next = (d->wr + 1) % EVDEV_BUF;
    if (next == d->rd) return;              /* full: drop (never block the IRQ) */

    uint32_t t = timer_ticks_get();
    struct input_event *e = &d->buf[d->wr];
    e->sec  = t / 100;                      /* timer runs at 100 Hz */
    e->usec = (uint32_t)(t % 100) * 10000;
    e->type  = type;
    e->code  = code;
    e->value = value;
    __asm__ __volatile__("" ::: "memory");
    d->wr = next;
}

static void setbit(uint8_t *bits, uint32_t n) { bits[n / 8] |= (uint8_t)(1u << (n % 8)); }

// Emit button edges against the device's last state; returns 1 if anything
// changed.
static int evdev_buttons(evdev_dev_t *d, uint8_t buttons) {
    int changed = 0;
    for (int i = 0; i < 3; i++) {
        int now = (buttons >> i) & 1;
        int was = (d->btn_state >> i) & 1;
        if (now != was) { evdev_push(d, EV_KEY, btn_codes[i], now); changed = 1; }
    }
    d->btn_state = buttons & 0x07;
    return changed;
}

void evdev_hid_keyboard(const uint8_t keycode[6], const uint8_t prev[6],
                        uint8_t modifier, uint8_t prev_modifier) {
    evdev_dev_t *d = &evdev_kbd;
    int changed = 0;

    /* Releases first, then presses (so a rollover report reads in order). */
    for (int i = 0; i < 6; i++) {
        uint8_t u = prev[i];
        if (!u) continue;
        int held = 0;
        for (int j = 0; j < 6; j++) if (keycode[j] == u) { held = 1; break; }
        if (held) continue;
        uint8_t kc = hid_keyboard[u];
        if (kc) { evdev_push(d, EV_KEY, kc, 0); changed = 1; }
    }
    for (int i = 0; i < 6; i++) {
        uint8_t u = keycode[i];
        if (!u) continue;
        int held = 0;
        for (int j = 0; j < 6; j++) if (prev[j] == u) { held = 1; break; }
        if (held) continue;
        uint8_t kc = hid_keyboard[u];
        if (kc) { evdev_push(d, EV_KEY, kc, 1); changed = 1; }
    }
    for (unsigned i = 0; i < 8; i++) {
        int now = (modifier      & hid_mods[i].bit) ? 1 : 0;
        int was = (prev_modifier & hid_mods[i].bit) ? 1 : 0;
        if (now != was) { evdev_push(d, EV_KEY, hid_mods[i].code, now); changed = 1; }
    }

    if (changed) evdev_push(d, EV_SYN, SYN_REPORT, 0);
}

void evdev_hid_mouse(int dx, int dy, uint8_t buttons, int wheel) {
    evdev_dev_t *d = &evdev_mouse;
    int changed = 0;

    if (dx)    { evdev_push(d, EV_REL, REL_X,     dx);    changed = 1; }
    if (dy)    { evdev_push(d, EV_REL, REL_Y,     dy);    changed = 1; }
    if (wheel) { evdev_push(d, EV_REL, REL_WHEEL, wheel); changed = 1; }
    changed |= evdev_buttons(d, buttons);

    if (changed) evdev_push(d, EV_SYN, SYN_REPORT, 0);
}

void evdev_hid_tablet(uint16_t x, uint16_t y, uint8_t buttons) {
    evdev_dev_t *d = &evdev_tablet;
    int changed = 0;

    if (x != (uint16_t)d->abs[ABS_X].value) {
        d->abs[ABS_X].value = x;
        evdev_push(d, EV_ABS, ABS_X, x);
        changed = 1;
    }
    if (y != (uint16_t)d->abs[ABS_Y].value) {
        d->abs[ABS_Y].value = y;
        evdev_push(d, EV_ABS, ABS_Y, y);
        changed = 1;
    }
    changed |= evdev_buttons(d, buttons);

    if (changed) evdev_push(d, EV_SYN, SYN_REPORT, 0);
}

// ── Capability-query ioctls ────────────────────────────────────────────────
// Real Linux _IOC encoding (as the DRM uapi does), so the numbers libinput
// sends match ours without a shared header.  sys_ioctl forwards the whole
// 0x8000_xxxx family to the node's ioctl, so nothing else intercepts them.
#define EVDEV_IOC_NRBITS   8
#define EVDEV_IOC_TYPEBITS 8
#define EVDEV_IOC_SIZEBITS 14
#define EVDEV_IOC_NRSHIFT   0
#define EVDEV_IOC_TYPESHIFT (EVDEV_IOC_NRSHIFT + EVDEV_IOC_NRBITS)
#define EVDEV_IOC_SIZESHIFT (EVDEV_IOC_TYPESHIFT + EVDEV_IOC_TYPEBITS)
#define EVDEV_IOC_DIRSHIFT  (EVDEV_IOC_SIZESHIFT + EVDEV_IOC_SIZEBITS)
#define EVDEV_IOC_NONE  0U
#define EVDEV_IOC_WRITE 1U
#define EVDEV_IOC_READ  2U
#define EVDEV_IOC(dir, type, nr, size) \
    (((dir) << EVDEV_IOC_DIRSHIFT) | ((type) << EVDEV_IOC_TYPESHIFT) | \
     ((nr) << EVDEV_IOC_NRSHIFT) | ((size) << EVDEV_IOC_SIZESHIFT))
#define EVDEV_IOC_TYPE(cmd) (((cmd) >> EVDEV_IOC_TYPESHIFT) & ((1 << EVDEV_IOC_TYPEBITS) - 1))
#define EVDEV_IOC_NR(cmd)   (((cmd) >> EVDEV_IOC_NRSHIFT)   & ((1 << EVDEV_IOC_NRBITS) - 1))
#define EVDEV_IOC_SIZE(cmd) (((cmd) >> EVDEV_IOC_SIZESHIFT) & ((1 << EVDEV_IOC_SIZEBITS) - 1))
#define EVDEV_IOC_TYPE_E 'E'

static int copy_out_str(void *arg, uint32_t size, const char *s) {
    if (!size || !validate_user_ptr(arg, size)) return -1;
    uint32_t n = (uint32_t)strlen(s);
    if (n >= size) n = size - 1;
    memcpy(arg, s, n);
    ((char *)arg)[n] = '\0';
    return (int)(n + 1);
}

// Copy up to `size` bytes of a bit array; a NULL source means all-zero.  The
// tail the caller asked for but we do not have is zeroed, as Linux does.
static int copy_out_bits(void *arg, uint32_t size, const uint8_t *src, uint32_t srclen) {
    if (!validate_user_ptr(arg, size)) return -1;
    uint32_t n = src && size < srclen ? size : (src ? srclen : 0);
    if (n) memcpy(arg, src, n);
    if (size > n) memset((char *)arg + n, 0, size - n);
    return 0;
}

static const uint8_t *ev_bits(const evdev_dev_t *d, uint8_t ev, uint32_t *len) {
    switch (ev) {
        case 0:      *len = sizeof d->evbits;  return d->evbits;
        case EV_KEY: *len = sizeof d->keybits; return d->keybits;
        case EV_REL: *len = sizeof d->relbits; return d->relbits;
        case EV_ABS: *len = sizeof d->absbits; return d->absbits;
        default:     *len = 0;                 return 0;
    }
}

static int evdev_ioctl_dev(evdev_dev_t *d, uint32_t cmd, void *arg) {
    if (EVDEV_IOC_TYPE(cmd) != EVDEV_IOC_TYPE_E) return -1;
    uint32_t nr = EVDEV_IOC_NR(cmd);
    uint32_t sz = EVDEV_IOC_SIZE(cmd);

    switch (nr) {
        case 0x01: {                                    /* EVIOCGVERSION */
            int v = (1 << 16) | (0 << 8) | 1;           /* 1.0.1 */
            if (!validate_user_ptr(arg, sizeof v)) return -1;
            memcpy(arg, &v, sizeof v);
            return 0;
        }
        case 0x02: {                                    /* EVIOCGID */
            struct input_id id = { d->bustype, d->vendor, d->product, d->version };
            if (!validate_user_ptr(arg, sizeof id)) return -1;
            memcpy(arg, &id, sizeof id);
            return 0;
        }
        case 0x06: return copy_out_str(arg, sz, d->name);   /* EVIOCGNAME */
        case 0x07: return copy_out_str(arg, sz, "");        /* EVIOCGPHYS */
        case 0x08: return copy_out_str(arg, sz, "");        /* EVIOCGUNIQ */
        case 0x09: return copy_out_bits(arg, sz, d->propbits, sizeof d->propbits); /* EVIOCGPROP */
        case 0x18:                                               /* EVIOCGKEY: current state */
        case 0x19: case 0x1a: case 0x1b:                         /* LED / SND / SW: none */
            return copy_out_bits(arg, sz, 0, 0);
        case 0x90: return 0;                            /* EVIOCGRAB: single reader already */
        case 0x91: return 0;                            /* EVIOCREVOKE */
        default:
            break;
    }
    if (nr >= 0x20 && nr < 0x40) {                      /* EVIOCGBIT(ev, len) */
        uint32_t len = 0;
        const uint8_t *src = ev_bits(d, (uint8_t)(nr - 0x20), &len);
        return copy_out_bits(arg, sz, src, len);
    }
    if (nr >= 0x40 && nr < 0x80) {                      /* EVIOCGABS(abs) */
        uint32_t ax = nr - 0x40;
        if (ax > ABS_MAX) return -1;
        if (!validate_user_ptr(arg, sizeof(struct input_absinfo))) return -1;
        memcpy(arg, &d->abs[ax], sizeof(struct input_absinfo));
        return 0;
    }
    return -1;
}

// ── Character-device driver ────────────────────────────────────────────────
static int _evdev_read(void *p, uint64_t off, uint32_t size, char *buf) {
    (void)off;
    evdev_dev_t *d = (evdev_dev_t *)p;
    const uint32_t esz = (uint32_t)sizeof(struct input_event);
    if (size < esz) return -1;

    uint32_t done = 0;
    while (done + esz <= size) {
        if (d->rd == d->wr) {
            if (done) break;                            /* return the batch we have */
            if (task_signal_pending_current() & ~(SIGCHLD | SIGWINCH))
                return -EINTR;
            sched_sleep_ticks(1);
            continue;
        }
        __asm__ __volatile__("" ::: "memory");
        memcpy(buf + done, &d->buf[d->rd], esz);
        d->rd = (d->rd + 1) % EVDEV_BUF;
        done += esz;
    }
    return (int)done;
}

static int _evdev_ioctl(void *p, uint32_t cmd, void *arg) {
    return evdev_ioctl_dev((evdev_dev_t *)p, cmd, arg);
}

static devfs_driver_t drv_evdev = { .read = _evdev_read, .ioctl = _evdev_ioctl };

// ── poll(2) readiness ──────────────────────────────────────────────────────
// libinput drives every device through epoll, which learns readiness from the
// node's poll op (Cact/fs/epoll/epoll.c calls poll_file_vfs).  devfs's own ops
// table has no poll, so the evdev nodes carry their own: read/ioctl delegate to
// the same driver through node->priv, and poll reports POLLIN while the ring
// holds events (POLLOUT is always set — the device accepts no writes but must
// not claim a spurious error).
#define EVDEV_POLLIN  0x001
#define EVDEV_POLLOUT 0x004

static evdev_dev_t *evdev_of(struct vfs_node *node) {
    devfs_entry_t *e = (devfs_entry_t *)node->priv;
    return e ? (evdev_dev_t *)e->drv_priv : 0;
}
static int _ev_read(struct vfs_node *node, uint64_t off, uint32_t size, char *buf) {
    return _evdev_read(evdev_of(node), off, size, buf);
}
static int _ev_write(struct vfs_node *node, uint64_t off, uint32_t size, char *buf) {
    (void)node; (void)off; (void)size; (void)buf;
    return -1;                                   /* event devices are read-only */
}
static int _ev_ioctl(struct vfs_node *node, uint32_t cmd, void *arg) {
    return _evdev_ioctl(evdev_of(node), cmd, arg);
}
static int _ev_poll(struct vfs_node *node, uint32_t events) {
    evdev_dev_t *d = evdev_of(node);
    int rev = 0;
    if (!d) return 0;
    if ((events & EVDEV_POLLIN) && d->rd != d->wr) rev |= EVDEV_POLLIN;
    if (events & EVDEV_POLLOUT) rev |= EVDEV_POLLOUT;
    return rev;
}
static vfs_ops_t evdev_ops = {
    .read = _ev_read, .write = _ev_write, .ioctl = _ev_ioctl, .poll = _ev_poll,
};

// Common device bring-up: identity plus the event-type bit every device has.
static void dev_common(evdev_dev_t *d, const char *name, uint16_t product) {
    memset(d, 0, sizeof *d);
    strcpy(d->name, name);
    d->bustype = 0x03;                                  /* BUS_USB */
    d->vendor  = 0x0001;
    d->product = product;
    setbit(d->evbits, EV_SYN);
}

static void dev_keyboard(evdev_dev_t *d) {
    dev_common(d, "CactOS USB Keyboard", 0x0001);
    setbit(d->evbits, EV_KEY);
    for (uint32_t u = 0; u < 256; u++) {
        uint8_t kc = hid_keyboard[u];
        if (kc) setbit(d->keybits, kc);
    }
    for (unsigned i = 0; i < 8; i++) setbit(d->keybits, hid_mods[i].code);
}

static void dev_pointer(evdev_dev_t *d, const char *name, uint16_t product) {
    dev_common(d, name, product);
    setbit(d->evbits, EV_KEY);
    for (unsigned i = 0; i < 3; i++) setbit(d->keybits, btn_codes[i]);
}

static void dev_mouse(evdev_dev_t *d) {
    dev_pointer(d, "CactOS USB Mouse", 0x0002);
    setbit(d->evbits, EV_REL);
    setbit(d->relbits, REL_X);
    setbit(d->relbits, REL_Y);
    setbit(d->relbits, REL_WHEEL);
}

static void dev_tablet(evdev_dev_t *d) {
    dev_pointer(d, "CactOS USB Tablet", 0x0003);
    setbit(d->evbits, EV_ABS);
    setbit(d->absbits, ABS_X);
    setbit(d->absbits, ABS_Y);
    for (unsigned ax = ABS_X; ax <= ABS_Y; ax++) {
        d->abs[ax].minimum = 0;
        d->abs[ax].maximum = EVDEV_ABS_MAX;
    }
}

int evdev_init(void) {
    dev_keyboard(&evdev_kbd);
    dev_mouse(&evdev_mouse);
    dev_tablet(&evdev_tablet);

    devfs_entry_t *e0 = register_chrdev("input/event0", DEVFS_F_CHAR, &drv_evdev, &evdev_kbd);
    devfs_entry_t *e1 = register_chrdev("input/event1", DEVFS_F_CHAR, &drv_evdev, &evdev_mouse);
    devfs_entry_t *e2 = register_chrdev("input/event2", DEVFS_F_CHAR, &drv_evdev, &evdev_tablet);
    if (!e0 || !e1 || !e2) {
        pr_warn("evdev: could not register /dev/input/eventN");
        return -1;
    }

    // Swap in the poll-capable ops (devfs installed its own table, which has no
    // .poll) so epoll on an event fd reports readiness.
    e0->node.ops = &evdev_ops;
    e1->node.ops = &evdev_ops;
    e2->node.ops = &evdev_ops;

    pr_info("%s: /dev/input/event0..2 (keyboard, mouse, tablet) ready\n", "evdev");
    return 0;
}
