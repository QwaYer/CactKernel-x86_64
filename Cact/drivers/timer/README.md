# drivers/timer — timekeeping and the scheduler tick

Provides the monotonic clock, the periodic scheduler tick, the CMOS wall clock
and the tick counter.

**Language / build:** C · meson directory `Cact/drivers/timer`.

## Responsibility

- **ktime** — the monotonic timebase: TSC (with CPUID `0x15`/`0x16` calibration)
  as primary, the ACPI PM timer as fallback.
- **LAPIC timer** — the periodic scheduler tick (100 Hz) that drives preemption;
  its IDT vector is `0xFE` (`LAPIC_TIMER_VECTOR`).
- **CMOS RTC** — the civil wall clock (`/proc/wallclock`, `statx` timestamps).
- **tick counter** — a monotonic tick count used by timeouts and sleeps.

## Layout

| Path | Role |
|------|------|
| `ktime.c/.h` | TSC/PM-timer timebase, frequency calibration |
| `lapic_timer.c/.h` | LAPIC periodic timer, tick IRQ at vector `0xFE` |
| `rtc.c/.h` | CMOS RTC read (wall clock) |
| `tick.c/.h` | tick counter and helpers |

## Interfaces

- **Exports:** the monotonic/wall accessors, the LAPIC timer setup called from
  `kernel_setup_hardware()`, and the tick hooks the scheduler and `setitimer`
  use.
- **Two-second no-tick watchdog** in `kernel/core` dumps LAPIC state and halts
  loudly if the tick stops.

## Dependencies

- **Calls into:** `drivers/acpi` (PM timer, `iard`/`ARAT`), `proc/sched`
  (sleep/alarm deadlines).
- **Called by:** `kernel/core` (boot phase B, step 6), `proc/sched`,
  `fs/vfs/procfs`.

## State & gaps

- Invariant-TSC handling depends on the CPU/ACPI reporting it; otherwise the
  PM-timer fallback calibrates the TSC.
