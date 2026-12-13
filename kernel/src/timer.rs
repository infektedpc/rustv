//! SBI timer: the `time` CSR plus the SBI TIME extension.
//!
//! QEMU `virt` timebase is 10 MHz (the DTB `timebase-frequency`);
//! one tick is 10 ms, so 100 ticks is exactly 1000 ms. The tick
//! count is the only clock M2 has; M3's scheduler builds on it.

use core::sync::atomic::{AtomicU64, Ordering};

use rustv_hal::sbi;

/// Timer timebase on QEMU `virt` (cycles per second).
pub const TIMEBASE_HZ: u64 = 10_000_000;
/// Milliseconds per tick.
pub const TICK_INTERVAL_MS: u64 = 10;

/// Cycles per tick: `TIMEBASE_HZ * 10 ms` = 100_000.
pub const fn tick_interval_cycles() -> u64 {
    TIMEBASE_HZ * TICK_INTERVAL_MS / 1000
}

/// Deadline one tick after `after`.
pub const fn next_tick(after: u64) -> u64 {
    after + tick_interval_cycles()
}

/// Milliseconds for a tick count.
pub const fn ticks_to_ms(ticks: u64) -> u64 {
    ticks * TICK_INTERVAL_MS
}

/// Ticks per hart (each hart counts its own timer interrupts).
/// The kernel's uptime clock is hart 0's counter: a single
/// authoritative clock, so `uptime` does not advance 4x under
/// `-smp 4` when every hart ticks at 10 ms.
static TICKS_PER_HART: [AtomicU64; crate::tasks::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::tasks::MAX_HARTS];

/// Ticks on `hart` since boot.
pub fn ticks_on(hart: usize) -> u64 {
    if hart < crate::tasks::MAX_HARTS {
        TICKS_PER_HART[hart].load(Ordering::Relaxed)
    } else {
        0
    }
}

/// Ticks since boot (the kernel's uptime clock: hart 0's ticks,
/// 10 ms each).
pub fn ticks() -> u64 {
    ticks_on(0)
}

/// Deadline of the next programmed tick, per hart (for
/// drift-free re-arm). A single global deadline was an M2
/// shape: with one timer per hart, each hart anchors its own
/// re-arm on its own previous deadline.
static NEXT_DEADLINE: [AtomicU64; crate::tasks::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::tasks::MAX_HARTS];

/// The programmed deadline for `hart`'s next tick (0 when
/// never armed). Exposed for the M5 diag dump (`diag.rs`):
/// comparing it with `read_time()` is how an on-box boot
/// tells "timer programmed but never fired" apart from
/// "timer never programmed".
pub fn deadline_on(hart: usize) -> u64 {
    if hart < crate::tasks::MAX_HARTS {
        NEXT_DEADLINE[hart].load(Ordering::Relaxed)
    } else {
        0
    }
}

/// Read the `time` CSR. On the host there is no CSR: returns 0,
/// so host tests can exercise the arithmetic around it.
/// The asm lives in the HAL (`rustv_hal::csr::read_time`); this
/// is the kernel's thin re-export of it.
pub fn read_time() -> u64 {
    rustv_hal::csr::read_time()
}

/// Program the first timer interrupt for `hart`, one tick from
/// now. Returns the SBI error (0 on success).
pub fn arm_first(hart: usize) -> i64 {
    if hart >= crate::tasks::MAX_HARTS {
        return sbi::SBI_ERR_INVALID_PARAM;
    }
    let deadline = next_tick(read_time());
    NEXT_DEADLINE[hart].store(deadline, Ordering::Relaxed);
    let (err, _) = sbi::sbi_set_timer(deadline);
    err
}

/// Re-arm `hart`'s timer for the next tick, anchored on that
/// hart's previous deadline so the rate does not drift; if the
/// deadline already passed (the handler ran late), arm one
/// interval from now instead.
pub fn rearm(hart: usize) {
    if hart >= crate::tasks::MAX_HARTS {
        return;
    }
    let prev = NEXT_DEADLINE[hart].load(Ordering::Relaxed);
    let next = next_tick(prev);
    let now = read_time();
    let target = if next > now { next } else { next_tick(now) };
    NEXT_DEADLINE[hart].store(target, Ordering::Relaxed);
    let _ = sbi::sbi_set_timer(target);
}

/// The timer trap on `hart`: count the tick (this hart's
/// counter only — the uptime clock is hart 0's), re-arm, and
/// print the uptime line every 100 of this hart's ticks. Runs
/// with SIE off (rule 1) — it never enables interrupts itself;
/// `sret` restores them from the frame's SPIE bit on return to
/// the idle loop.
///
/// M8: hart 0's tick also runs the network poll (drain RX,
/// drive DHCP/ping timers, transmit) — the poll lives in
/// `netstack`, one lock, no re-entry, and the lease line
/// prints after that lock drops.
pub fn on_tick(hart: usize) {
    if hart >= crate::tasks::MAX_HARTS {
        return;
    }
    let tick = TICKS_PER_HART[hart].fetch_add(1, Ordering::Relaxed) + 1;
    rearm(hart);
    crate::netstack::poll_tick(hart);
    // Diag builds only: first tick per hart proves its timer
    // actually fired (the M5 question), and hart 0's 100th
    // tick summarises every hart's count, so a secondary
    // stuck at 0 shows up in the boot log without waiting
    // for a human to count uptime lines.
    #[cfg(feature = "diag-m5")]
    {
        if tick == 1 {
            crate::diag::dump_here(hart, "first-tick");
        }
        if hart == 0 && tick == 100 {
            crate::diag::print_tick_summary();
        }
    }
    if tick.is_multiple_of(100) {
        crate::println!(
            "riscv: hart {} uptime {} ticks ({} ms)",
            hart,
            tick,
            ticks_to_ms(tick)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_math_is_10ms_at_10mhz() {
        assert_eq!(TIMEBASE_HZ, 10_000_000);
        assert_eq!(tick_interval_cycles(), 100_000);
        assert_eq!(next_tick(1_000_000), 1_100_000);
        assert_eq!(ticks_to_ms(100), 1000);
        assert_eq!(ticks_to_ms(0), 0);
        assert_eq!(ticks_to_ms(1), 10);
    }

    #[test]
    fn tick_counters_start_at_zero() {
        // The counters are plain atomics; a fresh kernel starts
        // at zero and only the trap handler increments them.
        // The uptime clock is hart 0's counter.
        assert_eq!(ticks(), 0);
        assert_eq!(ticks_on(0), 0);
        assert_eq!(ticks_on(1), 0);
        assert_eq!(ticks_on(7), 0);
        assert_eq!(ticks_on(8), 0, "out of range reads as 0");
    }

    #[test]
    fn deadline_on_rejects_out_of_range_and_arm_first_programs_it() {
        // Out-of-range harts always read as 0. An in-range
        // hart must NOT be asserted fresh at 0: the deadline
        // table is process-global and tests run in parallel —
        // arm_first_rejects_an_out_of_range_hart arms hart 0
        // first, which is exactly how this test failed before
        // (deadline_on(0) was 100_000, not 0).
        assert_eq!(deadline_on(8), 0, "out of range reads as 0");
        assert_eq!(deadline_on(usize::MAX), 0, "out of range reads as 0");
        // Hart 7 is armed by no other test: arming it programs
        // one tick from now (host time is 0, so 100_000).
        assert_eq!(arm_first(7), sbi::SBI_ERR_NOT_SUPPORTED);
        assert_eq!(deadline_on(7), next_tick(read_time()));
    }

    #[test]
    fn arm_first_rejects_an_out_of_range_hart() {
        // On the host there is no SBI: a valid hart reports
        // NOT_SUPPORTED, an out-of-range hart is rejected
        // before any ecall is attempted.
        assert_eq!(arm_first(0), sbi::SBI_ERR_NOT_SUPPORTED);
        assert_eq!(arm_first(8), sbi::SBI_ERR_INVALID_PARAM);
    }
}
