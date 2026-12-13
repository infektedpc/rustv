//! Secondary-hart bring-up via SBI HSM (M2).
//!
//! The boot hart probes hart ids `0..MAX_HARTS` with HSM
//! `hart_get_status` and starts each STOPPED hart sequentially
//! with `hart_start`, waiting for it to report in before starting
//! the next — one hart prints at a time, so the serial lines
//! cannot interleave. Each secondary takes its own 16 KiB stack
//! (see the linker script), prints its hello, sets its bit in
//! the `HARTS_UP` mask, and parks in `wfi`.
//!
//! The probe needs no DTB parsing: an invalid hart id returns
//! `SBI_ERR_INVALID_PARAM`, a valid stopped hart returns
//! `HSM_STOPPED`, and the boot hart itself returns `HSM_STARTED`.
//! Scheduling is per-hart from M3; per-hart timers and IPIs
//! arrived in M5 (`send_ipi` below, `timer::arm_first(hart)`).

use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "riscv64")]
use rustv_hal::sbi;

/// Maximum hart id this kernel brings up (0..MAX_HARTS).
pub const MAX_HARTS: usize = 8;
/// Bytes per hart's boot stack (see the linker script).
pub const STACK_PER_HART_BYTES: usize = 16 * 1024;

/// Bitmask of harts that have reported in (bit `h` = hart `h`).
/// The boot hart sets its own bit in `bring_up`; secondaries set
/// theirs in `mark_up` from `rustv_secondary_main`.
static HARTS_UP: AtomicU64 = AtomicU64::new(0);

/// Stack top for a hart: its 16 KiB slice ends at
/// `stacks_base + (hart_id + 1) * STACK_PER_HART_BYTES`.
/// This is the same arithmetic `_start` does in assembly; it
/// lives here too so the host tests can pin it.
pub const fn stack_top_for(hart_id: usize, stacks_base: usize) -> usize {
    stacks_base + (hart_id + 1) * STACK_PER_HART_BYTES
}

/// True when `mask` has hart `hart_id`'s bit set.
pub const fn hart_is_up_in(mask: u64, hart_id: usize) -> bool {
    mask & (1u64 << hart_id) != 0
}

/// Number of harts set in `mask`.
pub const fn count_up_in(mask: u64) -> u32 {
    mask.count_ones()
}

/// Mark a hart up in the global mask (called by that hart itself,
/// after it printed its hello).
pub fn mark_up(hart_id: usize) {
    HARTS_UP.fetch_or(1u64 << hart_id, Ordering::SeqCst);
}

/// Current bring-up mask.
pub fn up_mask() -> u64 {
    HARTS_UP.load(Ordering::SeqCst)
}

/// Send an inter-processor interrupt to `hart` (SBI IPI):
/// the target takes it as a supervisor software interrupt
/// (SSIP) and its handler drains any queued cross-hart mail,
/// then reschedules. A no-op on the host (no SBI) and for
/// hart ids outside the SBI mask's 64 bits. The sender never
/// waits for the target — an IPI is a nudge, not a handshake.
pub fn send_ipi(hart: usize) {
    #[cfg(target_arch = "riscv64")]
    {
        if hart < 64 {
            let _ = sbi::sbi_send_ipi(1u64 << hart, 0);
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = hart;
}

/// Bring up the secondary harts. The boot hart probes ids
/// `0..MAX_HARTS`, starts each STOPPED hart at `_start` with the
/// DTB pointer as the opaque, and waits (bounded) for it to
/// report before starting the next. Returns the number of harts
/// up including the boot hart; a hart that fails to start or to
/// report is skipped, never allowed to hang the boot.
#[cfg(target_arch = "riscv64")]
pub fn bring_up(boot_hart: usize, dtb_ptr: usize) -> usize {
    mark_up(boot_hart);
    let mut total = 1usize;
    for hart in 0..MAX_HARTS {
        if hart == boot_hart {
            continue;
        }
        let (err, status) = sbi::sbi_hart_get_status(hart);
        if err != sbi::SBI_SUCCESS || status as u64 != sbi::HSM_STOPPED {
            continue;
        }
        let (err, _) = sbi::sbi_hart_start(hart, _start_addr(), dtb_ptr);
        if err != sbi::SBI_SUCCESS {
            continue;
        }
        // Bounded wait for the hart to report in. A secondary
        // needs only a few thousand instructions to print and set
        // its bit; 10M spins is far beyond that and caps the damage
        // if one never reports (the boot continues regardless).
        let mut spins = 0u32;
        while !hart_is_up_in(up_mask(), hart) {
            spins += 1;
            if spins > 10_000_000 {
                break;
            }
            core::hint::spin_loop();
        }
        if hart_is_up_in(up_mask(), hart) {
            total += 1;
        }
    }
    total
}

/// On the host there are no harts to bring up: exactly one.
#[cfg(not(target_arch = "riscv64"))]
pub fn bring_up(_boot_hart: usize, _dtb_ptr: usize) -> usize {
    1
}

/// Address of `_start` (defined in the binary crate's assembly).
/// Declared here so `bring_up` can pass it to HSM `hart_start`.
#[cfg(target_arch = "riscv64")]
fn _start_addr() -> usize {
    extern "C" {
        fn _start();
    }
    _start as *const () as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_tops_are_16k_slices_in_order() {
        let base = 0x8020_0000usize;
        assert_eq!(stack_top_for(0, base), base + 16 * 1024);
        assert_eq!(stack_top_for(1, base), base + 32 * 1024);
        assert_eq!(stack_top_for(7, base), base + 8 * 16 * 1024);
        // Adjacent harts' stacks do not overlap: hart 1's bottom
        // is hart 0's top.
        assert_eq!(stack_top_for(1, base) - STACK_PER_HART_BYTES, stack_top_for(0, base));
    }

    #[test]
    fn mask_helpers() {
        let mask = 0b1011u64; // harts 0, 1, 3 up
        assert!(hart_is_up_in(mask, 0));
        assert!(hart_is_up_in(mask, 1));
        assert!(!hart_is_up_in(mask, 2));
        assert!(hart_is_up_in(mask, 3));
        assert_eq!(count_up_in(mask), 3);
        assert_eq!(count_up_in(0), 0);
        assert_eq!(count_up_in(0xff), 8);
    }

    #[test]
    fn bring_up_on_host_is_one_hart() {
        assert_eq!(bring_up(0, 0), 1);
    }
}
