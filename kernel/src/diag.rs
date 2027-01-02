//! M5 diagnostic dump — feature-gated (`diag-m5`), NOT part of any milestone gate.
//!
//! The M5 secondary-hart timer/IPI issue, as recorded in
//! `README.md` ("Known open items"): under `-smp 4` on a
//! real QEMU installation the display goes black and sh/hello/compositor
//! never run — secondary harts appear never to take a timer or
//! IPI trap, so their schedulers never run.
//!
//! This module is the diag kernel PLAN.md / README.md say is
//! owed: it prints, per hart, `sip` / `sie` / `sstatus` /
//! `stvec` / `sscratch` / `time` / `deadline` / `ticks` /
//! `up_mask`, so an on-box boot can pin down whether the fault
//! is in `stvec`, in `sie`/`sstatus`, or in the timer
//! programming (`stimecmp` via SBI).
//!
//! What it does NOT do, deliberately:
//! - It does NOT read `stimecmp` directly. `stimecmp` is the
//!   Sstc extension CSR; if Sstc is not implemented, reading
//!   it faults with an illegal instruction — which would kill
//!   the very hart being diagnosed. The kernel programs the
//!   timer through the SBI TIME extension (`sbi_set_timer`),
//!   so the programmed deadline (`timer::deadline_on`) is the
//!   correct proxy for the compare value, and `time` shows
//!   whether the deadline has passed.
//! - It adds nothing to the hot path in a normal build. Every
//!   call site is `#[cfg(feature = "diag-m5")]`, so a build
//!   without the feature compiles to exactly the M6 code.
//!   Per design rule 4, this instrumentation is temporary:
//!   it must be removed (or left feature-off) before any
//!   milestone is called done.
//!
//! How to use it (the reference machine, real QEMU):
//! ```sh
//! # Ordered build, but with the feature on the kernel step
//! # only (build-ordered.sh itself takes no feature flag,
//! # and run-qemu.sh rebuilds without it — so do not use
//! # run-qemu.sh for the diag boot; run QEMU directly):
//! cargo build --manifest-path tools/manifest-gen/Cargo.toml
//! cargo build --target riscv64gc-unknown-none-elf -p rustv-seat -p rustv-initctl -p rustv-init
//! cargo build --target riscv64gc-unknown-none-elf --features diag-m5 -p rustv-fresh-kernel
//! cp target/riscv64gc-unknown-none-elf/debug/rustv-fresh-kernel builds/rustv-fresh-kernel-diag-m5
//! qemu-system-riscv64 -machine virt -smp 4 -m 512M -display none -serial stdio \
//!   -bios default -kernel builds/rustv-fresh-kernel-diag-m5 \
//!   -drive file=$HOME/workspace/rustv/disk-riscv.img,format=raw,if=none,id=hd0 \
//!   -device virtio-blk-device,drive=hd0 -device virtio-gpu-device \
//!   -netdev user,id=net0 -device virtio-net-device,netdev=net0,mac=52:54:00:12:34:56 \
//!   -device virtio-keyboard-device -device virtio-mouse-device
//! ```
//! Look for, per secondary hart:
//! - `diag-m5: hart=1 secondary-armed ...` — printed right
//!   after the hart arms its timer and enables interrupts.
//!   If this line is missing, the hart never got that far.
//! - `sie` must have bits 1 (SSIE) and 5 (STIE) set, `sstatus`
//!   must have bit 1 (SIE) set, `stvec` must point at
//!   `riscv_trap_entry`, and `deadline` must be `time` + 100_000.
//! - `diag-m5: hart=1 first-tick ...` — printed on that
//!   hart's first timer tick. If the armed line is present
//!   but this line never appears, the timer was programmed
//!   but never fired: `stimecmp` / SBI TIME is the suspect,
//!   not `stvec`.
//! - `diag-m5: hart=0 tick100 ...` — printed by hart 0 at
//!   its 100th tick, with every hart's tick count. If
//!   secondaries show 0 ticks there while hart 0 shows 100,
//!   their timers never fired even though they were armed.

/// Supervisor interrupt-pending bits we care about.
pub const SIP_SSIP: u64 = 1 << 1;
/// Timer interrupt pending (bit 5).
pub const SIP_STIP: u64 = 1 << 5;
/// External interrupt pending (bit 9).
pub const SIP_SEIP: u64 = 1 << 9;

/// `sie` enable bits: same positions as `sip`.
pub const SIE_SSIE: u64 = 1 << 1;
/// Timer interrupt enable (bit 5).
pub const SIE_STIE: u64 = 1 << 5;
/// External interrupt enable (bit 9).
pub const SIE_SEIE: u64 = 1 << 9;

/// `sstatus` bits: SIE (1), SPIE (5), SPP (8).
pub const SSTATUS_SIE: u64 = 1 << 1;
pub const SSTATUS_SPIE: u64 = 1 << 5;
pub const SSTATUS_SPP: u64 = 1 << 8;

/// True when the timer interrupt is pending in `sip`.
pub const fn timer_pending(sip: u64) -> bool {
    sip & SIP_STIP != 0
}

/// True when a software (IPI) interrupt is pending in `sip`.
pub const fn ipi_pending(sip: u64) -> bool {
    sip & SIP_SSIP != 0
}

/// True when the timer interrupt is enabled in `sie`.
pub const fn timer_enabled(sie: u64) -> bool {
    sie & SIE_STIE != 0
}

/// True when the software (IPI) interrupt is enabled in `sie`.
pub const fn ipi_enabled(sie: u64) -> bool {
    sie & SIE_SSIE != 0
}

/// True when supervisor interrupts are globally enabled in `sstatus`.
pub const fn interrupts_enabled(sstatus: u64) -> bool {
    sstatus & SSTATUS_SIE != 0
}

/// One hart's CSR state at a labelled point in the boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsrDump {
    pub hart: usize,
    pub sip: u64,
    pub sie: u64,
    pub sstatus: u64,
    pub stvec: u64,
    pub sscratch: u64,
    pub time: u64,
    pub deadline: u64,
    pub ticks: u64,
    pub up_mask: u64,
}

impl CsrDump {
    /// True when this hart could take a timer trap right now:
    /// timer enabled in `sie` and interrupts globally on.
    pub const fn timer_armed(&self) -> bool {
        timer_enabled(self.sie) && interrupts_enabled(self.sstatus)
    }

    /// True when the programmed deadline has already passed
    /// (`time` >= `deadline`) but no tick has been counted yet
    /// — the signature of "programmed but never fired".
    pub const fn deadline_passed_without_tick(&self) -> bool {
        self.ticks == 0 && self.deadline != 0 && self.time >= self.deadline
    }
}

/// Read this hart's CSR state. On RISC-V this reads the real
/// CSRs; on the host there are no CSRs, so the CSR fields are
/// 0 and only the kernel-side counters are real (host tests
/// use this to pin the formatting / bit helpers, not the
/// hardware).
pub fn read_csrs(hart: usize) -> CsrDump {
    // The CSR reads live in the HAL; on the host they return 0
    // and only the kernel-side counters are real.
    let (sip, sie, sstatus, stvec, sscratch) = (
        rustv_hal::csr::read_sip(),
        rustv_hal::csr::read_sie(),
        rustv_hal::csr::read_sstatus(),
        rustv_hal::csr::read_stvec(),
        rustv_hal::csr::read_sscratch(),
    );
    CsrDump {
        hart,
        sip,
        sie,
        sstatus,
        stvec,
        sscratch,
        time: crate::timer::read_time(),
        deadline: crate::timer::deadline_on(hart),
        ticks: crate::timer::ticks_on(hart),
        up_mask: crate::smp::up_mask(),
    }
}

/// Print one labelled CSR dump to the serial console.
pub fn print_dump(label: &str, dump: &CsrDump) {
    crate::println!(
        "diag-m5: hart={} {} sip={:#x} sie={:#x} sstatus={:#x} stvec={:#x} sscratch={:#x} time={} deadline={} ticks={} up_mask={:#x}",
        dump.hart,
        label,
        dump.sip,
        dump.sie,
        dump.sstatus,
        dump.stvec,
        dump.sscratch,
        dump.time,
        dump.deadline,
        dump.ticks,
        dump.up_mask
    );
}

/// Read and print this hart's CSR state with `label`.
pub fn dump_here(hart: usize, label: &str) {
    print_dump(label, &read_csrs(hart));
}

/// Print a one-line per-hart tick summary (called by hart 0
/// at its 100th tick, diag builds only). The interesting case
/// is secondaries stuck at 0 while hart 0 reaches 100.
pub fn print_tick_summary() {
    let mut line = [0u8; 128];
    let mut n = 0usize;
    // Build the line without formatting machinery: the
    // kernel has no `alloc::format!` in the trap path, and
    // this is diag-only code, so a small manual writer is
    // the honest shape. Each hart contributes "h{ticks} ".
    let push_str = |s: &str, line: &mut [u8; 128], n: &mut usize| {
        for b in s.as_bytes() {
            if *n < line.len() {
                line[*n] = *b;
                *n += 1;
            }
        }
    };
    let push_u64 = |mut v: u64, line: &mut [u8; 128], n: &mut usize| {
        let mut buf = [0u8; 20];
        let mut i = 0usize;
        if v == 0 {
            push_str("0", line, n);
            return;
        }
        while v > 0 {
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
            i += 1;
        }
        while i > 0 {
            i -= 1;
            if *n < line.len() {
                line[*n] = buf[i];
                *n += 1;
            }
        }
    };
    for hart in 0..crate::tasks::MAX_HARTS {
        push_str("h", &mut line, &mut n);
        push_u64(hart as u64, &mut line, &mut n);
        push_str("=", &mut line, &mut n);
        push_u64(crate::timer::ticks_on(hart), &mut line, &mut n);
        push_str(" ", &mut line, &mut n);
    }
    let text = core::str::from_utf8(&line[..n]).unwrap_or("?");
    crate::println!(
        "diag-m5: hart=0 tick100 ticks[{}] up_mask={:#x}",
        text,
        crate::smp::up_mask()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csr_bit_positions_match_the_spec() {
        assert_eq!(SIP_SSIP, 1 << 1);
        assert_eq!(SIP_STIP, 1 << 5);
        assert_eq!(SIP_SEIP, 1 << 9);
        assert_eq!(SIE_STIE, 1 << 5);
        assert_eq!(SSTATUS_SIE, 1 << 1);
        assert_eq!(SSTATUS_SPIE, 1 << 5);
        assert_eq!(SSTATUS_SPP, 1 << 8);
    }

    #[test]
    fn bit_helpers_decode_pending_and_enabled() {
        // Timer pending, IPI not pending.
        assert!(timer_pending(1 << 5));
        assert!(!timer_pending(1 << 1));
        assert!(!ipi_pending(1 << 5));
        assert!(ipi_pending(1 << 1));
        // Timer enabled, IPI not enabled.
        assert!(timer_enabled((1 << 5) | (1 << 9)));
        assert!(!timer_enabled(1 << 9));
        assert!(ipi_enabled(1 << 1));
        assert!(!ipi_enabled(1 << 5));
        // sstatus SIE on, SPIE/SPP off.
        assert!(interrupts_enabled(1 << 1));
        assert!(!interrupts_enabled(1 << 5));
    }

    #[test]
    fn timer_armed_needs_both_sie_bit_and_sstatus() {
        let armed = CsrDump {
            hart: 1,
            sip: 0,
            sie: SIE_STIE | SIE_SSIE,
            sstatus: SSTATUS_SIE,
            stvec: 0x8020_0000,
            sscratch: 0,
            time: 0,
            deadline: 100_000,
            ticks: 0,
            up_mask: 0b11,
        };
        assert!(armed.timer_armed());
        let no_sie = CsrDump {
            sie: SIE_STIE,
            sstatus: 0,
            ..armed
        };
        assert!(!no_sie.timer_armed());
        let no_stie = CsrDump {
            sie: SIE_SSIE,
            sstatus: SSTATUS_SIE,
            ..armed
        };
        assert!(!no_stie.timer_armed());
    }

    #[test]
    fn deadline_passed_without_tick_is_the_never_fired_signature() {
        let never_fired = CsrDump {
            hart: 2,
            sip: 0,
            sie: SIE_STIE,
            sstatus: SSTATUS_SIE,
            stvec: 0,
            sscratch: 0,
            time: 200_000,
            deadline: 100_000,
            ticks: 0,
            up_mask: 0b111,
        };
        assert!(never_fired.deadline_passed_without_tick());
        let fired = CsrDump {
            ticks: 1,
            ..never_fired
        };
        assert!(!fired.deadline_passed_without_tick());
        let not_yet_due = CsrDump {
            time: 50_000,
            ..never_fired
        };
        assert!(!not_yet_due.deadline_passed_without_tick());
        let unarmed = CsrDump {
            deadline: 0,
            time: 200_000,
            ..never_fired
        };
        assert!(!unarmed.deadline_passed_without_tick());
    }

    #[test]
    fn host_read_csrs_returns_kernel_counters_with_zero_csrs() {
        // On the host there are no CSRs; the counters are the
        // real (zero, before any tick) kernel state.
        let d = read_csrs(1);
        assert_eq!(d.hart, 1);
        assert_eq!(d.sip, 0);
        assert_eq!(d.sie, 0);
        assert_eq!(d.sstatus, 0);
        assert_eq!(d.stvec, 0);
        assert_eq!(d.time, 0);
        assert_eq!(d.ticks, 0);
    }
}
