//! Supervisor CSR read/write/set/clear helpers.
//!
//! All RISC-V variants are `cfg(target_arch = "riscv64")`
//! inline asm. On the host there are no CSRs: reads return 0
//! and writes are no-ops, exactly as the kernel's old inline
//! versions behaved, so host tests exercise the callers'
//! arithmetic, not the hardware.

/// Read the `time` CSR (the timer's free-running counter).
#[cfg(target_arch = "riscv64")]
pub fn read_time() -> u64 {
    let t: u64;
    // SAFETY: `csrr time` only reads the counter; it has no
    // side effects and cannot fault on a hart that has one.
    unsafe {
        core::arch::asm!("csrr {t}, time", t = out(reg) t);
    }
    t
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_time() -> u64 {
    0
}

/// Read the `sip` CSR (supervisor interrupt-pending bits).
#[cfg(target_arch = "riscv64")]
pub fn read_sip() -> u64 {
    let v: u64;
    // SAFETY: `csrr sip` is a read-only CSR access with no
    // side effects.
    unsafe {
        core::arch::asm!("csrr {v}, sip", v = out(reg) v);
    }
    v
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_sip() -> u64 {
    0
}

/// Read the `sie` CSR (supervisor interrupt-enable bits).
#[cfg(target_arch = "riscv64")]
pub fn read_sie() -> u64 {
    let v: u64;
    // SAFETY: `csrr sie` is a read-only CSR access with no
    // side effects.
    unsafe {
        core::arch::asm!("csrr {v}, sie", v = out(reg) v);
    }
    v
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_sie() -> u64 {
    0
}

/// Read the `sstatus` CSR.
#[cfg(target_arch = "riscv64")]
pub fn read_sstatus() -> u64 {
    let v: u64;
    // SAFETY: `csrr sstatus` is a read-only CSR access with
    // no side effects.
    unsafe {
        core::arch::asm!("csrr {v}, sstatus", v = out(reg) v);
    }
    v
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_sstatus() -> u64 {
    0
}

/// Read the `stvec` CSR (trap-vector base address).
#[cfg(target_arch = "riscv64")]
pub fn read_stvec() -> u64 {
    let v: u64;
    // SAFETY: `csrr stvec` is a read-only CSR access with no
    // side effects.
    unsafe {
        core::arch::asm!("csrr {v}, stvec", v = out(reg) v);
    }
    v
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_stvec() -> u64 {
    0
}

/// Read the `sscratch` CSR (per-hart scratch, holds the
/// `HartCb` address while a hart runs).
#[cfg(target_arch = "riscv64")]
pub fn read_sscratch() -> u64 {
    let v: u64;
    // SAFETY: `csrr sscratch` is a read-only CSR access with
    // no side effects.
    unsafe {
        core::arch::asm!("csrr {v}, sscratch", v = out(reg) v);
    }
    v
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_sscratch() -> u64 {
    0
}

/// Write the `stvec` CSR (trap-vector base address).
#[cfg(target_arch = "riscv64")]
pub fn write_stvec(val: usize) {
    // SAFETY: writing `stvec` only changes where the next
    // trap vectors to. The kernel installs it exactly once
    // per hart, before interrupts go on, pointing at the HAL
    // trap entry (`trap::init_stvec`); a wrong value would
    // misdirect traps, so callers must pass the entry address.
    unsafe {
        core::arch::asm!("csrw stvec, {v}", v = in(reg) val);
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn write_stvec(_val: usize) {}

/// Write the `sscratch` CSR (per-hart scratch).
#[cfg(target_arch = "riscv64")]
pub fn write_sscratch(val: usize) {
    // SAFETY: writing `sscratch` only changes the scratch
    // register. The kernel sets it to the owning hart's
    // `HartCb` address (`trap::set_sscratch`); a wrong value
    // would make the trap entry load a bogus frame pointer.
    unsafe {
        core::arch::asm!("csrw sscratch, {v}", v = in(reg) val);
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn write_sscratch(_val: usize) {}

/// Set bits in `sie` (`csrs sie, mask`).
#[cfg(target_arch = "riscv64")]
pub fn set_sie(mask: usize) {
    // SAFETY: setting `sie` bits only enables the named
    // interrupt sources. The kernel enables them only after
    // `stvec` and the trap entry are installed, so an enabled
    // interrupt lands in the handler.
    unsafe {
        core::arch::asm!("csrs sie, {m}", m = in(reg) mask);
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn set_sie(_mask: usize) {}

/// Clear bits in `sie` (`csrc sie, mask`).
#[cfg(target_arch = "riscv64")]
pub fn clear_sie(mask: usize) {
    // SAFETY: clearing `sie` bits only disables the named
    // interrupt sources; it cannot fault.
    unsafe {
        core::arch::asm!("csrc sie, {m}", m = in(reg) mask);
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn clear_sie(_mask: usize) {}

/// Set bits in `sstatus` (`csrs sstatus, mask`).
#[cfg(target_arch = "riscv64")]
pub fn set_sstatus(mask: usize) {
    // SAFETY: setting `sstatus` bits only changes the named
    // status flags. The kernel sets SIE/SUM only at the points
    // its design rules allow (trap setup / `enable_sum`); a
    // stray SIE set would let a trap preempt the kernel path.
    unsafe {
        core::arch::asm!("csrs sstatus, {m}", m = in(reg) mask);
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn set_sstatus(_mask: usize) {}

/// Clear bits in `sip` (`csrc sip, mask`).
#[cfg(target_arch = "riscv64")]
pub fn clear_sip(mask: usize) {
    // SAFETY: clearing `sip` bits only clears the named
    // pending-interrupt bits; it cannot fault.
    unsafe {
        core::arch::asm!("csrc sip, {m}", m = in(reg) mask);
    }
}

#[cfg(not(target_arch = "riscv64"))]
pub fn clear_sip(_mask: usize) {}

/// Read the `tp` register (the per-hart thread pointer).
#[cfg(target_arch = "riscv64")]
pub fn read_tp() -> usize {
    let t: usize;
    // SAFETY: `mv` from `tp` is a plain register copy with no
    // side effects.
    unsafe {
        core::arch::asm!("mv {t}, tp", t = out(reg) t);
    }
    t
}

#[cfg(not(target_arch = "riscv64"))]
pub fn read_tp() -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_csr_reads_return_zero() {
        assert_eq!(read_time(), 0);
        assert_eq!(read_sip(), 0);
        assert_eq!(read_sie(), 0);
        assert_eq!(read_sstatus(), 0);
        assert_eq!(read_stvec(), 0);
        assert_eq!(read_sscratch(), 0);
        assert_eq!(read_tp(), 0);
    }

    #[test]
    fn host_csr_writes_are_no_ops() {
        // Must not panic or fault on the host; there is
        // nothing to read back (no CSRs exist here).
        write_stvec(0x8020_0000);
        write_sscratch(0xdead_beef);
        set_sie(1 << 5);
        clear_sie(1 << 5);
        set_sstatus(1 << 1);
        clear_sip(1 << 1);
    }
}
