//! SBI (Supervisor Binary Interface) calls: TIME + HSM.
//!
//! Raw ecalls, written fresh. Per the SBI spec an SBI call
//! preserves every register except `a0`/`a1` (the error/value
//! pair), so the inline asm only lists those as outputs.
//! Extension IDs are the ASCII mnemonics.

/// SBI TIME extension ("TIME"): `set_timer`.
pub const SBI_TIME: u64 = 0x5449_4d45;
/// SBI HSM extension ("HSM"): hart state management.
pub const SBI_HSM: u64 = 0x0048_534d;
/// SBI IPI extension ("sPI"): inter-processor interrupts.
pub const SBI_IPI: u64 = 0x0073_5049;

/// HSM function IDs.
pub const SBI_HSM_HART_START: u64 = 0;
pub const SBI_HSM_HART_STOP: u64 = 1;
pub const SBI_HSM_HART_GET_STATUS: u64 = 2;
pub const SBI_HSM_HART_SUSPEND: u64 = 3;

/// SBI error values (negative) and success (0).
pub const SBI_SUCCESS: i64 = 0;
pub const SBI_ERR_FAILED: i64 = -1;
pub const SBI_ERR_NOT_SUPPORTED: i64 = -2;
pub const SBI_ERR_INVALID_PARAM: i64 = -3;
pub const SBI_ERR_DENIED: i64 = -4;
pub const SBI_ERR_INVALID_ADDRESS: i64 = -5;
pub const SBI_ERR_ALREADY_AVAILABLE: i64 = -6;
pub const SBI_ERR_ALREADY_STARTED: i64 = -7;
pub const SBI_ERR_ALREADY_STOPPED: i64 = -8;

/// HSM hart states (the value half of `hart_get_status`).
pub const HSM_STARTED: u64 = 0;
pub const HSM_STOPPED: u64 = 1;
pub const HSM_SUSPENDED: u64 = 2;

/// One SBI ecall. Returns `(error, value)`.
///
/// On the host there is no SBI: the call reports NOT_SUPPORTED,
/// so host tests can exercise the callers' error paths.
#[cfg(target_arch = "riscv64")]
pub fn sbi_call(ext: u64, fid: u64, arg0: u64, arg1: u64, arg2: u64) -> (i64, i64) {
    let error: i64;
    let value: i64;
    // SAFETY: `ecall` traps into the SBI firmware with the
    // extension/function ids in `a7`/`a6` and the arguments in
    // `a0`/`a1`/`a2`. Per the SBI spec the firmware preserves
    // every register except `a0`/`a1`, which is exactly what
    // the `inlateout` operands declare, so no caller state is
    // clobbered. A bogus extension id can only return
    // NOT_SUPPORTED, never corrupt memory.
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") arg0 as i64 => error,
            inlateout("a1") arg1 as i64 => value,
            in("a2") arg2,
            in("a6") fid,
            in("a7") ext,
        );
    }
    (error, value)
}

#[cfg(not(target_arch = "riscv64"))]
pub fn sbi_call(_ext: u64, _fid: u64, _arg0: u64, _arg1: u64, _arg2: u64) -> (i64, i64) {
    (SBI_ERR_NOT_SUPPORTED, 0)
}

/// SBI TIME `set_timer`: program `mtimecmp` to `stime_value`.
/// Returns `(error, value)`; error is 0 on success.
pub fn sbi_set_timer(stime_value: u64) -> (i64, i64) {
    sbi_call(SBI_TIME, 0, stime_value, 0, 0)
}

/// SBI IPI function IDs.
pub const SBI_IPI_SEND_IPI: u64 = 0;

/// SBI HSM `hart_start`: start hart `hartid` at `start_addr`
/// (S-mode entry) with `opaque` in `a1` at entry.
pub fn sbi_hart_start(hartid: usize, start_addr: usize, opaque: usize) -> (i64, i64) {
    sbi_call(
        SBI_HSM,
        SBI_HSM_HART_START,
        hartid as u64,
        start_addr as u64,
        opaque as u64,
    )
}

/// SBI IPI `send_ipi`: raise a supervisor software interrupt
/// on every hart in the mask (`hart_mask` bit `i` selects hart
/// `hart_mask_base + i`). The receiving hart takes it as
/// interrupt 1 (SSIP) and clears it in its own handler.
pub fn sbi_send_ipi(hart_mask: u64, hart_mask_base: u64) -> (i64, i64) {
    sbi_call(SBI_IPI, SBI_IPI_SEND_IPI, hart_mask, hart_mask_base, 0)
}

/// SBI HSM `hart_get_status`: returns `(error, state)`; state is
/// one of the `HSM_*` constants. An invalid hart id returns
/// `SBI_ERR_INVALID_PARAM`, which is how the M2 probe tells a
/// missing hart from a stopped one.
pub fn sbi_hart_get_status(hartid: usize) -> (i64, i64) {
    sbi_call(SBI_HSM, SBI_HSM_HART_GET_STATUS, hartid as u64, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_ids_are_the_ascii_mnemonics() {
        assert_eq!(SBI_TIME, 0x5449_4d45);
        assert_eq!(SBI_HSM, 0x0048_534d);
        assert_eq!(SBI_IPI, 0x0073_5049);
        assert_eq!(SBI_TIME, u32::from_be_bytes(*b"TIME") as u64);
        assert_eq!(SBI_HSM, u32::from_be_bytes(*b"\0HSM") as u64);
        assert_eq!(SBI_IPI, u32::from_be_bytes(*b"\0sPI") as u64);
    }

    #[test]
    fn hsm_states_match_the_spec() {
        assert_eq!(HSM_STARTED, 0);
        assert_eq!(HSM_STOPPED, 1);
        assert_eq!(HSM_SUSPENDED, 2);
    }

    #[test]
    fn host_sbi_call_reports_not_supported() {
        let (err, val) = sbi_call(SBI_TIME, 0, 1234, 0, 0);
        assert_eq!(err, SBI_ERR_NOT_SUPPORTED);
        assert_eq!(val, 0);
    }
}
