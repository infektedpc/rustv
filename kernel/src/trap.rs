//! Trap entry/exit: one frame per trap, pushed on the kernel
//! stack (rule 2), SIE off for the whole handler (rule 1).
//!
//! M3 extends the M2 entry to userspace traps. The entry now
//! branches on the interrupted `sstatus` SPP bit:
//!
//! - **S-mode trap** (SPP=1): `sp` is already the kernel stack
//!   (the park loop or a handler's stack). Push the frame on it.
//! - **U-mode trap** (SPP=0): `sscratch` points at this hart's
//!   [`HartCb`] (`crate::tasks::HartCb`). The entry loads the
//!   kernel stack top and the hart id from the block. The
//!   interrupted sp is carried in `t1` (free after the SPP
//!   check — the interrupted `t1` is parked) and stored
//!   directly into the frame's `regs[2]`; it is never read
//!   back out of memory. (An earlier revision read it from
//!   `sp + 288`, which is the stashed user sp for U traps but
//!   the top of the interrupted stack — garbage — for S traps.
//!   That corrupted `sp` on the first S-mode return and wedged
//!   the next trap in its own entry. Fixed 2026-12-08, M3.)
//!
//! The entry's first instruction swaps `t0` with `sscratch`:
//! `sscratch` always holds `&HART_CB[hart]` when a trap can
//! arrive (boot sets it in `init_stvec`, before `stvec`), so
//! the interrupted `t0` is parked in `sscratch` and `t0`
//! becomes the control-block pointer. The interrupted `t1` is
//! parked in the block's `scratch1` slot. Both are restored
//! into the frame by the common save — the entry never loses an
//! interrupted register.
//!
//! The frame's `regs[2]` always holds the interrupted `sp`
//! (user sp for U traps, kernel sp for S traps), so the exit
//! restores `sp` from the frame in both cases — no branch.
//! The exit also restores `sepc`/`sstatus` and every register
//! from the frame, then `sret`s. `sret` re-enables SIE from the
//! frame's SPIE bit: that is the **only** place SIE goes on
//! (rule 1 — the handler never touches SIE).
//!
//! `sscratch` discipline (see `tasks.rs`): while a task runs in
//! U-mode, `sscratch` is `&HART_CB[hart]`. The trap handler
//! re-points it there before returning (the entry parked the
//! interrupted `t0` in it), `switch_to` sets it before every
//! `switch()`, and `exit_to` sets it before every `enter()`.
//!
//! The handler dispatches on `scause`: interrupt 5 (timer) and
//! 9 (PLIC external), ecall from U-mode (8) to the syscall
//! dispatcher, and every other exception to `handle_fault`,
//! which kills only the faulting task (SPP=0) or halts the
//! kernel (SPP=1 — a kernel fault is a bug, not a task to kill).

use crate::{park, plic, println, syscall, tasks, timer};

/// Trap frame size in bytes: 32 registers + sepc/sstatus/scause/
/// stval, all 8 bytes.
pub const TRAP_FRAME_SIZE: usize = 288;

/// `sstatus` for a user task's first entry: SPP=0 (U-mode),
/// SPIE=1 (interrupts on after `sret`), SUM=1 (the kernel may
/// touch user pages). Bit 5 is SPIE, bit 18 is SUM.
pub const USER_ENTRY_SSTATUS: u64 = (1 << 5) | (1 << 18);

/// One trap frame, pushed on the kernel stack by the entry
/// assembly. Layout is `#[repr(C)]` and pinned by the
/// compile-time asserts below — the assembly and the handler
/// both rely on these exact offsets.
#[repr(C)]
pub struct TrapFrame {
    /// x0..x31, saved by the entry assembly (x0 is written as 0;
    /// x2 holds the interrupted `sp`: the user sp for a U-mode
    /// trap, the kernel sp for an S-mode trap).
    pub regs: [u64; 32],
    /// Interrupted program counter.
    pub sepc: u64,
    /// Interrupted `sstatus` (SPIE holds the pre-trap SIE, SPP
    /// holds the mode the trap came from).
    pub sstatus: u64,
    /// Trap cause (bit 63 = interrupt).
    pub scause: u64,
    /// Trap value (faulting address for page faults).
    pub stval: u64,
}

// Compile-time layout pins: the assembly below uses these offsets
// literally, so a drift must fail the build, not the boot.
const _: () = assert!(core::mem::offset_of!(TrapFrame, regs) == 0);
const _: () = assert!(core::mem::offset_of!(TrapFrame, sepc) == 256);
const _: () = assert!(core::mem::offset_of!(TrapFrame, sstatus) == 264);
const _: () = assert!(core::mem::offset_of!(TrapFrame, scause) == 272);
const _: () = assert!(core::mem::offset_of!(TrapFrame, stval) == 280);
const _: () = assert!(core::mem::size_of::<TrapFrame>() == TRAP_FRAME_SIZE);
const _: () = assert!(TRAP_FRAME_SIZE.is_multiple_of(16));
const _: () = assert!(USER_ENTRY_SSTATUS == 0x40020);
/// `sstatus` SPP bit (bit 8): 0 = the trap came from U-mode.
pub const SSTATUS_SPP: u64 = 1 << 8;

/// `sie` bits the kernel enables: SSIE (software/IPI, bit 1),
/// STIE (timer, bit 5), and SEIE (external/PLIC, bit 9). The
/// boot hart enables all three. Secondaries enable only SSIE
/// and STIE: their PLIC contexts have no sources enabled (the
/// UART and virtio IRQs are routed to hart 0's context only),
/// so SEIE would never fire there.
pub const SIE_MASK: usize = (1 << 1) | (1 << 5) | (1 << 9);

// Trap entry + user-entry stub: RISC-V assembly, riscv64 only.
// They only exist on the riscv64 target; on the host the module
// is pure Rust.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .section .text
    .globl riscv_trap_entry
    .type riscv_trap_entry, @function
    .balign 4
riscv_trap_entry:
    # First instruction: park the interrupted t0 in sscratch
    # and take the control-block pointer into t0. sscratch
    # always holds &HART_CB[hart] when a trap can arrive (boot
    # sets it in init_stvec, before stvec).
    csrrw t0, sscratch, t0
    # Park the interrupted t1 in the block's scratch slot.
    sd t1, 16(t0)
    # Which mode did we come from? SPP is sstatus bit 8.
    # t1 is free now (the interrupted value is parked).
    csrr t1, sstatus
    srli t1, t1, 8
    andi t1, t1, 1
    bnez t1, 1f
    # U-mode: t0 is &HART_CB[hart] (kstack_top at 0, hart_id at 8).
    # t1 takes the user sp (the interrupted t1 is parked) and
    # keeps it into the common save; sp switches to the kernel
    # stack top and tp to the hart id. No memory stash: the sp
    # value rides in t1, so the S-mode path below can share it.
    mv t1, sp
    ld sp, 0(t0)
    ld tp, 8(t0)
    j 2f
1:
    # S-mode: sp is already the kernel stack, tp is the hart id.
    # t1 takes the interrupted sp for the common save.
    mv t1, sp
2:
    # Push one fresh frame per trap (rule 2).
    addi sp, sp, -288
    # Save registers except x5 (t0) and x6 (t1), which are
    # parked in sscratch and the block — restored below.
    # x2 (sp) is saved from t1, which carries the interrupted
    # sp in both modes (see above); it must land before t1 is
    # reused for the parked t0/t1 below.
    sd x0, 0(sp)
    sd x1, 8(sp)
    sd t1, 16(sp)
    sd x3, 24(sp)
    sd x4, 32(sp)
    sd x7, 56(sp)
    sd x8, 64(sp)
    sd x9, 72(sp)
    sd x10, 80(sp)
    sd x11, 88(sp)
    sd x12, 96(sp)
    sd x13, 104(sp)
    sd x14, 112(sp)
    sd x15, 120(sp)
    sd x16, 128(sp)
    sd x17, 136(sp)
    sd x18, 144(sp)
    sd x19, 152(sp)
    sd x20, 160(sp)
    sd x21, 168(sp)
    sd x22, 176(sp)
    sd x23, 184(sp)
    sd x24, 192(sp)
    sd x25, 200(sp)
    sd x26, 208(sp)
    sd x27, 216(sp)
    sd x28, 224(sp)
    sd x29, 232(sp)
    sd x30, 240(sp)
    sd x31, 248(sp)
    # Interrupted t0 (parked in sscratch) and t1 (parked in the
    # block's scratch slot) into the frame. t0 still holds
    # &HART_CB[hart]; t1 is scratch from here on.
    csrr t1, sscratch
    sd t1, 40(sp)
    ld t1, 16(t0)
    sd t1, 48(sp)
    # Interrupted sp is already in the frame (regs[2], stored
    # from t1 above). Now the CSRs.
    csrr t1, sepc
    sd t1, 256(sp)
    csrr t1, sstatus
    sd t1, 264(sp)
    csrr t1, scause
    sd t1, 272(sp)
    csrr t1, stval
    sd t1, 280(sp)
    # Call the Rust handler: a0 = frame pointer, a1 = hart id (tp).
    mv a0, sp
    mv a1, tp
    call riscv_trap_handler
    # Restore the CSRs (t0 is scratch again here).
    ld t0, 256(sp)
    csrw sepc, t0
    ld t0, 264(sp)
    csrw sstatus, t0
    # Restore registers except x2 (sp), which comes from the
    # frame last: for a U-mode trap it is the user sp, for an
    # S-mode trap the interrupted kernel sp.
    ld x1, 8(sp)
    ld x3, 24(sp)
    ld x4, 32(sp)
    ld x5, 40(sp)
    ld x6, 48(sp)
    ld x7, 56(sp)
    ld x8, 64(sp)
    ld x9, 72(sp)
    ld x10, 80(sp)
    ld x11, 88(sp)
    ld x12, 96(sp)
    ld x13, 104(sp)
    ld x14, 112(sp)
    ld x15, 120(sp)
    ld x16, 128(sp)
    ld x17, 136(sp)
    ld x18, 144(sp)
    ld x19, 152(sp)
    ld x20, 160(sp)
    ld x21, 168(sp)
    ld x22, 176(sp)
    ld x23, 184(sp)
    ld x24, 192(sp)
    ld x25, 200(sp)
    ld x26, 208(sp)
    ld x27, 216(sp)
    ld x28, 224(sp)
    ld x29, 232(sp)
    ld x30, 240(sp)
    ld x31, 248(sp)
    ld sp, 16(sp)
    sret

    # First entry into a user task. Reached by `switch()`'s
    # `ret` from the fabricated switch frame: s11 holds the
    # trap-frame pointer, sp is the kernel stack top, and
    # sscratch is already &HART_CB[hart] (set by `switch_to`).
    # SIE is off throughout (rule 1); `sret` turns it on from
    # the frame's SPIE bit.
    .globl user_entry_stub
    .type user_entry_stub, @function
    .balign 4
user_entry_stub:
    mv t0, s11
    ld t1, 256(t0)
    csrw sepc, t1
    ld t1, 264(t0)
    csrw sstatus, t1
    ld gp, 24(t0)
    ld tp, 32(t0)
    ld sp, 16(t0)
    sret
    "#
);

/// The Rust trap handler, called from the entry assembly with
/// the frame pointer in `a0` and the hart id in `a1` (the live
/// `tp` — the frame's `regs[4]` is the *interrupted* tp, which
/// is 0 for a user task and must never be read as the hart id).
/// Runs with SIE off (the hardware cleared it on entry); it
/// never enables interrupts. Before returning it re-points
/// `sscratch` at this hart's control block (the U-mode entry
/// swapped it to the user sp).
///
/// # Safety
///
/// `frame` must point at a valid 288-byte trap frame pushed on
/// the current kernel stack by `riscv_trap_entry`, and `hart`
/// must be the id of the hart taking the trap. The caller is
/// the entry assembly, which guarantees both.
#[no_mangle]
pub unsafe extern "C" fn riscv_trap_handler(frame: *mut TrapFrame, hart: usize) {
    let frame = unsafe { &mut *frame };
    let scause = frame.scause;
    if scause & (1u64 << 63) != 0 {
        // Interrupt: the code is the low bits.
        match scause & 0xffff {
            1 => {
                // Supervisor software interrupt: an IPI from
                // another hart (cross-hart mail, or a plain
                // reschedule nudge). Clear the pending bit
                // first, then drain and reschedule.
                on_ipi(hart);
            }
            5 => {
                timer::on_tick(hart);
                // Retry any cross-hart mail deferred by a full
                // mailbox on an earlier drain.
                crate::ipc::drain_for(hart);
                // Preempt: the running task (if any) goes back
                // to Ready, then pick the next task.
                tasks::yield_current(hart);
            }
            9 => plic::on_external(),
            code => {
                println!(
                    "riscv: FAULT unexpected interrupt code={} sepc={:#x}; halting",
                    code, frame.sepc
                );
                halt();
            }
        }
    } else {
        match scause & 0xffff {
            // ecall from U-mode: the syscall dispatcher. It
            // advances sepc past the ecall itself, sets the
            // return value, and either returns (the entry
            // sret's back into the task) or switches away
            // (yield / block / exit — never returns here).
            8 => syscall::handle_ecall(frame, hart),
            // ecall from S-mode: a kernel bug (the kernel never
            // ecalls). Faults and everything else land here too.
            _ => handle_fault(frame, hart),
        }
    }
    // sscratch back to this hart's control block, so the next
    // U-mode trap finds the kernel stack top and the hart id.
    tasks::set_sscratch(hart);
}

/// The supervisor software interrupt (IPI) handler: clear the
/// pending bit, drain any cross-hart mail queued for this
/// hart, and reschedule — a woken task runs promptly. Runs
/// with SIE off like every handler; the drain touches only
/// this hart's own scheduler. The timer handler also drains
/// (the retry path for a message deferred by a full mailbox),
/// so an IPI that arrives while this hart is already in a
/// trap — and therefore pends until the next `sret` — is
/// still delivered on the next tick at the latest.
fn on_ipi(hart: usize) {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        // Clear sip.SSIP (bit 1): the IPI is level-triggered
        // from mip, and S-mode clears its own pending bit.
        core::arch::asm!("csrc sip, {m}", m = in(reg) 1usize);
    }
    crate::ipc::drain_for(hart);
    tasks::yield_current(hart);
}

/// A fault (or an S-mode ecall): kill only the faulting task
/// when the trap came from U-mode; halt the kernel when it came
/// from S-mode (a kernel fault is a bug, not a task to kill).
/// Never returns to the faulting task.
fn handle_fault(frame: &mut TrapFrame, hart: usize) -> ! {
    let from_user = frame.sstatus & SSTATUS_SPP == 0;
    if !from_user {
        println!(
            "riscv: FAULT kernel sepc={:#x} scause={:#x} stval={:#x}; halting",
            frame.sepc, frame.scause, frame.stval
        );
        halt();
    }
    let pid = tasks::scheduler(hart).current.unwrap_or(0);
    let name = tasks::scheduler(hart)
        .task(pid)
        .map(|t| t.name)
        .unwrap_or("?");
    println!(
        "riscv: FAULT pid={} ({}) sepc={:#x} scause={:#x} stval={:#x}; killing task",
        pid, name, frame.sepc, frame.scause, frame.stval
    );
    // Exit code 1. Never returns: the task is moved to the dead
    // list, init is notified, and the next task is entered.
    syscall::terminate_current(hart, 1);
}

/// Mask all supervisor interrupts and park forever. Used by the
/// fault path (and nothing else).
pub fn halt() -> ! {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("csrc sie, {m}", m = in(reg) SIE_MASK);
    }
    park();
}

/// Point `stvec` at the trap entry (direct mode). Secondaries
/// call this too: an unexpected trap on a parked hart should land
/// in the handler, not at address 0.
///
/// `sscratch` is set FIRST, before `stvec`: the entry's first
/// instruction swaps `t0` with `sscratch`, so `sscratch` must
/// already be a valid control-block pointer before any trap can
/// arrive. The hart id comes from the live `tp`, which `_start`
/// set to the hart id.
pub fn init_stvec() {
    #[cfg(target_arch = "riscv64")]
    {
        extern "C" {
            fn riscv_trap_entry();
        }
        let entry = riscv_trap_entry as *const () as usize;
        let hart: usize;
        unsafe {
            core::arch::asm!("mv {h}, tp", h = out(reg) hart);
        }
        tasks::init_hart(hart);
        unsafe {
            core::arch::asm!("csrw stvec, {e}", e = in(reg) entry);
        }
    }
}

/// Enable supervisor interrupts: STIE + SEIE in `sie`, then SIE
/// in `sstatus`. Call only after `stvec` is set and the first
/// timer is programmed — an interrupt arriving before then would
/// land somewhere unprepared.
pub fn enable_interrupts() {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("csrs sie, {m}", m = in(reg) SIE_MASK);
        core::arch::asm!("csrsi sstatus, 2");
    }
}

/// Enable timer + software interrupts only (STIE + SSIE), for
/// secondary harts: they run their own SBI timer and take
/// IPIs, but their PLIC contexts have no sources enabled, so
/// SEIE stays off. Call only after `stvec` is set and the
/// hart's first timer is programmed.
pub fn enable_timer_ipi() {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("csrs sie, {m}", m = in(reg) (1usize << 1) | (1usize << 5));
        core::arch::asm!("csrsi sstatus, 2");
    }
}

/// Set SUM in `sstatus` (bit 18): the kernel may access user
/// pages. Call at boot before the loader runs; the user entry
/// `sstatus` also carries SUM, so traps from U-mode preserve it
/// and the syscall handlers can read/write user buffers.
pub fn enable_sum() {
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("csrs sstatus, {m}", m = in(reg) 1usize << 18);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trap_frame_layout_is_288_bytes() {
        assert_eq!(core::mem::size_of::<TrapFrame>(), 288);
        assert_eq!(core::mem::offset_of!(TrapFrame, regs), 0);
        assert_eq!(core::mem::offset_of!(TrapFrame, sepc), 256);
        assert_eq!(core::mem::offset_of!(TrapFrame, sstatus), 264);
        assert_eq!(core::mem::offset_of!(TrapFrame, scause), 272);
        assert_eq!(core::mem::offset_of!(TrapFrame, stval), 280);
        // regs[1] (ra) sits at 8, regs[2] (sp) at 16, regs[4]
        // (tp, the hart id) at 32 — the offsets the entry asm uses.
        let frame = TrapFrame {
            regs: [0; 32],
            sepc: 0,
            sstatus: 0,
            scause: 0,
            stval: 0,
        };
        let base = &frame as *const TrapFrame as usize;
        assert_eq!(&frame.regs[1] as *const u64 as usize - base, 8);
        assert_eq!(&frame.regs[2] as *const u64 as usize - base, 16);
        assert_eq!(&frame.regs[4] as *const u64 as usize - base, 32);
    }

    #[test]
    fn user_entry_sstatus_is_spp_u_spie_1_sum_1() {
        assert_eq!(USER_ENTRY_SSTATUS, 0x40020);
        assert_eq!(USER_ENTRY_SSTATUS & SSTATUS_SPP, 0, "SPP must be U");
        assert_ne!(USER_ENTRY_SSTATUS & (1 << 5), 0, "SPIE must be set");
        assert_ne!(USER_ENTRY_SSTATUS & (1 << 18), 0, "SUM must be set");
        assert_eq!(USER_ENTRY_SSTATUS & (1 << 1), 0, "SIE must be clear in the frame");
    }

    #[test]
    fn sie_mask_covers_software_timer_and_external() {
        assert_eq!(SIE_MASK, (1 << 1) | (1 << 5) | (1 << 9));
    }
}
