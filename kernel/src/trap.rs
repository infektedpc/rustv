//! Trap dispatch (phase 4: the entry assembly, `TrapFrame`,
//! `HartCb`, and the CSR setup now live in `rustv_hal::trap`).
//!
//! This module keeps only the dispatch logic, as safe code:
//! [`handle_trap`] (the old handler body minus the pointer
//! conversion), [`on_ipi`], and [`handle_fault`]. The handler
//! is registered with the HAL at boot — [`init`] registers it
//! and then calls `hal::trap::init_stvec`, so the boot order
//! stays: handler registered → stvec set → interrupts enabled.
//!
//! SIE stays off for the whole handler (rule 1); `sret`
//! re-enables it from the frame's SPIE bit, which is the only
//! place SIE goes on. One fresh frame per trap is pushed on
//! the kernel stack by the HAL entry (rule 2).

use rustv_hal::trap::{halt, TrapFrame, SSTATUS_SPP};

use crate::{println, syscall, tasks, timer};

/// Register the dispatch handler with the HAL and point
/// `stvec` at the HAL trap entry. Call once per hart at boot,
/// before interrupts go on. Registering the same handler again
/// (secondaries call this too) is a harmless overwrite.
pub fn init() {
    rustv_hal::trap::register_handler(handle_trap);
    rustv_hal::trap::init_stvec();
}

/// The trap dispatch, called by the HAL trampoline
/// (`riscv_trap_handler`) with the frame the entry assembly
/// pushed on the current kernel stack and the hart id (the live
/// `tp` — the frame's `regs[4]` is the *interrupted* tp, which
/// is 0 for a user task and must never be read as the hart id).
/// Runs with SIE off (the hardware cleared it on entry); it
/// never enables interrupts. Before returning it re-points
/// `sscratch` at this hart's control block (the U-mode entry
/// swapped it to the user sp).
///
/// Dispatches on `scause`: interrupt 5 (timer) and 9 (PLIC
/// external), ecall from U-mode (8) to the syscall dispatcher,
/// and every other exception to `handle_fault`, which kills
/// only the faulting task (SPP=0) or halts the kernel (SPP=1
/// — a kernel fault is a bug, not a task to kill).
pub fn handle_trap(frame: &mut TrapFrame, hart: usize) {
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
            9 => on_external(hart),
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

/// The supervisor-external trap: claim, service, complete. The
/// sources the PLIC enables are the UART and the virtio-mmio
/// slots (IRQs 1..8): a UART IRQ drains the receive FIFO into
/// the kernel input queue, a virtio IRQ drains completed input
/// events into the kernel event queue (block/GPU/net are polled,
/// so their IRQs need no service here). Anything else is claimed
/// and completed without service (it cannot retake until its
/// source re-asserts, and no other source is enabled).
/// (Moved here from `plic.rs` in phase 5: the register access
/// lives in `rustv_hal::plic`, the dispatch stays in the kernel.)
fn on_external(hart: usize) {
    let irq = rustv_hal::plic::claim();
    if irq == 0 {
        return;
    }
    if irq == rustv_hal::plic::UART_IRQ {
        // Drain any bytes the UART received so a level-triggered
        // RBR interrupt cannot retake immediately.
        rustv_hal::uart::UART0.drain_rx(crate::input::push_byte);
    } else if (1..=8).contains(&irq) {
        crate::devices::on_virtio_irq(irq);
    }
    rustv_hal::plic::complete(irq);
    // Input may have landed for a task blocked in
    // `input_wait` on THIS hart: reschedule so it wakes now
    // instead of at the next timer tick (the timer/IPI
    // handlers' shape; interrupts are only taken from
    // U-mode/idle, so no kernel lock is held here). A waiter
    // on another hart wakes at its own next tick — its
    // scheduler is never touched from here. Complete first:
    // switching away with the IRQ still claimed would leave
    // it uncompleted until this context resumes.
    if !crate::vinput::queue_is_empty() || crate::input::pending() > 0 {
        tasks::yield_current(hart);
    }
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
    // Clear sip.SSIP (bit 1): the IPI is level-triggered
    // from mip, and S-mode clears its own pending bit.
    rustv_hal::csr::clear_sip(1);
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
