//! PLIC (Platform-Level Interrupt Controller): M2 setup plus the
//! M4 virtio slot IRQs.
//!
//! QEMU `virt` PLIC at `0x0C00_0000`. M2 only needs the UART0
//! interrupt (IRQ 10) in the S-mode context of the boot hart:
//! priority 1, enabled, threshold 0. M4 adds the virtio-mmio
//! slot IRQs 1..8 (same priority, same context) so input
//! completions arrive as interrupts; block/GPU/net are polled
//! and their IRQs need no service beyond the claim/complete.
//! Per-hart PLIC setup for secondaries was considered in M5
//! and deliberately NOT done: the UART and virtio IRQs are
//! routed to hart 0's S context only, and a PLIC context with
//! no sources enabled never fires — so secondaries enable
//! STIE + SSIE only, and this module stays hart-0-only.

/// PLIC base address on QEMU `virt`.
pub const PLIC_BASE: usize = 0x0c00_0000;

/// UART0 interrupt source (from the DTB `interrupts` property).
pub const UART_IRQ: u32 = 10;
/// S-mode context number for hart 0 (context `2*hart + 1`).
pub const S_CONTEXT: usize = 1;

/// Priority register for `irq` (one 32-bit word per source).
pub const fn priority_addr(irq: u32) -> usize {
    PLIC_BASE + 4 * irq as usize
}

/// Pending-bit array base (read-only, 32-bit words).
pub const fn pending_addr() -> usize {
    PLIC_BASE + 0x1000
}

/// Enable-bit array base for a context (0x80 bytes per context).
pub const fn enable_addr(context: usize) -> usize {
    PLIC_BASE + 0x2000 + 0x80 * context
}

/// Priority-threshold register for a context. The PLIC puts
/// context C's threshold at 0x200000 + 0x1000*C (threshold at
/// +0, claim at +4) — the base is 0x200000, NOT 0x201000: an
/// earlier revision used 0x201000, which silently addressed
/// context C+1, so claim() read the wrong context, returned 0,
/// and a UART interrupt re-fired forever (caught by the M3
/// stdin boot gate, 2026-12-08).
pub const fn threshold_addr(context: usize) -> usize {
    PLIC_BASE + 0x20_0000 + 0x1000 * context
}

/// Claim/complete register for a context (read claims, write
/// completes). Same base correction as threshold_addr.
pub const fn claim_addr(context: usize) -> usize {
    PLIC_BASE + 0x20_0004 + 0x1000 * context
}

/// Word index and bit for an IRQ inside a context's enable array.
pub const fn enable_word_bit(irq: u32) -> (usize, u32) {
    ((irq / 32) as usize, irq % 32)
}

fn mmio_read(addr: usize) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn mmio_write(addr: usize, value: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) }
}

/// Initialise the PLIC for the boot hart's S context: threshold 0
/// (all priorities pass), UART IRQ priority 1, UART IRQ enabled,
/// plus the virtio-mmio slot IRQs 1..8 (priority 1, enabled).
/// Enabling an IRQ with no device behind it is harmless — it
/// never fires — so all eight slots are enabled up front rather
/// than tracking which slots held devices at boot.
pub fn init() {
    mmio_write(threshold_addr(S_CONTEXT), 0);
    mmio_write(priority_addr(UART_IRQ), 1);
    let (word, bit) = enable_word_bit(UART_IRQ);
    let addr = enable_addr(S_CONTEXT) + 4 * word;
    mmio_write(addr, mmio_read(addr) | (1u32 << bit));
    for irq in 1..=8 {
        mmio_write(priority_addr(irq), 1);
        let (word, bit) = enable_word_bit(irq);
        let addr = enable_addr(S_CONTEXT) + 4 * word;
        mmio_write(addr, mmio_read(addr) | (1u32 << bit));
    }
}

/// Claim the highest-priority pending interrupt for the S
/// context (0 = none). Reading the register claims it.
pub fn claim() -> u32 {
    mmio_read(claim_addr(S_CONTEXT))
}

/// Complete an interrupt: the PLIC will not raise it again until
/// its source re-asserts.
pub fn complete(irq: u32) {
    mmio_write(claim_addr(S_CONTEXT), irq);
}

/// The supervisor-external trap: claim, service, complete. The
/// sources M4 enables are the UART and the virtio-mmio slots
/// (IRQs 1..8): a virtio IRQ drains completed input events into
/// the kernel event queue (block/GPU/net are polled, so their
/// IRQs need no service here). Anything else is claimed and
/// completed without service (it cannot retake until its source
/// re-asserts, and no other source is enabled).
pub fn on_external() {
    let irq = claim();
    if irq == 0 {
        return;
    }
    if irq == UART_IRQ {
        // Drain any bytes the UART received so a level-triggered
        // RBR interrupt cannot retake immediately.
        crate::uart::UART0.drain_rx();
    } else if (1..=8).contains(&irq) {
        crate::devices::on_virtio_irq(irq);
    }
    complete(irq);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_map_matches_the_plic_spec() {
        assert_eq!(priority_addr(10), 0x0c00_0000 + 40);
        assert_eq!(pending_addr(), 0x0c00_1000);
        assert_eq!(enable_addr(1), 0x0c00_2000 + 0x80);
        assert_eq!(threshold_addr(1), 0x0c20_1000);
        assert_eq!(claim_addr(1), 0x0c20_1004);
        // Context 0 sits at the 0x200000 base; M context 0 and
        // S context 1 are 0x1000 apart. (0x0c201000 is context
        // 1's threshold — NOT 0x0c202000, which is context 2.)
        assert_eq!(threshold_addr(1) - threshold_addr(0), 0x1000);
        assert_eq!(claim_addr(1) - claim_addr(0), 0x1000);
    }

    #[test]
    fn uart_irq_enable_word_and_bit() {
        assert_eq!(enable_word_bit(10), (0, 10));
        assert_eq!(enable_word_bit(33), (1, 1));
    }
}
