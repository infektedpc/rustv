//! The fresh RustV serial console: UART0, 16550A-compatible MMIO.
//!
//! Written fresh for this kernel. Reference facts only were taken
//! from the old tree (`rustv-kernel/src/arch/riscv64/console.rs`):
//! UART0 lives at `0x10000000` on the QEMU `virt` machine, OpenSBI
//! initialises it for its own console, and the old kernel never
//! reprogrammed the divisor — it only ever wrote THR. This driver
//! does program the divisor explicitly (115200 baud), because a
//! fresh kernel should own its console state rather than inherit
//! whatever the firmware left behind. The divisor derivation is
//! documented below and unit-tested; if the clock assumption ever
//! proves wrong, the only symptom is garbled serial, and the fix
//! is the divisor, not the rest of the driver.
//!
//! Design notes (fault lessons):
//! - The console is a plain MMIO writer behind the print lock
//!   (M5): with tasks spread across harts, two harts' prints
//!   would otherwise interleave byte-by-byte. See `PRINT_LOCK`.
//! - `write_byte` spins *boundedly* on THRE and gives up rather
//!   than hanging the boot on a wedged UART.
//! - The init sequence is a data table (`INIT_SEQUENCE`), not
//!   inline writes: the table is unit-tested, so a wrong register
//!   value is caught on the host before it ever reaches QEMU.

/// UART0 base address on the QEMU `virt` machine.
pub const UART0_BASE: usize = 0x1000_0000;

/// 16550 register offsets.
pub const REG_THR_RBR: usize = 0; // THR (write) / RBR (read).
pub const REG_IER: usize = 1; // Interrupt enable (write) / divisor high (DLAB=1).
pub const REG_FCR_IIR: usize = 2; // FIFO control (write) / interrupt ident (read).
pub const REG_LCR: usize = 3; // Line control (DLAB is bit 7).
pub const REG_MCR: usize = 4; // Modem control.
pub const REG_LSR: usize = 5; // Line status (read).
pub const REG_MSR: usize = 6; // Modem status (read).
pub const REG_SCR: usize = 7; // Scratch.

/// LCR bit 7: divisor latch access.
pub const LCR_DLAB: u8 = 0x80;
/// LCR: 8 data bits, 1 stop bit, no parity, DLAB clear.
pub const LCR_8N1: u8 = 0x03;
/// FCR: FIFO enable + RX FIFO reset + TX FIFO reset.
pub const FCR_ENABLE_RESET: u8 = 0x07;
/// LSR bit 5: transmitter holding register empty (ready for a byte).
pub const LSR_THRE: u8 = 1 << 5;
/// LSR bit 0: data ready (a byte waits in RBR).
pub const LSR_DR: u8 = 1 << 0;

/// Input clock of the QEMU `virt` UART, from the DTB
/// `clock-frequency` (3686400 Hz). The divisor is
/// `clock / (16 * baud)`; for 115200 baud that is 2.
pub const UART_CLOCK_HZ: u32 = 3_686_400;
/// Console baud rate.
pub const UART_BAUD: u32 = 115_200;

/// Divisor latch value for a baud rate at a given input clock.
/// Pure arithmetic, unit-tested: `divisor_for(3_686_400, 115_200) == 2`.
pub const fn divisor_for(clock_hz: u32, baud: u32) -> u16 {
    (clock_hz / (16 * baud)) as u16
}

/// The UART divisor for this build's clock and baud.
pub const UART_DIVISOR: u16 = divisor_for(UART_CLOCK_HZ, UART_BAUD);

/// True when the line status says the transmitter is ready.
pub const fn thr_empty(lsr: u8) -> bool {
    lsr & LSR_THRE != 0
}

/// True when the line status says a byte waits in the receiver.
pub const fn data_ready(lsr: u8) -> bool {
    lsr & LSR_DR != 0
}

/// The UART init sequence as (register offset, value) writes.
/// Order matters: DLAB first so offsets 0/1 select the divisor
/// latch, then LCR back to 8N1 (DLAB clear), then FIFO, then
/// interrupts off (M1 has no interrupt handler yet) and modem
/// control clear.
pub const INIT_SEQUENCE: &[(usize, u8)] = &[
    (REG_LCR, LCR_DLAB),               // DLAB = 1: offsets 0/1 are the divisor latch.
    (REG_THR_RBR, UART_DIVISOR as u8), // Divisor low byte.
    (REG_IER, (UART_DIVISOR >> 8) as u8), // Divisor high byte.
    (REG_LCR, LCR_8N1),                // 8N1, DLAB = 0.
    (REG_FCR_IIR, FCR_ENABLE_RESET),   // FIFO on, both FIFOs reset.
    (REG_IER, 0x00),                   // No UART interrupts in M1.
    (REG_MCR, 0x00),                   // No modem control lines.
];

/// A 16550 UART at a given MMIO base. Copy: it is only an address.
#[derive(Clone, Copy)]
pub struct Uart {
    base: usize,
}

impl Uart {
    /// Create a UART handle for a base address. No I/O happens here.
    pub const fn new(base: usize) -> Self {
        Self { base }
    }

    fn reg(&self, offset: usize) -> *mut u8 {
        (self.base + offset) as *mut u8
    }

    fn reg_ro(&self, offset: usize) -> *const u8 {
        (self.base + offset) as *const u8
    }

    /// Run the init sequence. Safe to call once at boot; M1 calls
    /// it before the first print.
    pub fn init(&self) {
        for &(offset, value) in INIT_SEQUENCE {
            // SAFETY: `self.base` is the UART0 MMIO base (or a
            // test UART's base), and every offset in the init
            // sequence is a defined 16550 register.
            unsafe { core::ptr::write_volatile(self.reg(offset), value) };
        }
    }

    /// Write one byte, spinning boundedly on THRE first. Never
    /// panics; gives up silently after a million polls so a wedged
    /// UART cannot hang the boot.
    pub fn write_byte(&self, byte: u8) {
        // SAFETY: `self.base` is the UART0 MMIO base; LSR and
        // THR are defined 16550 registers, and the bounded spin
        // only reads LSR.
        unsafe {
            let lsr = self.reg_ro(REG_LSR);
            let mut spins = 0u32;
            while !thr_empty(core::ptr::read_volatile(lsr)) {
                spins += 1;
                if spins > 1_000_000 {
                    return;
                }
            }
            core::ptr::write_volatile(self.reg(REG_THR_RBR), byte);
        }
    }

    /// Read one received byte, if one waits in RBR.
    pub fn read_byte(&self) -> Option<u8> {
        // SAFETY: `self.base` is the UART0 MMIO base; LSR and
        // RBR are defined 16550 registers.
        unsafe {
            if data_ready(core::ptr::read_volatile(self.reg_ro(REG_LSR))) {
                Some(core::ptr::read_volatile(self.reg_ro(REG_THR_RBR)))
            } else {
                None
            }
        }
    }

    /// Drain up to 64 received bytes, handing each one to
    /// `push` (the kernel passes its input queue's push — the
    /// HAL must not call back into kernel `input` itself).
    /// Bounded so a wedged UART cannot spin forever. Called
    /// from the PLIC external handler so a level-triggered RBR
    /// interrupt cannot retake immediately.
    pub fn drain_rx(&self, mut push: impl FnMut(u8)) {
        for _ in 0..64 {
            match self.read_byte() {
                Some(b) => push(b),
                None => break,
            }
        }
    }

    /// Enable the received-data interrupt (IER bit 0). M2 calls
    /// this after the PLIC is set up so a keystroke raises the
    /// UART IRQ through the PLIC instead of being invisible.
    pub fn enable_rx_interrupt(&self) {
        // SAFETY: `self.base` is the UART0 MMIO base; IER is a
        // defined 16550 register.
        unsafe { core::ptr::write_volatile(self.reg(REG_IER), 0x01) };
    }

    /// Write a whole string, byte by byte.
    pub fn write_str(&self, s: &str) {
        for b in s.bytes() {
            self.write_byte(b);
        }
    }
}

impl core::fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        Uart::write_str(self, s);
        Ok(())
    }
}

/// The console UART.
pub static UART0: Uart = Uart::new(UART0_BASE);

/// The print lock (M5): one hart at a time formats into the
/// UART, so two harts' boot lines, tick lines, or fault lines
/// cannot interleave byte-by-byte on the serial console.
///
/// Deadlock shape, checked: every print happens with SIE off
/// (boot before interrupts go on, or trap/syscall context), so
/// a trap can never preempt a hart mid-print and re-enter the
/// lock on the same hart; the lock is never held across a
/// switch or a yield; and it is a leaf — no other lock is
/// taken while it is held. The one exception is the panic
/// handler, which uses `write_fmt_unlocked` below: a panic
/// raised while formatting (inside the locked section) must
/// still be able to print, so the panic path bypasses the
/// lock entirely (its output may interleave with another
/// hart's, which is acceptable for a halting path).
static PRINT_LOCK: crate::heap::SpinLock<()> = crate::heap::SpinLock::new(());

/// Write formatted output to the console, holding the print
/// lock for the whole format. The `print!` / `println!`
/// macros in `lib.rs` call this.
pub fn write_fmt(args: core::fmt::Arguments) {
    let _guard = PRINT_LOCK.lock();
    use core::fmt::Write;
    let mut uart = UART0;
    let _ = uart.write_fmt(args);
}

/// Write formatted output to the console WITHOUT the print
/// lock. Only the panic handler uses this (see the lock's
/// doc comment): every other print goes through `write_fmt`.
pub fn write_fmt_unlocked(args: core::fmt::Arguments) {
    use core::fmt::Write;
    let mut uart = UART0;
    let _ = uart.write_fmt(args);
}

/// Write bytes to the console, holding the print lock for the
/// whole write. The userspace `write(1|2)` path uses this so
/// two tasks on different harts cannot interleave their
/// output byte-by-byte.
pub fn write_bytes(bytes: &[u8]) {
    let _guard = PRINT_LOCK.lock();
    for &b in bytes {
        UART0.write_byte(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divisor_for_qemu_virt_115200_is_2() {
        assert_eq!(divisor_for(3_686_400, 115_200), 2);
        assert_eq!(UART_DIVISOR, 2);
    }

    #[test]
    fn divisor_for_other_rates() {
        // 9600 baud at the same clock: 3686400 / (16 * 9600) = 24.
        assert_eq!(divisor_for(3_686_400, 9_600), 24);
        // 115200 baud at the classic 1.8432 MHz clock: divisor 1.
        assert_eq!(divisor_for(1_843_200, 115_200), 1);
    }

    #[test]
    fn init_sequence_is_exactly_the_16550_programming_order() {
        // DLAB first, divisor low, divisor high, 8N1, FIFO, IER, MCR.
        assert_eq!(
            INIT_SEQUENCE,
            &[
                (REG_LCR, 0x80),
                (REG_THR_RBR, 0x02),
                (REG_IER, 0x00),
                (REG_LCR, 0x03),
                (REG_FCR_IIR, 0x07),
                (REG_IER, 0x00),
                (REG_MCR, 0x00),
            ]
        );
        // The divisor bytes in the sequence match the computed divisor.
        assert_eq!(INIT_SEQUENCE[1].1, UART_DIVISOR as u8);
        assert_eq!(INIT_SEQUENCE[2].1, (UART_DIVISOR >> 8) as u8);
        // LCR leaves DLAB clear after init, so offsets 0/1 are THR/IER again.
        assert_eq!(INIT_SEQUENCE[3], (REG_LCR, LCR_8N1));
        assert_eq!(LCR_8N1 & LCR_DLAB, 0);
    }

    #[test]
    fn lsr_bit_decoders() {
        assert!(thr_empty(0x20));
        assert!(thr_empty(0x60));
        assert!(!thr_empty(0x00));
        assert!(!thr_empty(0x40));
        assert!(data_ready(0x01));
        assert!(!data_ready(0x20));
    }

    #[test]
    fn register_offsets_match_the_16550_map() {
        assert_eq!(REG_THR_RBR, 0);
        assert_eq!(REG_IER, 1);
        assert_eq!(REG_FCR_IIR, 2);
        assert_eq!(REG_LCR, 3);
        assert_eq!(REG_MCR, 4);
        assert_eq!(REG_LSR, 5);
        assert_eq!(UART0_BASE, 0x1000_0000);
    }
}
