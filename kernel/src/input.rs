//! Kernel input queue: bytes the UART RX interrupt received,
//! waiting for a userspace `read(0)`.
//!
//! One ring buffer, 256 bytes, behind the kernel spinlock. It is
//! filled in interrupt context (the PLIC handler drains the UART
//! into it) and drained in syscall context (`read` on fd 0).
//! Both sides run with SIE off — the interrupt handler by
//! hardware, the syscall handler by the design rule — so the
//! lock can never be taken re-entrantly and never deadlocks.
//!
//! `read` is non-blocking by design (the old tree's contract):
//! an empty queue returns `-EAGAIN`, and the shell polls and
//! yields. A full queue drops the oldest byte — keystrokes are
//! cheap, and a blocked interrupt handler is not an option.
//!
//! Function and UI map: `push_byte` is the interrupt-side
//! producer (UART/virtio input); `pop_byte` and `pending` are
//! the syscall-side consumers behind `read(0)` and
//! `input_wait`, which is how the shell, terminal, and
//! compositor block for keystrokes instead of polling.

use rustv_hal::heap::SpinLock;

/// Ring capacity in bytes.
pub const INPUT_CAP: usize = 256;

/// A byte ring: `head` is where the next byte is written,
/// `tail` where the next byte is read. `len` tracks fullness
/// (head == tail is ambiguous without it).
pub struct InputQueue {
    buf: [u8; INPUT_CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl InputQueue {
    pub const fn new() -> Self {
        Self {
            buf: [0; INPUT_CAP],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Bytes waiting to be read.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no input bytes are waiting.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Push one byte; when full, the oldest byte is dropped to
    /// make room (the queue never blocks its producer).
    pub fn push(&mut self, b: u8) {
        if self.len == INPUT_CAP {
            self.tail = (self.tail + 1) % INPUT_CAP;
            self.len -= 1;
        }
        self.buf[self.head] = b;
        self.head = (self.head + 1) % INPUT_CAP;
        self.len += 1;
    }

    /// Pop one byte, or `None` when empty.
    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.buf[self.tail];
        self.tail = (self.tail + 1) % INPUT_CAP;
        self.len -= 1;
        Some(b)
    }
}

impl Default for InputQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// The single kernel input queue.
static INPUT: SpinLock<InputQueue> = SpinLock::new(InputQueue::new());

/// Push one received byte into the queue (interrupt context).
pub fn push_byte(b: u8) {
    INPUT.lock().push(b);
}

/// Pop one byte for `read(0)` (syscall context), or `None`.
pub fn pop_byte() -> Option<u8> {
    INPUT.lock().pop()
}

/// Bytes currently waiting (a diagnostic for the boot print).
pub fn pending() -> usize {
    INPUT.lock().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_pop_is_fifo() {
        let mut q = InputQueue::new();
        assert!(q.is_empty());
        q.push(b'a');
        q.push(b'b');
        q.push(b'c');
        assert_eq!(q.len(), 3);
        assert_eq!(q.pop(), Some(b'a'));
        assert_eq!(q.pop(), Some(b'b'));
        assert_eq!(q.pop(), Some(b'c'));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn full_queue_drops_oldest() {
        let mut q = InputQueue::new();
        for i in 0..INPUT_CAP {
            q.push(i as u8);
        }
        assert_eq!(q.len(), INPUT_CAP);
        q.push(0xff);
        assert_eq!(q.len(), INPUT_CAP);
        // Byte 0 was dropped; byte 1 is now first.
        assert_eq!(q.pop(), Some(1));
        assert_eq!(q.pop(), Some(2));
    }

    #[test]
    fn wraparound_keeps_order() {
        let mut q = InputQueue::new();
        for i in 0..200u8 {
            q.push(i);
        }
        for _ in 0..150 {
            q.pop();
        }
        for i in 200..250u8 {
            q.push(i);
        }
        // Remaining: 150..200 then 200..250.
        assert_eq!(q.pop(), Some(150));
        let mut last = 150u8;
        while let Some(b) = q.pop() {
            last = b;
        }
        assert_eq!(last, 249);
    }
}
