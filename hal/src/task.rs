//! Kernel-stack fabrication for a new user task.
//!
//! A new user task's kernel stack is fabricated at creation: a
//! trap frame (pre-filled with `sepc` = entry, `regs[2]` =
//! user sp, `sstatus` = `0x40020` — SPP=U, SPIE=1, SUM=1) sits
//! directly below a switch frame whose `ra` is the
//! [`user_entry_stub`](crate::trap::user_entry_stub_addr) and
//! whose `s11` is the frame pointer. The first `switch()` to
//! the task pops the switch frame and `ret`s into the stub,
//! which loads `sepc`/`sstatus`/`sp` (and `gp`/`tp`, both 0)
//! from the frame and `sret`s into U-mode.
//!
//! [`KernelStack`] owns the whole fabrication: the 16 KiB heap
//! `Box`, the stack top, the [`Context`](crate::context::Context),
//! and the trap frame (which lives inside the box, at
//! `kstack_top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE`). The
//! kernel's `Task` holds a `KernelStack` instead of raw
//! `kstack` / `ctx` / `trap_frame` pointers — the only raw
//! pointers that escape are the ones the scheduler hands to
//! `switch()` / `enter()`, via the accessors below, which is
//! the switch's documented caller contract.

extern crate alloc;

use alloc::boxed::Box;

use crate::context::Context;
use crate::trap::{TrapFrame, TRAP_FRAME_SIZE, USER_ENTRY_SSTATUS};

/// Size of one task's kernel stack (16 KiB).
pub const KSTACK_SIZE: usize = 16 * 1024;
/// Size of the switch frame `switch()` saves/restores:
/// `ra` + `s0`–`s11` = 13 words.
pub const SWITCH_FRAME_SIZE: usize = 13 * 8;
/// Offset of `ra` in the switch frame.
pub const SWITCH_RA_OFFSET: usize = 0;
/// Offset of `s11` in the switch frame. On first entry it
/// carries the trap-frame pointer for the user-entry stub.
pub const SWITCH_S11_OFFSET: usize = 12 * 8;

// Layout pins: the switch frame and the stack size are fixed
// by the switch assembly and the trap entry.
const _: () = assert!(SWITCH_FRAME_SIZE == 13 * 8);
const _: () = assert!(SWITCH_S11_OFFSET == 12 * 8);
const _: () = assert!(KSTACK_SIZE == 16 * 1024);
const _: () = assert!(TRAP_FRAME_SIZE == 288);

/// A user task's fabricated kernel stack: the 16 KiB heap box,
/// its top, the saved kernel context, and the pre-filled trap
/// frame (inside the box). Freed when the owning `Task` is
/// reaped after exit.
pub struct KernelStack {
    /// Kernel stack (owned). 16 KiB, heap-allocated with
    /// `new_zeroed` — never materialised on the caller's stack
    /// (the old tree's boot-stack overflow lesson).
    kstack: Box<[u8; KSTACK_SIZE]>,
    /// Top of the kernel stack (`kstack` base + `KSTACK_SIZE`).
    kstack_top: usize,
    /// Saved kernel context (switch frame pointer).
    ctx: Context,
}

impl KernelStack {
    /// Fabricate a user task's kernel stack: a pre-filled trap
    /// frame below a switch frame whose `ra` is the user-entry
    /// stub and whose `s11` is the frame pointer. `stub_addr`
    /// is the address of `user_entry_stub` (0 on the host,
    /// where the stub does not exist and is never called).
    /// (See [`fabricate_user_stack`] for the free-function form.)
    fn new_fabricated(entry: u64, user_sp: u64, stub_addr: usize) -> Self {
        // Zeroed heap allocation: a 16 KiB stack must never be
        // built on the caller's stack.
        let kstack: Box<[u8; KSTACK_SIZE]> =
            // SAFETY: `Box::new_zeroed().assume_init()` is the
            // standard way to allocate a zeroed `[u8; N]`; the
            // box is fully initialised (all zeros) by it.
            unsafe { Box::new_zeroed().assume_init() };
        let base = kstack.as_ptr() as usize;
        let top = base + KSTACK_SIZE;
        let frame_ptr = top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE;
        let switch_ptr = top - SWITCH_FRAME_SIZE;
        // Pre-fill the trap frame: entry point, user stack,
        // sstatus SPP=U/SPIE=1/SUM=1; everything else zero
        // (notably gp/tp = 0 — the programs use neither).
        // SAFETY: `frame_ptr` is inside the freshly allocated
        // stack, 288-byte aligned to the frame layout, and the
        // stack is owned by this `KernelStack`.
        unsafe {
            let frame = &mut *(frame_ptr as *mut TrapFrame);
            frame.sepc = entry;
            frame.regs[2] = user_sp;
            frame.sstatus = USER_ENTRY_SSTATUS;
            // Fabricate the switch frame: ra = stub, s0..s10 = 0,
            // s11 = the trap-frame pointer.
            let sw = switch_ptr as *mut usize;
            sw.add(SWITCH_RA_OFFSET / 8).write(stub_addr);
            sw.add(SWITCH_S11_OFFSET / 8).write(frame_ptr);
        }
        Self {
            kstack,
            kstack_top: top,
            ctx: Context { sp: switch_ptr },
        }
    }

    /// Base of the kernel stack (`kstack_top - KSTACK_SIZE`).
    pub fn kstack_base(&self) -> usize {
        self.kstack.as_ptr() as usize
    }

    /// Top of the kernel stack (`kstack` base + `KSTACK_SIZE`).
    pub fn kstack_top(&self) -> usize {
        self.kstack_top
    }

    /// The task's trap frame, mutably. Lives inside the owned
    /// box, at `kstack_top - SWITCH_FRAME_SIZE -
    /// TRAP_FRAME_SIZE`; the `&mut self` borrow is what makes
    /// the returned reference exclusive.
    pub fn trap_frame(&mut self) -> &mut TrapFrame {
        // SAFETY: the frame pointer is inside the owned box
        // (computed in `fabricate_user_stack`), and `&mut self`
        // guarantees no other reference to it is live.
        unsafe { &mut *(self.frame_ptr() as *mut TrapFrame) }
    }

    /// The task's trap frame, shared. Same address as
    /// [`KernelStack::trap_frame`].
    pub fn trap_frame_ref(&self) -> &TrapFrame {
        // SAFETY: the frame pointer is inside the owned box
        // (computed in `fabricate_user_stack`), and `&self`
        // guarantees no `&mut` to it is live.
        unsafe { &*(self.frame_ptr() as *const TrapFrame) }
    }

    /// The task's saved kernel context, mutably.
    pub fn context(&mut self) -> &mut Context {
        &mut self.ctx
    }

    /// The task's saved kernel context, shared.
    pub fn context_ref(&self) -> &Context {
        &self.ctx
    }

    /// Address of the trap frame inside the box.
    fn frame_ptr(&self) -> usize {
        self.kstack_top - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE
    }
}

/// Fabricate a user task's kernel stack (see
/// [`KernelStack`]): a pre-filled trap frame below a switch
/// frame whose `ra` is the user-entry stub and whose `s11` is
/// the frame pointer. `stub_addr` is the address of
/// `user_entry_stub` (0 on the host, where the stub does not
/// exist and is never called).
pub fn fabricate_user_stack(entry: u64, user_sp: u64, stub_addr: usize) -> KernelStack {
    KernelStack::new_fabricated(entry, user_sp, stub_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trap::HartCb;

    #[test]
    fn switch_frame_layout_is_fixed() {
        assert_eq!(SWITCH_FRAME_SIZE, 104);
        assert_eq!(SWITCH_RA_OFFSET, 0);
        assert_eq!(SWITCH_S11_OFFSET, 96);
        assert_eq!(core::mem::size_of::<Context>(), 8);
        assert_eq!(core::mem::size_of::<HartCb>(), 24);
        assert_eq!(core::mem::offset_of!(HartCb, scratch1), 16);
    }

    #[test]
    fn new_user_task_fabricates_entry_frame() {
        let stack = fabricate_user_stack(0x8300_0000, 0x833f_fff0, 0);
        assert_eq!(stack.kstack_top(), stack.kstack_base() + KSTACK_SIZE);
        // Switch frame at top - 104; its ra is the stub (0 on
        // the host) and its s11 is the trap-frame pointer.
        let sw = (stack.kstack_top() - SWITCH_FRAME_SIZE) as *const usize;
        // SAFETY: `sw` points at the fabricated switch frame
        // inside the stack this test owns; the reads below only
        // inspect it, and nothing else touches the box.
        unsafe {
            assert_eq!(*sw.add(SWITCH_RA_OFFSET / 8), 0);
            assert_eq!(
                *sw.add(SWITCH_S11_OFFSET / 8),
                stack.kstack_top() - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE
            );
            assert_eq!(
                stack.context_ref().sp,
                stack.kstack_top() - SWITCH_FRAME_SIZE
            );
            // The trap frame below it is pre-filled.
            let f = stack.trap_frame_ref();
            assert_eq!(f.sepc, 0x8300_0000);
            assert_eq!(f.regs[2], 0x833f_fff0);
            assert_eq!(f.sstatus, USER_ENTRY_SSTATUS);
            assert_eq!(f.regs[4], 0, "tp starts at 0");
            assert_eq!(
                f as *const TrapFrame as usize,
                stack.kstack_top() - SWITCH_FRAME_SIZE - TRAP_FRAME_SIZE
            );
        }
    }
}
