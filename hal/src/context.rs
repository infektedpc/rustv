//! Kernel context: the saved stack pointer, and the switch
//! primitives.
//!
//! [`Context`] holds one word: the stack pointer. `switch()`
//! saves `ra` and `s0`–`s11` (13 words, 104 bytes) on the
//! current stack, stores `sp` into `from->sp`, loads `sp` from
//! `to->sp`, restores the 13 words, and `ret`s. It does not
//! save `a0`–`a7` or `t0`–`t6`: the caller (the trap handler)
//! holds nothing live in them across the call — the Rust
//! compiler treats `switch()` as an ordinary `extern "C"` call
//! and preserves what it needs in callee-saved registers or on
//! the stack, both of which `switch()` restores. The code after
//! a `switch()` call therefore resumes in the *target* task's
//! context with the target's saved state, which is exactly the
//! continuation that task left behind.
//!
//! `switch()` is only called from the trap handler, as its last
//! action. `enter()` is the load-only half: it abandons the
//! current stack without saving it, used only when the current
//! task has exited and will never resume.
//!
//! `Context` has no public arbitrary-`sp` constructor: a
//! context can only come from HAL stack fabrication
//! ([`crate::task::fabricate_user_stack`]) or from
//! [`Context::zero`] for the idle context. That is what keeps a
//! mistyped stack pointer out of `switch()`.
//!
//! Raw pointers, not references: `switch` takes
//! `*mut Context` / `*const Context` rather than `&mut` / `&`.
//! The scheduler takes the raw `from` pointer *before* it calls
//! `decide()`, which borrows the scheduler mutably — a
//! reference-based wrapper would not survive that borrow
//! pattern without restructuring the yield path (rule 3:
//! minimal, explicit, asserted switch). The raw pointers are
//! the behaviour-preserving choice; the caller contract below
//! is the same one the old `# Safety` docs on the kernel's
//! `switch()` / `enter()` stated, moved into HAL's API
//! contract instead of dropped.

/// Kernel context: the saved stack pointer. The callee-saved
/// registers live in the switch frame on the stack, not here.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Context {
    /// Stack pointer: points at the saved switch frame
    /// (`[ra, s0..s11]`) at the bottom of the kernel stack.
    pub sp: usize,
}

impl Context {
    /// The idle context: no stack yet. The park loop's context
    /// is saved into it by the first `switch()` away from idle.
    pub const fn zero() -> Self {
        Self { sp: 0 }
    }
}

// Layout pin: the switch assembly and the stack fabrication
// both rely on `Context` being exactly one word.
const _: () = assert!(core::mem::size_of::<Context>() == 8);

/// Save the callee-saved registers, switch stacks, restore the
/// target's callee-saved registers, and return into the target.
/// `from->sp` is written before `to->sp` is loaded, so the
/// caller's context is saved even if `from == to` is never a
/// case the scheduler produces (it always switches between
/// distinct contexts).
///
/// Caller contract: `from` and `to` must point at live
/// `Context`s whose stacks hold valid switch frames
/// (`[ra, s0..s11]`), and the call must happen with SIE off,
/// from the trap handler, as its last action. The `to` context
/// must belong to a task (or the idle loop) on the calling hart.
#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
pub extern "C" fn switch(from: *mut Context, to: *const Context) {
    core::arch::naked_asm!(
        "addi sp, sp, -104",
        "sd ra, 0(sp)",
        "sd s0, 8(sp)",
        "sd s1, 16(sp)",
        "sd s2, 24(sp)",
        "sd s3, 32(sp)",
        "sd s4, 40(sp)",
        "sd s5, 48(sp)",
        "sd s6, 56(sp)",
        "sd s7, 64(sp)",
        "sd s8, 72(sp)",
        "sd s9, 80(sp)",
        "sd s10, 88(sp)",
        "sd s11, 96(sp)",
        "sd sp, 0(a0)",
        "ld sp, 0(a1)",
        "ld ra, 0(sp)",
        "ld s0, 8(sp)",
        "ld s1, 16(sp)",
        "ld s2, 24(sp)",
        "ld s3, 32(sp)",
        "ld s4, 40(sp)",
        "ld s5, 48(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}

/// Load `to`'s context without saving the current one. The
/// caller never resumes on this stack. Used only when the
/// current task has exited.
///
/// Caller contract: `to` must point at a live `Context` whose
/// stack holds a valid switch frame (`[ra, s0..s11]`), belonging
/// to a task (or the idle loop) on the calling hart, and the
/// call must happen with SIE off, from the trap handler's exit
/// path, after the current task has been moved to the dead list.
#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
pub extern "C" fn enter(to: *const Context) -> ! {
    core::arch::naked_asm!(
        "ld sp, 0(a0)",
        "ld ra, 0(sp)",
        "ld s0, 8(sp)",
        "ld s1, 16(sp)",
        "ld s2, 24(sp)",
        "ld s3, 32(sp)",
        "ld s4, 40(sp)",
        "ld s5, 48(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}
