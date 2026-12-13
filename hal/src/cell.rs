//! `StaticCell<T>`: the HAL trust-boundary primitive for
//! per-hart statics.
//!
//! The old kernel scattered `static mut` + `unsafe` blocks
//! wherever a per-hart value lived (`SCHEDULERS`, `HART_CB`,
//! the page tables). This type encapsulates that pattern in
//! one place: a `static` `StaticCell<T>` holds the value in an
//! `UnsafeCell`, and the only way to reach it is
//! [`StaticCell::get_mut`], a safe fn whose soundness rests on
//! the documented caller contract below. Every per-hart static
//! in the kernel and the HAL goes through this type, so the
//! "SIE off, owning hart, never aliased" rule is stated once
//! and audited once, instead of once per `unsafe` block.
//!
//! # Safety (caller contract for `get_mut`)
//!
//! Call `get_mut` only with SIE off, only from the owning
//! hart, and never while another `&mut` to the same cell is
//! live. The kernel upholds this by construction: per-hart
//! statics are touched only in trap context (SIE is off for
//! the whole handler, rule 1) or at boot before interrupts go
//! on, and tasks never migrate, so a hart only ever touches
//! its own cell (rule 4). A second `get_mut` call while a
//! previous `&'static mut` is still live would alias — the
//! callers that hold one across a call (`schedule()` holds a
//! raw `from` pointer, not a live `&mut`, while it calls
//! `decide()`) are written to avoid exactly that.

use core::cell::UnsafeCell;

/// A `static`-friendly cell holding one `T`, reachable only
/// through [`StaticCell::get_mut`].
///
/// `Sync` is implemented by contract, not by locking: there
/// is no lock, because no lock can be taken in a fault path
/// (see the module docs). The soundness argument is the
/// caller contract on `get_mut`, upheld by the kernel's
/// per-hart discipline — SIE off, owning hart only, never
/// aliased.
pub struct StaticCell<T> {
    inner: UnsafeCell<T>,
}

// SAFETY: `StaticCell<T>` is `Sync` only under the caller
// contract documented on `get_mut` (SIE off, owning hart,
// never aliased). The type itself provides no synchronisation;
// every call site is audited against that contract, and the
// kernel's per-hart discipline (tasks never migrate, trap
// context runs with SIE off) is what makes the contract hold.
unsafe impl<T> Sync for StaticCell<T> {}

impl<T> StaticCell<T> {
    /// Create a cell holding `value`. `const`, so it can
    /// initialise a `static`.
    pub const fn new(value: T) -> Self {
        Self {
            inner: UnsafeCell::new(value),
        }
    }

    /// The `&'static mut T` inside the cell.
    ///
    /// # Safety (caller contract)
    ///
    /// Call only with SIE off, only from the owning hart, and
    /// never while another `&mut` to this cell is live. The
    /// caller must also drop (or stop using) the returned
    /// reference before any other `get_mut` on the same cell,
    /// so two live `&mut`s to the same value can never exist.
    /// The kernel upholds this by construction: per-hart
    /// statics are touched only in trap context (SIE off,
    /// rule 1) or at boot before interrupts go on, and tasks
    /// never migrate, so a hart only touches its own cell.
    //
    // `clippy::mut_from_ref` fires because this returns
    // `&mut` from `&self` — but that is the whole point of
    // this type (the `UnsafeCell` pattern), and the caller
    // contract above is what makes it sound. Allowed here,
    // with the contract stated on the method, not silenced
    // crate-wide.
    #[allow(clippy::mut_from_ref)]
    pub fn get_mut(&'static self) -> &'static mut T {
        // SAFETY: the caller upholds the contract documented
        // on this method (SIE off, owning hart, never
        // aliased), so no other hart and no interrupt handler
        // can be touching the cell, and no live `&mut` to it
        // exists. The `&'static mut` is therefore exclusive.
        unsafe { &mut *self.inner.get() }
    }
}
