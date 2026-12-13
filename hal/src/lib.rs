//! RustV hardware abstraction layer.
//!
//! All `unsafe` code in the kernel lives in this crate, behind
//! safe APIs (see `HAL-DESIGN.md` at the workspace root). The
//! kernel crate carries `#![deny(unsafe_code)]`; this crate
//! is the one place unsafe is allowed, and every unsafe site
//! here carries a `SAFETY` justification (enforced by the
//! lints below) and is listed in `HAL-SAFETY.md`.
//!
//! Host behaviour: every hardware access is `cfg`-gated so the
//! host build (unit tests) behaves exactly as the kernel's old
//! inline versions did — CSR reads return 0, SBI reports
//! NOT_SUPPORTED, MMIO is never touched with a real address.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::missing_safety_doc)]

extern crate alloc;

// Modules land one per phase (see HAL-DESIGN.md); each is
// filled in by its phase and must keep the gate green.
pub mod cell;
pub mod context;
pub mod csr;
pub mod dtb;
pub mod heap;
pub mod mmio;
pub mod plic;
pub mod sbi;
pub mod task;
pub mod trap;
pub mod uart;
pub mod user;
pub mod virtio;
pub mod vm;
