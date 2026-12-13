//!
//! The fresh RustV kernel binary: only `_start`.
//!
//! `_start` lives in the binary crate (not the library) so the
//! linker definitely pulls the object that defines it in. All
//! kernel logic lives in the library (`rustv_fresh_kernel`).

#![no_std]
#![no_main]
// `deny`, not `forbid`: `global_asm!` for `_start` (in `start.rs`)
// is flagged by the `unsafe_code` lint, and `forbid` cannot be
// overridden by a scoped `#[allow]` (E0453). `deny` still makes
// any *new* unsafe a hard compile error; the only `allow` in this
// crate is the one documented allow on the `mod start;`
// declaration below.
#![deny(unsafe_code)]

use rustv_fresh_kernel::park;

/// Panic handler (binary-owned: the linker only pulls library
/// objects that resolve a reference, and nothing in the binary
/// references the library's handler — so it lives here). Print the
/// message on the serial console and park. M1 has no other output
/// channel. Not compiled for host tests: the test harness provides
/// std's handler there.
#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Unlocked on purpose: a panic raised while formatting
    // inside the print lock must still be able to print (see
    // the `PRINT_LOCK` doc in hal/src/uart.rs).
    rustv_hal::uart::write_fmt_unlocked(core::format_args!("riscv: PANIC: {}\n", info));
    park();
}
// `_start` lives in `start.rs` (assembly): the `unsafe_code` allow
// is scoped to that one module (see its header). On the host
// (unit tests) the bin is an empty shell — the library carries
// all testable code.
#[cfg(target_arch = "riscv64")]
#[allow(unsafe_code)]
mod start;

// The binary crate has no Rust entry point on the host either:
// `_start` (riscv64 only) calls into the library's
// `rustv_kernel_main` / `rustv_secondary_main` and never returns.
// This satisfies `#![no_main]`; under `cargo test` the harness
// supplies the test entry point.
