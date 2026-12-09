//!
//! The fresh RustV kernel binary: only `_start`.
//!
//! `_start` lives in the binary crate (not the library) so the
//! linker definitely pulls the object that defines it in. All
//! kernel logic lives in the library (`rustv_fresh_kernel`).

#![no_std]
#![no_main]

use core::arch::global_asm;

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
    // the `PRINT_LOCK` doc in uart.rs).
    rustv_fresh_kernel::uart::write_fmt_unlocked(core::format_args!("riscv: PANIC: {}\n", info));
    park();
}
// `_start` is RISC-V assembly: it only exists on the riscv64
// target. On the host (unit tests) the bin is an empty shell —
// the library carries all testable code.
#[cfg(target_arch = "riscv64")]
global_asm!(
    r#"
    .section .text._start
    .globl _start
    .type _start, @function
_start:
    # Save the OpenSBI / SBI HSM handoff: a0 = hart id, a1 = DTB
    # pointer (OpenSBI passes the DTB; SBI HSM hart_start passes
    # the opaque the boot hart supplied, which is the DTB too).
    # mhartid is M-mode-only, so this is the only chance S-mode
    # ever gets to learn its hart id.
    mv s0, a0
    mv s1, a1

    # Boot-hart election (M2): the first hart to arrive wins the
    # amoswap (old value 0) and becomes the boot hart; every later
    # arrival is a secondary (started via SBI HSM hart_start) and
    # takes the secondary path. A same-hart re-entry is harmless
    # now: it can no longer clear BSS, it just runs the secondary
    # path and parks.
    la t3, BOOT_STARTED
    li t4, 1
    amoswap.w.aq t5, t4, (t3)
    bnez t5, .Lsecondary

    # Boot hart: gp, tp = hart id, sp = its own 16 KiB stack
    # (stack top = __stacks_start + (hart+1) * 16K; see
    # smp::stack_top_for — the same arithmetic lives in Rust for
    # the host tests).
    la gp, __global_pointer$
    mv tp, s0
    la sp, __stacks_start
    li t0, 16384
    mul t1, s0, t0
    add sp, sp, t1
    add sp, sp, t0

    # Clear BSS: __bss_start..__bss_end, 8-byte aligned by the
    # linker script, so the sd loop covers it exactly. The stacks
    # and heap sit after __bss_end and are NOT cleared.
    la t0, __bss_start
    la t1, __bss_end
.Lbss_loop:
    bge t0, t1, .Lbss_done
    sd zero, 0(t0)
    addi t0, t0, 8
    j .Lbss_loop
.Lbss_done:
    # Publish BSS_READY (in .data) so secondaries spinning in
    # .Lsecondary may proceed; the fence orders the BSS writes
    # before the flag store.
    fence rw, rw
    la t0, BSS_READY
    li t1, 1
    sw t1, 0(t0)
    # Restore the handoff and call into Rust. Never returns.
    mv a0, s0
    mv a1, s1
    call rustv_kernel_main
    # If it ever did return, park.
.Lpark:
    wfi
    j .Lpark

.Lsecondary:
    # Secondary hart (SBI HSM hart_start): wait until the boot
    # hart has cleared BSS, then take its own stack and call into
    # Rust. Plain spin, not wfi: no interrupts are enabled yet, so
    # wfi could sleep forever here.
    la t3, BSS_READY
.Lwait_bss:
    lw t4, 0(t3)
    beqz t4, .Lwait_bss
    la gp, __global_pointer$
    mv tp, s0
    la sp, __stacks_start
    li t0, 16384
    mul t1, s0, t0
    add sp, sp, t1
    add sp, sp, t0
    mv a0, s0
    mv a1, s1
    call rustv_secondary_main
    # Never returns.
    wfi
    j .Lpark

    # The double-boot flag and the BSS-ready flag: .data (see the
    # linker script), zero at first boot because the ELF loads
    # them as 0. They must NOT live in .bss: a second entry's BSS
    # clear must not be able to zero the very flags that exist to
    # order the boot.
    .section .data
    .globl BOOT_STARTED
    .balign 4
BOOT_STARTED:
    .word 0
    .globl BSS_READY
    .balign 4
BSS_READY:
    .word 0
    "#
);

// The binary crate has no Rust entry point on the host either:
// `_start` (riscv64 only) calls into the library's
// `rustv_kernel_main` / `rustv_secondary_main` and never returns.
// This satisfies `#![no_main]`; under `cargo test` the harness
// supplies the test entry point.
