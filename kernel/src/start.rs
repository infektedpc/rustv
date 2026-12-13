//! `_start`: the RISC-V entry point, in assembly.
//!
//! This module exists so the `unsafe_code` allow can be scoped to
//! exactly this file: `global_asm!` is flagged by the
//! `unsafe_code` lint (using the macro is unsafe even though it
//! needs no `unsafe` block), and an `#[allow]` on the macro
//! invocation itself does not apply (rustc reports it unused), so
//! the allow lives on the `mod start;` declaration in main.rs.
//! Nothing else lives in this module.

use core::arch::global_asm;

// `_start` is RISC-V assembly: it only exists on the riscv64
// target (this whole module is only compiled there, via the
// `mod start;` declaration in main.rs). On the host the bin is an
// empty shell — the library carries all testable code.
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
