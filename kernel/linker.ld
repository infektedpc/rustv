/* Fresh RustV kernel linker script.
 *
 * OpenSBI jumps to `_start` at 0x80200000 — NOT 0x80000000
 * (OpenSBI itself occupies the bottom of RAM; 0x80000000 would
 * collide with it and nothing would boot). `*(.text._start)` is
 * pinned first, so the entry point is the first thing in the image.
 *
 * Layout: .text, .rodata, .data, .sdata (with __global_pointer$,
 * so `gp`-relative addressing has a base), .bss (with per-hart
 * 16 KiB boot stacks at its top: __stacks_start..__stacks_end,
 * hart H's stack top is __stacks_start + (H+1) * 16K — see
 * smp.rs), then a 16 MiB heap reservation
 * (__heap_start..__heap_end) for M2. The `_start` assembly clears
 * __bss_start..__bss_end; the stacks and heap sit *after*
 * __bss_end and are NOT cleared — the stacks need no clearing
 * (`sp` starts at the hart's stack top and the kernel never reads
 * below `sp` before writing) and the heap allocator writes its
 * own metadata on init (M2).
 *
 * BOOT_STARTED (the double-boot guard in _start) lives in .data,
 * NOT .bss: a second entry's BSS clear must not be able to zero
 * the very flag that exists to catch it. .data sits before .bss
 * here, and _start clears only __bss_start..__bss_end.
 */

ENTRY(_start)

SECTIONS {
    . = 0x80200000;

    .text : {
        *(.text._start)
        *(.text .text.*)
    }

    .rodata : {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        *(.eh_frame .eh_frame.*)
    }

    .data : {
        *(.data .data.*)
    }

    .sdata : {
        /* gp points 0x800 into the small-data area, so +/-2 KiB
         * gp-relative offsets cover it. Defined even when .sdata
         * is empty: `_start` sets gp unconditionally. */
        __global_pointer$ = . + 0x800;
        *(.sdata .sdata.*)
    }

    .bss : {
        /* Align first: .data may end 4-byte aligned (BOOT_STARTED
         * is a single .word), and _start's BSS loop stores 8 bytes
         * at a time — an unaligned __bss_start faults with
         * StoreAddressMisaligned on the very first store. */
        . = ALIGN(8);
        __bss_start = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
        /* Per-hart boot stacks (M2 SMP bring-up): 8 harts x 16 KiB.
         * Hart H's stack occupies [__stacks_start + H*16K,
         * __stacks_start + (H+1)*16K); _start computes its own
         * stack top from its hart id (see smp::stack_top_for).
         * The stacks are NOT cleared by the BSS loop. */
        . = ALIGN(16);
        __stacks_start = .;
        . += 8 * 16K;
        __stacks_end = .;
        /* M2 heap reservation: 16 MiB after the stack. The DTB
         * OpenSBI hands over lives at the top of RAM, far above
         * here, so no live data sits in this range. */
        . = ALIGN(4096);
        __heap_start = .;
        . += 16M;
        __heap_end = .;
    }

    /DISCARD/ : {
        *(.riscv.attributes)
        *(.comment)
        *(.note .note.*)
    }
}
