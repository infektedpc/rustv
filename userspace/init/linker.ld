/* Linker script for the RustV init program, RISC-V (M6).
 * The kernel maps the program at 0x85000000 (its slot) with
 * user-accessible pages, so the link-time addresses must be the
 * addresses the program actually runs at: a static PIE-less ELF
 * whose segments the kernel loads verbatim at their vaddr.
 * ENTRY is _start: the kernel's `sret` frame jumps there in
 * U-mode. `*(.text._start)` is pinned first for entry
 * determinism (the old tree's Batch 9 lesson: the entry drifted
 * off the code base once before).
 */
ENTRY(_start)

SECTIONS {
    . = 0x85000000;

    .text : {
        *(.text._start)
        *(.text .text.*)
    }

    .rodata : {
        *(.rodata .rodata.*)
    }

    .data : {
        *(.data .data.*)
    }

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    }
}
