/* Linker script for the RustV initctl program, RISC-V (M6).
 * The kernel maps the program at 0x82a00000 (its compact slot
 * just above the kernel image) with user-accessible pages: a
 * static PIE-less ELF whose segments the kernel loads verbatim
 * at their vaddr. ENTRY is _start.
 *
 * RAM-fix move: the old base 0x89000000 was past the end of a
 * 128 MiB machine's RAM, so the M7 boot could never have
 * installed it. The new base sits in free RAM after the seat's
 * compact footprint and before the old-tree slots — the same
 * address on a 512 MiB machine.
 */
ENTRY(_start)

SECTIONS {
    . = 0x82a00000;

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
