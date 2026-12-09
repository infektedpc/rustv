/* Linker script for the RustV seat-manager program, RISC-V (M6).
 * The kernel maps the program at 0x88000000 (its slot) with
 * user-accessible pages: a static PIE-less ELF whose segments the
 * kernel loads verbatim at their vaddr. ENTRY is _start.
 */
ENTRY(_start)

SECTIONS {
    . = 0x88000000;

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
