/* Linker script for the RustV seat-manager program, RISC-V (M6).
 * The kernel maps the program at 0x82600000 (its compact slot
 * just above the kernel image) with user-accessible pages: a
 * static PIE-less ELF whose segments the kernel loads verbatim
 * at their vaddr. ENTRY is _start.
 *
 * RAM-fix move: the old base 0x88000000 was the first byte past
 * a 128 MiB machine's RAM, so the M7 boot died installing the
 * seat. The new base sits in free RAM after the kernel image
 * (heap end ~0x82245000) and before the old-tree slots, with
 * the stack and heap packed right after the image by the
 * kernel's compact layout — the same address on a 512 MiB
 * machine.
 */
ENTRY(_start)

SECTIONS {
    . = 0x82600000;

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
