/* Linker script for the RustV terminal program, RISC-V.
 * The kernel maps the program at 0x87000000 (its fixed 16 MiB
 * slot — see `PROGRAMS` in kernel/src/userspace.rs) with
 * user-accessible pages: a static PIE-less ELF whose segments
 * the kernel loads verbatim at their vaddr. ENTRY is _start.
 * Same base the old-tree terminal used, so the spawn table is
 * unchanged; a wrong base would fail loader validation
 * cleanly (`BadEntry`).
 */
ENTRY(_start)

SECTIONS {
    . = 0x87000000;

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
