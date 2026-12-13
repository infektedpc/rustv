//! Userspace loader + spawn table (M3).
//!
//! Loads the prebuilt userspace ELFs (embedded by `build.rs`
//! from the old RustV tree, read-only reference) into slots
//! inside the RAM the DTB's `memory` node reports — never
//! past it (M7 died on a 128 MiB machine because the slots
//! were hardcoded for a 1 GiB machine: the seat's old base
//! `0x88000000` was the first byte past RAM).
//!
//! Two slot shapes:
//! - The five old-tree programs keep their fixed 16 MiB slots:
//!   hello `0x83000000`, sh `0x84000000`, init `0x85000000`,
//!   compositor `0x86000000`, terminal `0x87000000`. Inside a
//!   slot the image occupies the first 4 MiB (up to the user
//!   stack), the user stack is 16 KiB ending at
//!   `code_base + 4 MiB`, and the user heap is 64 KiB at
//!   `code_base + 12 MiB`.
//! - Seat and initctl use compact layouts just above the kernel
//!   image (seat `0x82600000`, initctl `0x82a00000`): the user
//!   stack (16 KiB) sits immediately after the image, the heap
//!   (64 KiB) immediately after the stack. Their footprints are
//!   ~52 KiB and ~112 KiB, so all seven programs fit in 128 MiB
//!   with megabytes to spare on every side.
//!
//! The loader is the old tree's copy-then-protect discipline:
//! map every segment page R/W, copy the file bytes and zero the
//! BSS, then re-flag each page with the union of the flags of
//! the segments covering it. All of it runs in the shared
//! kernel page table (no `satp` switch in M3 — per-task roots
//! are future work), with interrupts off and `sstatus.SUM` set,
//! so the kernel can write the user pages directly.
//!
//! `validate()` (pure: entry/segment ranges, flags) is
//! host-testable. `install()` (mapping + copying) is
//! target-only — the copy writes to user addresses that are not
//! mapped in the host process — and is verified by the boot
//! gate instead. `check_fits()` (pure) is the boot-time proof
//! the whole spawn table fits the machine: it runs before any
//! program is installed, and a layout that does not fit fails
//! the boot with a clear line instead of a blind store past
//! the end of RAM at spawn time.

extern crate alloc;

use alloc::vec::Vec;

use crate::elf::{self, ElfError, Segment, PF_R, PF_W, PF_X};
use crate::tasks::{self, Task};
use crate::vm::{self, PTE_A, PTE_D, PTE_R, PTE_W, PTE_X};
use crate::{println, syscall};

/// Embedded userspace ELFs (written by `build.rs`; empty when
/// the program was not found, which the loader reports as
/// `MissingElf` instead of failing the build).
pub static HELLO_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hello.elf"));
pub static SH_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sh.elf"));
pub static INIT_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init.elf"));
pub static COMPOSITOR_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/compositor.elf"));
pub static TERMINAL_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/terminal.elf"));
/// M6: the seat-manager and the initctl client are fresh-tree
/// crates (`userspace/seat`, `userspace/initctl`), built by the
/// ordered build script before the kernel.
pub static SEAT_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/seat.elf"));
pub static INITCTL_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/initctl.elf"));
/// M8: the net service is a fresh-tree crate
/// (`userspace/net`), built by the ordered build script
/// before the kernel.
pub static NET_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/net.elf"));

/// User stack size (16 KiB).
pub const USER_STACK_SIZE: usize = 16 * 1024;
/// User heap size (64 KiB).
pub const USER_HEAP_SIZE: usize = 64 * 1024;
/// Distance from a slot's code base to its user stack top.
pub const IMAGE_LIMIT: u64 = 0x400000; // 4 MiB
/// Distance from a slot's code base to its heap.
pub const HEAP_OFFSET: u64 = 0xC00000; // 12 MiB
/// Distance between slot code bases.
pub const SLOT_STRIDE: u64 = 0x1000000; // 16 MiB

/// One program slot's layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserLayout {
    /// Code/data base (the ELF's `vaddr` base).
    pub code_base: u64,
    /// Top of the user stack (`code_base + 4 MiB`).
    pub stack_top: u64,
    /// User heap base (`code_base + 12 MiB`).
    pub heap_base: u64,
    /// User heap size (64 KiB).
    pub heap_size: u64,
}

/// The layout for a slot starting at `code_base`.
pub const fn layout_for(code_base: u64) -> UserLayout {
    UserLayout {
        code_base,
        stack_top: code_base + IMAGE_LIMIT,
        heap_base: code_base + HEAP_OFFSET,
        heap_size: USER_HEAP_SIZE as u64,
    }
}

/// The layout for a compact program: the user stack (16 KiB)
/// sits immediately after the image, the heap (64 KiB)
/// immediately after the stack. `image_size` is the page-aligned
/// span of the program's segments (see `image_size`); the
/// footprint is the image plus 80 KiB, so a program's slot is
/// sized to its actual program size instead of a fixed stride.
pub fn layout_for_image(code_base: u64, image_size: u64) -> UserLayout {
    let stack_top = code_base + page_up(image_size) + USER_STACK_SIZE as u64;
    UserLayout {
        code_base,
        stack_top,
        heap_base: stack_top,
        heap_size: USER_HEAP_SIZE as u64,
    }
}

/// A spawnable program: its name, its slot, its ELF, and
/// whether it uses the compact layout (stack and heap right
/// after the image) instead of the fixed 16 MiB-slot offsets.
pub struct Program {
    pub name: &'static str,
    pub code_base: u64,
    pub elf: &'static [u8],
    pub compact: bool,
}

/// The spawn table (M4: hello, sh, init, compositor,
/// terminal; M6: seat, initctl; M8: net). Compositor (`0x86000000`) and
/// terminal (`0x87000000`) are embedded by `build.rs` exactly
/// like hello/sh/init — the disk image contains no compositor
/// or terminal ELFs (verified by parsing it: only hello.txt,
/// README.txt, etc/, disk.txt), and the image must not be
/// modified, so embedding is the honest route, not loading from
/// disk. Seat (`0x82600000`) and initctl (`0x82a00000`) sit in
/// compact layouts just above the kernel image: their old bases
/// (`0x88000000`/`0x89000000`) were past the end of a 128 MiB
/// machine, and the RAM-fix move puts them in free RAM after
/// the kernel image and before the DTB — the same layout on a
/// 512 MiB machine, where the extra RAM simply stays free.
/// Net (`0x82e00000`) is the third compact slot, after
/// initctl.
pub static PROGRAMS: &[Program] = &[
    Program {
        name: "hello",
        code_base: 0x8300_0000,
        elf: HELLO_ELF,
        compact: false,
    },
    Program {
        name: "sh",
        code_base: 0x8400_0000,
        elf: SH_ELF,
        compact: false,
    },
    Program {
        name: "init",
        code_base: 0x8500_0000,
        elf: INIT_ELF,
        compact: false,
    },
    Program {
        name: "compositor",
        code_base: 0x8600_0000,
        elf: COMPOSITOR_ELF,
        compact: false,
    },
    Program {
        name: "terminal",
        code_base: 0x8700_0000,
        elf: TERMINAL_ELF,
        compact: false,
    },
    Program {
        name: "seat",
        code_base: 0x8260_0000,
        elf: SEAT_ELF,
        compact: true,
    },
    Program {
        name: "initctl",
        code_base: 0x82a0_0000,
        elf: INITCTL_ELF,
        compact: true,
    },
    Program {
        name: "net",
        code_base: 0x82e0_0000,
        elf: NET_ELF,
        compact: true,
    },
];

/// Look a program up by name (the `spawn` path argument).
pub fn lookup(name: &str) -> Option<&'static Program> {
    PROGRAMS.iter().find(|p| p.name == name)
}

/// Loader errors (mapped to positive errnos by `spawn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    /// The program's ELF was not embedded (empty).
    MissingElf,
    /// The ELF failed to parse.
    BadElf(ElfError),
    /// The entry point is outside the image area.
    BadEntry,
    /// A segment lies outside the image area, has no read
    /// permission, or is empty.
    SegmentOutOfRange,
    /// A page-table operation failed.
    MapFailed(vm::VmError),
}

/// A loaded program: what the task needs to start.
#[derive(Debug, Clone)]
pub struct LoadedProgram {
    pub entry: u64,
    pub user_rsp: u64,
    pub heap_base: u64,
    pub heap_size: u64,
    /// Number of loadable segments (for the boot print).
    pub segments: usize,
    /// Mapped memory regions (segments + stack + heap).
    pub regions: Vec<(usize, usize)>,
}

/// A validated ELF: entry + segments that fit the layout.
/// Pure data — no mapping or copying has happened yet.
#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedLoad {
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub layout: UserLayout,
}

fn page_down(v: u64) -> u64 {
    v & !0xfff
}

fn page_up(v: u64) -> u64 {
    (v + 0xfff) & !0xfff
}

/// Page-aligned span of the loadable segments in `elf_bytes`:
/// the highest segment end minus the lowest segment start.
/// Pure — the compact layout is computed from it before
/// validation, so a compact program's slot is sized to its
/// actual program size. The span is base-independent (the ELF's
/// own link base cancels out), so the layout is correct for
/// whatever base the program is loaded at — and `validate`
/// still rejects an ELF whose segments do not actually sit in
/// its slot, so a stale ELF linked at the old base fails cleanly
/// at spawn instead of being installed past RAM end.
pub fn image_size(elf_bytes: &[u8]) -> Result<u64, LoadError> {
    if elf_bytes.is_empty() {
        return Err(LoadError::MissingElf);
    }
    let f = elf::parse(elf_bytes).map_err(LoadError::BadElf)?;
    if f.segments.is_empty() {
        return Err(LoadError::SegmentOutOfRange);
    }
    let mut start = u64::MAX;
    let mut end = 0u64;
    for s in &f.segments {
        start = start.min(s.vaddr);
        let seg_end = s
            .vaddr
            .checked_add(s.mem_size)
            .ok_or(LoadError::SegmentOutOfRange)?;
        end = end.max(seg_end);
    }
    Ok(page_up(end - start))
}

/// The layout for a program: the fixed 16 MiB-slot offsets for
/// the old tree's programs, the compact image-sized layout for
/// the fresh tree's relocated programs (seat, initctl). A
/// missing or unparseable ELF has no computable layout — the
/// error carries through, so the spawn path reports it exactly
/// as `load()` would have.
pub fn layout_for_program(prog: &Program) -> Result<UserLayout, LoadError> {
    if !prog.compact {
        return Ok(layout_for(prog.code_base));
    }
    Ok(layout_for_image(prog.code_base, image_size(prog.elf)?))
}

/// Parse `elf_bytes` and check the entry point and every
/// segment against `layout`. Pure — no mapping, no copying —
/// so the host tests can drive it.
pub fn validate(elf_bytes: &[u8], layout: &UserLayout) -> Result<ValidatedLoad, LoadError> {
    if elf_bytes.is_empty() {
        return Err(LoadError::MissingElf);
    }
    let f = elf::parse(elf_bytes).map_err(LoadError::BadElf)?;
    let stack_base = layout.stack_top - USER_STACK_SIZE as u64;
    if f.entry < layout.code_base || f.entry >= stack_base {
        return Err(LoadError::BadEntry);
    }
    for s in &f.segments {
        if s.mem_size == 0 {
            return Err(LoadError::SegmentOutOfRange);
        }
        if s.flags & PF_R == 0 {
            return Err(LoadError::SegmentOutOfRange);
        }
        if s.vaddr < layout.code_base || s.vaddr >= stack_base {
            return Err(LoadError::SegmentOutOfRange);
        }
        let end = s
            .vaddr
            .checked_add(s.mem_size)
            .ok_or(LoadError::SegmentOutOfRange)?;
        if end > stack_base {
            return Err(LoadError::SegmentOutOfRange);
        }
    }
    Ok(ValidatedLoad {
        entry: f.entry,
        segments: f.segments,
        layout: *layout,
    })
}

/// The final flags for `page`: the union of the flags of every
/// segment covering it (segments that share a page merge — the
/// old tree's rule), plus Accessed/Dirty.
fn page_flags(segments: &[Segment], page: u64) -> u64 {
    let mut flags = 0u64;
    for s in segments {
        let start = page_down(s.vaddr);
        let end = page_up(s.vaddr + s.mem_size);
        if page >= start && page < end {
            if s.flags & PF_R != 0 {
                flags |= PTE_R;
            }
            if s.flags & PF_W != 0 {
                flags |= PTE_W;
            }
            if s.flags & PF_X != 0 {
                flags |= PTE_X;
            }
        }
    }
    flags | PTE_A | PTE_D
}

/// Map, copy, and protect a validated load. Target-only: the
/// copy writes to user addresses. Requires `sstatus.SUM` set
/// and interrupts off (the loader runs at boot and in the
/// spawn syscall, both with SIE off).
pub fn install(v: &ValidatedLoad, elf_bytes: &[u8]) -> Result<LoadedProgram, LoadError> {
    let layout = &v.layout;
    let stack_base = layout.stack_top - USER_STACK_SIZE as u64;
    // Copy phase: map every segment page R/W, the stack, and
    // the heap.
    let copy_flags = PTE_R | PTE_W | PTE_A | PTE_D;
    for s in &v.segments {
        let mut page = page_down(s.vaddr);
        let end = page_up(s.vaddr + s.mem_size);
        while page < end {
            vm::map_user_page(page as usize, copy_flags).map_err(LoadError::MapFailed)?;
            page += 0x1000;
        }
    }
    let mut page = stack_base;
    while page < layout.stack_top {
        vm::map_user_page(page as usize, copy_flags).map_err(LoadError::MapFailed)?;
        page += 0x1000;
    }
    let mut page = layout.heap_base;
    while page < layout.heap_base + layout.heap_size {
        vm::map_user_page(page as usize, copy_flags).map_err(LoadError::MapFailed)?;
        page += 0x1000;
    }
    // Copy the file bytes and zero the BSS tails.
    // SAFETY: every destination page was just mapped R/W in the
    // live (shared) root, the source ranges were validated by
    // the ELF parser, and SUM is set.
    for s in &v.segments {
        unsafe {
            core::ptr::copy_nonoverlapping(
                elf_bytes.as_ptr().add(s.offset as usize),
                s.vaddr as *mut u8,
                s.file_size as usize,
            );
            if s.mem_size > s.file_size {
                core::ptr::write_bytes(
                    (s.vaddr + s.file_size) as *mut u8,
                    0,
                    (s.mem_size - s.file_size) as usize,
                );
            }
        }
    }
    // Write StartInfo (heap base + size) on the initial user
    // stack: the user `_start` reads it from `[sp]`.
    let user_rsp = layout.stack_top - 16;
    let start_info = [layout.heap_base, layout.heap_size];
    unsafe {
        core::ptr::copy_nonoverlapping(
            start_info.as_ptr(),
            user_rsp as *mut u64,
            start_info.len(),
        );
    }
    // Protect phase: re-flag each segment page with the union
    // of its segments' permissions. The stack and heap stay R/W.
    for s in &v.segments {
        let mut page = page_down(s.vaddr);
        let end = page_up(s.vaddr + s.mem_size);
        while page < end {
            let flags = page_flags(&v.segments, page);
            vm::protect_user_page(page as usize, flags).map_err(LoadError::MapFailed)?;
            page += 0x1000;
        }
    }
    vm::flush_tlb();
    let mut regions = Vec::new();
    for s in &v.segments {
        regions.push((
            page_down(s.vaddr) as usize,
            page_up(s.vaddr + s.mem_size) as usize,
        ));
    }
    regions.push((stack_base as usize, layout.stack_top as usize));
    regions.push((
        layout.heap_base as usize,
        (layout.heap_base + layout.heap_size) as usize,
    ));
    Ok(LoadedProgram {
        entry: v.entry,
        user_rsp,
        heap_base: layout.heap_base,
        heap_size: layout.heap_size,
        segments: v.segments.len(),
        regions,
    })
}

/// Validate + install an ELF into a slot.
pub fn load(elf_bytes: &[u8], layout: &UserLayout) -> Result<LoadedProgram, LoadError> {
    let v = validate(elf_bytes, layout)?;
    install(&v, elf_bytes)
}

/// One program's mapped footprint: `[start, end)` — code plus
/// stack plus heap, the pages `install()` actually maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footprint {
    pub name: &'static str,
    pub start: u64,
    pub end: u64,
}

/// The footprint of a program's layout.
fn footprint_of(name: &'static str, layout: &UserLayout) -> Footprint {
    Footprint {
        name,
        start: layout.code_base,
        end: layout.heap_base + layout.heap_size,
    }
}

/// Errors from the boot-time layout fit check. Every variant
/// names the program or range at fault, so the boot line says
/// what does not fit instead of dying later as a blind store
/// past the end of RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FitError {
    /// The DTB has no `memory` node — RAM size unknown.
    NoMemoryNode,
    /// The DTB's RAM base is not where this kernel is linked
    /// to run (`RAM_START`).
    RamBaseMismatch { expected: u64, found: u64 },
    /// The kernel image + heap do not fit in RAM.
    KernelPastRam { kernel_end: u64, ram_end: u64 },
    /// A program's footprint reaches past the end of RAM.
    ProgramPastRam {
        name: &'static str,
        footprint_end: u64,
        ram_end: u64,
    },
    /// A program's footprint overlaps the DTB blob.
    ProgramOverlapsDtb {
        name: &'static str,
        dtb_base: u64,
        dtb_end: u64,
    },
    /// A program's footprint overlaps the kernel image + heap.
    ProgramOverlapsKernel { name: &'static str, kernel_end: u64 },
    /// Two programs' footprints overlap.
    ProgramsOverlap { a: &'static str, b: &'static str },
    /// The DTB blob itself lies outside RAM (a broken firmware
    /// contract — the blob must sit inside the RAM it describes).
    DtbOutsideRam {
        dtb_base: u64,
        dtb_end: u64,
        ram_end: u64,
    },
}

impl FitError {
    /// A one-line message for the boot log.
    pub fn describe(&self) -> alloc::string::String {
        match self {
            FitError::NoMemoryNode => alloc::string::String::from(
                "no memory node in DTB; RAM size unknown, cannot lay out userspace",
            ),
            FitError::RamBaseMismatch { expected, found } => alloc::format!(
                "DTB RAM base {:#x} is not the kernel's RAM_START {:#x}",
                found,
                expected
            ),
            FitError::KernelPastRam {
                kernel_end,
                ram_end,
            } => alloc::format!(
                "kernel image + heap end {:#x} past RAM end {:#x}",
                kernel_end,
                ram_end
            ),
            FitError::ProgramPastRam {
                name,
                footprint_end,
                ram_end,
            } => alloc::format!(
                "program '{}' footprint ends {:#x}, past RAM end {:#x} ({} MiB short)",
                name,
                footprint_end,
                ram_end,
                (footprint_end - ram_end).div_ceil(1024 * 1024)
            ),
            FitError::ProgramOverlapsDtb {
                name,
                dtb_base,
                dtb_end,
            } => alloc::format!(
                "program '{}' overlaps the DTB blob {:#x}..{:#x}",
                name,
                dtb_base,
                dtb_end
            ),
            FitError::ProgramOverlapsKernel { name, kernel_end } => alloc::format!(
                "program '{}' starts below the kernel image + heap end {:#x}",
                name,
                kernel_end
            ),
            FitError::ProgramsOverlap { a, b } => {
                alloc::format!("programs '{}' and '{}' overlap", a, b)
            }
            FitError::DtbOutsideRam {
                dtb_base,
                dtb_end,
                ram_end,
            } => alloc::format!(
                "DTB blob {:#x}..{:#x} lies outside RAM (end {:#x})",
                dtb_base,
                dtb_end,
                ram_end
            ),
        }
    }
}

/// Check a list of footprints against RAM, the DTB blob, and
/// the kernel image. Pure — the boot path feeds it the real
/// layout, the host tests feed it synthetic ones.
pub fn check_footprints(
    footprints: &[Footprint],
    ram_base: u64,
    ram_end: u64,
    dtb_base: u64,
    dtb_end: u64,
    kernel_end: u64,
) -> Result<(), FitError> {
    if kernel_end > ram_end {
        return Err(FitError::KernelPastRam {
            kernel_end,
            ram_end,
        });
    }
    if dtb_base < ram_base || dtb_end > ram_end {
        return Err(FitError::DtbOutsideRam {
            dtb_base,
            dtb_end,
            ram_end,
        });
    }
    for f in footprints {
        if f.start < kernel_end {
            return Err(FitError::ProgramOverlapsKernel {
                name: f.name,
                kernel_end,
            });
        }
        if f.end > ram_end {
            return Err(FitError::ProgramPastRam {
                name: f.name,
                footprint_end: f.end,
                ram_end,
            });
        }
        if f.start < dtb_end && dtb_base < f.end {
            return Err(FitError::ProgramOverlapsDtb {
                name: f.name,
                dtb_base,
                dtb_end,
            });
        }
    }
    for (i, a) in footprints.iter().enumerate() {
        for b in &footprints[i + 1..] {
            if a.start < b.end && b.start < a.end {
                return Err(FitError::ProgramsOverlap {
                    a: a.name,
                    b: b.name,
                });
            }
        }
    }
    Ok(())
}

/// The boot-time fit check over the whole spawn table: every
/// program whose ELF is present and parseable must fit in the
/// RAM the DTB reports (`ram_end` is already the effective
/// end, clamped to the page tables' `RAM_END`), clear of the
/// kernel image + heap, the DTB blob, and each other. A program
/// with no (or an unparseable) ELF is skipped — it cannot be
/// spawned, and the spawn path reports that when it is tried.
/// Run before `vm::init` and before any program is installed.
pub fn check_fits(
    ram: Option<(u64, u64)>,
    ram_end: u64,
    dtb_base: usize,
    dtb_size: usize,
    kernel_end: usize,
) -> Result<(), FitError> {
    let Some((ram_base, _ram_size)) = ram else {
        return Err(FitError::NoMemoryNode);
    };
    if ram_base != vm::RAM_START as u64 {
        return Err(FitError::RamBaseMismatch {
            expected: vm::RAM_START as u64,
            found: ram_base,
        });
    }
    let mut footprints = Vec::new();
    for prog in PROGRAMS {
        let Ok(layout) = layout_for_program(prog) else {
            continue;
        };
        footprints.push(footprint_of(prog.name, &layout));
    }
    check_footprints(
        &footprints,
        ram_base,
        ram_end,
        dtb_base as u64,
        dtb_base as u64 + dtb_size as u64,
        kernel_end as u64,
    )
}

/// Map a `LoadError` to a positive errno for the syscall return.
fn to_errno(e: LoadError) -> i64 {
    match e {
        LoadError::MissingElf => syscall::ENOENT,
        LoadError::BadElf(_) => syscall::EINVAL,
        LoadError::BadEntry => syscall::EINVAL,
        LoadError::SegmentOutOfRange => syscall::EINVAL,
        LoadError::MapFailed(_) => syscall::ENOMEM,
    }
}

/// Address of the user-entry stub (riscv64 only; 0 on the host,
/// where the stub does not exist and is never called).
#[cfg(target_arch = "riscv64")]
fn stub_addr() -> usize {
    extern "C" {
        fn user_entry_stub();
    }
    user_entry_stub as *const () as usize
}

#[cfg(not(target_arch = "riscv64"))]
fn stub_addr() -> usize {
    0
}

/// Spawn-table capability defaults (M6, R3): the authority
/// each program is born with, before the seat grants anything.
/// The seat-manager is the only program born with device
/// authority (it hands devices out); initctl is born with
/// `InitControl` so it can issue mutating commands. Device
/// access (`"gpu"`, `"input"` in a manifest) is deliberately
/// NOT a spawn cap — the seat grants those as derived handles,
/// so the seat stays the authority that hands devices out.
fn default_caps(name: &str) -> u32 {
    use crate::handles::*;
    match name {
        "seat" => CAP_GPU_GRANT | CAP_INPUT_GRANT | CAP_INIT_CONTROL,
        "initctl" => CAP_INIT_CONTROL,
        _ => 0,
    }
}

/// Spawn-table DERIVED handles (M6, R3 — the fix for the
/// ordering bug): the boot-critical device access, minted by
/// the kernel at spawn.
///
/// The seat grants these same handles as pending grants — but
/// a service must not wait on the seat for its FIRST device
/// access. If the seat is missing, slow, or crashes at
/// startup, the compositor would still have to draw its first
/// frame and the shell still has to read its first keypress;
/// without a spawn default the `fb_takeover` / `input_poll`
/// gates answer `-EPERM`, the service exits, and init
/// restarts it forever (proven in the sandbox: the M6 kernel
/// with the old 4-service init crash-looped the compositor 5
/// times in one boot). So the kernel mints the derived
/// handles itself, under the current session generation, at
/// spawn. The seat stays the authority for granting to
/// services spawned later and for re-granting after a session
/// switch — its pending grants union into these same entries
/// (`merge_handles`), they do not replace them. Derived only:
/// no `GRANT`/`REVOKE` here, ever.
fn default_handles(name: &str) -> &'static [(u8, u8)] {
    use crate::handles::*;
    match name {
        "compositor" => &[
            (OBJ_GPU, RIGHT_READ | RIGHT_WRITE),
            (OBJ_INPUT, RIGHT_READ | RIGHT_WRITE),
        ],
        "terminal" | "sh" => &[(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE)],
        _ => &[],
    }
}

/// Attach the new task's handle table at spawn (M6, R3):
/// spawn-table defaults (authority caps + derived device
/// handles), plus the `SYS_SPAWN_CAPS` bits the spawner asked
/// for, plus the seat's pending grants for this name (attached
/// at EVERY spawn of the name, so a restarted service gets its
/// handles again without a re-grant). All derived handles are
/// minted under the current session generation. A full table
/// drops the extra handles — the boot gate (compositor
/// working, initctl answering) proves the table is big enough
/// for the five services.
fn attach_spawn_handles(task: &mut Task, name: &str, caps: u32) {
    use crate::handles::*;
    let gen = session_generation();
    let mut table = caps_to_handles(default_caps(name) | caps, gen);
    let defaults: alloc::vec::Vec<HandleEntry> = default_handles(name)
        .iter()
        .map(|(object, rights)| HandleEntry::new(*object, *rights, gen))
        .collect();
    table = merge_handles(table, &defaults, gen);
    let pending = pending_grants_for(name);
    let pending: alloc::vec::Vec<HandleEntry> = pending
        .iter()
        .map(|(object, rights)| HandleEntry::new(*object, *rights, gen))
        .collect();
    table = merge_handles(table, &pending, gen);
    task.handles = table;
}

/// Load a program by name and start it on `hart`. Returns the
/// new pid, or a positive errno. The task is created Ready; the
/// scheduler picks it up on the next tick (or yield). M5: the
/// pid comes from the global counter (unique across harts —
/// the per-hart counters would hand out pid 3 twice), and the
/// task is registered in the global directory so other harts
/// can find it for IPC, exit notification, and the task list.
pub fn spawn(name: &str, hart: usize) -> Result<u32, i64> {
    spawn_with_caps(name, 0, hart)
}

/// Like `spawn`, but the child also gets the initial
/// capability bits in `caps` (M6, R3 — the `SYS_SPAWN_CAPS`
/// path), on top of the spawn-table defaults for its program
/// and the seat's pending grants for its name.
pub fn spawn_with_caps(name: &str, caps: u32, hart: usize) -> Result<u32, i64> {
    let (pid, _loaded) = spawn_loaded_caps(name, caps, hart)?;
    Ok(pid)
}

/// Like `spawn`, but also returns the loaded program (for the
/// boot print, which reports the entry point and segment count).
pub fn spawn_loaded(name: &str, hart: usize) -> Result<(u32, LoadedProgram), i64> {
    spawn_loaded_caps(name, 0, hart)
}

/// Like `spawn_loaded`, plus initial capability bits.
pub fn spawn_loaded_caps(
    name: &str,
    caps: u32,
    hart: usize,
) -> Result<(u32, LoadedProgram), i64> {
    let prog = lookup(name).ok_or(syscall::ENOENT)?;
    let layout = layout_for_program(prog).map_err(to_errno)?;
    let loaded = load(prog.elf, &layout).map_err(to_errno)?;
    let pid = tasks::alloc_pid_global();
    let mut task = Task::new_for_user(
        pid,
        prog.name,
        loaded.entry,
        loaded.user_rsp,
        stub_addr(),
        loaded.regions.clone(),
    );
    // Handles attach BEFORE the task is live: nothing can
    // observe a task whose table is half-built.
    attach_spawn_handles(&mut task, name, caps);
    let s = tasks::scheduler(hart);
    s.add_task(task);
    // Register after the task is live: another hart that looks
    // the pid up will find a task that exists. A full directory
    // rolls the spawn back (the task never ran).
    if tasks::register_task(pid, hart, prog.name).is_none() {
        s.remove_task(pid);
        return Err(syscall::ENOMEM);
    }
    Ok((pid, loaded))
}

/// Load init (pid 3) at boot, before interrupts go on. Prints
/// the load line so the boot log shows what userspace is live.
pub fn load_init(hart: usize) -> Result<u32, i64> {
    match spawn_loaded("init", hart) {
        Ok((pid, loaded)) => {
            println!(
                "userspace: init loaded: pid={} entry={:#x} user_rsp={:#x} segments={} heap={:#x}+{:#x}",
                pid, loaded.entry, loaded.user_rsp, loaded.segments, loaded.heap_base,
                loaded.heap_size
            );
            Ok(pid)
        }
        Err(e) => {
            println!("userspace: init FAILED to load (errno {}); no shell", e);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid ELF64 (from the elf tests): entry
    /// 0x83000000, two PT_LOAD segments, 8 bytes of data.
    fn fake_elf() -> Vec<u8> {
        let mut e = alloc::vec![0u8; 0x200];
        e[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        e[4] = 2;
        e[5] = 1;
        e[18..20].copy_from_slice(&243u16.to_le_bytes());
        e[24..32].copy_from_slice(&0x83000000u64.to_le_bytes());
        e[32..40].copy_from_slice(&64u64.to_le_bytes());
        e[54..56].copy_from_slice(&56u16.to_le_bytes());
        e[56..58].copy_from_slice(&2u16.to_le_bytes());
        let p = 64;
        e[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        e[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
        e[p + 8..p + 16].copy_from_slice(&0x100u64.to_le_bytes());
        e[p + 16..p + 24].copy_from_slice(&0x83000000u64.to_le_bytes());
        e[p + 32..p + 40].copy_from_slice(&4u64.to_le_bytes());
        e[p + 40..p + 48].copy_from_slice(&8u64.to_le_bytes());
        let p = 120;
        e[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        e[p + 4..p + 8].copy_from_slice(&6u32.to_le_bytes());
        e[p + 8..p + 16].copy_from_slice(&0x100u64.to_le_bytes());
        e[p + 16..p + 24].copy_from_slice(&0x83001000u64.to_le_bytes());
        e[p + 32..p + 40].copy_from_slice(&0u64.to_le_bytes());
        e[p + 40..p + 48].copy_from_slice(&16u64.to_le_bytes());
        e[0x100..0x104].copy_from_slice(&[1, 2, 3, 4]);
        e
    }

    #[test]
    fn layout_slots_match_the_old_tree() {
        let hello = layout_for(0x8300_0000);
        assert_eq!(hello.stack_top, 0x8340_0000);
        assert_eq!(hello.heap_base, 0x83c0_0000);
        assert_eq!(hello.heap_size, 64 * 1024);
        let sh = layout_for(0x8400_0000);
        assert_eq!(sh.stack_top, 0x8440_0000);
        assert_eq!(sh.heap_base, 0x84c0_0000);
        let init = layout_for(0x8500_0000);
        assert_eq!(init.stack_top, 0x8540_0000);
        assert_eq!(init.heap_base, 0x85c0_0000);
        assert_eq!(SLOT_STRIDE, 0x1000000);
    }

    #[test]
    fn spawn_table_has_the_m4_programs() {
        assert!(lookup("hello").is_some());
        assert!(lookup("sh").is_some());
        assert!(lookup("init").is_some());
        assert!(lookup("compositor").is_some());
        assert!(lookup("terminal").is_some());
        assert_eq!(lookup("hello").unwrap().code_base, 0x8300_0000);
        assert_eq!(lookup("sh").unwrap().code_base, 0x8400_0000);
        assert_eq!(lookup("init").unwrap().code_base, 0x8500_0000);
        assert_eq!(lookup("compositor").unwrap().code_base, 0x8600_0000);
        assert_eq!(lookup("terminal").unwrap().code_base, 0x8700_0000);
        assert!(lookup("nope").is_none());
    }

    #[test]
    fn spawn_table_has_the_m6_programs() {
        // The RAM-fix move: seat and initctl sit in compact
        // layouts just above the kernel image — their old bases
        // (0x88000000/0x89000000) were past the end of a 128 MiB
        // machine.
        assert_eq!(lookup("seat").unwrap().code_base, 0x8260_0000);
        assert_eq!(lookup("initctl").unwrap().code_base, 0x82a0_0000);
        assert!(lookup("seat").unwrap().compact);
        assert!(lookup("initctl").unwrap().compact);
        assert!(!lookup("hello").unwrap().compact);
        assert!(!lookup("init").unwrap().compact);
        // Both slots sit inside the extended carve-out, above
        // the kernel image and below the old-tree slots.
        assert!(crate::vm::is_user_va(0x8260_0000));
        assert!(crate::vm::is_user_va(0x82a0_0000));
        assert!(crate::vm::is_user_va(0x82a1_bfff));
        assert!(!crate::vm::is_user_va(0x81ff_f000));
        assert_ne!(lookup("seat").unwrap().code_base, 0x8800_0000);
        assert_ne!(lookup("initctl").unwrap().code_base, 0x8900_0000);
    }

    #[test]
    fn layout_for_image_is_compact() {
        // Stack right after the image, heap right after the
        // stack — no 4 MiB / 12 MiB gaps.
        let l = layout_for_image(0x8260_0000, 0x8000);
        assert_eq!(l.stack_top, 0x8260_c000);
        assert_eq!(l.heap_base, 0x8260_c000);
        assert_eq!(l.heap_size, 64 * 1024);
        // An unaligned image size is rounded up to the page.
        let l = layout_for_image(0x8260_0000, 0x7050);
        assert_eq!(l.stack_top, 0x8260_c000);
    }

    #[test]
    fn image_size_from_fake_elf() {
        // The fake ELF's segments span 0x83000000..0x83001010;
        // the page-aligned span is 0x2000.
        assert_eq!(image_size(&fake_elf()).unwrap(), 0x2000);
        assert_eq!(image_size(&[]), Err(LoadError::MissingElf));
    }

    #[test]
    fn stale_elf_linked_at_the_old_base_fails_validation() {
        // A compact program whose ELF is still linked at the
        // old base (0x88000000): the span-based layout is
        // correct for the new base, so `validate` rejects the
        // ELF's entry as outside the slot — a clean error at
        // spawn, never a blind install past RAM end.
        let mut elf = fake_elf();
        elf[24..32].copy_from_slice(&0x88000000u64.to_le_bytes()); // entry
        elf[64 + 16..64 + 24].copy_from_slice(&0x88000000u64.to_le_bytes()); // seg1
        elf[120 + 16..120 + 24].copy_from_slice(&0x88001000u64.to_le_bytes()); // seg2
        assert_eq!(image_size(&elf).unwrap(), 0x2000);
        let layout = layout_for_image(0x8260_0000, 0x2000);
        assert_eq!(validate(&elf, &layout), Err(LoadError::BadEntry));
    }

    #[test]
    fn check_fits_passes_on_128mib_and_512mib() {
        // The real spawn table, the real embedded ELFs, the
        // emulator's DTB position (0x87f00000, a few KiB) and
        // the M7 kernel's heap end (0x82245000): all seven
        // programs fit in 128 MiB, and the same layout fits in
        // 512 MiB. Programs whose ELF is missing in a clean
        // tree are skipped by the check — the base assertion
        // below pins their slots regardless.
        for prog in PROGRAMS {
            assert!(
                prog.code_base < 0x8800_0000,
                "{} base past 128 MiB RAM",
                prog.name
            );
        }
        let dtb_base = 0x87f0_0000usize;
        let dtb_size = 0x1000usize;
        let kernel_end = 0x8224_5000usize;
        assert_eq!(
            check_fits(
                Some((0x8000_0000, 128 * 1024 * 1024)),
                0x8800_0000,
                dtb_base,
                dtb_size,
                kernel_end
            ),
            Ok(())
        );
        assert_eq!(
            check_fits(
                Some((0x8000_0000, 512 * 1024 * 1024)),
                0xA000_0000,
                0x9ff0_0000,
                dtb_size,
                kernel_end
            ),
            Ok(())
        );
    }

    #[test]
    fn check_fits_rejects_a_missing_memory_node() {
        assert_eq!(
            check_fits(None, 0x8800_0000, 0x87f0_0000, 0x1000, 0x8224_5000),
            Err(FitError::NoMemoryNode)
        );
        assert_eq!(
            check_fits(
                Some((0x9000_0000, 128 * 1024 * 1024)),
                0x9800_0000,
                0x97f0_0000,
                0x1000,
                0x9224_5000
            ),
            Err(FitError::RamBaseMismatch {
                expected: 0x8000_0000,
                found: 0x9000_0000
            })
        );
    }

    #[test]
    fn check_footprints_rejects_the_old_seat_base() {
        // The M7 failure, as a unit test: a program at
        // 0x88000000 on a 128 MiB machine is past RAM end.
        let footprints = [Footprint {
            name: "seat",
            start: 0x8800_0000,
            end: 0x8800_d000,
        }];
        assert_eq!(
            check_footprints(
                &footprints,
                0x8000_0000,
                0x8800_0000,
                0x87f0_0000,
                0x87f0_1000,
                0x8224_5000
            ),
            Err(FitError::ProgramPastRam {
                name: "seat",
                footprint_end: 0x8800_d000,
                ram_end: 0x8800_0000
            })
        );
        // The same footprint fits on a 512 MiB machine.
        assert_eq!(
            check_footprints(
                &footprints,
                0x8000_0000,
                0xA000_0000,
                0x9ff0_0000,
                0x9ff0_1000,
                0x8224_5000
            ),
            Ok(())
        );
    }

    #[test]
    fn check_footprints_rejects_overlaps() {
        let a = Footprint {
            name: "a",
            start: 0x8300_0000,
            end: 0x8301_0000,
        };
        let b = Footprint {
            name: "b",
            start: 0x8300_8000,
            end: 0x8302_0000,
        };
        assert_eq!(
            check_footprints(
                &[a, b],
                0x8000_0000,
                0x8800_0000,
                0x87f0_0000,
                0x87f0_1000,
                0x8224_5000
            ),
            Err(FitError::ProgramsOverlap { a: "a", b: "b" })
        );
        // A program overlapping the DTB blob.
        let c = Footprint {
            name: "c",
            start: 0x87e0_0000,
            end: 0x87f0_0800,
        };
        assert_eq!(
            check_footprints(
                &[c],
                0x8000_0000,
                0x8800_0000,
                0x87f0_0000,
                0x87f0_1000,
                0x8224_5000
            ),
            Err(FitError::ProgramOverlapsDtb {
                name: "c",
                dtb_base: 0x87f0_0000,
                dtb_end: 0x87f0_1000
            })
        );
        // A program starting below the kernel heap end.
        let d = Footprint {
            name: "d",
            start: 0x8220_0000,
            end: 0x8221_0000,
        };
        assert_eq!(
            check_footprints(
                &[d],
                0x8000_0000,
                0x8800_0000,
                0x87f0_0000,
                0x87f0_1000,
                0x8224_5000
            ),
            Err(FitError::ProgramOverlapsKernel {
                name: "d",
                kernel_end: 0x8224_5000
            })
        );
        // A kernel that does not fit in RAM at all.
        assert_eq!(
            check_footprints(
                &[],
                0x8000_0000,
                0x8200_0000,
                0x81f0_0000,
                0x81f0_1000,
                0x8224_5000
            ),
            Err(FitError::KernelPastRam {
                kernel_end: 0x8224_5000,
                ram_end: 0x8200_0000
            })
        );
        // A DTB blob outside RAM.
        assert_eq!(
            check_footprints(
                &[],
                0x8000_0000,
                0x8800_0000,
                0x8800_0000,
                0x8800_1000,
                0x8224_5000
            ),
            Err(FitError::DtbOutsideRam {
                dtb_base: 0x8800_0000,
                dtb_end: 0x8800_1000,
                ram_end: 0x8800_0000
            })
        );
    }

    #[test]
    fn spawn_table_defaults_give_the_seat_device_authority() {
        use crate::handles::*;
        let seat = default_caps("seat");
        assert_ne!(seat & CAP_GPU_GRANT, 0);
        assert_ne!(seat & CAP_INPUT_GRANT, 0);
        assert_ne!(seat & CAP_INIT_CONTROL, 0);
        let ctl = default_caps("initctl");
        assert_eq!(ctl, CAP_INIT_CONTROL);
        // No AUTHORITY caps for the display services — their
        // device access is derived handles, not caps.
        assert_eq!(default_caps("compositor"), 0);
        assert_eq!(default_caps("sh"), 0);
        assert_eq!(default_caps("hello"), 0);
        assert_eq!(default_caps("init"), 0, "PID 1 needs no caps");
    }

    #[test]
    fn spawn_table_derived_handles_cover_the_first_frame() {
        // The ordering-bug fix: the compositor, terminal and
        // shell hold their derived device handles from birth,
        // so the first frame / first keypress never waits on
        // the seat. No GRANT/REVOKE anywhere (derived only).
        use crate::handles::*;
        let comp = default_handles("compositor");
        assert!(comp.contains(&(OBJ_GPU, RIGHT_READ | RIGHT_WRITE)));
        assert!(comp.contains(&(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE)));
        assert_eq!(default_handles("terminal"), &[(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE)]);
        assert_eq!(default_handles("sh"), &[(OBJ_INPUT, RIGHT_READ | RIGHT_WRITE)]);
        assert!(default_handles("hello").is_empty());
        assert!(default_handles("init").is_empty());
        assert!(default_handles("seat").is_empty(), "seat holds authority, not derived");
        assert!(default_handles("initctl").is_empty());
        for (_, rights) in comp.iter().chain(default_handles("terminal")) {
            assert_eq!(rights & (RIGHT_GRANT | RIGHT_REVOKE), 0);
        }
    }

    #[test]
    fn validate_accepts_a_good_elf() {
        let elf = fake_elf();
        let layout = layout_for(0x8300_0000);
        let v = validate(&elf, &layout).unwrap();
        assert_eq!(v.entry, 0x8300_0000);
        assert_eq!(v.segments.len(), 2);
    }

    #[test]
    fn validate_rejects_an_empty_elf() {
        let layout = layout_for(0x8300_0000);
        assert_eq!(validate(&[], &layout), Err(LoadError::MissingElf));
    }

    #[test]
    fn validate_rejects_entry_outside_the_slot() {
        let mut elf = fake_elf();
        elf[24..32].copy_from_slice(&0x84000000u64.to_le_bytes()); // sh's base
        let layout = layout_for(0x8300_0000);
        assert_eq!(validate(&elf, &layout), Err(LoadError::BadEntry));
    }

    #[test]
    fn validate_rejects_a_segment_past_the_stack() {
        let mut elf = fake_elf();
        // Second segment claims memory at the stack top.
        elf[120 + 16..120 + 24].copy_from_slice(&0x83400000u64.to_le_bytes());
        let layout = layout_for(0x8300_0000);
        assert_eq!(validate(&elf, &layout), Err(LoadError::SegmentOutOfRange));
    }

    #[test]
    fn validate_rejects_a_write_only_segment() {
        let mut elf = fake_elf();
        elf[64 + 4..64 + 8].copy_from_slice(&2u32.to_le_bytes()); // PF_W only
        let layout = layout_for(0x8300_0000);
        assert_eq!(validate(&elf, &layout), Err(LoadError::SegmentOutOfRange));
    }

    #[test]
    fn page_flags_unions_overlapping_segments() {
        let segments = alloc::vec![
            Segment {
                vaddr: 0x8300_0000,
                offset: 0,
                file_size: 0x1000,
                mem_size: 0x1000,
                flags: PF_R | PF_X,
            },
            Segment {
                vaddr: 0x8300_0000,
                offset: 0,
                file_size: 0x1000,
                mem_size: 0x1000,
                flags: PF_R | PF_W,
            },
        ];
        let flags = page_flags(&segments, 0x8300_0000);
        assert_ne!(flags & PTE_R, 0);
        assert_ne!(flags & PTE_W, 0);
        assert_ne!(flags & PTE_X, 0, "union of R-X and R/W is R/W/X");
        let flags = page_flags(&segments, 0x8300_1000);
        assert_eq!(flags & (PTE_R | PTE_W | PTE_X), 0, "next page is untouched");
    }
}
