//! Sv39 page tables: identity map, built fresh at boot.
//!
//! The mapping is minimal and explicit (virtual == physical
//! everywhere):
//! - RAM `0x8000_0000..ram_end` as 2 MiB leaves (L1, R/W/X)
//!   — the kernel image, the stacks, the heap and the DTB all
//!   live in it. `ram_end` comes from the DTB's `memory` node
//!   (see `init`): mapping only real RAM is what stops a
//!   userspace slot from ever being mapped past the end of the
//!   machine. 2 MiB leaves (not one 1 GiB superpage) because
//!   the userspace address range `0x8200_0000..0x8A00_0000` is
//!   carved out of it: those 64 L1 entries are left invalid at
//!   boot, and the M3 loader installs 4 KiB user pages under
//!   them (L0 tables allocated from the kernel heap on first
//!   use). A 1 GiB superpage could not be partially carved.
//! - PLIC `0x0C00_0000..0x0C40_0000` as two 2 MiB leaves (L1)
//!   — the whole PLIC register block, all contexts: priority,
//!   pending, enable, threshold and claim all live in this
//!   range, so a single 4 KiB page for the base would fault on
//!   the first threshold/claim access (M2 caught exactly that).
//! - UART + virtio-mmio `0x1000_0000..0x1020_0000` as one 2 MiB
//!   leaf (L1, R/W) — both devices sit in that range.
//!   Per-task tables come in M3 (which reuses `map_4k`); M2 only
//!   needs the kernel to keep running after `satp` goes live,
//!   which the boot print after the switch proves.
//!
//! The tables are static, page-aligned, and live in .bss (zeroed
//! by `_start`); `init` writes the entries and then flips `satp`
//! on. The mapping functions take plain `&mut Table` parameters
//! so the host tests can drive them over stack tables.
//!
//! HAL home of the page tables (moved wholesale from the kernel
//! in phase 3 of the HAL split). The kernel calls this module
//! through `rustv_hal::vm`; there is no re-export shim.

/// Page size (Sv39 leaf granularity for 4 KiB pages).
pub const PAGE_SIZE: usize = 4096;

/// PTE flag bits.
pub const PTE_V: u64 = 1 << 0; // Valid.
pub const PTE_R: u64 = 1 << 1; // Readable.
pub const PTE_W: u64 = 1 << 2; // Writable.
pub const PTE_X: u64 = 1 << 3; // Executable.
pub const PTE_U: u64 = 1 << 4; // User-accessible.
pub const PTE_G: u64 = 1 << 5; // Global (not flushed by sfence).
pub const PTE_A: u64 = 1 << 6; // Accessed.
pub const PTE_D: u64 = 1 << 7; // Dirty.

/// Flags for the RAM superpage: kernel code and data, global,
/// accessed/dirty set up front (QEMU updates A/D in hardware,
/// but setting them is always safe and keeps the emulator's
/// page-table walker from faulting on a first touch).
pub const RAM_FLAGS: u64 = PTE_R | PTE_W | PTE_X | PTE_G | PTE_A | PTE_D;
/// Flags for MMIO leaves: read/write, accessed/dirty, never
/// executable, never user.
pub const MMIO_FLAGS: u64 = PTE_R | PTE_W | PTE_A | PTE_D;

/// One page-table level: 512 entries of 8 bytes.
pub type Table = [u64; 512];

/// A page table, forced to 4 KiB alignment (the `satp` PPN and the
/// hardware walker both require it).
#[repr(align(4096))]
pub struct AlignedTable(pub Table);

/// Level-2 (root) index of a virtual address (bits 38:30).
pub const fn l2_index(va: usize) -> usize {
    (va >> 30) & 0x1ff
}

/// Level-1 index (bits 29:21).
pub const fn l1_index(va: usize) -> usize {
    (va >> 21) & 0x1ff
}

/// Level-0 index (bits 20:12).
pub const fn l0_index(va: usize) -> usize {
    (va >> 12) & 0x1ff
}

/// A leaf PTE for `pa` with `flags` (V is added here).
pub const fn pte_leaf(pa: usize, flags: u64) -> u64 {
    (((pa >> 12) as u64) << 10) | flags | PTE_V
}

/// A non-leaf (pointer) PTE for the table at `pa`.
pub const fn pte_ptr(pa: usize) -> u64 {
    (((pa >> 12) as u64) << 10) | PTE_V
}

/// True when a PTE is a leaf (any of R/W/X set).
pub const fn is_leaf(pte: u64) -> bool {
    pte & (PTE_R | PTE_W | PTE_X) != 0
}

/// The physical page number a PTE points at.
pub const fn pte_ppn(pte: u64) -> u64 {
    (pte >> 10) & 0x00ff_ffff_ffff_ffff
}

/// The `satp` value for Sv39 (mode 8) with `root_ppn`.
pub const fn satp_sv39(root_ppn: u64) -> u64 {
    (8u64 << 60) | root_ppn
}

/// Map a 1 GiB superpage at `va` -> `pa` in the root table.
pub fn map_1g(root: &mut Table, va: usize, pa: usize, flags: u64) {
    root[l2_index(va)] = pte_leaf(pa, flags);
}

/// Map a 2 MiB superpage at `va` -> `pa` in the L1 table (the
/// L1 entry becomes a leaf). `pa` must be 2 MiB aligned — the
/// PPN's low 9 bits are the page offset inside the superpage,
/// so an unaligned `pa` would map the wrong page.
pub fn map_2m(root: &mut Table, l1: &mut Table, va: usize, pa: usize, flags: u64) {
    debug_assert_eq!(
        pa % (2 * 1024 * 1024),
        0,
        "2 MiB mapping needs a 2 MiB-aligned pa"
    );
    debug_assert_eq!(
        va % (2 * 1024 * 1024),
        0,
        "2 MiB mapping needs a 2 MiB-aligned va"
    );
    root[l2_index(va)] = pte_ptr(l1 as *const Table as usize);
    l1[l1_index(va)] = pte_leaf(pa, flags);
}

/// Map one 4 KiB page at `va` -> `pa`, wiring the root and L1
/// entries at the tables that back them. The caller owns the
/// intermediate tables. (M2's map uses 2 MiB leaves; this is
/// kept for M3's per-task tables.)
pub fn map_4k(root: &mut Table, l1: &mut Table, l0: &mut Table, va: usize, pa: usize, flags: u64) {
    root[l2_index(va)] = pte_ptr(l1 as *const Table as usize);
    l1[l1_index(va)] = pte_ptr(l0 as *const Table as usize);
    l0[l0_index(va)] = pte_leaf(pa, flags);
}

/// The kernel's page tables (statics in .bss, zeroed by `_start`).
static mut ROOT_TABLE: AlignedTable = AlignedTable([0; 512]);
static mut L1_LOW: AlignedTable = AlignedTable([0; 512]);
/// L1 table backing RAM `0x8000_0000..0xC000_0000`: 2 MiB leaves,
/// except the user range (entries 24..64), which stays invalid
/// until the loader installs L0 tables under it.
static mut L1_RAM: AlignedTable = AlignedTable([0; 512]);

/// Start of RAM (identity map base).
pub const RAM_START: usize = 0x8000_0000;
/// Largest RAM end this table can describe (1 GiB — one L1
/// table of 2 MiB leaves covers `0x8000_0000..0xC000_0000`).
/// A DTB reporting more RAM is clamped to this by the caller;
/// the fit check runs against the same clamped end.
pub const RAM_END: usize = 0xC000_0000;
/// Userspace address range, carved out of the RAM leaves: the
/// five old-tree programs in their fixed 16 MiB slots (hello
/// 0x83000000, sh 0x84000000, init 0x85000000, compositor
/// 0x86000000, terminal 0x87000000) plus the two fresh-tree
/// programs in compact layouts just above the kernel image
/// (seat 0x82600000, initctl 0x82a00000 — the RAM-fix move:
/// their old bases 0x88000000/0x89000000 were past the end of
/// a 128 MiB machine). The carve-out starts at 0x82000000 so
/// the low slots are inside it; its end is unchanged.
pub const USER_RANGE_START: usize = 0x8200_0000;
pub const USER_RANGE_END: usize = 0x8A00_0000;

/// True when `va` is a userspace address (inside the carve-out).
pub const fn is_user_va(va: usize) -> bool {
    va >= USER_RANGE_START && va < USER_RANGE_END
}

/// Errors from the user-page mapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    /// `va` is outside the userspace carve-out.
    NotUserVa,
    /// `va` is not 4 KiB aligned.
    NotAligned,
    /// The L1 entry covering `va` is already a leaf (kernel RAM)
    /// — an L0 table cannot be installed under it.
    KernelLeaf,
    /// The L0 table for `va` does not exist yet (protect only).
    NotMapped,
}

/// Map one 4 KiB user page at `va` (identity: `pa == va`), wiring
/// the root and L1 entries at the tables that back them and
/// allocating the L0 table on first use (`alloc_l0` supplies a
/// fresh zeroed, page-aligned table; it is called at most once).
/// The caller owns the intermediate tables. `flags` must include
/// `PTE_U` for a userspace page; it is added here if missing so
/// a caller cannot accidentally map a user page kernel-only.
pub fn map_user_page_in(
    root: &mut Table,
    l1: &mut Table,
    va: usize,
    flags: u64,
    mut alloc_l0: impl FnMut() -> *mut Table,
) -> Result<(), VmError> {
    if !is_user_va(va) {
        return Err(VmError::NotUserVa);
    }
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(VmError::NotAligned);
    }
    root[l2_index(va)] = pte_ptr(l1 as *const Table as usize);
    let l1e = &mut l1[l1_index(va)];
    let l0: *mut Table = if *l1e == 0 {
        let t = alloc_l0();
        *l1e = pte_ptr(t as usize);
        t
    } else if is_leaf(*l1e) {
        return Err(VmError::KernelLeaf);
    } else {
        (pte_ppn(*l1e) << 12) as *mut Table
    };
    // SAFETY: `l0` is a live, zeroed page table — either freshly
    // allocated by the caller or installed by a previous call to
    // this function (the L1 entry is a pointer PTE to it).
    unsafe {
        (*l0)[l0_index(va)] = pte_leaf(va, flags | PTE_U);
    }
    Ok(())
}

/// Overwrite the flags of an already-mapped 4 KiB user page (the
/// loader's protect phase: copy as R/W, then re-flag with the
/// segment's final permissions). Errors when the page is not
/// mapped yet.
pub fn protect_user_page_in(
    root: &mut Table,
    l1: &mut Table,
    va: usize,
    flags: u64,
) -> Result<(), VmError> {
    if !is_user_va(va) {
        return Err(VmError::NotUserVa);
    }
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(VmError::NotAligned);
    }
    let l1e = l1[l1_index(va)];
    if l1e == 0 || is_leaf(l1e) {
        return Err(VmError::NotMapped);
    }
    let l0 = (pte_ppn(l1e) << 12) as *mut Table;
    // SAFETY: the L1 entry is a pointer PTE to a live L0 table
    // (installed by `map_user_page_in`); the leaf is overwritten
    // in place, which is safe while interrupts are off (the
    // loader runs with SIE off and flushes the TLB after).
    unsafe {
        let leaf = &mut (*l0)[l0_index(va)];
        if *leaf == 0 {
            return Err(VmError::NotMapped);
        }
        *leaf = pte_leaf(va, flags | PTE_U);
    }
    let _ = root;
    Ok(())
}

/// Map one 4 KiB user page in the live tables, allocating the L0
/// table from the kernel heap on first use. The caller must run
/// with interrupts off (the loader does).
pub fn map_user_page(va: usize, flags: u64) -> Result<(), VmError> {
    // SAFETY: the statics are HAL-owned page tables, touched
    // only through this module; the caller runs with interrupts
    // off (the loader does) and no other hart touches the
    // tables while the loader runs.
    unsafe {
        let root = &mut *core::ptr::addr_of_mut!(ROOT_TABLE.0);
        let l1 = &mut *core::ptr::addr_of_mut!(L1_RAM.0);
        map_user_page_in(root, l1, va, flags, || {
            // A fresh L0 table: 4 KiB aligned, zeroed, leaked —
            // it lives as long as the mapping does. Zeroed is a
            // valid table (every entry invalid).
            let boxed: alloc::boxed::Box<AlignedTable> =
                alloc::boxed::Box::new_zeroed().assume_init();
            let t: &'static mut AlignedTable = alloc::boxed::Box::leak(boxed);
            &mut t.0 as *mut Table
        })
    }
}

/// Overwrite the flags of an already-mapped 4 KiB user page in
/// the live tables (the loader's protect phase).
pub fn protect_user_page(va: usize, flags: u64) -> Result<(), VmError> {
    // SAFETY: as in `map_user_page` — the statics are
    // HAL-owned page tables, touched only through this module,
    // and the loader runs with interrupts off.
    unsafe {
        let root = &mut *core::ptr::addr_of_mut!(ROOT_TABLE.0);
        let l1 = &mut *core::ptr::addr_of_mut!(L1_RAM.0);
        protect_user_page_in(root, l1, va, flags)
    }
}

/// Flush the whole TLB (after a batch of mapping changes).
pub fn flush_tlb() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: `sfence.vma` only flushes TLB entries; it reads
    // and writes no Rust memory.
    unsafe {
        core::arch::asm!("sfence.vma");
    }
}

/// Physical page number of the root table (for the boot print).
pub fn root_ppn() -> u64 {
    (core::ptr::addr_of!(ROOT_TABLE) as usize >> 12) as u64
}

/// Build the tables and enable Sv39. After this returns, every
/// fetch and access goes through the identity map; the boot print
/// that follows it is the proof the switch worked.
///
/// `ram_end` is the real end of RAM from the DTB's `memory`
/// node (clamped to `RAM_END` by the caller): only real RAM
/// gets 2 MiB leaves. The userspace range
/// `0x8200_0000..0x8A00_0000` keeps its L1 entries invalid —
/// the loader installs 4 KiB user pages under them — and any
/// part of that range past `ram_end` simply stays unmapped.
pub fn init(ram_end: usize) {
    let ram_end = ram_end.min(RAM_END);
    // SAFETY: the statics are HAL-owned page tables, zeroed by
    // `_start` before `rustv_kernel_main` runs; `init` runs once
    // at boot on the boot hart, before any other hart is up and
    // before `satp` is live, so nothing else can touch the
    // tables concurrently.
    unsafe {
        let root = &mut *core::ptr::addr_of_mut!(ROOT_TABLE.0);
        let l1_low = &mut *core::ptr::addr_of_mut!(L1_LOW.0);
        let l1_ram = &mut *core::ptr::addr_of_mut!(L1_RAM.0);
        // RAM: 2 MiB leaves over 0x8000_0000..ram_end,
        // skipping the userspace carve-out.
        root[l2_index(RAM_START)] = pte_ptr(l1_ram as *const Table as usize);
        let mut va = RAM_START;
        while va < ram_end {
            if !is_user_va(va) {
                l1_ram[l1_index(va)] = pte_leaf(va, RAM_FLAGS);
            }
            va += 2 * 1024 * 1024;
        }
        // PLIC: two 2 MiB leaves covering the whole 4 MiB block
        // (threshold/claim for every context included).
        map_2m(root, l1_low, 0x0c00_0000, 0x0c00_0000, MMIO_FLAGS);
        map_2m(root, l1_low, 0x0c20_0000, 0x0c20_0000, MMIO_FLAGS);
        // UART + virtio-mmio: one 2 MiB leaf, both in range.
        map_2m(root, l1_low, 0x1000_0000, 0x1000_0000, MMIO_FLAGS);
    }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: the `satp` write switches to the identity map
    // this function just built (all of RAM and the MMIO ranges
    // mapped), and the `sfence.vma` flushes stale TLB entries;
    // the boot print after the switch proves it worked.
    unsafe {
        core::arch::asm!(
            "csrw satp, {s}",
            "sfence.vma",
            s = in(reg) satp_sv39(root_ppn()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indices_match_the_sv39_walk() {
        assert_eq!(l2_index(0x8000_0000), 2);
        assert_eq!(l2_index(0x0c00_0000), 0);
        assert_eq!(l2_index(0x1000_0000), 0);
        assert_eq!(l1_index(0x0c00_0000), 96); // 192 MiB / 2 MiB per L1 entry
        assert_eq!(l1_index(0x1000_0000), 0x80);
        assert_eq!(l1_index(0x1000_8000), 0x80);
        assert_eq!(l0_index(0x1000_8000), 8);
        assert_eq!(l0_index(0x0c00_0000), 0);
    }

    #[test]
    fn pte_encode_decode_roundtrips() {
        let pte = pte_leaf(0x8000_0000, RAM_FLAGS);
        assert!(pte & PTE_V != 0);
        assert!(is_leaf(pte));
        assert_eq!(pte_ppn(pte), 0x8000_0000 >> 12);
        let ptr = pte_ptr(0x8020_1000);
        assert!(ptr & PTE_V != 0);
        assert!(!is_leaf(ptr));
        assert_eq!(pte_ppn(ptr), 0x8020_1000 >> 12);
    }

    #[test]
    fn satp_value_encodes_sv39() {
        let satp = satp_sv39(0x80200);
        assert_eq!(satp >> 60, 8);
        assert_eq!(satp & 0x0000_ffff_ffff_ffff, 0x80200);
    }

    #[test]
    fn map_1g_and_map_4k_write_the_right_entries() {
        let mut root = [0u64; 512];
        let mut l1 = [0u64; 512];
        let mut l0_plic = [0u64; 512];
        let mut l0_uart = [0u64; 512];
        map_1g(&mut root, 0x8000_0000, 0x8000_0000, RAM_FLAGS);
        assert!(is_leaf(root[2]));
        assert_eq!(pte_ppn(root[2]), 0x8000_0000 >> 12);
        map_4k(
            &mut root,
            &mut l1,
            &mut l0_plic,
            0x0c00_0000,
            0x0c00_0000,
            MMIO_FLAGS,
        );
        assert!(!is_leaf(root[0]));
        assert_eq!(
            pte_ppn(root[0]),
            (&l1 as *const Table as usize >> 12) as u64
        );
        assert_eq!(
            pte_ppn(l1[96]),
            (&l0_plic as *const Table as usize >> 12) as u64
        );
        assert!(is_leaf(l0_plic[0]));
        assert_eq!(pte_ppn(l0_plic[0]), 0x0c00_0000 >> 12);
        map_4k(
            &mut root,
            &mut l1,
            &mut l0_uart,
            0x1000_8000,
            0x1000_8000,
            MMIO_FLAGS,
        );
        assert_eq!(
            pte_ppn(l1[0x80]),
            (&l0_uart as *const Table as usize >> 12) as u64
        );
        assert!(is_leaf(l0_uart[8]));
        assert_eq!(pte_ppn(l0_uart[8]), 0x1000_8000 >> 12);
        // The RAM superpage survived the MMIO mappings untouched.
        assert_eq!(pte_ppn(root[2]), 0x8000_0000 >> 12);
    }

    #[test]
    fn user_range_carve_out_indices() {
        // The carve-out [0x8200_0000, 0x8A00_0000) is L1 entries
        // 16..80 of the RAM table (2 MiB each, 64 entries).
        assert_eq!(l1_index(0x8200_0000), 16);
        assert_eq!(l1_index(0x8300_0000), 24);
        assert_eq!(l1_index(0x89ff_ffff), 79);
        assert_eq!(l1_index(0x8a00_0000), 80);
        assert!(is_user_va(0x8200_0000));
        assert!(is_user_va(0x8260_0000));
        assert!(is_user_va(0x82a0_0000));
        assert!(is_user_va(0x8300_0000));
        assert!(is_user_va(0x89ff_f000));
        assert!(!is_user_va(0x81ff_f000));
        assert!(!is_user_va(0x8a00_0000));
        assert!(!is_user_va(0x8000_0000));
    }

    #[test]
    fn ram_leaves_carve_out_the_user_range() {
        // Reproduce init()'s RAM loop over stack tables.
        let mut root = [0u64; 512];
        let mut l1_ram = [0u64; 512];
        root[l2_index(RAM_START)] = pte_ptr(&l1_ram as *const Table as usize);
        assert_eq!(
            root[l2_index(RAM_START)],
            pte_ptr(&l1_ram as *const Table as usize),
            "root must point at the RAM L1 table"
        );
        let mut va = RAM_START;
        while va < RAM_END {
            if !is_user_va(va) {
                l1_ram[l1_index(va)] = pte_leaf(va, RAM_FLAGS);
            }
            va += 2 * 1024 * 1024;
        }
        assert!(!is_leaf(root[2]));
        for i in 0..512 {
            if (16..80).contains(&i) {
                assert_eq!(l1_ram[i], 0, "L1 entry {i} must stay invalid");
            } else {
                assert!(is_leaf(l1_ram[i]), "L1 entry {i} must be a leaf");
            }
        }
    }

    #[test]
    fn ram_loop_with_128mib_end_maps_only_real_ram() {
        // init()'s loop with the DTB's 128 MiB end: leaves for
        // [0x80000000, 0x82000000) (the kernel image, heap and
        // stacks), the carve-out invalid, and nothing at all
        // past 0x88000000 — no PTE may point past RAM end.
        let ram_end = 0x8800_0000usize;
        let mut root = [0u64; 512];
        let mut l1_ram = [0u64; 512];
        root[l2_index(RAM_START)] = pte_ptr(&l1_ram as *const Table as usize);
        assert_eq!(
            root[l2_index(RAM_START)],
            pte_ptr(&l1_ram as *const Table as usize),
            "root must point at the RAM L1 table"
        );
        let mut va = RAM_START;
        while va < ram_end {
            if !is_user_va(va) {
                l1_ram[l1_index(va)] = pte_leaf(va, RAM_FLAGS);
            }
            va += 2 * 1024 * 1024;
        }
        for i in 0..16 {
            assert!(is_leaf(l1_ram[i]), "L1 entry {i} must be a leaf");
        }
        for i in 16..512 {
            assert_eq!(l1_ram[i], 0, "L1 entry {i} must stay invalid");
        }
    }

    /// A fresh page-aligned L0 table for the mapper tests. A plain
    /// `[u64; 512]` is only 8-byte aligned, so `pte_ptr` would
    /// truncate its address and the mapper would reconstruct the
    /// wrong table pointer — the same trap as a real page table.
    fn alloc_l0() -> *mut Table {
        let t: &'static mut AlignedTable =
            alloc::boxed::Box::leak(alloc::boxed::Box::new(AlignedTable([0; 512])));
        &mut t.0 as *mut Table
    }

    #[test]
    fn map_user_page_in_allocates_one_l0_per_l1_entry() {
        use core::cell::Cell;
        let mut root = [0u64; 512];
        let mut l1 = [0u64; 512];
        // Leaked tables: raw pointers, so the allocator closure
        // does not borrow them.
        let l0a = alloc_l0();
        let l0b = alloc_l0();
        let allocs = Cell::new(0usize);
        let mut alloc = || {
            allocs.set(allocs.get() + 1);
            if allocs.get() == 1 {
                l0a
            } else {
                l0b
            }
        };
        // Two pages under the same L1 entry (hello slot): one L0.
        map_user_page_in(&mut root, &mut l1, 0x8300_0000, PTE_R | PTE_X, &mut alloc).unwrap();
        map_user_page_in(&mut root, &mut l1, 0x8300_1000, PTE_R | PTE_X, &mut alloc).unwrap();
        assert_eq!(allocs.get(), 1);
        // One page under a different L1 entry (sh slot): a second.
        map_user_page_in(&mut root, &mut l1, 0x8400_0000, PTE_R | PTE_W, &mut alloc).unwrap();
        assert_eq!(allocs.get(), 2);
        // Root and L1 point at the tables; leaves are user pages.
        assert!(!is_leaf(root[2]));
        assert!(!is_leaf(l1[24]));
        assert!(!is_leaf(l1[32]));
        assert_eq!(pte_ppn(l1[24]), (l0a as usize >> 12) as u64);
        assert_eq!(pte_ppn(l1[32]), (l0b as usize >> 12) as u64);
        // SAFETY: `l0a` is the table the mapper installed.
        let leaf = unsafe { (*l0a)[l0_index(0x8300_0000)] };
        assert!(is_leaf(leaf));
        assert_eq!(pte_ppn(leaf), 0x8300_0000 >> 12);
        assert_ne!(leaf & PTE_U, 0, "user pages must carry PTE_U");
        assert_eq!(leaf & PTE_X, PTE_X);
        let leaf2 = unsafe { (*l0a)[l0_index(0x8300_1000)] };
        assert!(is_leaf(leaf2));
        // PTE_U is forced even when the caller forgets it.
        assert_ne!(leaf2 & PTE_U, 0);
    }

    #[test]
    fn map_user_page_in_rejects_bad_addresses() {
        let mut root = [0u64; 512];
        let mut l1 = [0u64; 512];
        let r = map_user_page_in(&mut root, &mut l1, 0x8000_0000, PTE_R, alloc_l0);
        assert_eq!(r, Err(VmError::NotUserVa));
        let r = map_user_page_in(&mut root, &mut l1, 0x8300_0001, PTE_R, alloc_l0);
        assert_eq!(r, Err(VmError::NotAligned));
        // A leaf already covering the L1 entry cannot take an L0.
        l1[l1_index(0x8300_0000)] = pte_leaf(0x8300_0000, RAM_FLAGS);
        let r = map_user_page_in(&mut root, &mut l1, 0x8300_0000, PTE_R, alloc_l0);
        assert_eq!(r, Err(VmError::KernelLeaf));
    }

    #[test]
    fn protect_user_page_in_reflags_and_rejects_unmapped() {
        let mut root = [0u64; 512];
        let mut l1 = [0u64; 512];
        let l0 = alloc_l0();
        // Unmapped: error.
        assert_eq!(
            protect_user_page_in(&mut root, &mut l1, 0x8300_0000, PTE_R),
            Err(VmError::NotMapped)
        );
        map_user_page_in(&mut root, &mut l1, 0x8300_0000, PTE_R | PTE_W, || l0).unwrap();
        // Copy phase R/W, then protect to R/X: the leaf changes.
        protect_user_page_in(&mut root, &mut l1, 0x8300_0000, PTE_R | PTE_X).unwrap();
        // SAFETY: `l0` is the table the mapper installed.
        let leaf = unsafe { (*l0)[l0_index(0x8300_0000)] };
        assert_eq!(leaf & (PTE_R | PTE_W | PTE_X), PTE_R | PTE_X);
        assert_ne!(leaf & PTE_U, 0);
    }

    #[test]
    fn map_2m_covers_the_whole_plic_and_uart_ranges() {
        let mut root = [0u64; 512];
        let mut l1 = [0u64; 512];
        map_2m(&mut root, &mut l1, 0x0c00_0000, 0x0c00_0000, MMIO_FLAGS);
        map_2m(&mut root, &mut l1, 0x0c20_0000, 0x0c20_0000, MMIO_FLAGS);
        map_2m(&mut root, &mut l1, 0x1000_0000, 0x1000_0000, MMIO_FLAGS);
        // Root entry 0 points at the L1 table (not a leaf).
        assert!(!is_leaf(root[0]));
        assert_eq!(
            pte_ppn(root[0]),
            (&l1 as *const Table as usize >> 12) as u64
        );
        // PLIC leaves: L1[96] (0x0c00_0000) and L1[97]
        // (0x0c20_0000) — both are leaves, so the threshold and
        // claim registers for every context are mapped.
        assert!(is_leaf(l1[96]));
        assert_eq!(pte_ppn(l1[96]), 0x0c00_0000 >> 12);
        assert!(is_leaf(l1[97]));
        assert_eq!(pte_ppn(l1[97]), 0x0c20_0000 >> 12);
        // UART/virtio leaf: L1[0x80], 2 MiB covering 0x1000_0000
        // (UART) and 0x1000_8000 (virtio-mmio).
        assert!(is_leaf(l1[0x80]));
        assert_eq!(pte_ppn(l1[0x80]), 0x1000_0000 >> 12);
        // MMIO leaves are never executable and never user.
        assert_eq!(l1[96] & (PTE_X | PTE_U), 0);
    }
}
