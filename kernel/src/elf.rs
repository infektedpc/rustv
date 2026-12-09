//! Minimal ELF64 parser for the userspace loader (M3).
//!
//! Reads only what the loader needs: the header (entry point,
//! program-header table) and the `PT_LOAD` segments. The userspace
//! programs are static — no dynamic linking, no relocations, no
//! sections. Parsing is bounds-checked throughout; any malformed
//! input is rejected before a single byte is mapped.

extern crate alloc;

use alloc::vec::Vec;

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;
pub const EM_RISCV: u16 = 243;

/// One loadable segment of a userspace program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Virtual address the segment is loaded at.
    pub vaddr: u64,
    /// Offset of the segment's bytes in the ELF file.
    pub offset: u64,
    /// Bytes present in the file.
    pub file_size: u64,
    /// Bytes the segment occupies in memory (`>= file_size`; the
    /// tail is zero-filled BSS).
    pub mem_size: u64,
    /// `PF_R | PF_W | PF_X` combination.
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// Fewer than 64 bytes (not even a full ELF header).
    TooSmall,
    /// Not `\x7fELF`.
    BadMagic,
    /// `EI_CLASS != 2` (not 64-bit).
    Not64Bit,
    /// `EI_DATA != 1` (not little-endian).
    NotLittleEndian,
    /// `e_machine != 243` (not RISC-V).
    BadMachine,
    /// `e_phentsize != 56` (not an ELF64 program header).
    BadPhdrSize,
    /// Program-header table runs past the end of the file.
    TruncatedPhdrs,
    /// No `PT_LOAD` segment at all.
    NoLoadSegments,
    /// A segment's file range runs past the end of the file, or
    /// `mem_size < file_size`.
    SegmentOverflow,
    /// More than [`MAX_SEGMENTS`] program headers.
    TooManyPhdrs,
}

/// The loader refuses binaries with more program headers than this.
/// The userspace programs have 3 `PT_LOAD` segments each.
pub const MAX_SEGMENTS: usize = 16;

/// A parsed userspace ELF: entry point plus its loadable segments.
#[derive(Debug, PartialEq, Eq)]
pub struct ElfFile {
    pub entry: u64,
    pub segments: Vec<Segment>,
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Parse `elf` into its entry point and loadable segments.
pub fn parse(elf: &[u8]) -> Result<ElfFile, ElfError> {
    if elf.len() < 64 {
        return Err(ElfError::TooSmall);
    }
    if elf[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(ElfError::BadMagic);
    }
    if elf[4] != 2 {
        return Err(ElfError::Not64Bit);
    }
    if elf[5] != 1 {
        return Err(ElfError::NotLittleEndian);
    }
    if read_u16(elf, 18) != EM_RISCV {
        return Err(ElfError::BadMachine);
    }
    let entry = read_u64(elf, 24);
    let phoff = read_u64(elf, 32) as usize;
    let phentsize = read_u16(elf, 54) as usize;
    let phnum = read_u16(elf, 56) as usize;
    if phentsize != 56 {
        return Err(ElfError::BadPhdrSize);
    }
    if phnum > MAX_SEGMENTS {
        return Err(ElfError::TooManyPhdrs);
    }
    if phoff.checked_add(phnum * 56).is_none_or(|end| end > elf.len()) {
        return Err(ElfError::TruncatedPhdrs);
    }

    let mut segments = Vec::new();
    for i in 0..phnum {
        let p = phoff + i * 56;
        let p_type = read_u32(elf, p);
        if p_type != PT_LOAD {
            continue;
        }
        let flags = read_u32(elf, p + 4);
        let offset = read_u64(elf, p + 8);
        let vaddr = read_u64(elf, p + 16);
        let file_size = read_u64(elf, p + 32);
        let mem_size = read_u64(elf, p + 40);
        if mem_size < file_size {
            return Err(ElfError::SegmentOverflow);
        }
        let end = (offset as usize)
            .checked_add(file_size as usize)
            .ok_or(ElfError::SegmentOverflow)?;
        if end > elf.len() {
            return Err(ElfError::SegmentOverflow);
        }
        segments.push(Segment {
            vaddr,
            offset,
            file_size,
            mem_size,
            flags,
        });
    }
    if segments.is_empty() {
        return Err(ElfError::NoLoadSegments);
    }
    Ok(ElfFile { entry, segments })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Build a minimal valid ELF64: header + 2 PT_LOAD phdrs +
    /// 1 PT_NULL, with 8 bytes of segment data.
    fn fake_elf() -> Vec<u8> {
        let mut e = vec![0u8; 0x200];
        e[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        e[4] = 2; // 64-bit
        e[5] = 1; // little-endian
        e[18..20].copy_from_slice(&243u16.to_le_bytes()); // RISC-V
        e[24..32].copy_from_slice(&0x83000000u64.to_le_bytes()); // entry
        e[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        e[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        e[56..58].copy_from_slice(&3u16.to_le_bytes()); // phnum
        // phdr 0: PT_LOAD, R-X, vaddr 0x83000000, 4 bytes at 0x100
        let p = 64;
        e[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        e[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes());
        e[p + 8..p + 16].copy_from_slice(&0x100u64.to_le_bytes());
        e[p + 16..p + 24].copy_from_slice(&0x83000000u64.to_le_bytes());
        e[p + 32..p + 40].copy_from_slice(&4u64.to_le_bytes());
        e[p + 40..p + 48].copy_from_slice(&8u64.to_le_bytes());
        // phdr 1: PT_LOAD, R/W, vaddr 0x83001000, 0 file bytes, 16 BSS
        let p = 120;
        e[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        e[p + 4..p + 8].copy_from_slice(&6u32.to_le_bytes());
        e[p + 8..p + 16].copy_from_slice(&0x100u64.to_le_bytes());
        e[p + 16..p + 24].copy_from_slice(&0x83001000u64.to_le_bytes());
        e[p + 32..p + 40].copy_from_slice(&0u64.to_le_bytes());
        e[p + 40..p + 48].copy_from_slice(&16u64.to_le_bytes());
        // phdr 2: PT_NULL (skipped)
        e[0x100..0x104].copy_from_slice(&[1, 2, 3, 4]);
        e
    }

    #[test]
    fn parses_entry_and_load_segments() {
        let elf = fake_elf();
        let f = parse(&elf).unwrap();
        assert_eq!(f.entry, 0x83000000);
        assert_eq!(f.segments.len(), 2);
        assert_eq!(f.segments[0].vaddr, 0x83000000);
        assert_eq!(f.segments[0].file_size, 4);
        assert_eq!(f.segments[0].mem_size, 8);
        assert_eq!(f.segments[0].flags, PF_R | PF_X);
        assert_eq!(f.segments[1].vaddr, 0x83001000);
        assert_eq!(f.segments[1].file_size, 0);
        assert_eq!(f.segments[1].mem_size, 16);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut e = fake_elf();
        e[1] = b'X';
        assert_eq!(parse(&e), Err(ElfError::BadMagic));
    }

    #[test]
    fn rejects_short_file() {
        assert_eq!(parse(&[0x7f, b'E', b'L']), Err(ElfError::TooSmall));
    }

    #[test]
    fn rejects_32_bit() {
        let mut e = fake_elf();
        e[4] = 1;
        assert_eq!(parse(&e), Err(ElfError::Not64Bit));
    }

    #[test]
    fn rejects_wrong_machine() {
        let mut e = fake_elf();
        e[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        assert_eq!(parse(&e), Err(ElfError::BadMachine));
    }

    #[test]
    fn rejects_segment_past_end_of_file() {
        let mut e = fake_elf();
        // phdr 0 claims 0x1000 file bytes, but the file is 0x200.
        e[64 + 32..64 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        e[64 + 40..64 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        assert_eq!(parse(&e), Err(ElfError::SegmentOverflow));
    }

    #[test]
    fn rejects_bss_smaller_than_file() {
        let mut e = fake_elf();
        e[64 + 40..64 + 48].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(parse(&e), Err(ElfError::SegmentOverflow));
    }

    #[test]
    fn rejects_no_load_segments() {
        let mut e = fake_elf();
        e[64..68].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        e[120..124].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(parse(&e), Err(ElfError::NoLoadSegments));
    }
}
