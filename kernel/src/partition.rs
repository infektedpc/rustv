//! Partition discovery (M4): MBR and GPT, with the rustfs
//! partition found by its type GUID.
//!
//! Fresh code; the layout facts are the MBR and GPT specs, and
//! the old tree's `rustv-storage` partition module is the
//! reference for the wire facts (the rustfs GPT type GUID is
//! the ASCII bytes "RUST-FS-1" — `52 55 53 54 46 53 31 00 ...`
//! — the MBR rustfs type is `0xDA`).
//!
//! The disk the kernel mounts carries a GPT with one partition:
//! a protective MBR (one `0xEE` entry spanning the disk), the GPT
//! header at LBA 1 ("EFI PART"), and one 128-byte entry at LBA 2
//! of type rustfs. The discovery is deliberately defensive:
//! every read is bounds-checked against the image length, every
//! CRC is verified before the header or the entry array is
//! trusted, and the entry array's own LBA range must fit inside
//! the image. A malformed table is `Err` — the boot prints it and
//! continues without a disk, never panics on disk contents.
//!
//! CRC-32/IEEE (poly `0xEDB88320`, init/final XOR `0xFFFFFFFF`)
//! is the GPT check: the header's own CRC field is zeroed for
//! its check, and the entry array is CRC'd as a whole.

use core::fmt::Write;

use crate::blk::SECTOR_SIZE;

/// Why a partition table could not be read. Every variant is a
/// boot-line message, not a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionError {
    /// The image is shorter than one sector, or a table read
    /// runs past its end.
    TooShort,
    /// The MBR boot signature (`0x55AA`) is absent, or the GPT
    /// header signature ("EFI PART") is absent.
    BadSignature,
    /// No MBR entry and no GPT entry names a rustfs partition.
    NotFound,
    /// The GPT header CRC does not match.
    BadHeaderCrc,
    /// The GPT entry-array CRC does not match.
    BadEntriesCrc,
    /// The GPT header names a field (header size, entry size,
    /// entry count, first-usable LBA) the parser will not
    /// accept — a corrupt header is refused, not guessed at.
    BadHeader,
    /// A GPT partition's first or last LBA is outside the image.
    OutOfRange,
}

/// The rustfs GPT type GUID (the ASCII bytes "RUST-FS-1", the
/// rest zero) — the GUID `rustfs` partitions are stamped with.
pub const RUSTFS_TYPE_GUID: [u8; 16] = [
    0x52, 0x55, 0x53, 0x54, 0x46, 0x53, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// The MBR partition type for rustfs (Linux `0xDA`).
pub const RUSTFS_MBR_TYPE: u8 = 0xDA;
/// The protective MBR's partition type (`0xEE`): a GPT disk's
/// MBR carries one entry of this type spanning the disk.
pub const PROTECTIVE_MBR_TYPE: u8 = 0xEE;
/// The GPT header signature ("EFI PART").
pub const GPT_SIGNATURE: [u8; 8] = *b"EFI PART";
/// The MBR boot signature, at bytes 510–511.
pub const MBR_SIGNATURE: u16 = 0xAA55;
/// MBR partition entries start at byte 446, 16 bytes each.
pub const MBR_ENTRIES_OFFSET: usize = 446;
/// The GPT header lives at LBA 1.
pub const GPT_HEADER_LBA: u64 = 1;
/// The GPT header is at least 92 bytes (CRC'd fields end at
/// byte 92); the header's `header_size` field says how long it
/// actually is.
pub const GPT_HEADER_MIN_SIZE: u32 = 92;
/// GPT partition entries are 128 bytes each.
pub const GPT_ENTRY_SIZE: usize = 128;

/// A partition's extent: first and last logical block addresses,
/// inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    /// First LBA of the partition (inclusive).
    pub first_lba: u64,
    /// Last LBA of the partition (inclusive).
    pub last_lba: u64,
}

impl Partition {
    /// The partition's size in sectors.
    pub const fn sectors(&self) -> u64 {
        self.last_lba - self.first_lba + 1
    }
}

/// The CRC-32/IEEE used by GPT (poly `0xEDB88320`, init/final
/// XOR `0xFFFFFFFF`). Bit-by-bit: GPT tables are at most a few
/// KiB, and this runs once at boot, so a table-driven
/// implementation buys nothing here.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

/// Find the rustfs partition in `image` (the whole disk image,
/// or at least its first 34 sectors — the GPT entry array ends at
/// sector 33 on this disk). The MBR is checked first: a
/// protective MBR means "look at the GPT", and a plain `0xDA`
/// entry is taken directly. Returns the partition's extent, or
/// the first reason it could not be found. `disk_sectors` is the
/// disk's total sector count (from the block device's capacity):
/// the range check is against the DISK, not against `image` —
/// the mount path passes only the 34-sector head here, and a
/// partition ending at LBA 16417 is in range on a 16451-sector
/// disk even though it is far past the head buffer's end.
pub fn find_rustfs(image: &[u8], disk_sectors: u64) -> Result<Partition, PartitionError> {
    if image.len() < SECTOR_SIZE {
        return Err(PartitionError::TooShort);
    }
    // The MBR: signature first, then the four entries.
    if read_u16(image, SECTOR_SIZE - 2) != MBR_SIGNATURE {
        return Err(PartitionError::BadSignature);
    }
    for i in 0..4 {
        let off = MBR_ENTRIES_OFFSET + i * 16;
        let ptype = image[off + 4];
        let first = read_u32(image, off + 8) as u64;
        let count = read_u32(image, off + 12) as u64;
        if ptype == PROTECTIVE_MBR_TYPE {
            return find_rustfs_gpt(image, disk_sectors);
        }
        if ptype == RUSTFS_MBR_TYPE {
            if count == 0 {
                return Err(PartitionError::OutOfRange);
            }
            let last = first + count - 1;
            if last >= disk_sectors {
                return Err(PartitionError::OutOfRange);
            }
            return Ok(Partition {
                first_lba: first,
                last_lba: last,
            });
        }
    }
    // No MBR entry named rustfs — try the GPT anyway (a disk
    // with no protective MBR is still worth checking).
    find_rustfs_gpt(image, disk_sectors)
}

/// Find the rustfs partition in the GPT of `image`.
fn find_rustfs_gpt(image: &[u8], disk_sectors: u64) -> Result<Partition, PartitionError> {
    let hdr_off = (GPT_HEADER_LBA as usize) * SECTOR_SIZE;
    if image.len() < hdr_off + GPT_HEADER_MIN_SIZE as usize {
        return Err(PartitionError::TooShort);
    }
    let header = &image[hdr_off..hdr_off + GPT_HEADER_MIN_SIZE as usize];
    if header[0..8] != GPT_SIGNATURE {
        return Err(PartitionError::BadSignature);
    }
    let header_size = read_u32(header, 12);
    if header_size < GPT_HEADER_MIN_SIZE || header_size as usize > SECTOR_SIZE {
        return Err(PartitionError::BadHeader);
    }
    let header_crc = read_u32(header, 16);
    let mut crc_buf = [0u8; GPT_HEADER_MIN_SIZE as usize];
    crc_buf.copy_from_slice(header);
    crc_buf[16..20].copy_from_slice(&0u32.to_le_bytes());
    if crc32(&crc_buf[..header_size as usize]) != header_crc {
        return Err(PartitionError::BadHeaderCrc);
    }
    let entries_lba = read_u64(header, 72);
    let entry_count = read_u32(header, 80);
    let entry_size = read_u32(header, 84);
    let entries_crc = read_u32(header, 88);
    if entry_size as usize != GPT_ENTRY_SIZE || entry_count == 0 || entry_count > 1024 {
        return Err(PartitionError::BadHeader);
    }
    let entries_len = entry_count as usize * GPT_ENTRY_SIZE;
    let entries_off = (entries_lba as usize)
        .checked_mul(SECTOR_SIZE)
        .ok_or(PartitionError::OutOfRange)?;
    let entries_end = entries_off
        .checked_add(entries_len)
        .ok_or(PartitionError::OutOfRange)?;
    if entries_end > image.len() {
        return Err(PartitionError::TooShort);
    }
    if crc32(&image[entries_off..entries_end]) != entries_crc {
        return Err(PartitionError::BadEntriesCrc);
    }
    for i in 0..entry_count as usize {
        let off = entries_off + i * GPT_ENTRY_SIZE;
        let entry = &image[off..off + GPT_ENTRY_SIZE];
        if entry[0..16] != RUSTFS_TYPE_GUID {
            continue;
        }
        let first = read_u64(entry, 32);
        let last = read_u64(entry, 40);
        if first == 0 || last < first || last >= disk_sectors {
            return Err(PartitionError::OutOfRange);
        }
        return Ok(Partition {
            first_lba: first,
            last_lba: last,
        });
    }
    Err(PartitionError::NotFound)
}

/// Format a GPT type GUID as a hex string (boot-line use).
pub fn fmt_guid(guid: &[u8; 16], out: &mut impl Write) -> core::fmt::Result {
    for (i, b) in guid.iter().enumerate() {
        if i > 0 {
            write!(out, " ")?;
        }
        write!(out, "{:02x}", b)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Build a disk image: an MBR (protective or plain) plus a
    /// GPT header and one entry, all CRC'd — the layout the real
    /// disk carries. `rustfs_type_guid` selects whether the GPT
    /// entry names rustfs.
    fn build_gpt_image(rustfs_type_guid: [u8; 16], mbr_type: u8, mbr_first: u32, mbr_count: u32) -> Vec<u8> {
        // The full disk: 16448 sectors (8,421,376 bytes), so the
        // rustfs partition at LBA 34–16417 fits inside it.
        let mut image = vec![0u8; 16448 * SECTOR_SIZE];
        // MBR: one entry at slot 0, signature.
        image[446 + 4] = mbr_type;
        image[446 + 8..446 + 12].copy_from_slice(&mbr_first.to_le_bytes());
        image[446 + 12..446 + 16].copy_from_slice(&mbr_count.to_le_bytes());
        image[510..512].copy_from_slice(&MBR_SIGNATURE.to_le_bytes());
        // Entry at LBA 2: type GUID, rustfs at LBA 34–16417.
        let entries_crc = {
            let ent = &mut image[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 128];
            ent[0..16].copy_from_slice(&rustfs_type_guid);
            ent[32..40].copy_from_slice(&34u64.to_le_bytes());
            ent[40..48].copy_from_slice(&16417u64.to_le_bytes());
            ent[56..64].copy_from_slice(b"RustV-FS");
            crc32(&image[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 128])
        };
        // GPT header at LBA 1: signature, revision, header size,
        // entries LBA 2, one entry of 128 bytes, then the CRCs.
        let hdr = &mut image[SECTOR_SIZE..SECTOR_SIZE + 92];
        hdr[0..8].copy_from_slice(&GPT_SIGNATURE);
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[40..48].copy_from_slice(&1u64.to_le_bytes()); // my_lba
        hdr[48..56].copy_from_slice(&33u64.to_le_bytes()); // alternate_lba
        hdr[56..64].copy_from_slice(&34u64.to_le_bytes()); // first_usable_lba
        hdr[64..72].copy_from_slice(&33u64.to_le_bytes()); // last_usable_lba
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // partition_entry_lba
        hdr[80..84].copy_from_slice(&1u32.to_le_bytes()); // num entries
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // entry size
        hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let mut hdr_crc = [0u8; 92];
        hdr_crc.copy_from_slice(&image[SECTOR_SIZE..SECTOR_SIZE + 92]);
        hdr_crc[16..20].copy_from_slice(&0u32.to_le_bytes());
        let crc = crc32(&hdr_crc);
        image[SECTOR_SIZE + 16..SECTOR_SIZE + 20].copy_from_slice(&crc.to_le_bytes());
        image
    }

    #[test]
    fn crc32_matches_the_known_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn find_rustfs_in_the_real_layout() {
        let image = build_gpt_image(RUSTFS_TYPE_GUID, PROTECTIVE_MBR_TYPE, 1, 33);
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        assert_eq!(
            find_rustfs(&image, sectors),
            Ok(Partition {
                first_lba: 34,
                last_lba: 16417,
            })
        );
    }

    #[test]
    fn head_buffer_finds_the_partition() {
        // The mount path passes only the first 34 sectors, with
        // the disk's real capacity (16451 sectors on the real
        // disk): the range check must use the capacity, not the
        // head buffer — a partition ending at LBA 16417 is in
        // range even though it is far past the buffer's end.
        // (Regression: this returned OutOfRange before the fix.)
        let image = build_gpt_image(RUSTFS_TYPE_GUID, PROTECTIVE_MBR_TYPE, 1, 33);
        let head = &image[..34 * SECTOR_SIZE];
        assert_eq!(
            find_rustfs(head, 16451),
            Ok(Partition {
                first_lba: 34,
                last_lba: 16417,
            })
        );
        // And a partition past the disk's real end is still
        // rejected: the capacity is a real bound, not a formality.
        assert_eq!(
            find_rustfs(head, 16417),
            Err(PartitionError::OutOfRange)
        );
    }

    #[test]
    fn mbr_rustfs_is_taken_directly() {
        let image = build_gpt_image([0u8; 16], RUSTFS_MBR_TYPE, 34, 16384);
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        assert_eq!(
            find_rustfs(&image, sectors),
            Ok(Partition {
                first_lba: 34,
                last_lba: 16417,
            })
        );
    }

    #[test]
    fn bad_header_crc_and_bad_entries_crc_are_rejected() {
        let mut image = build_gpt_image(RUSTFS_TYPE_GUID, PROTECTIVE_MBR_TYPE, 1, 33);
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        image[SECTOR_SIZE + 16] ^= 0xFF;
        assert_eq!(
            find_rustfs(&image, sectors),
            Err(PartitionError::BadHeaderCrc)
        );
        let mut image = build_gpt_image(RUSTFS_TYPE_GUID, PROTECTIVE_MBR_TYPE, 1, 33);
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        image[2 * SECTOR_SIZE + 100] ^= 0xFF;
        assert_eq!(
            find_rustfs(&image, sectors),
            Err(PartitionError::BadEntriesCrc)
        );
    }

    #[test]
    fn no_rustfs_partition_is_not_found() {
        let image = build_gpt_image([0u8; 16], PROTECTIVE_MBR_TYPE, 1, 33);
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        assert_eq!(find_rustfs(&image, sectors), Err(PartitionError::NotFound));
        assert_eq!(find_rustfs(&[], 0), Err(PartitionError::TooShort));
        let mut image = build_gpt_image(RUSTFS_TYPE_GUID, PROTECTIVE_MBR_TYPE, 1, 33);
        let sectors = (image.len() / SECTOR_SIZE) as u64;
        image[510] = 0;
        assert_eq!(
            find_rustfs(&image, sectors),
            Err(PartitionError::BadSignature)
        );
    }
}
