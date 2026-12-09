//! The rustfs reader (M4): the read-only filesystem core —
//! superblock, inodes, directories — over a raw block slice.
//!
//! This module is the old tree's `rustv-fs/src/reader.rs`,
//! adapted to the fresh kernel's vocabulary (a `Filesystem`
//! view over the partition's bytes, with the block number
//! translated to a byte offset by the caller). It is the
//! documented-to-be-copyable part of `rustv-fs`: pure
//! computation over a byte slice, no allocation, no I/O, no
//! locks — the kernel's fs layer wraps it with a block device
//! (the virtio-blk disk) and the mutable writer lives in
//! `fs.rs`.
//!
//! On-disk layout (block size 4096, inode size 128, dir entry
//! 64 bytes):
//!
//! ```text
//! block 0   superblock: magic "RUSTFS1\0", block_size @8,
//!           total_blocks @12, inode_count @16, bitmap_start @20,
//!           bitmap_blocks @24, inode_table_start @28,
//!           inode_table_blocks @32, data_start @36, root_inode @40
//! block 1   allocation bitmap (one bit per block)
//! blocks 2..4  inode table (64 inodes, 128 bytes each)
//! blocks 4..  data blocks
//! inode: id u32 @0, file_type u8 @4 (0 free, 1 file, 2 dir),
//!        size u64 @8, block_count u32 @20, direct[12] u32 @24
//! dir entry: inode u32 @0, name_len u8 @4, file_type u8 @5,
//!            name[56] @8
//! ```
//!
//! Limits are structural: a file is at most 12 direct blocks
//! (48 KiB), a name at most 56 bytes, a directory at most 64
//! entries per block. Everything here is bounds-checked against
//! the partition's byte length: a corrupt image is `Err`, never
//! a bad pointer.

/// The rustfs superblock magic: "RUSTFS1" plus a NUL byte.
pub const SUPER_MAGIC: [u8; 8] = *b"RUSTFS1\0";
/// The filesystem block size in bytes.
pub const BLOCK_SIZE: usize = 4096;
/// The on-disk inode size in bytes.
pub const INODE_SIZE: usize = 128;
/// The on-disk directory entry size in bytes.
pub const DIR_ENTRY_SIZE: usize = 64;
/// Direct data blocks per inode (a file is at most 48 KiB).
pub const DIRECT_BLOCKS: usize = 12;
/// Maximum file name length in bytes.
pub const MAX_NAME_LEN: usize = 56;
/// Directory entries per data block.
pub const DIR_ENTRIES_PER_BLOCK: usize = BLOCK_SIZE / DIR_ENTRY_SIZE;
/// Maximum file size in bytes (12 direct blocks).
pub const MAX_FILE_SIZE: usize = DIRECT_BLOCKS * BLOCK_SIZE;

/// An inode's type: free, regular file, or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Free,
    File,
    Directory,
}

impl FileType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Free),
            1 => Some(Self::File),
            2 => Some(Self::Directory),
            _ => None,
        }
    }
}

/// A parsed inode (the fields the reader needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inode {
    pub id: u32,
    pub file_type: FileType,
    pub size: u64,
    pub block_count: u32,
    pub direct: [u32; DIRECT_BLOCKS],
}

/// Why a read failed. Every variant is a syscall errno or a
/// boot-line message, not a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// The superblock magic is wrong (or the partition is empty).
    BadMagic,
    /// The superblock's block size is not 4096 (the only size
    /// this reader understands).
    BadBlockSize,
    /// The partition is too short for the superblock, the inode
    /// table, or a block the inode names.
    OutOfBounds,
    /// The path has no such component.
    NotFound,
    /// The path's last component is a directory, not a file.
    IsDirectory,
    /// The path's last component is a file, not a directory.
    NotDirectory,
    /// A name is longer than 56 bytes, or the path is empty.
    InvalidName,
    /// The block the inode names is past the partition's end.
    BadBlock,
    /// The inode's type byte is not 0, 1, or 2.
    BadInodeType,
    /// The inode's id field does not match the inode number it
    /// was read from (a corrupt inode table).
    BadInodeId,
    /// The file is too big for the reader's buffer (or for the
    /// 12-direct-block cap).
    TooBig,
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    data.get(offset..offset + 8).map(|b| {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

/// One directory entry: `(inode, file_type, name)`.
pub type DirEntry<'a> = (u32, FileType, &'a [u8]);

/// One indexed directory entry: `(inode, file_type, name,
/// name_len)` — the name is a fixed array so the caller owns it
/// (the fd layer holds the entry across calls).
pub type IndexedDirEntry = (u32, FileType, [u8; MAX_NAME_LEN], usize);

/// A read-only view over a rustfs partition's bytes. The
/// partition is a byte slice (the cached partition image in the
/// kernel); every offset is bounds-checked against its length.
pub struct Filesystem<'a> {
    data: &'a [u8],
    inode_table_start: usize,
    root_inode: u32,
}

impl<'a> Filesystem<'a> {
    /// Open the partition: validate the superblock and pin the
    /// table offsets. The superblock's `block_size` must be 4096.
    pub fn open(data: &'a [u8]) -> Result<Self, FsError> {
        if data.len() < BLOCK_SIZE {
            return Err(FsError::OutOfBounds);
        }
        if data[0..8] != SUPER_MAGIC {
            return Err(FsError::BadMagic);
        }
        let block_size = read_u32(data, 8).ok_or(FsError::OutOfBounds)?;
        if block_size as usize != BLOCK_SIZE {
            return Err(FsError::BadBlockSize);
        }
        let inode_table_start = read_u32(data, 28).ok_or(FsError::OutOfBounds)? as usize;
        let root_inode = read_u32(data, 40).ok_or(FsError::OutOfBounds)?;
        Ok(Self {
            data,
            inode_table_start,
            root_inode,
        })
    }

    /// Byte offset of a block.
    fn block_off(&self, block: u32) -> Result<usize, FsError> {
        let off = (block as usize)
            .checked_mul(BLOCK_SIZE)
            .ok_or(FsError::BadBlock)?;
        if off + BLOCK_SIZE > self.data.len() {
            return Err(FsError::BadBlock);
        }
        Ok(off)
    }

    /// Read an inode by number.
    pub fn read_inode(&self, id: u32) -> Result<Inode, FsError> {
        let off = self.inode_table_start * BLOCK_SIZE + (id as usize) * INODE_SIZE;
        if off + INODE_SIZE > self.data.len() {
            return Err(FsError::OutOfBounds);
        }
        let raw = &self.data[off..off + INODE_SIZE];
        let stored_id = read_u32(raw, 0).ok_or(FsError::OutOfBounds)?;
        if stored_id != id {
            return Err(FsError::BadInodeId);
        }
        let file_type = FileType::from_u8(raw[4]).ok_or(FsError::BadInodeType)?;
        let size = read_u64(raw, 8).ok_or(FsError::OutOfBounds)?;
        let block_count = read_u32(raw, 20).ok_or(FsError::OutOfBounds)?;
        let mut direct = [0u32; DIRECT_BLOCKS];
        for (i, slot) in direct.iter_mut().enumerate() {
            *slot = read_u32(raw, 24 + i * 4).ok_or(FsError::OutOfBounds)?;
        }
        Ok(Inode {
            id,
            file_type,
            size,
            block_count,
            direct,
        })
    }

    /// The root inode number.
    pub fn root_inode(&self) -> u32 {
        self.root_inode
    }

    /// Read a whole file's contents into `out`, truncating at
    /// the file's size. Returns the number of bytes copied.
    pub fn read_file_into(&self, inode: &Inode, out: &mut [u8]) -> Result<usize, FsError> {
        let len = (inode.size as usize).min(out.len());
        let mut copied = 0;
        for &block in inode.direct.iter().take(inode.block_count as usize) {
            if copied >= len {
                break;
            }
            let off = self.block_off(block)?;
            let take = (len - copied).min(BLOCK_SIZE);
            out[copied..copied + take].copy_from_slice(&self.data[off..off + take]);
            copied += take;
        }
        Ok(copied)
    }

    /// Resolve an absolute path to its inode. The path must start
    /// with `/`; an empty path (or `/`) is the root.
    pub fn find_inode(&self, path: &str) -> Result<Inode, FsError> {
        if path.is_empty() || !path.starts_with('/') {
            return Err(FsError::InvalidName);
        }
        let mut current = self.read_inode(self.root_inode)?;
        for part in path.split('/').filter(|s| !s.is_empty()) {
            if current.file_type != FileType::Directory {
                return Err(FsError::NotDirectory);
            }
            if part.len() > MAX_NAME_LEN {
                return Err(FsError::InvalidName);
            }
            let mut found = None;
            for i in 0..current.block_count as usize {
                let block = current.direct[i];
                let off = self.block_off(block)?;
                for j in 0..DIR_ENTRIES_PER_BLOCK {
                    let eoff = off + j * DIR_ENTRY_SIZE;
                    let entry = &self.data[eoff..eoff + DIR_ENTRY_SIZE];
                    let inode_id = read_u32(entry, 0).ok_or(FsError::OutOfBounds)?;
                    let name_len = entry[4] as usize;
                    if inode_id == 0 || name_len == 0 {
                        continue;
                    }
                    if name_len > MAX_NAME_LEN {
                        return Err(FsError::InvalidName);
                    }
                    let name = &entry[8..8 + name_len];
                    if name == part.as_bytes() {
                        found = Some(inode_id);
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            let id = found.ok_or(FsError::NotFound)?;
            current = self.read_inode(id)?;
        }
        Ok(current)
    }

    /// List a directory's entries into `out` as [`DirEntry`]
    /// tuples (the name is borrowed from the image). Returns the
    /// number of entries written.
    pub fn list_dir_into<'b>(
        &self,
        inode: &Inode,
        out: &'b mut [DirEntry<'a>],
    ) -> Result<usize, FsError> {
        if inode.file_type != FileType::Directory {
            return Err(FsError::NotDirectory);
        }
        let mut count = 0;
        for i in 0..inode.block_count as usize {
            let block = inode.direct[i];
            let off = self.block_off(block)?;
            for j in 0..DIR_ENTRIES_PER_BLOCK {
                if count >= out.len() {
                    return Ok(count);
                }
                let eoff = off + j * DIR_ENTRY_SIZE;
                let entry = &self.data[eoff..eoff + DIR_ENTRY_SIZE];
                let inode_id = read_u32(entry, 0).ok_or(FsError::OutOfBounds)?;
                let name_len = entry[4] as usize;
                if inode_id == 0 || name_len == 0 {
                    continue;
                }
                if name_len > MAX_NAME_LEN {
                    return Err(FsError::InvalidName);
                }
                let ftype = FileType::from_u8(entry[5]).ok_or(FsError::BadInodeType)?;
                out[count] = (inode_id, ftype, &entry[8..8 + name_len]);
                count += 1;
            }
        }
        Ok(count)
    }

    /// List a directory by inode number (the form the kernel's
    /// fd table uses — an open directory holds its inode).
    pub fn list_dir_inode_into<'b>(
        &self,
        inode_id: u32,
        out: &'b mut [DirEntry<'a>],
    ) -> Result<usize, FsError> {
        let inode = self.read_inode(inode_id)?;
        self.list_dir_into(&inode, out)
    }

    /// Read a file by inode number into `out`, truncating at the
    /// file's size. Returns the number of bytes copied.
    pub fn read_file_inode_into(
        &self,
        inode_id: u32,
        out: &mut [u8],
    ) -> Result<usize, FsError> {
        let inode = self.read_inode(inode_id)?;
        if inode.file_type != FileType::File {
            return Err(FsError::IsDirectory);
        }
        self.read_file_into(&inode, out)
    }

    /// Read a file starting at byte `offset` into `out`,
    /// returning the number of bytes copied (0 at EOF). The
    /// kernel's fd layer uses this so an open file keeps its
    /// offset without re-reading from the start.
    pub fn read_file_at(
        &self,
        inode: &Inode,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, FsError> {
        if inode.file_type != FileType::File {
            return Err(FsError::IsDirectory);
        }
        let size = inode.size;
        if offset >= size || out.is_empty() {
            return Ok(0);
        }
        let mut copied = 0;
        let mut pos = offset as usize;
        let end = (size as usize).min(pos + out.len());
        while pos < end {
            let block_idx = pos / BLOCK_SIZE;
            if block_idx >= inode.block_count as usize {
                break;
            }
            let block = inode.direct[block_idx];
            let off = self.block_off(block)?;
            let in_block = pos % BLOCK_SIZE;
            let take = (end - pos).min(BLOCK_SIZE - in_block);
            out[copied..copied + take]
                .copy_from_slice(&self.data[off + in_block..off + in_block + take]);
            copied += take;
            pos += take;
        }
        Ok(copied)
    }

    /// The `index`-th non-empty entry of a directory (0-based),
    /// as `(inode, file_type, name, name_len)`. Returns `None`
    /// at the end of the directory. The kernel's fd layer uses
    /// this so an open directory streams one entry per `read`.
    pub fn dir_entry_at(
        &self,
        inode: &Inode,
        index: usize,
    ) -> Result<Option<IndexedDirEntry>, FsError> {
        if inode.file_type != FileType::Directory {
            return Err(FsError::NotDirectory);
        }
        let mut seen = 0;
        for i in 0..inode.block_count as usize {
            let block = inode.direct[i];
            let off = self.block_off(block)?;
            for j in 0..DIR_ENTRIES_PER_BLOCK {
                let eoff = off + j * DIR_ENTRY_SIZE;
                let entry = &self.data[eoff..eoff + DIR_ENTRY_SIZE];
                let inode_id = read_u32(entry, 0).ok_or(FsError::OutOfBounds)?;
                let name_len = entry[4] as usize;
                if inode_id == 0 || name_len == 0 {
                    continue;
                }
                if name_len > MAX_NAME_LEN {
                    return Err(FsError::InvalidName);
                }
                if seen == index {
                    let ftype = FileType::from_u8(entry[5]).ok_or(FsError::BadInodeType)?;
                    let mut name = [0u8; MAX_NAME_LEN];
                    name[..name_len].copy_from_slice(&entry[8..8 + name_len]);
                    return Ok(Some((inode_id, ftype, name, name_len)));
                }
                seen += 1;
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a small rustfs image in memory: the superblock, a
    /// bitmap, an inode table, and data blocks — the same layout
    /// the real disk carries, with `hello.txt` (18 bytes) and a
    /// subdirectory.
    fn build_image() -> alloc::vec::Vec<u8> {
        let mut img = alloc::vec![0u8; 16 * BLOCK_SIZE];
        // Superblock.
        img[0..8].copy_from_slice(&SUPER_MAGIC);
        img[8..12].copy_from_slice(&4096u32.to_le_bytes());
        img[12..16].copy_from_slice(&16u32.to_le_bytes()); // total_blocks
        img[16..20].copy_from_slice(&64u32.to_le_bytes()); // inode_count
        img[20..24].copy_from_slice(&1u32.to_le_bytes()); // bitmap_start
        img[24..28].copy_from_slice(&1u32.to_le_bytes()); // bitmap_blocks
        img[28..32].copy_from_slice(&2u32.to_le_bytes()); // inode_table_start
        img[32..36].copy_from_slice(&2u32.to_le_bytes()); // inode_table_blocks
        img[36..40].copy_from_slice(&4u32.to_le_bytes()); // data_start
        img[40..44].copy_from_slice(&0u32.to_le_bytes()); // root_inode
        // Inode 0: root directory, one data block (block 4).
        let root_off = 2 * BLOCK_SIZE;
        img[root_off..root_off + 4].copy_from_slice(&0u32.to_le_bytes());
        img[root_off + 4] = 2;
        img[root_off + 8..root_off + 16].copy_from_slice(&128u64.to_le_bytes());
        img[root_off + 20..root_off + 24].copy_from_slice(&1u32.to_le_bytes());
        img[root_off + 24..root_off + 28].copy_from_slice(&4u32.to_le_bytes());
        // Inode 1: hello.txt, 18 bytes, block 5.
        let h_off = 2 * BLOCK_SIZE + INODE_SIZE;
        img[h_off..h_off + 4].copy_from_slice(&1u32.to_le_bytes());
        img[h_off + 4] = 1;
        img[h_off + 8..h_off + 16].copy_from_slice(&18u64.to_le_bytes());
        img[h_off + 20..h_off + 24].copy_from_slice(&1u32.to_le_bytes());
        img[h_off + 24..h_off + 28].copy_from_slice(&5u32.to_le_bytes());
        // Inode 3: etc/, one data block (block 6).
        let e_off = 2 * BLOCK_SIZE + 3 * INODE_SIZE;
        img[e_off..e_off + 4].copy_from_slice(&3u32.to_le_bytes());
        img[e_off + 4] = 2;
        img[e_off + 8..e_off + 16].copy_from_slice(&64u64.to_le_bytes());
        img[e_off + 20..e_off + 24].copy_from_slice(&1u32.to_le_bytes());
        img[e_off + 24..e_off + 28].copy_from_slice(&6u32.to_le_bytes());
        // Root dir block 4: hello.txt (inode 1), etc/ (inode 3).
        let d_off = 4 * BLOCK_SIZE;
        img[d_off..d_off + 4].copy_from_slice(&1u32.to_le_bytes());
        img[d_off + 4] = 9;
        img[d_off + 5] = 1;
        img[d_off + 8..d_off + 17].copy_from_slice(b"hello.txt");
        img[d_off + 64..d_off + 68].copy_from_slice(&3u32.to_le_bytes());
        img[d_off + 68] = 3;
        img[d_off + 69] = 2;
        img[d_off + 72..d_off + 75].copy_from_slice(b"etc");
        // hello.txt data block 5.
        img[5 * BLOCK_SIZE..5 * BLOCK_SIZE + 18].copy_from_slice(b"Hello from RustV!\n");
        img
    }

    #[test]
    fn open_read_and_list_the_test_image() {
        let img = build_image();
        let fs = Filesystem::open(&img).unwrap();
        let hello = fs.find_inode("/hello.txt").unwrap();
        assert_eq!(hello.id, 1);
        assert_eq!(hello.file_type, FileType::File);
        assert_eq!(hello.size, 18);
        let mut buf = [0u8; 64];
        let n = fs.read_file_into(&hello, &mut buf).unwrap();
        assert_eq!(n, 18);
        assert_eq!(&buf[..n], b"Hello from RustV!\n");
        let etc = fs.find_inode("/etc").unwrap();
        assert_eq!(etc.file_type, FileType::Directory);
        let mut entries = [(0u32, FileType::Free, &[][..]); 8];
        let n = fs.list_dir_into(&fs.read_inode(0).unwrap(), &mut entries).unwrap();
        assert_eq!(n, 2);
        assert_eq!(entries[0].2, b"hello.txt");
        assert_eq!(entries[1].2, b"etc");
        assert_eq!(fs.find_inode("/nope"), Err(FsError::NotFound));
        assert_eq!(fs.find_inode("/hello.txt/x"), Err(FsError::NotDirectory));
        assert_eq!(fs.read_file_inode_into(0, &mut buf), Err(FsError::IsDirectory));
    }

    #[test]
    fn bad_magic_and_bad_block_size_are_rejected() {
        let mut img = build_image();
        img[0] = b'X';
        assert_eq!(Filesystem::open(&img).err(), Some(FsError::BadMagic));
        let mut img = build_image();
        img[8..12].copy_from_slice(&512u32.to_le_bytes());
        assert_eq!(Filesystem::open(&img).err(), Some(FsError::BadBlockSize));
        assert_eq!(Filesystem::open(&[]).err(), Some(FsError::OutOfBounds));
    }

    #[test]
    fn root_path_resolves_to_the_root_inode() {
        let img = build_image();
        let fs = Filesystem::open(&img).unwrap();
        assert_eq!(fs.find_inode("/").unwrap().id, 0);
        assert_eq!(fs.find_inode(""), Err(FsError::InvalidName));
    }

    #[test]
    fn offset_reads_and_indexed_dir_entries() {
        let img = build_image();
        let fs = Filesystem::open(&img).unwrap();
        let hello = fs.find_inode("/hello.txt").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(fs.read_file_at(&hello, 6, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"from Rus");
        assert_eq!(fs.read_file_at(&hello, 18, &mut buf).unwrap(), 0);
        assert_eq!(fs.read_file_at(&hello, 100, &mut buf).unwrap(), 0);
        let root = fs.read_inode(0).unwrap();
        let (id, ftype, name, len) = fs.dir_entry_at(&root, 0).unwrap().unwrap();
        assert_eq!(id, 1);
        assert_eq!(ftype, FileType::File);
        assert_eq!(&name[..len], b"hello.txt");
        let (id, ftype, name, len) = fs.dir_entry_at(&root, 1).unwrap().unwrap();
        assert_eq!(id, 3);
        assert_eq!(ftype, FileType::Directory);
        assert_eq!(&name[..len], b"etc");
        assert_eq!(fs.dir_entry_at(&root, 2).unwrap(), None);
        assert_eq!(
            fs.dir_entry_at(&hello, 0),
            Err(FsError::NotDirectory)
        );
    }
}
