//! The virtio-blk driver (M4): one virtio block device over the
//! mmio transport, as a sector device.
//!
//! The device is QEMU's `virtio-blk-device` on the `virt`
//! machine, found by probing the virtio-mmio slots for device ID
//! 2 (the kernel does the scan — this driver only knows the slot
//! base it is handed). The protocol is the virtio 1.x block
//! device (spec §5.2): one virtqueue (queue 0), one outstanding
//! request at a time, polled — the device's IRQ line is never
//! enabled in the PLIC.
//!
//! A request is a 3-descriptor chain (spec §5.2.6):
//!
//! ```text
//! desc[0]  header:  { type: u32, reserved: u32, sector: u64 }  (device reads)
//! desc[1]  data:    the caller's buffer                       (read: device writes,
//!                                                            write: device reads)
//! desc[2]  status:  one byte, 0 = ok                          (device writes)
//! ```
//!
//! Request types: `IN` (0, read), `OUT` (1, write), `FLUSH` (4,
//! flush — only when the device offers the `FLUSH` feature).
//! The driver publishes the chain head on the available ring,
//! fences, writes `QueueNotify`, then polls the used ring's
//! index until it advances (bounded — a dead device is
//! [`VirtioError::Timeout`], not a hung boot), and checks the
//! status byte the device wrote.
//!
//! The queue memory (descriptor table + available ring + used
//! ring) is one leaked, 4096-byte-aligned heap allocation — the
//! device needs physical addresses that never move, and on RISC-V
//! the Sv39 identity map makes a RAM virtual address equal its
//! physical address, so the driver hands the device the buffer
//! addresses as-is. The layout is the legacy block layout
//! (descriptor table at +0, avail ring right after it, used ring
//! at `legacy_used_offset(QUEUE_SIZE)` = 4096): modern mode
//! addresses the three rings individually, legacy mode hands the
//! device the block's page frame number and the device derives
//! the same three addresses — one layout serves both.
//!
//! Feature negotiation: in modern mode the driver wants
//! `VERSION_1` (mandatory — without it the modern queue layout
//! does not apply) and `FLUSH` when offered. In legacy mode
//! there is no `VERSION_1` to want, so the driver wants `FLUSH`
//! only. A `FLUSH` request carries no data, so its chain is
//! header + status only (two descriptors): QEMU rejects any
//! zero-length descriptor in a chain, so a zero-length data
//! descriptor in the middle would make every flush time out.

extern crate alloc;

use alloc::boxed::Box;
use core::ptr::addr_of;

use crate::virtio::{
    legacy_used_offset, memory_barrier, negotiate, status as dev_status, Mmio, VirtioError,
    VirtioMmio, VirtqDesc, UsedElem, DESC_F_NEXT, DESC_F_WRITE, FEAT_VERSION_1, POLL_ITERS,
    VIRTIO_DEV_BLK,
};

/// Sector size in bytes.
pub const SECTOR_SIZE: usize = 512;

/// Why a sector transfer failed. Every variant is a boot-line
/// message or a syscall errno, not a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    /// A sector range past the end of the device.
    OutOfRange,
    /// The caller's buffer is not a whole number of sectors.
    BadBuffer,
    /// The device never completed the request.
    Timeout,
    /// The device completed the request with an error status.
    DeviceError,
}

/// Virtio-blk feature bits (spec §5.2.3). Only `FLUSH` is
/// negotiated (plus the mandatory `VERSION_1`); the rest are
/// named here so a reader can see what was deliberately not
/// asked for.
pub mod feat {
    pub const SIZE_MAX: u64 = 1 << 1;
    pub const SEG_MAX: u64 = 1 << 2;
    pub const GEOMETRY: u64 = 1 << 4;
    pub const RO: u64 = 1 << 5;
    pub const BLK_SIZE: u64 = 1 << 6;
    /// The device accepts `FLUSH` requests (type 4).
    pub const FLUSH: u64 = 1 << 9;
    pub const TOPOLOGY: u64 = 1 << 10;
    pub const CONFIG_WCE: u64 = 1 << 11;
    pub const DISCARD: u64 = 1 << 13;
    pub const WRITE_ZEROES: u64 = 1 << 14;
}

/// Virtio-blk request types (spec §5.2.6).
pub mod req {
    pub const IN: u32 = 0;
    pub const OUT: u32 = 1;
    pub const FLUSH: u32 = 4;
}

/// Virtio-blk status bytes (spec §5.2.6): 0 is the only success.
pub mod req_status {
    pub const OK: u8 = 0;
    pub const IOERR: u8 = 1;
    pub const UNSUPP: u8 = 2;
}

/// Descriptors in the one queue. 16 is far more than the
/// single-flight driver uses (3 per request) and far less than
/// QEMU's 128 maximum — the queue memory stays small.
pub const QUEUE_SIZE: u16 = 16;
/// Largest single request, in sectors (64 KiB): bigger buffers
/// are split into several requests by `transfer`.
pub const MAX_SECTORS_PER_REQUEST: u64 = 128;

/// The available ring (spec §2.6.6): flags, index, one entry per
/// descriptor, and the used-event field the driver never sets.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct AvailRing {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; QUEUE_SIZE as usize],
    pub used_event: u16,
}

/// The used ring (spec §2.6.8): flags, index, one entry per
/// descriptor, and the avail-event field the driver never sets.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct UsedRing {
    pub flags: u16,
    pub idx: u16,
    pub ring: [UsedElem; QUEUE_SIZE as usize],
    pub avail_event: u16,
}

/// The queue memory: descriptor table, request header, status
/// byte, and both rings, in one allocation. 4096-byte aligned,
/// laid out as a legacy queue block: descriptor table at +0,
/// avail ring right after it, used ring at
/// `legacy_used_offset(QUEUE_SIZE)` (4096), then the header and
/// status byte. The header and status byte live here
/// (driver-owned, device-visible) so a request needs no extra
/// allocation: descriptor 0 points at `header`, descriptor 2 at
/// `status`, descriptor 1 at the caller's buffer.
#[repr(C, align(4096))]
pub struct QueueMemory {
    pub descs: [VirtqDesc; QUEUE_SIZE as usize],
    pub avail: AvailRing,
    _pad: [u8; LEGACY_PAD_LEN],
    pub used: UsedRing,
    pub header: [u8; 16],
    pub status: u8,
}

/// Padding between the avail ring and the used ring, so `used`
/// lands at `legacy_used_offset(QUEUE_SIZE)`: the descriptor
/// table ends at `QUEUE_SIZE * 16` and the avail ring follows
/// it immediately (both alignments divide those offsets), so the
/// pad is the gap up to the first 4096-byte boundary.
const LEGACY_PAD_LEN: usize = legacy_used_offset(QUEUE_SIZE)
    - (core::mem::size_of::<[VirtqDesc; QUEUE_SIZE as usize]>() + core::mem::size_of::<AvailRing>());

// The legacy layout is pinned at compile time: if a field
// changes size, the build fails here instead of the device
// reading the rings at the wrong addresses on a legacy boot.
const _: () = assert!(core::mem::align_of::<QueueMemory>() == 4096);
const _: () = assert!(
    core::mem::offset_of!(QueueMemory, used) == legacy_used_offset(QUEUE_SIZE)
);
const _: () = assert!(
    core::mem::offset_of!(QueueMemory, avail)
        == core::mem::size_of::<[VirtqDesc; QUEUE_SIZE as usize]>()
);

/// One virtio block device: the mmio transport plus its queue.
/// `M` is the register access (the kernel's volatile MMIO
/// pointer, or a simulated device in host tests).
pub struct VirtioBlkDisk<M: Mmio> {
    transport: VirtioMmio<M>,
    /// The queue memory, leaked at init (the device holds its
    /// physical address for the disk's lifetime).
    queue: &'static mut QueueMemory,
    /// Sectors the device reports (from config `capacity`).
    sectors: u64,
    /// Available-ring index the driver will publish next.
    avail_idx: u16,
    /// Used-ring index the driver has consumed up to.
    used_idx: u16,
    /// True when `FLUSH` was negotiated: `flush()` sends a real
    /// request then, and is a no-op otherwise.
    can_flush: bool,
}

impl<M: Mmio> VirtioBlkDisk<M> {
    /// Bring up the device at the slot `mmio` addresses: probe,
    /// the status dance, feature negotiation, queue 0 setup, and
    /// the capacity read. Returns the ready disk, or the first
    /// step that failed.
    pub fn new(mmio: M) -> Result<Self, VirtioError> {
        let mut transport = VirtioMmio::new(mmio);
        let probe = transport.probe(VIRTIO_DEV_BLK)?;
        let legacy = probe.version.is_legacy();
        // Reset, then the status dance (spec §3.1): ACKNOWLEDGE,
        // DRIVER, negotiate, FEATURES_OK (confirmed by re-read),
        // queues, DRIVER_OK.
        transport.set_status(0);
        transport.set_status(dev_status::ACKNOWLEDGE);
        transport.set_status(dev_status::ACKNOWLEDGE | dev_status::DRIVER);
        let offered = transport.device_features();
        // VERSION_1 is mandatory only in modern mode: a legacy
        // device by definition does not offer it, and the legacy
        // queue layout does not need it.
        if !legacy && offered & FEAT_VERSION_1 == 0 {
            return Err(VirtioError::NoVersion1);
        }
        let wanted = if legacy {
            feat::FLUSH
        } else {
            FEAT_VERSION_1 | feat::FLUSH
        };
        let (accepted, _) = negotiate(offered, wanted);
        transport.set_driver_features(accepted);
        transport.set_status(
            dev_status::ACKNOWLEDGE | dev_status::DRIVER | dev_status::FEATURES_OK,
        );
        if transport.status() & dev_status::FEATURES_OK == 0 {
            return Err(VirtioError::FeaturesRejected);
        }
        // Queue 0: the request queue. 16 descriptors is the
        // driver's size; the device must support at least that.
        transport.select_queue(0);
        let max = transport.queue_num_max();
        if (max as u16) < QUEUE_SIZE {
            return Err(VirtioError::QueueTooSmall);
        }
        // The queue block is heap-constructed in place
        // (`Box::new_zeroed` + `assume_init`): it is ~8 KiB, and
        // `Box::new(QueueMemory::default())` would build it on the
        // 16 KiB kernel stack first — the return slot plus the
        // builder's frame overflow the stack into the heap and
        // zero the root page table (observed 2026-12-08: the
        // pad-zeroing memset ran at 0x80dab006, the kernel text
        // unmapped, fetch fault loop at `riscv_trap_entry`). The
        // same shape bit the old tree's first boot
        // (`NetQueueMemory` on a 64 KiB boot stack). All-zero is
        // a valid queue block (plain integers and arrays), so the
        // zeroed box needs no further init.
        // SAFETY: all-zero is a valid `QueueMemory` (plain
        // integers and arrays only), and `new_zeroed` zeroes
        // the whole allocation.
        let queue = Box::leak(unsafe { Box::<QueueMemory>::new_zeroed().assume_init() });
        // The block base is the descriptor table's address (the
        // rings live in the one allocation — the device sees
        // physical addresses; VA == PA under the identity map).
        // Modern mode takes the three ring addresses; legacy mode
        // takes the block's page frame number and derives the
        // same three addresses.
        let desc_pa = queue as *const QueueMemory as u64;
        if legacy {
            transport.setup_queue_legacy(0, QUEUE_SIZE, desc_pa);
        } else {
            let avail_pa = addr_of!(queue.avail) as u64;
            let used_pa = addr_of!(queue.used) as u64;
            transport.setup_queue(0, QUEUE_SIZE, desc_pa, avail_pa, used_pa);
        }
        transport.set_status(
            dev_status::ACKNOWLEDGE
                | dev_status::DRIVER
                | dev_status::FEATURES_OK
                | dev_status::DRIVER_OK,
        );
        // Capacity: config + 0, u64 little-endian sectors.
        let mut cap = [0u8; 8];
        transport.read_config(0, &mut cap);
        let sectors = u64::from_le_bytes(cap);
        Ok(Self {
            transport,
            queue,
            sectors,
            avail_idx: 0,
            used_idx: 0,
            can_flush: accepted & feat::FLUSH != 0,
        })
    }

    /// Sectors the device reports.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// One request: `op` (`IN`/`OUT`/`FLUSH`) at `sector` over
    /// the data buffer at `buf` (`buf_len` bytes; null/0 for
    /// `FLUSH`). Builds the descriptor chain, publishes,
    /// notifies, and polls for completion.
    ///
    /// The buffer is a raw pointer because the device's access
    /// differs by direction — it *writes* the buffer on a read
    /// and only *reads* it on a write — and the caller's slice
    /// (`&mut [u8]` for reads, `&[u8]` for writes) must not be
    /// re-typed to match. The caller guarantees the buffer lives
    /// for the call and is a whole number of sectors of at most
    /// [`MAX_SECTORS_PER_REQUEST`] sectors.
    ///
    /// # Safety
    ///
    /// `buf` must point at `buf_len` readable (and, for `IN`,
    /// writable) bytes for the duration of the call.
    unsafe fn request(
        &mut self,
        op: u32,
        sector: u64,
        buf: *mut u8,
        buf_len: usize,
    ) -> Result<(), VirtioError> {
        // The header: type, reserved, sector (all little-endian).
        self.queue.header[0..4].copy_from_slice(&op.to_le_bytes());
        self.queue.header[4..8].copy_from_slice(&0u32.to_le_bytes());
        self.queue.header[8..16].copy_from_slice(&sector.to_le_bytes());
        self.queue.status = 0xFF; // the device overwrites it
        let header_pa = addr_of!(self.queue.header) as u64;
        let status_pa = addr_of!(self.queue.status) as u64;
        let buf_pa = buf as u64;
        let data_writable = op == req::IN;
        let is_flush = op == req::FLUSH;
        // A read or write with no data would present a
        // zero-length data descriptor, which QEMU rejects — refuse
        // it instead of timing out.
        if !is_flush && buf_len == 0 {
            return Err(VirtioError::BadBuffer);
        }
        // Descriptor 0: header (device reads). Descriptor 1: data
        // (device writes on a read, reads on a write) — or the
        // status byte, for a flush, which carries no data.
        // Descriptor 2: status (device writes), reads/writes only.
        self.queue.descs[0] = VirtqDesc {
            addr: header_pa,
            len: 16,
            flags: DESC_F_NEXT,
            next: 1,
        };
        if is_flush {
            self.queue.descs[1] = VirtqDesc {
                addr: status_pa,
                len: 1,
                flags: DESC_F_WRITE,
                next: 0,
            };
        } else {
            self.queue.descs[1] = VirtqDesc {
                addr: buf_pa,
                len: buf_len as u32,
                flags: DESC_F_NEXT | if data_writable { DESC_F_WRITE } else { 0 },
                next: 2,
            };
            self.queue.descs[2] = VirtqDesc {
                addr: status_pa,
                len: 1,
                flags: DESC_F_WRITE,
                next: 0,
            };
        }
        // Publish the head (descriptor 0) on the available ring:
        // the ring slot first, then the index — the device reads
        // the index to learn a new entry exists.
        let slot = (self.avail_idx as usize) % (QUEUE_SIZE as usize);
        self.queue.avail.ring[slot] = 0;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.queue.avail.idx = self.avail_idx;
        memory_barrier();
        self.transport.notify(0);
        // Poll the used index until it advances past what the
        // driver has consumed. The device writes it (volatile:
        // the read must not be cached or hoisted out of the loop).
        let mut iters = 0u32;
        loop {
            let used_idx = unsafe {
                core::ptr::read_volatile(addr_of!(self.queue.used.idx))
            };
            if used_idx != self.used_idx {
                break;
            }
            iters += 1;
            if iters >= POLL_ITERS {
                return Err(VirtioError::Timeout);
            }
        }
        // The completed entry: id must be the chain head (0), and
        // the device must have written the data (on a read) plus
        // the status byte — `len` is the bytes the device wrote
        // into the chain (spec §2.6.8).
        let elem = self.queue.used.ring[(self.used_idx as usize) % (QUEUE_SIZE as usize)];
        self.used_idx = self.used_idx.wrapping_add(1);
        if elem.id != 0 {
            return Err(VirtioError::DeviceStatus(req_status::IOERR));
        }
        let expect = if data_writable { buf_len as u32 + 1 } else { 1 };
        if elem.len != expect {
            return Err(VirtioError::DeviceStatus(req_status::IOERR));
        }
        if self.queue.status != req_status::OK {
            return Err(VirtioError::DeviceStatus(self.queue.status));
        }
        Ok(())
    }

    /// One transfer over whole sectors, split into
    /// [`MAX_SECTORS_PER_REQUEST`]-sector requests.
    fn transfer(
        &mut self,
        op: u32,
        mut sector: u64,
        buf: *mut u8,
        buf_len: usize,
    ) -> Result<(), BlockError> {
        if !buf_len.is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::BadBuffer);
        }
        let count = (buf_len / SECTOR_SIZE) as u64;
        if sector
            .checked_add(count)
            .is_none_or(|end| end > self.sectors)
        {
            return Err(BlockError::OutOfRange);
        }
        let mut done = 0usize;
        while done < buf_len {
            let take = (buf_len - done).min(MAX_SECTORS_PER_REQUEST as usize * SECTOR_SIZE);
            // SAFETY: `buf` points at `buf_len` bytes for the
            // call (the caller's contract — see `request`), and
            // `done + take <= buf_len`, so the chunk pointer is
            // in bounds; the device access is bounded by the
            // request itself.
            let chunk = unsafe { buf.add(done) };
            // SAFETY: as above — the chunk pointer is in bounds
            // for the request's duration.
            unsafe { self.request(op, sector, chunk, take) }.map_err(|e| match e {
                VirtioError::Timeout => BlockError::Timeout,
                VirtioError::DeviceStatus(_) => BlockError::DeviceError,
                VirtioError::OutOfRange => BlockError::OutOfRange,
                VirtioError::BadBuffer => BlockError::BadBuffer,
                _ => BlockError::DeviceError,
            })?;
            done += take;
            sector += (take / SECTOR_SIZE) as u64;
        }
        Ok(())
    }

    /// Read whole sectors starting at `lba` into `buf`.
    pub fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.transfer(req::IN, lba, buf.as_mut_ptr(), buf.len())
    }

    /// Write whole sectors starting at `lba` from `buf`.
    pub fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        // The device only reads the buffer on a write, so lending
        // the shared slice's pointer is sound — `transfer` never
        // writes through it for `OUT` (the descriptor is not
        // `WRITE`-flagged, and the device honours the flag).
        self.transfer(req::OUT, lba, buf.as_ptr() as *mut u8, buf.len())
    }

    /// Flush the device's write cache (a real `FLUSH` request
    /// when negotiated, a no-op otherwise — the sector writes
    /// themselves already reached the host file by the time they
    /// complete).
    pub fn flush(&mut self) -> Result<(), BlockError> {
        if !self.can_flush {
            return Ok(());
        }
        // A FLUSH request has no data buffer: the chain is
        // header + status only (two descriptors), and the used
        // length the device reports is 1 (the status byte alone).
        // SAFETY: null pointer with length 0 — `request` never
        // dereferences it (a flush builds no data descriptor).
        unsafe { self.request(req::FLUSH, 0, core::ptr::null_mut(), 0) }
            .map_err(|_| BlockError::DeviceError)
    }

    /// The register block, for tests (a host-test seam: the
    /// simulated-device tests inject failures through it).
    #[cfg(test)]
    pub fn mmio_mut(&mut self) -> &mut M {
        self.transport.mmio_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::reg;
    use alloc::vec;
    use alloc::vec::Vec;

    /// A simulated virtio-blk device behind the `Mmio` trait:
    /// a register file plus a backing store, which processes
    /// queue notifications synchronously — the host-test stand-in
    /// for QEMU's `virtio-blk-device`. The driver writes
    /// registers; the sim answers like hardware: on `QueueNotify`
    /// it walks the available ring, performs each request against
    /// the backing store, writes the used ring, and bumps the used
    /// index. Guest-memory addresses are host pointers in the
    /// test (the driver hands the sim the same addresses it would
    /// hand QEMU), so the sim dereferences them directly.
    ///
    /// The register file models the banked feature registers
    /// properly: `DEVICE_FEATURES` returns the low bank under
    /// select 0 and the high bank under select 1, and
    /// `DRIVER_FEATURES` stores per bank.
    struct SimVirtioBlk {
        features_lo: u32,
        features_hi: u32,
        feat_sel: u32,
        drv_lo: u32,
        drv_hi: u32,
        status: u8,
        queue_sel: u32,
        queue_num: u32,
        legacy: bool,
        queue_align: u32,
        queue_pfn: u32,
        /// The guest page shift (QEMU's `guest_page_shift`):
        /// `ctz32` of the last `GuestPageSize` write, 0 until
        /// one happens — and reset to 0 by a device reset
        /// (`Status` = 0), as QEMU's `virtio_mmio_reset` does.
        guest_page_shift: u32,
        /// The queue address the device uses: the PFN shifted
        /// by `guest_page_shift`, computed on each QueuePFN
        /// write. With the driver's `GuestPageSize` = 4096 write
        /// this is PFN << 12; without it, the raw PFN.
        legacy_queue_base: u64,
        /// True block base, handed to the sim by the test after
        /// init: the host heap sits above 2^44, so the 32-bit PFN
        /// the driver wrote cannot name the block — QEMU knows
        /// the true address because it is the hypervisor; the
        /// test tells the sim the same way. 0 until set.
        legacy_block: u64,
        desc_addr: u64,
        avail_addr: u64,
        used_addr: u64,
        backing: Vec<u8>,
        next_avail: u16,
        fail_status: Option<u8>,
        zero_len_rejected: u32,
        never_complete: bool,
    }

    impl SimVirtioBlk {
        fn new(sectors: u64) -> Self {
            Self {
                features_lo: (feat::FLUSH as u32) | (feat::SIZE_MAX as u32),
                features_hi: 1, // VERSION_1, bit 32
                feat_sel: 0,
                drv_lo: 0,
                drv_hi: 0,
                status: 0,
                queue_sel: 0,
                queue_num: 0,
                legacy: false,
                queue_align: 0,
                queue_pfn: 0,
                guest_page_shift: 0,
                legacy_queue_base: 0,
                legacy_block: 0,
                desc_addr: 0,
                avail_addr: 0,
                used_addr: 0,
                backing: vec![0u8; sectors as usize * SECTOR_SIZE],
                next_avail: 0,
                fail_status: None,
                zero_len_rejected: 0,
                never_complete: false,
            }
        }

        fn new_legacy(sectors: u64) -> Self {
            let mut sim = Self::new(sectors);
            sim.legacy = true;
            sim.features_hi = 0; // no VERSION_1 on a legacy device
            sim
        }

        fn with_backing(backing: Vec<u8>) -> Self {
            let mut sim = Self::new((backing.len() / SECTOR_SIZE) as u64);
            sim.backing = backing;
            sim
        }

        fn with_backing_legacy(backing: Vec<u8>) -> Self {
            let mut sim = Self::new_legacy((backing.len() / SECTOR_SIZE) as u64);
            sim.backing = backing;
            sim
        }

        fn derive_legacy_rings(&mut self, block: u64) {
            let num = self.queue_num as u64;
            let align = if self.queue_align == 0 {
                4096
            } else {
                self.queue_align as u64
            };
            let desc = block;
            let avail = desc + num * 16;
            let used = (avail + 4 + num * 2 + 2).div_ceil(align) * align;
            self.desc_addr = desc;
            self.avail_addr = avail;
            self.used_addr = used;
        }

        fn set_legacy_block(&mut self, base: u64) {
            self.legacy_block = base;
            self.derive_legacy_rings(base);
        }

        fn legacy_queue_placed(&self) -> bool {
            self.legacy_queue_base == ((self.legacy_block >> 12) as u32 as u64) << 12
        }

        fn capacity(&self) -> u64 {
            (self.backing.len() / SECTOR_SIZE) as u64
        }

        unsafe fn guest_u16(addr: u64) -> u16 {
            unsafe { core::ptr::read_volatile(addr as *const u16) }
        }

        fn process_queue(&mut self) {
            if self.never_complete {
                return;
            }
            if self.legacy && !self.legacy_queue_placed() {
                return;
            }
            if self.avail_addr == 0 || self.desc_addr == 0 || self.used_addr == 0 {
                return;
            }
            let avail_idx = unsafe { Self::guest_u16(self.avail_addr + 2) };
            while self.next_avail != avail_idx {
                let slot = (self.next_avail as usize) % (QUEUE_SIZE as usize);
                let head = unsafe {
                    core::ptr::read_volatile(
                        (self.avail_addr + 4 + (slot * 2) as u64) as *const u16,
                    )
                };
                self.process_chain(head);
                self.next_avail = self.next_avail.wrapping_add(1);
            }
        }

        fn process_chain(&mut self, head: u16) {
            let read_desc = |desc_addr: u64, i: u16| -> (u64, u32, u16, u16) {
                let at = desc_addr + (i as u64) * 16;
                let addr = unsafe { core::ptr::read_volatile(at as *const u64) };
                let len = unsafe { core::ptr::read_volatile((at + 8) as *const u32) };
                let flags = unsafe { core::ptr::read_volatile((at + 12) as *const u16) };
                let next = unsafe { core::ptr::read_volatile((at + 14) as *const u16) };
                (addr, len, flags, next)
            };
            let mut chain: Vec<(u64, u32, u16, u16)> = Vec::new();
            let mut idx = head;
            loop {
                let d = read_desc(self.desc_addr, idx);
                chain.push(d);
                if d.2 & DESC_F_NEXT == 0 {
                    break;
                }
                idx = d.3;
                if chain.len() > QUEUE_SIZE as usize {
                    return;
                }
            }
            if chain.iter().any(|d| d.1 == 0) {
                self.zero_len_rejected += 1;
                return;
            }
            let (hdr_addr, _, _, _) = chain[0];
            let (status_addr, _, _, _) = *chain.last().unwrap();
            let rtype = unsafe { core::ptr::read_volatile(hdr_addr as *const u32) };
            let sector = unsafe { core::ptr::read_volatile((hdr_addr + 8) as *const u64) };
            let mut written: u32 = 1;
            let mut status = req_status::OK;
            if let Some(fail) = self.fail_status.take() {
                status = fail;
            } else {
                match rtype {
                    req::IN => {
                        if chain.len() != 3 {
                            status = req_status::UNSUPP;
                        } else {
                            let (data_addr, data_len, _, _) = chain[1];
                            let start = sector as usize * SECTOR_SIZE;
                            let end = start + data_len as usize;
                            if end > self.backing.len() {
                                status = req_status::IOERR;
                            } else {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        self.backing.as_ptr().add(start),
                                        data_addr as *mut u8,
                                        data_len as usize,
                                    );
                                }
                                written = data_len + 1;
                            }
                        }
                    }
                    req::OUT => {
                        if chain.len() != 3 {
                            status = req_status::UNSUPP;
                        } else {
                            let (data_addr, data_len, _, _) = chain[1];
                            let start = sector as usize * SECTOR_SIZE;
                            let end = start + data_len as usize;
                            if end > self.backing.len() {
                                status = req_status::IOERR;
                            } else {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        data_addr as *const u8,
                                        self.backing.as_mut_ptr().add(start),
                                        data_len as usize,
                                    );
                                }
                            }
                        }
                    }
                    req::FLUSH => {
                        if chain.len() != 2 {
                            status = req_status::UNSUPP;
                        }
                    }
                    _ => status = req_status::UNSUPP,
                }
            }
            unsafe {
                core::ptr::write_volatile(status_addr as *mut u8, status);
            }
            let used_idx = unsafe { Self::guest_u16(self.used_addr + 2) };
            let used_slot = (used_idx as usize) % (QUEUE_SIZE as usize);
            let elem_at = self.used_addr + 4 + (used_slot * 8) as u64;
            unsafe {
                core::ptr::write_volatile(elem_at as *mut u32, head as u32);
                core::ptr::write_volatile((elem_at + 4) as *mut u32, written);
                core::ptr::write_volatile((self.used_addr + 2) as *mut u16, used_idx + 1);
            }
        }
    }

    const CONFIG_HI: u32 = reg::CONFIG + 4;

    impl Mmio for SimVirtioBlk {
        fn read_u32(&mut self, offset: u32) -> u32 {
            match offset {
                reg::MAGIC => crate::virtio::VIRTIO_MMIO_MAGIC,
                reg::VERSION => {
                    if self.legacy {
                        1
                    } else {
                        2
                    }
                }
                reg::DEVICE_ID => VIRTIO_DEV_BLK,
                reg::VENDOR_ID => 0x1AF4,
                reg::DEVICE_FEATURES => {
                    if self.feat_sel == 0 {
                        self.features_lo
                    } else {
                        self.features_hi
                    }
                }
                reg::QUEUE_NUM_MAX => 128,
                reg::STATUS => self.status as u32,
                reg::QUEUE_NUM => self.queue_num,
                reg::INTERRUPT_STATUS => 0,
                reg::CONFIG => self.capacity() as u32,
                CONFIG_HI => (self.capacity() >> 32) as u32,
                _ => 0,
            }
        }

        fn write_u32(&mut self, offset: u32, value: u32) {
            match offset {
                reg::DEVICE_FEATURES_SEL => self.feat_sel = value,
                reg::DRIVER_FEATURES_SEL => self.feat_sel = value,
                reg::DRIVER_FEATURES => {
                    if self.feat_sel == 0 {
                        self.drv_lo = value;
                    } else {
                        self.drv_hi = value;
                    }
                }
                reg::STATUS => {
                    self.status = value as u8;
                    if value == 0 {
                        self.guest_page_shift = 0;
                    }
                }
                reg::QUEUE_SEL => self.queue_sel = value,
                reg::QUEUE_NUM => self.queue_num = value,
                reg::QUEUE_ALIGN => self.queue_align = value,
                reg::GUEST_PAGE_SIZE => {
                    self.guest_page_shift = value.trailing_zeros();
                }
                reg::QUEUE_PFN => {
                    self.queue_pfn = value;
                    self.legacy_queue_base = (value as u64) << self.guest_page_shift;
                    if self.legacy_block != 0 {
                        let block = self.legacy_block;
                        self.derive_legacy_rings(block);
                    }
                }
                reg::QUEUE_DESC_LOW => {
                    self.desc_addr = (self.desc_addr & 0xFFFF_FFFF_0000_0000) | value as u64
                }
                reg::QUEUE_DESC_HIGH => {
                    self.desc_addr = (self.desc_addr & 0xFFFF_FFFF) | ((value as u64) << 32)
                }
                reg::QUEUE_DRIVER_LOW => {
                    self.avail_addr = (self.avail_addr & 0xFFFF_FFFF_0000_0000) | value as u64
                }
                reg::QUEUE_DRIVER_HIGH => {
                    self.avail_addr = (self.avail_addr & 0xFFFF_FFFF) | ((value as u64) << 32)
                }
                reg::QUEUE_DEVICE_LOW => {
                    self.used_addr = (self.used_addr & 0xFFFF_FFFF_0000_0000) | value as u64
                }
                reg::QUEUE_DEVICE_HIGH => {
                    self.used_addr = (self.used_addr & 0xFFFF_FFFF) | ((value as u64) << 32)
                }
                reg::QUEUE_NOTIFY => self.process_queue(),
                reg::INTERRUPT_ACK => {}
                _ => {}
            }
        }
    }

    fn sim_disk(sectors: u64) -> VirtioBlkDisk<SimVirtioBlk> {
        VirtioBlkDisk::new(SimVirtioBlk::new(sectors)).expect("sim device brings up")
    }

    fn sim_disk_legacy(sectors: u64) -> VirtioBlkDisk<SimVirtioBlk> {
        // The host heap sits above 2^44, so the 32-bit PFN the
        // driver writes cannot name the queue block — the test
        // hands the sim the true base after init, the way QEMU
        // knows it as the hypervisor.
        let mut disk = VirtioBlkDisk::new(SimVirtioBlk::new_legacy(sectors))
            .expect("legacy sim device brings up");
        let base = disk.queue as *const QueueMemory as u64;
        disk.mmio_mut().set_legacy_block(base);
        disk
    }

    #[test]
    fn init_negotiates_version_1_and_flush() {
        let mut disk = sim_disk(16384);
        assert_eq!(disk.sector_count(), 16384);
        assert_eq!(disk.sector_size(), 512);
        assert!(disk.can_flush);
        assert_eq!(
            disk.transport.status()
                & (dev_status::ACKNOWLEDGE
                    | dev_status::DRIVER
                    | dev_status::FEATURES_OK
                    | dev_status::DRIVER_OK),
            dev_status::ACKNOWLEDGE
                | dev_status::DRIVER
                | dev_status::FEATURES_OK
                | dev_status::DRIVER_OK
        );
        let sim = disk.transport.mmio_mut();
        assert_eq!(sim.drv_hi, 1);
        assert_eq!(sim.drv_lo, 1 << 9);
    }

    #[test]
    fn read_write_roundtrip_over_the_sim() {
        let mut disk = sim_disk(16384);
        let mut w = [0u8; 4096];
        for (i, b) in w.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        disk.write_sectors(100, &w).unwrap();
        let mut r = [0u8; 4096];
        disk.read_sectors(100, &mut r).unwrap();
        assert_eq!(r, w);
        let mut z = [0xFFu8; 512];
        disk.read_sectors(0, &mut z).unwrap();
        assert!(z.iter().all(|b| *b == 0));
    }

    #[test]
    fn legacy_read_write_roundtrip_over_the_sim() {
        let mut disk = sim_disk_legacy(16384);
        let mut w = [0u8; 4096];
        for (i, b) in w.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        disk.write_sectors(100, &w).unwrap();
        let mut r = [0u8; 4096];
        disk.read_sectors(100, &mut r).unwrap();
        assert_eq!(r, w);
    }

    #[test]
    fn flush_issues_a_flush_request() {
        let mut disk = sim_disk(16);
        assert!(disk.flush().is_ok());
        assert_eq!(disk.transport.mmio_mut().zero_len_rejected, 0);
        let mut disk = sim_disk_legacy(16);
        assert!(disk.flush().is_ok());
        assert_eq!(disk.transport.mmio_mut().zero_len_rejected, 0);
    }

    #[test]
    fn out_of_range_and_bad_buffer() {
        let mut disk = sim_disk(4);
        let mut buf = [0u8; 512];
        assert_eq!(disk.read_sectors(4, &mut buf), Err(BlockError::OutOfRange));
        assert_eq!(disk.read_sectors(3, &mut buf), Ok(()));
        let mut buf2 = [0u8; 1024];
        assert_eq!(disk.read_sectors(3, &mut buf2), Err(BlockError::OutOfRange));
        assert_eq!(disk.write_sectors(0, &[0u8; 100]), Err(BlockError::BadBuffer));
        assert_eq!(disk.read_sectors(0, &mut [0u8; 100]), Err(BlockError::BadBuffer));
    }

    #[test]
    fn device_ioerr_surfaces_as_device_error() {
        let mut disk = sim_disk(16);
        disk.transport.mmio_mut().fail_status = Some(req_status::IOERR);
        let mut buf = [0u8; 512];
        assert_eq!(disk.read_sectors(0, &mut buf), Err(BlockError::DeviceError));
    }

    #[test]
    fn dead_device_times_out() {
        let mut sim = SimVirtioBlk::new(16);
        sim.never_complete = true;
        let mut disk = VirtioBlkDisk::new(sim).expect("init does not need completions");
        let mut buf = [0u8; 512];
        assert_eq!(disk.read_sectors(0, &mut buf), Err(BlockError::Timeout));
    }

    #[test]
    fn wrong_device_and_no_version_1_fail_init() {
        let mut sim2 = SimVirtioBlk::new(16);
        sim2.features_hi = 0;
        match VirtioBlkDisk::new(sim2) {
            Err(VirtioError::NoVersion1) => {}
            Err(e) => panic!("expected NoVersion1, got {e:?}"),
            Ok(_) => panic!("expected NoVersion1, got a disk"),
        }
    }

    #[test]
    fn backing_store_is_readable() {
        let mut image = vec![0u8; 4 * 512];
        image[0..18].copy_from_slice(b"Hello from RustV!\n");
        let mut disk = VirtioBlkDisk::new(SimVirtioBlk::with_backing(image)).unwrap();
        let mut buf = [0u8; 512];
        disk.read_sectors(0, &mut buf).unwrap();
        assert_eq!(&buf[0..18], b"Hello from RustV!\n");
        let mut disk = VirtioBlkDisk::new(SimVirtioBlk::with_backing_legacy(
            vec![0u8; 4 * 512],
        ))
        .unwrap();
        let base = disk.queue as *const QueueMemory as u64;
        disk.mmio_mut().set_legacy_block(base);
        let mut buf = [0u8; 512];
        disk.read_sectors(0, &mut buf).unwrap();
        assert!(buf.iter().all(|b| *b == 0));
    }

    // The driver needs these accessors for the tests above.
    impl<M: Mmio> VirtioBlkDisk<M> {
        fn sector_size(&self) -> usize {
            SECTOR_SIZE
        }
        fn sector_count(&self) -> u64 {
            self.sectors
        }
    }
}
