//! The virtio-net driver (M4): bring-up only.
//!
//! The device is QEMU's `virtio-net-device` on the `virt`
//! machine, found by probing the virtio-mmio slots for device ID
//! 1. M4 genuinely brings the device up — probe, the status
//!    dance, feature negotiation, both queues, RX buffers posted,
//!    `DRIVER_OK` — and reports the MAC on the boot line. There is
//!    no packet TX/RX API and no network stack in M4: that is later
//!    work, and this module says so rather than faking one.
//!
//! The protocol is the virtio 1.x network device (spec §5.1):
//! queue 0 receives, queue 1 transmits. A received frame is a
//! 10-byte virtio-net header followed by the Ethernet frame; a
//! transmitted frame is the same. RX buffers are 2048 bytes
//! (a 1514-byte max frame plus the 10-byte header, with room to
//! spare). 8 RX buffers are posted at init; the TX queue is
//! programmed with no buffers (nothing transmits in M4).
//!
//! Feature negotiation: the MAC bit (5) is the only feature the
//! driver wants — the MAC address then lives at config offset 0
//! (6 bytes). In modern mode `VERSION_1` is mandatory as usual.
//! The queue memory is one leaked, 4096-byte-aligned heap
//! allocation per queue — the same legacy block layout as the
//! other drivers (descriptor table at +0, avail ring right
//! after it, used ring at `legacy_used_offset(QUEUE_SIZE)`).

/// The simulated virtio-net device, for other modules' host
/// tests (the netstack fake-peer test drives the real driver
/// against it). Test-only, like the sim itself.
#[cfg(test)]
pub use tests::SimVirtioNet as SimNetForTest;

extern crate alloc;

use alloc::boxed::Box;
use core::ptr::addr_of;

use crate::virtio::{
    legacy_used_offset, negotiate, status as dev_status, Mmio, VirtioError, VirtioMmio,
    VirtqDesc, UsedElem, DESC_F_WRITE, FEAT_VERSION_1, VIRTIO_DEV_NET,
};

/// Virtio-net feature bits (spec §5.1.3). Only `MAC` is
/// negotiated in M4; the rest are named so a reader can see
/// what was deliberately not asked for.
pub mod feat {
    /// The device has a MAC address at config offset 0.
    pub const MAC: u64 = 1 << 5;
    pub const STATUS: u64 = 1 << 16;
    pub const CTRL_VQ: u64 = 1 << 17;
    pub const MQ: u64 = 1 << 22;
}

/// The virtio-net header length in bytes (spec §5.1.6).
pub const NET_HDR_LEN: usize = 10;
/// The maximum Ethernet frame in bytes.
pub const MAX_FRAME_LEN: usize = 1514;
/// One RX buffer's size in bytes (a max frame + header, with
/// room to spare).
pub const RX_BUF_LEN: usize = 2048;
/// RX buffers posted at init.
pub const RX_BUF_COUNT: usize = 8;
/// One TX buffer's size in bytes (same shape as RX).
pub const TX_BUF_LEN: usize = 2048;
/// TX buffers, round-robin. Four is plenty for DHCP + ping
/// rates; a fifth frame while all four are in flight is
/// dropped, not queued (the DHCP retry covers it).
pub const TX_BUF_COUNT: usize = 4;
/// Descriptors in each queue.
pub const QUEUE_SIZE: u16 = 16;

/// The available ring (spec §2.6.6).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct AvailRing {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; QUEUE_SIZE as usize],
    pub used_event: u16,
}

/// The used ring (spec §2.6.8).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct UsedRing {
    pub flags: u16,
    pub idx: u16,
    pub ring: [UsedElem; QUEUE_SIZE as usize],
    pub avail_event: u16,
}

/// One queue's memory: descriptor table, both rings. 4096-byte
/// aligned, laid out as a legacy queue block.
#[repr(C, align(4096))]
pub struct NetQueueMemory {
    pub descs: [VirtqDesc; QUEUE_SIZE as usize],
    pub avail: AvailRing,
    _pad: [u8; LEGACY_PAD_LEN],
    pub used: UsedRing,
}

const LEGACY_PAD_LEN: usize = legacy_used_offset(QUEUE_SIZE)
    - (core::mem::size_of::<[VirtqDesc; QUEUE_SIZE as usize]>() + core::mem::size_of::<AvailRing>());

const _: () = assert!(core::mem::align_of::<NetQueueMemory>() == 4096);
const _: () = assert!(
    core::mem::offset_of!(NetQueueMemory, used) == legacy_used_offset(QUEUE_SIZE)
);

/// One virtio network device: the mmio transport plus its two
/// queues and its RX buffers. `M` is the register access (the
/// kernel's volatile MMIO pointer, or a simulated device in
/// host tests).
pub struct VirtioNetDevice<M: Mmio> {
    transport: VirtioMmio<M>,
    /// The RX queue memory (queue 0), leaked at init.
    rxq: &'static mut NetQueueMemory,
    /// The TX queue memory (queue 1), leaked at init. Never read
    /// in M4 — nothing transmits yet — but the device needs the
    /// queue programmed at bring-up, and the struct owns it so
    /// it is not freed under the device.
    #[allow(dead_code)]
    txq: &'static mut NetQueueMemory,
    /// The RX buffers (2048 bytes each), leaked at init.
    rx_bufs: &'static mut [[u8; RX_BUF_LEN]; RX_BUF_COUNT],
    /// The TX buffers (2048 bytes each), leaked at init.
    tx_bufs: &'static mut [[u8; TX_BUF_LEN]; TX_BUF_COUNT],
    /// The device's MAC address (from config offset 0).
    mac: [u8; 6],
    /// RX available-ring index the driver will publish next.
    rx_avail_idx: u16,
    /// RX used-ring index the driver has consumed up to.
    rx_used_idx: u16,
    /// TX available-ring index the driver will publish next.
    tx_avail_idx: u16,
    /// TX used-ring index the driver has consumed up to.
    tx_used_idx: u16,
    /// Next TX buffer to try (round-robin).
    tx_next: usize,
    /// Which TX buffers the device still holds.
    tx_inflight: [bool; TX_BUF_COUNT],
}

impl<M: Mmio> VirtioNetDevice<M> {
    /// Bring up the device at the slot `mmio` addresses: probe,
    /// the status dance, feature negotiation (MAC), both queues,
    /// 8 RX buffers posted, then `DRIVER_OK`. Returns the ready
    /// device, or the first step that failed.
    pub fn new(mmio: M) -> Result<Self, VirtioError> {
        let mut transport = VirtioMmio::new(mmio);
        let probe = transport.probe(VIRTIO_DEV_NET)?;
        let legacy = probe.version.is_legacy();
        // Reset, then the status dance (spec §3.1).
        transport.set_status(0);
        transport.set_status(dev_status::ACKNOWLEDGE);
        transport.set_status(dev_status::ACKNOWLEDGE | dev_status::DRIVER);
        let offered = transport.device_features();
        // VERSION_1 is mandatory only in modern mode.
        if !legacy && offered & FEAT_VERSION_1 == 0 {
            return Err(VirtioError::NoVersion1);
        }
        let wanted = if legacy {
            feat::MAC
        } else {
            FEAT_VERSION_1 | feat::MAC
        };
        let (accepted, missing) = negotiate(offered, wanted);
        if missing & feat::MAC != 0 {
            return Err(VirtioError::MissingFeature(feat::MAC));
        }
        transport.set_driver_features(accepted);
        transport.set_status(
            dev_status::ACKNOWLEDGE | dev_status::DRIVER | dev_status::FEATURES_OK,
        );
        if transport.status() & dev_status::FEATURES_OK == 0 {
            return Err(VirtioError::FeaturesRejected);
        }
        // Queue 0 (RX) and queue 1 (TX), 16 descriptors each.
        for idx in [0u32, 1u32] {
            transport.select_queue(idx);
            let max = transport.queue_num_max();
            if (max as u16) < QUEUE_SIZE {
                return Err(VirtioError::QueueTooSmall);
            }
        }
        // Heap-constructed in place — see the note at the blk
        // queue allocation: `Box::new(NetQueueMemory::default())`
        // would build each ~8 KiB block on the 16 KiB kernel
        // stack first, and the 16 KiB RX buffer array likewise.
        // All-zero is a valid queue block and a valid buffer set.
        // SAFETY: `NetQueueMemory` and the RX buffers are plain
        // integers and arrays only, and `new_zeroed` zeroes the
        // whole allocation.
        let rxq = Box::leak(unsafe { Box::<NetQueueMemory>::new_zeroed().assume_init() });
        let txq = Box::leak(unsafe { Box::<NetQueueMemory>::new_zeroed().assume_init() });
        let rx_bufs = Box::leak(unsafe {
            Box::<[[u8; RX_BUF_LEN]; RX_BUF_COUNT]>::new_zeroed().assume_init()
        });
        let tx_bufs = Box::leak(unsafe {
            Box::<[[u8; TX_BUF_LEN]; TX_BUF_COUNT]>::new_zeroed().assume_init()
        });
        if legacy {
            transport.setup_queue_legacy(0, QUEUE_SIZE, rxq as *const NetQueueMemory as u64);
            transport.setup_queue_legacy(1, QUEUE_SIZE, txq as *const NetQueueMemory as u64);
        } else {
            transport.setup_queue(
                0,
                QUEUE_SIZE,
                rxq as *const NetQueueMemory as u64,
                addr_of!(rxq.avail) as u64,
                addr_of!(rxq.used) as u64,
            );
            transport.setup_queue(
                1,
                QUEUE_SIZE,
                txq as *const NetQueueMemory as u64,
                addr_of!(txq.avail) as u64,
                addr_of!(txq.used) as u64,
            );
        }
        let mut dev = Self {
            transport,
            rxq,
            txq,
            rx_bufs,
            tx_bufs,
            mac: [0u8; 6],
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            tx_next: 0,
            tx_inflight: [false; TX_BUF_COUNT],
        };
        // Post the RX buffers on queue 0 (device-writable, 2048
        // bytes each).
        for i in 0..RX_BUF_COUNT {
            let buf_pa = addr_of!(dev.rx_bufs[i]) as u64;
            dev.rxq.descs[i] = VirtqDesc {
                addr: buf_pa,
                len: RX_BUF_LEN as u32,
                flags: DESC_F_WRITE,
                next: 0,
            };
            let slot = (dev.rx_avail_idx as usize) % (QUEUE_SIZE as usize);
            dev.rxq.avail.ring[slot] = i as u16;
            dev.rx_avail_idx = dev.rx_avail_idx.wrapping_add(1);
            dev.rxq.avail.idx = dev.rx_avail_idx;
        }
        dev.transport.set_status(
            dev_status::ACKNOWLEDGE
                | dev_status::DRIVER
                | dev_status::FEATURES_OK
                | dev_status::DRIVER_OK,
        );
        // The MAC address lives at config offset 0 (6 bytes).
        dev.transport.read_config(0, &mut dev.mac);
        Ok(dev)
    }

    /// The device's MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Transmit one Ethernet frame (without the virtio-net
    /// header — the driver prepends 10 zero bytes). Returns
    /// `true` when the frame was posted and the device kicked,
    /// `false` when it was dropped: too large, or all four TX
    /// buffers still in flight. A drop is never an error the
    /// caller must handle: DHCP retries, and a ping's ARP
    /// wait times out cleanly. The TX path never spins waiting
    /// for the device (unlike the block driver's bounded poll):
    /// a completion is only ever observed, never awaited.
    pub fn transmit(&mut self, frame: &[u8]) -> bool {
        if frame.len() > MAX_FRAME_LEN {
            return false;
        }
        // Free the buffers the device has completed since the
        // last call (the used ring's entries name them).
        let used_idx = self.txq.used.idx;
        while self.tx_used_idx != used_idx {
            let elem = self.txq.used.ring[(self.tx_used_idx as usize) % (QUEUE_SIZE as usize)];
            if (elem.id as usize) < TX_BUF_COUNT {
                self.tx_inflight[elem.id as usize] = false;
            }
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
        }
        // Find a free buffer, round-robin from the last one.
        let mut buf = None;
        for k in 0..TX_BUF_COUNT {
            let i = (self.tx_next + k) % TX_BUF_COUNT;
            if !self.tx_inflight[i] {
                buf = Some(i);
                break;
            }
        }
        let Some(i) = buf else {
            return false;
        };
        // The virtio-net header is 10 zero bytes (no checksum
        // offload, no GSO, no mergeable buffers), then the
        // frame.
        self.tx_bufs[i][..NET_HDR_LEN].fill(0);
        self.tx_bufs[i][NET_HDR_LEN..NET_HDR_LEN + frame.len()].copy_from_slice(frame);
        let total = NET_HDR_LEN + frame.len();
        self.txq.descs[i] = VirtqDesc {
            addr: addr_of!(self.tx_bufs[i]) as u64,
            len: total as u32,
            flags: 0,
            next: 0,
        };
        let slot = (self.tx_avail_idx as usize) % (QUEUE_SIZE as usize);
        self.txq.avail.ring[slot] = i as u16;
        self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
        self.txq.avail.idx = self.tx_avail_idx;
        self.tx_inflight[i] = true;
        self.tx_next = (i + 1) % TX_BUF_COUNT;
        crate::virtio::memory_barrier();
        self.transport.notify(1);
        true
    }

    /// Poll for one received Ethernet frame: copy it (without
    /// the virtio-net header) into `out` and return its length.
    /// `None` when no frame has completed. A completed buffer
    /// is re-posted immediately, so the RX ring stays full.
    /// Frames larger than `out` are truncated to `out.len()`
    /// (the stack passes a 2048-byte buffer, so a max frame
    /// always fits).
    pub fn poll_rx(&mut self, out: &mut [u8]) -> Option<usize> {
        let used_idx = self.rxq.used.idx;
        if self.rx_used_idx == used_idx {
            return None;
        }
        let elem = self.rxq.used.ring[(self.rx_used_idx as usize) % (QUEUE_SIZE as usize)];
        self.rx_used_idx = self.rx_used_idx.wrapping_add(1);
        let id = elem.id as usize;
        let len = elem.len as usize;
        let frame_len = if id < RX_BUF_COUNT && len >= NET_HDR_LEN {
            let n = (len - NET_HDR_LEN).min(out.len());
            out[..n].copy_from_slice(&self.rx_bufs[id][NET_HDR_LEN..NET_HDR_LEN + n]);
            n
        } else {
            0
        };
        if id < RX_BUF_COUNT {
            // Re-post the buffer.
            self.rxq.descs[id] = VirtqDesc {
                addr: addr_of!(self.rx_bufs[id]) as u64,
                len: RX_BUF_LEN as u32,
                flags: DESC_F_WRITE,
                next: 0,
            };
            let slot = (self.rx_avail_idx as usize) % (QUEUE_SIZE as usize);
            self.rxq.avail.ring[slot] = id as u16;
            self.rx_avail_idx = self.rx_avail_idx.wrapping_add(1);
            self.rxq.avail.idx = self.rx_avail_idx;
        }
        if frame_len == 0 && len < NET_HDR_LEN {
            // A runt the device completed: dropped, not a frame.
            return None;
        }
        Some(frame_len)
    }

    /// The register block, for tests (a host-test seam: the
    /// simulated-device tests inject failures through it).
    #[cfg(test)]
    pub fn mmio_mut(&mut self) -> &mut M {
        self.transport.mmio_mut()
    }

    /// The queue block's address, for tests (the legacy sim
    /// needs the true block address: the host heap sits above
    /// 2^44, so the 32-bit QueuePFN the driver writes cannot
    /// name it — the blk sim's `set_legacy_block` pattern).
    #[cfg(test)]
    pub fn queue_block(&self, idx: usize) -> u64 {
        match idx {
            0 => self.rxq as *const NetQueueMemory as u64,
            _ => self.txq as *const NetQueueMemory as u64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use crate::virtio::reg;

    /// The MAC's second dword, at config + 4.
    const CONFIG_HI: u32 = reg::CONFIG + 4;

    /// A simulated virtio-net device behind the `Mmio` trait:
    /// a register file with banked features and a 6-byte MAC at
    /// config offset 0. No queue processing (M4 never transmits
    /// or receives) — the sim only needs the registers the init
    /// path touches.
    ///
    /// M8: the sim also models the queues, so the driver's TX/RX
    /// path is proven against it. The queue addresses come from
    /// the driver's own programming (QueuePFN in legacy mode,
    /// Desc/Driver/Device in modern mode) and point at host
    /// memory — the driver's `Box::leak` queue blocks — so the
    /// sim reads and writes them with plain loads/stores, the
    /// way the device would. `notify(1)` completes the TX
    /// entries the driver posted (the frames land in
    /// `tx_frames`, header stripped); `inject_rx` fills the
    /// next posted RX buffer and completes it.
    #[derive(Default)]
    pub struct SimVirtioNet {
        features_lo: u32,
        features_hi: u32,
        feat_sel: u32,
        drv_lo: u32,
        drv_hi: u32,
        status: u8,
        queue_sel: u32,
        queue_num: u32,
        legacy: bool,
        mac: [u8; 6],
        /// One queue's addresses, as programmed (index 0 = RX,
        /// 1 = TX).
        queues: [SimQueueAddrs; 2],
        /// The QueuePFN each queue was programmed with (legacy
        /// only): the low 32 bits of the block's page number.
        queue_pfn: [u32; 2],
        /// True block bases, handed to the sim by the test after
        /// init (legacy only): the host heap sits above 2^44,
        /// so the 32-bit PFN the driver wrote cannot name the
        /// block — QEMU knows the true address because it is the
        /// hypervisor; the test tells the sim the same way
        /// (the blk sim's `set_legacy_block` pattern). 0 until
        /// set.
        legacy_blocks: [u64; 2],
        /// TX avail entries processed so far.
        tx_avail_seen: u16,
        /// RX buffers filled so far.
        rx_fill: u16,
        /// Frames the driver transmitted (header stripped).
        tx_frames: Vec<Vec<u8>>,
        interrupt_status: u32,
    }

    /// One queue's addresses: descriptor table, avail ring,
    /// used ring. Legacy: derived from the QueuePFN block;
    /// modern: from the three address register pairs.
    #[derive(Default, Clone, Copy)]
    struct SimQueueAddrs {
        desc: u64,
        avail: u64,
        used: u64,
    }

    /// Read guest queue memory (host addresses in tests).
    unsafe fn sim_read_u16(addr: u64) -> u16 {
        // SAFETY: the address is a queue address the driver
        // programmed from its own leaked queue block.
        unsafe { core::ptr::read(addr as *const u16) }
    }

    unsafe fn sim_write_u16(addr: u64, v: u16) {
        // SAFETY: as in `sim_read_u16`.
        unsafe { core::ptr::write(addr as *mut u16, v) }
    }

    unsafe fn sim_read_u32(addr: u64) -> u32 {
        // SAFETY: as in `sim_read_u16`.
        unsafe { core::ptr::read(addr as *const u32) }
    }

    unsafe fn sim_write_u32(addr: u64, v: u32) {
        // SAFETY: as in `sim_read_u16`.
        unsafe { core::ptr::write(addr as *mut u32, v) }
    }

    unsafe fn sim_read_u64(addr: u64) -> u64 {
        // SAFETY: as in `sim_read_u16`.
        unsafe { core::ptr::read(addr as *const u64) }
    }

    unsafe fn sim_read_bytes(addr: u64, len: usize) -> Vec<u8> {
        // SAFETY: as in `sim_read_u16`; the caller bounds `len`
        // by the descriptor's length.
        let mut v = Vec::with_capacity(len);
        unsafe {
            core::ptr::copy_nonoverlapping(addr as *const u8, v.as_mut_ptr(), len);
            v.set_len(len);
        }
        v
    }

    unsafe fn sim_write_bytes(addr: u64, data: &[u8]) {
        // SAFETY: as in `sim_read_u16`; the caller bounds the
        // write by the descriptor's length.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), addr as *mut u8, data.len());
        }
    }

    impl SimVirtioNet {
        pub fn new() -> Self {
            Self {
                features_lo: feat::MAC as u32,
                features_hi: 1, // VERSION_1
                feat_sel: 0,
                drv_lo: 0,
                drv_hi: 0,
                status: 0,
                queue_sel: 0,
                queue_num: 0,
                legacy: false,
                mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                queues: [SimQueueAddrs::default(); 2],
                queue_pfn: [0; 2],
                legacy_blocks: [0; 2],
                tx_avail_seen: 0,
                rx_fill: 0,
                tx_frames: Vec::new(),
                interrupt_status: 0,
            }
        }

        fn new_legacy() -> Self {
            let mut sim = Self::new();
            sim.legacy = true;
            sim.features_hi = 0;
            sim
        }

        /// Hand the sim a queue's true block base (legacy
        /// only — see `legacy_blocks`): derives the ring
        /// addresses from it. The PFN the driver wrote is
        /// checked against it by `legacy_placed`.
        pub fn set_legacy_block(&mut self, queue: usize, base: u64) {
            self.legacy_blocks[queue] = base;
            let q = &mut self.queues[queue];
            q.desc = base;
            q.avail = base + (QUEUE_SIZE as u64) * 16;
            q.used = base + legacy_used_offset(QUEUE_SIZE) as u64;
        }

        /// True when the legacy queue `queue` was programmed
        /// with the PFN of the block the test handed over.
        fn legacy_placed(&self, queue: usize) -> bool {
            self.legacy_blocks[queue] != 0
                && ((self.legacy_blocks[queue] >> 12) as u32) == self.queue_pfn[queue]
        }

        /// The TX queue's addresses (queue 1).
        fn tx_addrs(&mut self) -> SimQueueAddrs {
            self.queues[1]
        }

        /// Complete every TX avail entry the driver posted
        /// since the last call: copy the frame (header
        /// stripped) into `tx_frames` and complete it on the
        /// used ring. Called when the driver kicks queue 1.
        fn process_tx(&mut self) {
            if self.legacy && !self.legacy_placed(1) {
                return;
            }
            let q = self.tx_addrs();
            if q.desc == 0 {
                return;
            }
            // SAFETY: the addresses are the driver's own queue
            // block (see `sim_read_u16`).
            unsafe {
                let avail_idx = sim_read_u16(q.avail + 2);
                while self.tx_avail_seen != avail_idx {
                    let slot = (self.tx_avail_seen % QUEUE_SIZE) as u64;
                    let desc_id = sim_read_u16(q.avail + 4 + 2 * slot);
                    let d = q.desc + (desc_id as u64) * 16;
                    let buf = sim_read_u64(d);
                    let len = sim_read_u32(d + 8) as usize;
                    let bytes = sim_read_bytes(buf, len);
                    let frame = if len >= NET_HDR_LEN {
                        bytes[NET_HDR_LEN..].to_vec()
                    } else {
                        Vec::new()
                    };
                    self.tx_frames.push(frame);
                    let used_idx = sim_read_u16(q.used + 2);
                    let uslot = (used_idx % QUEUE_SIZE) as u64;
                    sim_write_u32(q.used + 4 + 8 * uslot, desc_id as u32);
                    sim_write_u32(q.used + 4 + 8 * uslot + 4, len as u32);
                    sim_write_u16(q.used + 2, used_idx.wrapping_add(1));
                    self.tx_avail_seen = self.tx_avail_seen.wrapping_add(1);
                }
                self.interrupt_status |= 1;
            }
        }

        /// Inject one Ethernet frame into the next posted RX
        /// buffer and complete it. Returns `false` when no
        /// buffer is posted (the ring is full) or the buffer
        /// is too small.
        pub fn inject_rx(&mut self, frame: &[u8]) -> bool {
            if self.legacy && !self.legacy_placed(0) {
                return false;
            }
            let q = self.queues[0];
            if q.desc == 0 {
                return false;
            }
            // SAFETY: as in `process_tx`.
            unsafe {
                let avail_idx = sim_read_u16(q.avail + 2);
                if self.rx_fill == avail_idx {
                    return false;
                }
                let slot = (self.rx_fill % QUEUE_SIZE) as u64;
                let desc_id = sim_read_u16(q.avail + 4 + 2 * slot);
                let d = q.desc + (desc_id as u64) * 16;
                let buf = sim_read_u64(d);
                let len = sim_read_u32(d + 8) as usize;
                if len < NET_HDR_LEN + frame.len() {
                    return false;
                }
                sim_write_bytes(buf, &[0u8; NET_HDR_LEN]);
                sim_write_bytes(buf + NET_HDR_LEN as u64, frame);
                let used_idx = sim_read_u16(q.used + 2);
                let uslot = (used_idx % QUEUE_SIZE) as u64;
                sim_write_u32(q.used + 4 + 8 * uslot, desc_id as u32);
                sim_write_u32(
                    q.used + 4 + 8 * uslot + 4,
                    (NET_HDR_LEN + frame.len()) as u32,
                );
                sim_write_u16(q.used + 2, used_idx.wrapping_add(1));
                self.rx_fill = self.rx_fill.wrapping_add(1);
                self.interrupt_status |= 1;
            }
            true
        }

        /// Frames the driver transmitted, in order.
        pub fn take_tx_frames(&mut self) -> Vec<Vec<u8>> {
            core::mem::take(&mut self.tx_frames)
        }
    }

    impl Mmio for SimVirtioNet {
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
                reg::DEVICE_ID => VIRTIO_DEV_NET,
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
                reg::INTERRUPT_STATUS => self.interrupt_status,
                reg::CONFIG => u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]),
                CONFIG_HI => u32::from_le_bytes([self.mac[4], self.mac[5], 0, 0]),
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
                reg::STATUS => self.status = value as u8,
                reg::QUEUE_SEL => self.queue_sel = value,
                reg::QUEUE_NUM => self.queue_num = value,
                reg::QUEUE_PFN => {
                    // Legacy: record the PFN; the ring
                    // addresses come from `set_legacy_block`
                    // (the test hands over the true block base
                    // — the 32-bit PFN cannot name a host-heap
                    // block above 2^44).
                    self.queue_pfn[self.queue_sel as usize] = value;
                }
                reg::QUEUE_DESC_LOW => {
                    let q = &mut self.queues[self.queue_sel as usize];
                    q.desc = (q.desc & 0xffff_ffff_0000_0000) | value as u64;
                }
                reg::QUEUE_DESC_HIGH => {
                    let q = &mut self.queues[self.queue_sel as usize];
                    q.desc = (q.desc & 0xffff_ffff) | ((value as u64) << 32);
                }
                reg::QUEUE_DRIVER_LOW => {
                    let q = &mut self.queues[self.queue_sel as usize];
                    q.avail = (q.avail & 0xffff_ffff_0000_0000) | value as u64;
                }
                reg::QUEUE_DRIVER_HIGH => {
                    let q = &mut self.queues[self.queue_sel as usize];
                    q.avail = (q.avail & 0xffff_ffff) | ((value as u64) << 32);
                }
                reg::QUEUE_DEVICE_LOW => {
                    let q = &mut self.queues[self.queue_sel as usize];
                    q.used = (q.used & 0xffff_ffff_0000_0000) | value as u64;
                }
                reg::QUEUE_DEVICE_HIGH => {
                    let q = &mut self.queues[self.queue_sel as usize];
                    q.used = (q.used & 0xffff_ffff) | ((value as u64) << 32);
                }
                reg::QUEUE_NOTIFY => {
                    if value == 1 {
                        self.process_tx();
                    }
                }
                reg::INTERRUPT_ACK => self.interrupt_status &= !value,
                _ => {}
            }
        }
    }

    #[test]
    fn init_negotiates_mac_and_reads_it() {
        let mut dev = VirtioNetDevice::new(SimVirtioNet::new()).expect("sim net brings up");
        assert_eq!(dev.mac(), [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert_eq!(dev.rx_avail_idx, RX_BUF_COUNT as u16);
        let sim = dev.mmio_mut();
        assert_eq!(sim.drv_lo, feat::MAC as u32);
        assert_eq!(sim.drv_hi, 1);
    }

    #[test]
    fn legacy_init_negotiates_mac_only() {
        let mut dev = VirtioNetDevice::new(SimVirtioNet::new_legacy()).expect("legacy net brings up");
        assert_eq!(dev.mac(), [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert_eq!(dev.mmio_mut().drv_lo, feat::MAC as u32);
        assert_eq!(dev.mmio_mut().drv_hi, 0);
    }

    #[test]
    fn no_mac_feature_fails_init() {
        let mut sim = SimVirtioNet::new();
        sim.features_lo = 0;
        match VirtioNetDevice::new(sim) {
            Err(VirtioError::MissingFeature(f)) => assert_eq!(f, feat::MAC),
            Err(e) => panic!("expected MissingFeature, got {e:?}"),
            Ok(_) => panic!("expected MissingFeature, got a device"),
        }
    }

    /// Transmit one frame and receive one, in both transport
    /// modes: the sim captures the transmitted frame (header
    /// stripped) and completes it, and an injected frame is
    /// delivered byte-identical and the buffer re-posted.
    fn tx_rx_round_trip(sim: SimVirtioNet) {
        let mut dev = VirtioNetDevice::new(sim).expect("sim net brings up");
        // The legacy sim needs the true queue block addresses
        // (the 32-bit PFN cannot name them); in modern mode
        // this is a harmless no-op — the rings are already
        // derived from the 64-bit address registers, and these
        // are the same addresses.
        let rx_block = dev.queue_block(0);
        let tx_block = dev.queue_block(1);
        dev.mmio_mut().set_legacy_block(0, rx_block);
        dev.mmio_mut().set_legacy_block(1, tx_block);
        assert!(dev.transmit(b"hello-net"));
        let frames = dev.mmio_mut().take_tx_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], b"hello-net");
        // The completion freed the buffer: a second transmit
        // reuses it (no busy drop).
        assert!(dev.transmit(b"second"));
        assert_eq!(dev.mmio_mut().take_tx_frames().len(), 1);
        // Nothing to receive yet.
        let mut buf = [0u8; RX_BUF_LEN];
        assert_eq!(dev.poll_rx(&mut buf), None);
        // Inject a frame: it arrives byte-identical.
        let frame = [0x42u8; 64];
        assert!(dev.mmio_mut().inject_rx(&frame));
        let n = dev.poll_rx(&mut buf).expect("frame arrives");
        assert_eq!(n, 64);
        assert_eq!(&buf[..n], &frame);
        // The re-posted buffer takes a second injection.
        let frame2 = [0x24u8; 100];
        assert!(dev.mmio_mut().inject_rx(&frame2));
        let n = dev.poll_rx(&mut buf).expect("second frame arrives");
        assert_eq!(n, 100);
        assert_eq!(&buf[..n], &frame2);
        assert_eq!(dev.poll_rx(&mut buf), None);
    }

    #[test]
    fn tx_rx_round_trip_modern() {
        tx_rx_round_trip(SimVirtioNet::new());
    }

    #[test]
    fn tx_rx_round_trip_legacy() {
        tx_rx_round_trip(SimVirtioNet::new_legacy());
    }

    #[test]
    fn tx_drops_an_oversize_frame() {
        let mut dev = VirtioNetDevice::new(SimVirtioNet::new()).expect("sim net brings up");
        let big = [0u8; MAX_FRAME_LEN + 1];
        assert!(!dev.transmit(&big));
        assert!(dev.mmio_mut().take_tx_frames().is_empty());
    }

    #[test]
    fn rx_ring_holds_all_eight_buffers() {
        // All 8 posted buffers can be filled and drained in
        // order, proving the re-post path keeps the ring full.
        let mut dev = VirtioNetDevice::new(SimVirtioNet::new()).expect("sim net brings up");
        for i in 0..8u8 {
            assert!(dev.mmio_mut().inject_rx(&[i; 10]), "buffer {i} fills");
        }
        // A ninth injection has no posted buffer left.
        assert!(!dev.mmio_mut().inject_rx(&[9; 10]));
        let mut buf = [0u8; RX_BUF_LEN];
        for i in 0..8u8 {
            let n = dev.poll_rx(&mut buf).expect("frame drains");
            assert_eq!(n, 10);
            assert_eq!(buf[..n], [i; 10]);
        }
        assert_eq!(dev.poll_rx(&mut buf), None);
    }
}
