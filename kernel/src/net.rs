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
    /// The device's MAC address (from config offset 0).
    mac: [u8; 6],
    /// RX available-ring index the driver will publish next.
    rx_avail_idx: u16,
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
            mac: [0u8; 6],
            rx_avail_idx: 0,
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

    /// The MAC's second dword, at config + 4.
    const CONFIG_HI: u32 = reg::CONFIG + 4;

    /// A simulated virtio-net device behind the `Mmio` trait:
    /// a register file with banked features and a 6-byte MAC at
    /// config offset 0. No queue processing (M4 never transmits
    /// or receives) — the sim only needs the registers the init
    /// path touches.
    struct SimVirtioNet {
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
    }

    impl SimVirtioNet {
        fn new() -> Self {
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
            }
        }

        fn new_legacy() -> Self {
            let mut sim = Self::new();
            sim.legacy = true;
            sim.features_hi = 0;
            sim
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
                reg::INTERRUPT_STATUS => 0,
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
}
