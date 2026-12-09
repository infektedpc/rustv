//! The virtio-input driver (M4): keyboards and mice over the
//! mmio transport, as kernel input events.
//!
//! The device is QEMU's `virtio-keyboard-device` /
//! `virtio-mouse-device` on the `virt` machine, found by probing
//! the virtio-mmio slots for device ID 18. The protocol is the
//! virtio 1.x input device (spec §5.8): two virtqueues — queue 0
//! is the event queue (64 entries), queue 1 the status queue (8
//! entries) — and no device feature bits (only `VERSION_1` in
//! modern mode).
//!
//! An event is `struct virtio_input_event` — 8 bytes: `type`
//! le16, `code` le16, `value` le32. The driver posts all 64
//! event buffers before `DRIVER_OK` (device-writable, 8 bytes
//! each) and reposts each buffer when its event is drained; the
//! status queue is kicked the same way. The device fills a
//! buffer and completes it on the event queue; the kernel drains
//! completions — from the PLIC IRQ handler (the QEMU path) and
//! from `input_poll` before it pops the queue (a cheap,
//! non-blocking drain that covers a device whose IRQ was missed
//! or a poller on a hart whose PLIC is not wired yet). Both run
//! with SIE off, on one hart, so the drain cannot race itself.
//!
//! Events are translated into the kernel's 12-byte
//! [`InputEvent`] (`kind` u16, `ev_type` u16, `code` u16,
//! `value` i32 — 2 padding bytes after `code`) and queued in
//! the kernel event queue. Delivery follows the old tree's
//! routing (`is_deliverable`): keyboard events never go to the
//! compositor; with focus set, only to the focused pid; with no
//! focus, to any poller. Mouse/unknown events go only to the
//! takeover pid once one exists, else to any poller. A caller
//! whose pid does not match the head event's destination gets
//! `-EAGAIN` without consuming it.
//!
//! Classification (from the config-space bitmaps): a keyboard
//! has `EV_KEY` codes below `BTN_MISC` (0x100) and no pointer
//! axes; a mouse has `EV_REL` or `EV_ABS` axes. The config
//! space is 136 bytes: `select` u8 @0, `subsel` u8 @1, `size` u8
//! @2, payload @8 (128 bytes). `select`/`subsel` are written
//! via read-modify-write of the dword at config + 0; `size` 0
//! means the pair is unsupported.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ptr::addr_of;

use crate::heap::SpinLock;
use crate::virtio::{
    legacy_used_offset, memory_barrier, negotiate, status as dev_status, Mmio, VirtioError,
    VirtioMmio, VirtqDesc, UsedElem, DESC_F_WRITE, FEAT_VERSION_1, VIRTIO_DEV_INPUT,
};

/// Input event kinds (the `kind` field of [`InputEvent`]).
pub mod kind {
    pub const UNKNOWN: u16 = 0;
    pub const KEYBOARD: u16 = 1;
    pub const MOUSE: u16 = 2;
}

/// evdev event types (the `ev_type` field of [`InputEvent`]).
pub mod ev {
    pub const SYN: u16 = 0x00;
    pub const KEY: u16 = 0x01;
    pub const REL: u16 = 0x02;
    pub const ABS: u16 = 0x03;
    pub const MSC: u16 = 0x04;
    pub const SW: u16 = 0x05;
    pub const LED: u16 = 0x11;
    pub const SND: u16 = 0x12;
    pub const REP: u16 = 0x14;
    pub const FF: u16 = 0x15;
    pub const PWR: u16 = 0x16;
    pub const FF_STATUS: u16 = 0x17;
}

/// The kernel input event: 12 bytes on the `input_poll` ABI.
/// `kind` @0, `ev_type` @2, `code` @4, 2 padding bytes, `value`
/// i32 @8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct InputEvent {
    pub kind: u16,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

/// The `input_poll` ABI length in bytes.
pub const INPUT_EVENT_LEN: usize = 12;

/// What kind of device this is (from the config bitmaps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A keyboard (EV_KEY codes below BTN_MISC, no pointer axes).
    Keyboard,
    /// A mouse (EV_REL or EV_ABS axes).
    Mouse,
    /// Neither keyboard nor mouse (a tablet, a switch, …).
    Unknown,
}

/// Config-space selects (spec §5.8.2).
pub mod select {
    pub const ID_NAME: u8 = 0x01;
    pub const ID_SERIAL: u8 = 0x02;
    pub const ID_DEVIDS: u8 = 0x03;
    pub const PROP_BITS: u8 = 0x10;
    pub const EV_BITS: u8 = 0x11;
    pub const ABS_INFO: u8 = 0x12;
}

/// Config-space field offsets inside `struct
/// virtio_input_config`.
pub mod cfg {
    pub const SELECT: u32 = 0;
    pub const SUBSEL: u32 = 1;
    pub const SIZE: u32 = 2;
    pub const DATA: u32 = 8;
}

/// The config payload length (128 bytes).
pub const CONFIG_PAYLOAD_LEN: usize = 128;

/// `BTN_MISC` (0x100): EV_KEY codes below this are keys, at or
/// above it are buttons.
pub const BTN_MISC: u16 = 0x100;
/// Entries in the event queue.
pub const EVENT_QUEUE_SIZE: u16 = 64;
/// Entries in the status queue.
pub const STATUS_QUEUE_SIZE: u16 = 8;
/// Bytes in one event buffer (`struct virtio_input_event`).
pub const EVENT_LEN: usize = 8;
/// Most events drained in one call (the queue holds 64).
pub const MAX_DRAIN: usize = 64;

/// The available ring (spec §2.6.6). The ring size differs per
/// queue, so this is a const-generic over the entry count.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct AvailRing<const N: usize> {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; N],
    pub used_event: u16,
}

/// The used ring (spec §2.6.8).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct UsedRing<const N: usize> {
    pub flags: u16,
    pub idx: u16,
    pub ring: [UsedElem; N],
    pub avail_event: u16,
}

/// The event queue's memory (64 entries): descriptor table at
/// +0, avail ring right after it, used ring at
/// `legacy_used_offset(64)` (4096).
#[repr(C, align(4096))]
pub struct EventQueueMemory {
    pub descs: [VirtqDesc; EVENT_QUEUE_SIZE as usize],
    pub avail: AvailRing<{ EVENT_QUEUE_SIZE as usize }>,
    _pad: [u8; EVENT_QUEUE_PAD_LEN],
    pub used: UsedRing<{ EVENT_QUEUE_SIZE as usize }>,
}

const EVENT_QUEUE_PAD_LEN: usize = legacy_used_offset(EVENT_QUEUE_SIZE)
    - (core::mem::size_of::<[VirtqDesc; EVENT_QUEUE_SIZE as usize]>()
        + core::mem::size_of::<AvailRing<{ EVENT_QUEUE_SIZE as usize }>>());

const _: () = assert!(core::mem::align_of::<EventQueueMemory>() == 4096);
const _: () = assert!(
    core::mem::offset_of!(EventQueueMemory, used) == legacy_used_offset(EVENT_QUEUE_SIZE)
);

/// The status queue's memory (8 entries): descriptor table at
/// +0, avail ring right after it, used ring at
/// `legacy_used_offset(8)` (4096).
#[repr(C, align(4096))]
pub struct StatusQueueMemory {
    pub descs: [VirtqDesc; STATUS_QUEUE_SIZE as usize],
    pub avail: AvailRing<{ STATUS_QUEUE_SIZE as usize }>,
    _pad: [u8; STATUS_QUEUE_PAD_LEN],
    pub used: UsedRing<{ STATUS_QUEUE_SIZE as usize }>,
}

const STATUS_QUEUE_PAD_LEN: usize = legacy_used_offset(STATUS_QUEUE_SIZE)
    - (core::mem::size_of::<[VirtqDesc; STATUS_QUEUE_SIZE as usize]>()
        + core::mem::size_of::<AvailRing<{ STATUS_QUEUE_SIZE as usize }>>());

const _: () = assert!(core::mem::align_of::<StatusQueueMemory>() == 4096);
const _: () = assert!(
    core::mem::offset_of!(StatusQueueMemory, used) == legacy_used_offset(STATUS_QUEUE_SIZE)
);

/// One virtio input device: the mmio transport plus its two
/// queues and its event buffers. `M` is the register access
/// (the kernel's volatile MMIO pointer, or a simulated device
/// in host tests).
pub struct VirtioInputDevice<M: Mmio> {
    transport: VirtioMmio<M>,
    /// The event queue memory, leaked at init.
    eventq: &'static mut EventQueueMemory,
    /// The status queue memory, leaked at init.
    statusq: &'static mut StatusQueueMemory,
    /// The 64 event buffers (8 bytes each), leaked at init.
    /// The device writes events here; the driver reposts each
    /// buffer when its event is drained.
    event_bufs: &'static mut [[u8; EVENT_LEN]; EVENT_QUEUE_SIZE as usize],
    /// The 8 status buffers (8 bytes each), leaked at init.
    status_bufs: &'static mut [[u8; EVENT_LEN]; STATUS_QUEUE_SIZE as usize],
    /// What kind of device this is (from the config bitmaps).
    kind: InputKind,
    /// Event-queue available index the driver will publish next.
    event_avail_idx: u16,
    /// Event-queue used index the driver has consumed up to.
    event_used_idx: u16,
    /// Status-queue available index the driver will publish next.
    status_avail_idx: u16,
    /// Status-queue used index the driver has consumed up to.
    status_used_idx: u16,
}

impl<M: Mmio> VirtioInputDevice<M> {
    /// Bring up the device at the slot `mmio` addresses: probe,
    /// the status dance, feature negotiation, both queues, all
    /// 64 event buffers posted, then `DRIVER_OK`, then
    /// classification from the config bitmaps. Returns the ready
    /// device, or the first step that failed.
    pub fn new(mmio: M) -> Result<Self, VirtioError> {
        let mut transport = VirtioMmio::new(mmio);
        let probe = transport.probe(VIRTIO_DEV_INPUT)?;
        let legacy = probe.version.is_legacy();
        // Reset, then the status dance (spec §3.1).
        transport.set_status(0);
        transport.set_status(dev_status::ACKNOWLEDGE);
        transport.set_status(dev_status::ACKNOWLEDGE | dev_status::DRIVER);
        let offered = transport.device_features();
        // VERSION_1 is mandatory only in modern mode; the input
        // device offers no other feature bits.
        if !legacy && offered & FEAT_VERSION_1 == 0 {
            return Err(VirtioError::NoVersion1);
        }
        let wanted = if legacy { 0 } else { FEAT_VERSION_1 };
        let (accepted, _) = negotiate(offered, wanted);
        transport.set_driver_features(accepted);
        transport.set_status(
            dev_status::ACKNOWLEDGE | dev_status::DRIVER | dev_status::FEATURES_OK,
        );
        if transport.status() & dev_status::FEATURES_OK == 0 {
            return Err(VirtioError::FeaturesRejected);
        }
        // Queue 0 (eventq, 64) and queue 1 (statusq, 8).
        for (idx, size) in [(0u32, EVENT_QUEUE_SIZE), (1u32, STATUS_QUEUE_SIZE)] {
            transport.select_queue(idx);
            let max = transport.queue_num_max();
            if (max as u16) < size {
                return Err(VirtioError::QueueTooSmall);
            }
        }
        // Heap-constructed in place — see the note at the blk
        // queue allocation: `Box::new(X::default())` would build
        // each queue block on the 16 KiB kernel stack first and
        // overflow it into the page tables. All-zero is valid
        // for the queue blocks and the event/status buffers.
        // SAFETY: all four types are plain integers and arrays
        // only, and `new_zeroed` zeroes the whole allocation.
        let eventq = Box::leak(unsafe { Box::<EventQueueMemory>::new_zeroed().assume_init() });
        let statusq = Box::leak(unsafe { Box::<StatusQueueMemory>::new_zeroed().assume_init() });
        let event_bufs = Box::leak(unsafe {
            Box::<[[u8; EVENT_LEN]; EVENT_QUEUE_SIZE as usize]>::new_zeroed()
                .assume_init()
        });
        let status_bufs = Box::leak(unsafe {
            Box::<[[u8; EVENT_LEN]; STATUS_QUEUE_SIZE as usize]>::new_zeroed()
                .assume_init()
        });
        let desc_pa = eventq as *const EventQueueMemory as u64;
        if legacy {
            transport.setup_queue_legacy(0, EVENT_QUEUE_SIZE, desc_pa);
            let sdesc_pa = statusq as *const StatusQueueMemory as u64;
            transport.setup_queue_legacy(1, STATUS_QUEUE_SIZE, sdesc_pa);
        } else {
            let avail_pa = addr_of!(eventq.avail) as u64;
            let used_pa = addr_of!(eventq.used) as u64;
            transport.setup_queue(0, EVENT_QUEUE_SIZE, desc_pa, avail_pa, used_pa);
            let sdesc_pa = statusq as *const StatusQueueMemory as u64;
            let savail_pa = addr_of!(statusq.avail) as u64;
            let sused_pa = addr_of!(statusq.used) as u64;
            transport.setup_queue(1, STATUS_QUEUE_SIZE, sdesc_pa, savail_pa, sused_pa);
        }
        // Post all 64 event buffers and all 8 status buffers
        // before DRIVER_OK (the device may complete an event
        // the moment the queue is live).
        let mut dev = Self {
            transport,
            eventq,
            statusq,
            event_bufs,
            status_bufs,
            kind: InputKind::Unknown,
            event_avail_idx: 0,
            event_used_idx: 0,
            status_avail_idx: 0,
            status_used_idx: 0,
        };
        for i in 0..EVENT_QUEUE_SIZE as usize {
            dev.post_event_buffer(i);
        }
        for i in 0..STATUS_QUEUE_SIZE as usize {
            dev.post_status_buffer(i);
        }
        // No notify for the event queue (the device does not
        // need one — the buffers are already available); the
        // status queue is kicked (the spec's statusq is kicked
        // after posting).
        dev.transport.notify(1);
        dev.transport.set_status(
            dev_status::ACKNOWLEDGE
                | dev_status::DRIVER
                | dev_status::FEATURES_OK
                | dev_status::DRIVER_OK,
        );
        dev.kind = dev.classify();
        Ok(dev)
    }

    /// What kind of device this is.
    pub fn kind(&self) -> InputKind {
        self.kind
    }

    /// Post event buffer `i` on the event queue: descriptor `i`
    /// points at the buffer (device-writable, 8 bytes), and the
    /// descriptor index is published on the available ring.
    fn post_event_buffer(&mut self, i: usize) {
        let buf_pa = addr_of!(self.event_bufs[i]) as u64;
        self.eventq.descs[i] = VirtqDesc {
            addr: buf_pa,
            len: EVENT_LEN as u32,
            flags: DESC_F_WRITE,
            next: 0,
        };
        let slot = (self.event_avail_idx as usize) % (EVENT_QUEUE_SIZE as usize);
        self.eventq.avail.ring[slot] = i as u16;
        self.event_avail_idx = self.event_avail_idx.wrapping_add(1);
        self.eventq.avail.idx = self.event_avail_idx;
    }

    /// Post status buffer `i` on the status queue (same shape
    /// as the event queue, 8 entries).
    fn post_status_buffer(&mut self, i: usize) {
        let buf_pa = addr_of!(self.status_bufs[i]) as u64;
        self.statusq.descs[i] = VirtqDesc {
            addr: buf_pa,
            len: EVENT_LEN as u32,
            flags: DESC_F_WRITE,
            next: 0,
        };
        let slot = (self.status_avail_idx as usize) % (STATUS_QUEUE_SIZE as usize);
        self.statusq.avail.ring[slot] = i as u16;
        self.status_avail_idx = self.status_avail_idx.wrapping_add(1);
        self.statusq.avail.idx = self.status_avail_idx;
    }

    /// Read `len` bytes of config payload for (`select`,
    /// `subsel`) into `out`. `select`/`subsel` are written via
    /// read-modify-write of the dword at config + 0; `size` 0
    /// means the pair is unsupported (an empty payload).
    fn config_read(&mut self, sel: u8, subsel: u8, out: &mut [u8]) -> usize {
        // Read the dword at config + 0, replace its low two
        // bytes with select/subsel, write it back.
        let mut cur = [0u8; 4];
        self.transport.read_config(0, &mut cur);
        cur[0] = sel;
        cur[1] = subsel;
        self.transport.write_config(0, &cur);
        // The size byte is at config + 2.
        let mut size = [0u8; 1];
        self.transport.read_config(cfg::SIZE, &mut size);
        let n = (size[0] as usize).min(out.len());
        if n == 0 {
            return 0;
        }
        self.transport
            .read_config(cfg::DATA, &mut out[..n]);
        n
    }

    /// True when any bit is set in `bitmap` below `limit`.
    fn bitmap_has_below(bitmap: &[u8], limit: usize) -> bool {
        let bytes = limit.div_ceil(8);
        for (i, &b) in bitmap.iter().take(bytes).enumerate() {
            let mut b = b;
            if i == bytes - 1 && !limit.is_multiple_of(8) {
                b &= (1u8 << (limit % 8)) - 1;
            }
            if b != 0 {
                return true;
            }
        }
        false
    }

    /// True when any bit is set in `bitmap` at all.
    fn bitmap_has_any(bitmap: &[u8]) -> bool {
        bitmap.iter().any(|&b| b != 0)
    }

    /// Classify the device from the config bitmaps: a keyboard
    /// has EV_KEY codes below BTN_MISC and no pointer axes; a
    /// mouse has EV_REL or EV_ABS axes.
    fn classify(&mut self) -> InputKind {
        let mut key_bits = [0u8; CONFIG_PAYLOAD_LEN];
        let mut rel_bits = [0u8; CONFIG_PAYLOAD_LEN];
        let mut abs_bits = [0u8; CONFIG_PAYLOAD_LEN];
        let key_n = self.config_read(select::EV_BITS, ev::KEY as u8, &mut key_bits);
        let rel_n = self.config_read(select::EV_BITS, ev::REL as u8, &mut rel_bits);
        let abs_n = self.config_read(select::EV_BITS, ev::ABS as u8, &mut abs_bits);
        let has_keys = key_n > 0 && Self::bitmap_has_below(&key_bits[..key_n], BTN_MISC as usize);
        let has_rel = rel_n > 0 && Self::bitmap_has_any(&rel_bits[..rel_n]);
        let has_abs = abs_n > 0 && Self::bitmap_has_any(&abs_bits[..abs_n]);
        if has_rel || has_abs {
            InputKind::Mouse
        } else if has_keys {
            InputKind::Keyboard
        } else {
            InputKind::Unknown
        }
    }

    /// Drain completed event-queue entries into `out` (up to
    /// `MAX_DRAIN` events): each completed buffer is read as an
    /// 8-byte event, translated to the kernel's 12-byte form
    /// with this device's kind, and reposted. Returns the number
    /// of events drained. Completed status-queue entries are
    /// reposted the same way (their contents are config-change
    /// notifications the kernel ignores).
    pub fn drain_into(&mut self, out: &mut Vec<InputEvent>) -> usize {
        let mut n = 0;
        loop {
            let used_idx = unsafe {
                core::ptr::read_volatile(addr_of!(self.eventq.used.idx))
            };
            if used_idx == self.event_used_idx || n >= MAX_DRAIN {
                break;
            }
            let elem =
                self.eventq.used.ring[(self.event_used_idx as usize) % (EVENT_QUEUE_SIZE as usize)];
            self.event_used_idx = self.event_used_idx.wrapping_add(1);
            let buf_idx = elem.id as usize;
            if buf_idx >= EVENT_QUEUE_SIZE as usize {
                continue;
            }
            let buf = self.event_bufs[buf_idx];
            let ev_type = u16::from_le_bytes([buf[0], buf[1]]);
            let code = u16::from_le_bytes([buf[2], buf[3]]);
            let value = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            let kind = match self.kind {
                InputKind::Keyboard => kind::KEYBOARD,
                InputKind::Mouse => kind::MOUSE,
                InputKind::Unknown => kind::UNKNOWN,
            };
            out.push(InputEvent {
                kind,
                ev_type,
                code,
                value,
            });
            n += 1;
            // Repost the buffer so the device can fill it again.
            self.post_event_buffer(buf_idx);
            memory_barrier();
        }
        // Drain the status queue the same way (repost only).
        loop {
            let used_idx = unsafe {
                core::ptr::read_volatile(addr_of!(self.statusq.used.idx))
            };
            if used_idx == self.status_used_idx {
                break;
            }
            let elem = self.statusq.used.ring
                [(self.status_used_idx as usize) % (STATUS_QUEUE_SIZE as usize)];
            self.status_used_idx = self.status_used_idx.wrapping_add(1);
            let buf_idx = elem.id as usize;
            if buf_idx < STATUS_QUEUE_SIZE as usize {
                self.post_status_buffer(buf_idx);
                memory_barrier();
            }
        }
        n
    }

    /// The register block, for tests (a host-test seam: the
    /// simulated-device tests inject failures through it).
    #[cfg(test)]
    pub fn mmio_mut(&mut self) -> &mut M {
        self.transport.mmio_mut()
    }
}

/// The kernel event queue: translated input events waiting for
/// an `input_poll`, oldest first. Behind the kernel spinlock;
/// filled by the drain (interrupt or syscall context) and
/// drained by `input_poll` (syscall context). Both sides run
/// with SIE off, so the lock can never be taken re-entrantly.
static EVENT_QUEUE: SpinLock<VecDeque<InputEvent>> = SpinLock::new(VecDeque::new());

/// Push drained events into the kernel queue (called by
/// `devices::drain_input` after each device's `drain_into`).
pub fn push_events(events: &[InputEvent]) {
    let mut q = EVENT_QUEUE.lock();
    for e in events {
        q.push_back(*e);
    }
}

/// True when the kernel event queue is empty.
pub fn queue_is_empty() -> bool {
    EVENT_QUEUE.lock().is_empty()
}

/// True when `ev` may be delivered to `pid` (the old tree's
/// `is_deliverable`): keyboard events never go to the
/// compositor; with focus set, only to the focused pid; with no
/// focus, to any poller. Mouse/unknown events go only to the
/// takeover pid once one exists, else to any poller.
pub fn is_deliverable(ev: &InputEvent, pid: u32) -> bool {
    let takeover = crate::surfaces::takeover_pid();
    let focus = crate::surfaces::focus_pid();
    match ev.kind {
        kind::KEYBOARD => {
            if Some(pid) == takeover {
                return false;
            }
            if focus != 0 {
                pid == focus
            } else {
                true
            }
        }
        _ => {
            if let Some(t) = takeover {
                pid == t
            } else {
                true
            }
        }
    }
}

/// `input_poll` for `pid`: the head event, when it is
/// deliverable to `pid`. `None` when the queue is empty or the
/// head event belongs to another pid (it stays queued).
pub fn poll(pid: u32) -> Option<InputEvent> {
    let mut q = EVENT_QUEUE.lock();
    match q.front() {
        Some(ev) if is_deliverable(ev, pid) => q.pop_front(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::reg;
    use alloc::vec::Vec;

    /// A simulated virtio-input device behind the `Mmio` trait:
    /// a register file plus a queue processor, which handles
    /// notifications synchronously. The event queue's used ring
    /// is driven by the test through `complete_event` (the
    /// stand-in for the device filling a buffer): the test
    /// writes the event bytes into the posted buffer, then
    /// completes it. The sim models the banked feature registers
    /// and the config space (select/subsel/size/payload) with a
    /// per-pair bitmap table.
    struct SimVirtioInput {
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
        guest_page_shift: u32,
        legacy_queue_base: u64,
        legacy_block: u64,
        desc_addr: [u64; 2],
        avail_addr: [u64; 2],
        used_addr: [u64; 2],
        cfg_sel: u8,
        cfg_subsel: u8,
        /// Bitmaps per (EV_BITS, subsel): key bits (subsel 1),
        /// rel bits (subsel 2), abs bits (subsel 3).
        key_bits: [u8; 16],
        rel_bits: [u8; 16],
        abs_bits: [u8; 16],
    }

    impl SimVirtioInput {
        fn new_keyboard() -> Self {
            let mut sim = Self {
                features_lo: 0,
                features_hi: 1,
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
                desc_addr: [0; 2],
                avail_addr: [0; 2],
                used_addr: [0; 2],
                cfg_sel: 0,
                cfg_subsel: 0,
                key_bits: [0; 16],
                rel_bits: [0; 16],
                abs_bits: [0; 16],
            };
            // EV_KEY: keys 0x1e ('a'), 0x20 ('d') — below BTN_MISC.
            sim.key_bits[0x1e / 8] |= 1 << (0x1e % 8);
            sim.key_bits[0x20 / 8] |= 1 << (0x20 % 8);
            sim
        }

        fn new_mouse() -> Self {
            let mut sim = Self::new_keyboard();
            sim.key_bits = [0; 16];
            sim.rel_bits[0] = 0b11; // REL_X, REL_Y
            sim
        }

        fn queue_base(&self, q: usize) -> (u64, u64, u64) {
            (self.desc_addr[q], self.avail_addr[q], self.used_addr[q])
        }

        /// Complete one event on the event queue: write the
        /// 8-byte event into the buffer the driver posted at
        /// descriptor `buf_idx`, then complete it on the used
        /// ring. The driver reads the buffer from the descriptor
        /// table (which it wrote when posting).
        fn complete_event(&mut self, buf_idx: u16, ev_type: u16, code: u16, value: i32) {
            let (desc_addr, _avail, used_addr) = self.queue_base(0);
            let at = desc_addr + (buf_idx as u64) * 16;
            let buf_addr = unsafe { core::ptr::read_volatile(at as *const u64) };
            unsafe {
                core::ptr::write_volatile(buf_addr as *mut u16, ev_type);
                core::ptr::write_volatile((buf_addr + 2) as *mut u16, code);
                core::ptr::write_volatile((buf_addr + 4) as *mut u32, value as u32);
            }
            let used_idx = unsafe { core::ptr::read_volatile((used_addr + 2) as *const u16) };
            let slot = (used_idx as usize) % (EVENT_QUEUE_SIZE as usize);
            let elem_at = used_addr + 4 + (slot * 8) as u64;
            unsafe {
                core::ptr::write_volatile(elem_at as *mut u32, buf_idx as u32);
                core::ptr::write_volatile((elem_at + 4) as *mut u32, EVENT_LEN as u32);
                core::ptr::write_volatile((used_addr + 2) as *mut u16, used_idx + 1);
            }
        }

        fn config_payload(&self) -> (&[u8], usize) {
            match (self.cfg_sel, self.cfg_subsel) {
                (select::EV_BITS, 1) => (&self.key_bits, 16),
                (select::EV_BITS, 2) => (&self.rel_bits, 16),
                (select::EV_BITS, 3) => (&self.abs_bits, 16),
                _ => (&[], 0),
            }
        }

        /// The 136-byte config image for the current select/
        /// subsel: select @0, subsel @1, size @2, payload @8.
        /// The driver reads config as dwords at arbitrary
        /// offsets (the size byte is read as a dword at
        /// CONFIG+2), so the sim answers every config offset
        /// from this image.
        fn config_image(&self) -> [u8; 136] {
            let mut img = [0u8; 136];
            let (bits, size) = self.config_payload();
            img[0] = self.cfg_sel;
            img[1] = self.cfg_subsel;
            img[2] = size as u8;
            img[8..8 + size].copy_from_slice(&bits[..size]);
            img
        }
    }

    impl Mmio for SimVirtioInput {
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
                reg::DEVICE_ID => VIRTIO_DEV_INPUT,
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
                o if (reg::CONFIG..reg::CONFIG + 136).contains(&o) => {
                    let img = self.config_image();
                    let at = (o - reg::CONFIG) as usize;
                    let mut bytes = [0u8; 4];
                    let take = (136 - at).min(4);
                    bytes[..take].copy_from_slice(&img[at..at + take]);
                    u32::from_le_bytes(bytes)
                }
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
                    let _ = self.legacy_block;
                }
                reg::QUEUE_DESC_LOW => {
                    let q = self.queue_sel as usize;
                    self.desc_addr[q] =
                        (self.desc_addr[q] & 0xFFFF_FFFF_0000_0000) | value as u64;
                }
                reg::QUEUE_DESC_HIGH => {
                    let q = self.queue_sel as usize;
                    self.desc_addr[q] =
                        (self.desc_addr[q] & 0xFFFF_FFFF) | ((value as u64) << 32);
                }
                reg::QUEUE_DRIVER_LOW => {
                    let q = self.queue_sel as usize;
                    self.avail_addr[q] =
                        (self.avail_addr[q] & 0xFFFF_FFFF_0000_0000) | value as u64;
                }
                reg::QUEUE_DRIVER_HIGH => {
                    let q = self.queue_sel as usize;
                    self.avail_addr[q] =
                        (self.avail_addr[q] & 0xFFFF_FFFF) | ((value as u64) << 32);
                }
                reg::QUEUE_DEVICE_LOW => {
                    let q = self.queue_sel as usize;
                    self.used_addr[q] =
                        (self.used_addr[q] & 0xFFFF_FFFF_0000_0000) | value as u64;
                }
                reg::QUEUE_DEVICE_HIGH => {
                    let q = self.queue_sel as usize;
                    self.used_addr[q] =
                        (self.used_addr[q] & 0xFFFF_FFFF) | ((value as u64) << 32);
                }
                reg::QUEUE_NOTIFY => {}
                reg::INTERRUPT_ACK => {}
                reg::CONFIG => {
                    self.cfg_sel = value as u8;
                    self.cfg_subsel = (value >> 8) as u8;
                }
                _ => {}
            }
        }
    }

    #[test]
    fn keyboard_classified_from_key_bitmap() {
        let dev = VirtioInputDevice::new(SimVirtioInput::new_keyboard())
            .expect("keyboard sim brings up");
        assert_eq!(dev.kind(), InputKind::Keyboard);
    }

    #[test]
    fn mouse_classified_from_rel_bitmap() {
        let dev = VirtioInputDevice::new(SimVirtioInput::new_mouse())
            .expect("mouse sim brings up");
        assert_eq!(dev.kind(), InputKind::Mouse);
    }

    #[test]
    fn drain_translates_events_and_reposts_buffers() {
        let mut dev = VirtioInputDevice::new(SimVirtioInput::new_keyboard())
            .expect("keyboard sim brings up");
        // Complete two events on the buffers the driver posted
        // (descriptors 0 and 1).
        dev.mmio_mut().complete_event(0, ev::KEY, 0x1e, 1);
        dev.mmio_mut().complete_event(1, ev::KEY, 0x1e, 0);
        let mut events = Vec::new();
        assert_eq!(dev.drain_into(&mut events), 2);
        assert_eq!(
            events[0],
            InputEvent {
                kind: kind::KEYBOARD,
                ev_type: ev::KEY,
                code: 0x1e,
                value: 1,
            }
        );
        assert_eq!(events[1].value, 0);
        // Both buffers were reposted: the avail index advanced
        // by 64 (initial posts) + 2 (reposts).
        assert_eq!(dev.event_avail_idx, 66);
        // A second drain finds nothing.
        let mut events = Vec::new();
        assert_eq!(dev.drain_into(&mut events), 0);
    }

    #[test]
    fn input_event_layout_is_12_bytes() {
        assert_eq!(core::mem::size_of::<InputEvent>(), 12);
        assert_eq!(core::mem::offset_of!(InputEvent, kind), 0);
        assert_eq!(core::mem::offset_of!(InputEvent, ev_type), 2);
        assert_eq!(core::mem::offset_of!(InputEvent, code), 4);
        assert_eq!(core::mem::offset_of!(InputEvent, value), 8);
    }

    #[test]
    fn routing_keyboard_never_to_compositor_focus_wins() {
        // No takeover/focus in the host test (both statics start
        // unset), so a keyboard event is deliverable to any
        // poller — the no-focus case.
        let ev = InputEvent {
            kind: kind::KEYBOARD,
            ev_type: ev::KEY,
            code: 0x1e,
            value: 1,
        };
        assert!(is_deliverable(&ev, 4));
        let mouse = InputEvent {
            kind: kind::MOUSE,
            ev_type: ev::REL,
            code: 0,
            value: 5,
        };
        assert!(is_deliverable(&mouse, 4));
    }
}
