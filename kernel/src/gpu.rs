//! The virtio-gpu driver (M4): one 2D display over the mmio
//! transport, as the kernel framebuffer.
//!
//! The device is QEMU's `virtio-gpu-device` on the `virt`
//! machine, found by probing the virtio-mmio slots for device ID
//! 16. The protocol is the virtio 1.x GPU device (spec §5.7):
//! one virtqueue (queue 0), one outstanding command at a time,
//! polled — the device's IRQ line is never enabled in the PLIC.
//!
//! A command is a 2-descriptor chain (spec §5.7.2):
//!
//! ```text
//! desc[0]  request:  the command header + body   (device reads)
//! desc[1]  response: the response header (+data) (device writes)
//! ```
//!
//! The command header is 24 bytes: `type` u32, `flags` u32,
//! `fence_id` u64, `ctx_id` u32, `padding` u32. The response
//! header is the same 24 bytes, with the response type in
//! `type`. The request and the response live in one 1024-byte
//! scratch buffer (request at +0, response at +512) so a command
//! needs no extra allocation: the display-info response is 416
//! bytes, which fits the response half with room to spare.
//!
//! Init (spec §5.7.3, the old tree's sequence): display info →
//! create 2D (resource 1, the whole display) → attach backing
//! (the guest framebuffer, one entry) → set scanout 0 ← resource
//! 1 → flush the full display (a black screen). A later paint is
//! `TRANSFER_TO_HOST_2D` over the changed rect, then
//! `RESOURCE_FLUSH` over the same rect. The framebuffer is a
//! heap allocation (width × height × 4 bytes, B8G8R8X8) that the
//! kernel's compositor writes through [`VirtioGpu::blit`].
//!
//! The display-info response has two forms in the wild, and the
//! driver reads both: the spec form (a `num_scanouts` + `flags`
//! pair at offset 24, then entry 0 at offset 32: rect x@32,
//! y@36, w@40, h@44, enabled@48) and the form QEMU actually
//! sends (entry 0 directly at offset 24: x@24, y@28, w@32,
//! h@36, enabled@40). The two are told apart by the dword at
//! offset 24: the spec form has `num_scanouts` = 1 there, the
//! QEMU form has the entry's x = 0. A disabled or zero-size
//! scanout 0 falls back to 1024×768.
//!
//! The queue memory is one leaked, 4096-byte-aligned heap
//! allocation — the same legacy block layout as the block driver
//! (descriptor table at +0, avail ring right after it, used ring
//! at `legacy_used_offset(QUEUE_SIZE)` = 4096), so one layout
//! serves both transport versions.

extern crate alloc;

use alloc::boxed::Box;
use core::ptr::addr_of;

use crate::virtio::{
    legacy_used_offset, memory_barrier, negotiate, status as dev_status, Mmio, VirtioError,
    VirtioMmio, VirtqDesc, UsedElem, DESC_F_NEXT, DESC_F_WRITE, FEAT_VERSION_1, POLL_ITERS,
    VIRTIO_DEV_GPU,
};

/// Why a GPU operation failed. Every variant is a boot-line
/// message or a syscall errno, not a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuError {
    /// The transport failed (probe, features, queue, timeout).
    Transport(VirtioError),
    /// The device answered with a response type the driver did
    /// not expect (the type is attached).
    BadResponse(u32),
    /// A blit rect outside the display, or a pixel buffer that
    /// does not match the rect.
    OutOfRange,
    /// The display is bigger than the 4 MiB framebuffer cap.
    TooBig,
}

impl From<VirtioError> for GpuError {
    fn from(e: VirtioError) -> Self {
        Self::Transport(e)
    }
}

/// GPU commands (spec §5.7.5).
pub mod cmd {
    pub const GET_DISPLAY_INFO: u32 = 0x0100;
    pub const RESOURCE_CREATE_2D: u32 = 0x0101;
    pub const RESOURCE_UNREF: u32 = 0x0102;
    pub const SET_SCANOUT: u32 = 0x0103;
    pub const RESOURCE_FLUSH: u32 = 0x0104;
    pub const TRANSFER_TO_HOST_2D: u32 = 0x0105;
    pub const RESOURCE_ATTACH_BACKING: u32 = 0x0106;
    pub const RESOURCE_DETACH_BACKING: u32 = 0x0107;
}

/// GPU responses (spec §5.7.5).
pub mod resp {
    pub const OK_NODATA: u32 = 0x1100;
    pub const OK_DISPLAY_INFO: u32 = 0x1101;
    pub const ERR_UNSPEC: u32 = 0x1200;
}

/// Pixel format B8G8R8X8 (spec §5.7.2): 4 bytes per pixel.
pub const FORMAT_B8G8R8X8: u32 = 2;
/// Bytes per pixel for the framebuffer format.
pub const BYTES_PER_PIXEL: usize = 4;
/// The one resource id this driver uses.
pub const RESOURCE_ID: u32 = 1;
/// The one scanout id this driver uses.
pub const SCANOUT_ID: u32 = 0;

/// The command header length in bytes (spec §5.7.2).
pub const HDR_LEN: usize = 24;
/// The display-info response length in bytes: header + 16
/// scanout entries of 24 bytes.
pub const DISPLAY_INFO_LEN: usize = 416;
/// The fallback display size when scanout 0 is disabled or
/// reports zero.
pub const FALLBACK_WIDTH: u32 = 1024;
pub const FALLBACK_HEIGHT: u32 = 768;
/// The framebuffer size cap in bytes (4 MiB).
pub const MAX_FB_BYTES: usize = 4 * 1024 * 1024;

/// Descriptors in the one queue (far more than the
/// single-flight driver uses — 2 per command).
pub const QUEUE_SIZE: u16 = 16;
/// The command scratch: request at +0, response at +512. The
/// display-info response (416 bytes) fits the response half.
pub const SCRATCH_LEN: usize = 1024;
/// Offset of the response inside the scratch.
pub const RESP_OFF: usize = 512;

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

/// The queue memory: descriptor table, both rings, and the
/// command scratch, in one allocation. 4096-byte aligned, laid
/// out as a legacy queue block: descriptor table at +0, avail
/// ring right after it, used ring at
/// `legacy_used_offset(QUEUE_SIZE)` (4096), then the scratch.
#[repr(C, align(4096))]
pub struct GpuQueueMemory {
    pub descs: [VirtqDesc; QUEUE_SIZE as usize],
    pub avail: AvailRing,
    _pad: [u8; LEGACY_PAD_LEN],
    pub used: UsedRing,
    pub scratch: [u8; SCRATCH_LEN],
}

const LEGACY_PAD_LEN: usize = legacy_used_offset(QUEUE_SIZE)
    - (core::mem::size_of::<[VirtqDesc; QUEUE_SIZE as usize]>() + core::mem::size_of::<AvailRing>());

// The legacy layout is pinned at compile time: if a field
// changes size, the build fails here instead of the device
// reading the rings at the wrong addresses on a legacy boot.
const _: () = assert!(core::mem::align_of::<GpuQueueMemory>() == 4096);
const _: () = assert!(
    core::mem::offset_of!(GpuQueueMemory, used) == legacy_used_offset(QUEUE_SIZE)
);
const _: () = assert!(
    core::mem::offset_of!(GpuQueueMemory, avail)
        == core::mem::size_of::<[VirtqDesc; QUEUE_SIZE as usize]>()
);
const _: () = assert!(RESP_OFF + DISPLAY_INFO_LEN <= SCRATCH_LEN);

/// Parse a display-info response (at least 416 bytes) into the
/// scanout 0 geometry `(width, height)`. Tries the spec form
/// first (`num_scanouts` at offset 24 == 1 → entry at 32), then
/// the QEMU form (entry at 24). `None` when scanout 0 is
/// disabled or reports zero size — the caller falls back to
/// 1024×768.
pub fn parse_display_info(resp: &[u8]) -> Option<(u32, u32)> {
    if resp.len() < DISPLAY_INFO_LEN {
        return None;
    }
    let rd = |off: usize| -> u32 {
        u32::from_le_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]])
    };
    // Spec form: num_scanouts == 1 at offset 24, entry 0 at 32.
    if rd(24) == 1 {
        let w = rd(40);
        let h = rd(44);
        let enabled = rd(48);
        if enabled != 0 && w != 0 && h != 0 {
            return Some((w, h));
        }
        return None;
    }
    // QEMU form: entry 0 at 24 (x@24, y@28, w@32, h@36,
    // enabled@40).
    let w = rd(32);
    let h = rd(36);
    let enabled = rd(40);
    if enabled != 0 && w != 0 && h != 0 {
        Some((w, h))
    } else {
        None
    }
}

/// One virtio GPU device: the mmio transport plus its queue and
/// framebuffer. `M` is the register access (the kernel's
/// volatile MMIO pointer, or a simulated device in host tests).
pub struct VirtioGpu<M: Mmio> {
    transport: VirtioMmio<M>,
    /// The queue memory, leaked at init (the device holds its
    /// physical address for the display's lifetime).
    queue: &'static mut GpuQueueMemory,
    /// The guest framebuffer (width × height × 4 bytes,
    /// B8G8R8X8), leaked at init (the device holds its physical
    /// address as the resource's backing).
    fb: &'static mut [u8],
    /// Display width in pixels (from GET_DISPLAY_INFO, or the
    /// 1024×768 fallback).
    width: u32,
    /// Display height in pixels.
    height: u32,
    /// Available-ring index the driver will publish next.
    avail_idx: u16,
    /// Used-ring index the driver has consumed up to.
    used_idx: u16,
}

impl<M: Mmio> VirtioGpu<M> {
    /// Bring up the device at the slot `mmio` addresses: probe,
    /// the status dance, feature negotiation, queue 0 setup, the
    /// display-info read, resource creation, backing attach,
    /// scanout, and a full flush (a black screen). Returns the
    /// ready GPU, or the first step that failed.
    pub fn new(mmio: M) -> Result<Self, GpuError> {
        let mut transport = VirtioMmio::new(mmio);
        let probe = transport.probe(VIRTIO_DEV_GPU)?;
        let legacy = probe.version.is_legacy();
        // Reset, then the status dance (spec §3.1).
        transport.set_status(0);
        transport.set_status(dev_status::ACKNOWLEDGE);
        transport.set_status(dev_status::ACKNOWLEDGE | dev_status::DRIVER);
        let offered = transport.device_features();
        // VERSION_1 is mandatory only in modern mode.
        if !legacy && offered & FEAT_VERSION_1 == 0 {
            return Err(GpuError::Transport(VirtioError::NoVersion1));
        }
        let wanted = if legacy { 0 } else { FEAT_VERSION_1 };
        let (accepted, _) = negotiate(offered, wanted);
        transport.set_driver_features(accepted);
        transport.set_status(
            dev_status::ACKNOWLEDGE | dev_status::DRIVER | dev_status::FEATURES_OK,
        );
        if transport.status() & dev_status::FEATURES_OK == 0 {
            return Err(GpuError::Transport(VirtioError::FeaturesRejected));
        }
        // Queue 0: the control queue.
        transport.select_queue(0);
        let max = transport.queue_num_max();
        if (max as u16) < QUEUE_SIZE {
            return Err(GpuError::Transport(VirtioError::QueueTooSmall));
        }
        // Heap-constructed in place — see the note at the blk
        // queue allocation: `Box::new(GpuQueueMemory::default())`
        // would build the ~8 KiB block on the 16 KiB kernel stack
        // first and overflow it into the page tables.
        // SAFETY: all-zero is a valid `GpuQueueMemory` (plain
        // integers and arrays only).
        let queue = Box::leak(unsafe { Box::<GpuQueueMemory>::new_zeroed().assume_init() });
        let desc_pa = queue as *const GpuQueueMemory as u64;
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
        let mut gpu = Self {
            transport,
            queue,
            fb: &mut [],
            width: FALLBACK_WIDTH,
            height: FALLBACK_HEIGHT,
            avail_idx: 0,
            used_idx: 0,
        };
        // Display geometry: the device's answer, or the
        // fallback when scanout 0 is disabled or zero-size.
        let (w, h) = gpu.display_info()?;
        gpu.width = w;
        gpu.height = h;
        let bytes = (w as usize)
            .checked_mul(h as usize)
            .and_then(|p| p.checked_mul(BYTES_PER_PIXEL))
            .ok_or(GpuError::TooBig)?;
        if bytes > MAX_FB_BYTES {
            return Err(GpuError::TooBig);
        }
        let fb = Box::leak(alloc::vec![0u8; bytes].into_boxed_slice());
        gpu.fb = fb;
        gpu.create_2d()?;
        gpu.attach_backing()?;
        gpu.set_scanout()?;
        gpu.flush_rect(0, 0, w, h)?;
        Ok(gpu)
    }

    /// Display width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Display height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The largest blit, in pixels, for this display: the whole
    /// screen (`width * height`, from GET_DISPLAY_INFO —
    /// 1,024,000 on a 1280×800 display, 786,432 on the 1024×768
    /// fallback). The old form was a magic `1024 * 768`
    /// constant, which rejected a full-screen blit on a bigger
    /// display with `-EINVAL` (the M5 diagnosis's latent bug).
    /// The bounds check in [`VirtioGpu::blit`] already implies
    /// `w * h <= width * height` for any on-screen rect, so
    /// this is the explicit form of the same bound, kept as a
    /// named check rather than re-derived inline at every site.
    pub fn blit_max_pixels(&self) -> u64 {
        self.width as u64 * self.height as u64
    }

    /// The framebuffer, as bytes (B8G8R8X8, row-major).
    pub fn framebuffer(&self) -> &[u8] {
        self.fb
    }

    /// Write the command header for `cmd` into the scratch
    /// (type, flags 0, fence 0, ctx 0, padding 0).
    fn header(&mut self, cmd_type: u32) {
        self.queue.scratch[0..4].copy_from_slice(&cmd_type.to_le_bytes());
        self.queue.scratch[4..8].copy_from_slice(&0u32.to_le_bytes());
        self.queue.scratch[8..16].copy_from_slice(&0u64.to_le_bytes());
        self.queue.scratch[16..20].copy_from_slice(&0u32.to_le_bytes());
        self.queue.scratch[20..24].copy_from_slice(&0u32.to_le_bytes());
    }

    /// Write one rect (x, y, width, height) at `at` in the
    /// request scratch. Every rect-bearing command lays its rect
    /// out the same way.
    fn rect(&mut self, at: usize, x: u32, y: u32, w: u32, h: u32) {
        self.queue.scratch[at..at + 4].copy_from_slice(&x.to_le_bytes());
        self.queue.scratch[at + 4..at + 8].copy_from_slice(&y.to_le_bytes());
        self.queue.scratch[at + 8..at + 12].copy_from_slice(&w.to_le_bytes());
        self.queue.scratch[at + 12..at + 16].copy_from_slice(&h.to_le_bytes());
    }

    /// One command: the request is already written into the
    /// scratch (header + body, `req_len` bytes); the response
    /// lands in the scratch's response half (`resp_len` bytes).
    /// Builds the 2-descriptor chain, publishes, notifies, and
    /// polls for completion, then checks the response type is
    /// `expected`.
    fn command(&mut self, req_len: usize, expected: u32, resp_len: usize) -> Result<(), GpuError> {
        let req_pa = addr_of!(self.queue.scratch) as u64;
        let resp_pa = addr_of!(self.queue.scratch) as u64 + RESP_OFF as u64;
        self.queue.descs[0] = VirtqDesc {
            addr: req_pa,
            len: req_len as u32,
            flags: DESC_F_NEXT,
            next: 1,
        };
        self.queue.descs[1] = VirtqDesc {
            addr: resp_pa,
            len: resp_len as u32,
            flags: DESC_F_WRITE,
            next: 0,
        };
        let slot = (self.avail_idx as usize) % (QUEUE_SIZE as usize);
        self.queue.avail.ring[slot] = 0;
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.queue.avail.idx = self.avail_idx;
        memory_barrier();
        self.transport.notify(0);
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
                return Err(GpuError::Transport(VirtioError::Timeout));
            }
        }
        let elem = self.queue.used.ring[(self.used_idx as usize) % (QUEUE_SIZE as usize)];
        self.used_idx = self.used_idx.wrapping_add(1);
        if elem.id != 0 {
            return Err(GpuError::BadResponse(resp::ERR_UNSPEC));
        }
        let resp_type = u32::from_le_bytes([
            self.queue.scratch[RESP_OFF],
            self.queue.scratch[RESP_OFF + 1],
            self.queue.scratch[RESP_OFF + 2],
            self.queue.scratch[RESP_OFF + 3],
        ]);
        if resp_type != expected {
            return Err(GpuError::BadResponse(resp_type));
        }
        Ok(())
    }

    /// GET_DISPLAY_INFO: the scanout 0 geometry the device
    /// reports, or the 1024×768 fallback when scanout 0 is
    /// disabled or zero-size. The response is 16 scanout
    /// entries of 24 bytes; entry 0 starts at offset 24 in the
    /// QEMU form and at offset 32 in the spec form.
    fn display_info(&mut self) -> Result<(u32, u32), GpuError> {
        self.header(cmd::GET_DISPLAY_INFO);
        self.command(HDR_LEN, resp::OK_DISPLAY_INFO, DISPLAY_INFO_LEN)?;
        let mut resp = [0u8; DISPLAY_INFO_LEN];
        resp.copy_from_slice(&self.queue.scratch[RESP_OFF..RESP_OFF + DISPLAY_INFO_LEN]);
        Ok(parse_display_info(&resp).unwrap_or((FALLBACK_WIDTH, FALLBACK_HEIGHT)))
    }

    /// RESOURCE_CREATE_2D: resource 1, B8G8R8X8, the whole
    /// display. Body after the header: resource_id, format,
    /// width, height (16 bytes).
    fn create_2d(&mut self) -> Result<(), GpuError> {
        self.header(cmd::RESOURCE_CREATE_2D);
        self.queue.scratch[24..28].copy_from_slice(&RESOURCE_ID.to_le_bytes());
        self.queue.scratch[28..32].copy_from_slice(&FORMAT_B8G8R8X8.to_le_bytes());
        self.queue.scratch[32..36].copy_from_slice(&self.width.to_le_bytes());
        self.queue.scratch[36..40].copy_from_slice(&self.height.to_le_bytes());
        self.command(HDR_LEN + 16, resp::OK_NODATA, HDR_LEN)
    }

    /// RESOURCE_ATTACH_BACKING: resource 1 ← the guest
    /// framebuffer, one entry (addr u64, len u32, pad u32).
    /// Body after the header: resource_id, nr_entries, then the
    /// entry (24 bytes total).
    fn attach_backing(&mut self) -> Result<(), GpuError> {
        self.header(cmd::RESOURCE_ATTACH_BACKING);
        self.queue.scratch[24..28].copy_from_slice(&RESOURCE_ID.to_le_bytes());
        self.queue.scratch[28..32].copy_from_slice(&1u32.to_le_bytes());
        let fb_pa = self.fb.as_ptr() as u64;
        self.queue.scratch[32..40].copy_from_slice(&fb_pa.to_le_bytes());
        self.queue.scratch[40..44].copy_from_slice(&(self.fb.len() as u32).to_le_bytes());
        self.queue.scratch[44..48].copy_from_slice(&0u32.to_le_bytes());
        self.command(HDR_LEN + 24, resp::OK_NODATA, HDR_LEN)
    }

    /// SET_SCANOUT: scanout 0 ← resource 1, at (0, 0), the full
    /// display size. Body after the header: the rect, then
    /// scanout_id, resource_id (48 bytes total).
    fn set_scanout(&mut self) -> Result<(), GpuError> {
        self.header(cmd::SET_SCANOUT);
        self.rect(24, 0, 0, self.width, self.height);
        self.queue.scratch[40..44].copy_from_slice(&SCANOUT_ID.to_le_bytes());
        self.queue.scratch[44..48].copy_from_slice(&RESOURCE_ID.to_le_bytes());
        self.command(HDR_LEN + 24, resp::OK_NODATA, HDR_LEN)
    }

    /// TRANSFER_TO_HOST_2D: copy `rect` of the guest
    /// framebuffer into the host resource. Body after the
    /// header: the rect, offset u64 (0), resource_id, padding
    /// (56 bytes total).
    fn transfer_to_host(&mut self, x: u32, y: u32, w: u32, h: u32) -> Result<(), GpuError> {
        self.header(cmd::TRANSFER_TO_HOST_2D);
        self.rect(24, x, y, w, h);
        self.queue.scratch[40..48].copy_from_slice(&0u64.to_le_bytes());
        self.queue.scratch[48..52].copy_from_slice(&RESOURCE_ID.to_le_bytes());
        self.queue.scratch[52..56].copy_from_slice(&0u32.to_le_bytes());
        self.command(HDR_LEN + 32, resp::OK_NODATA, HDR_LEN)
    }

    /// RESOURCE_FLUSH: flush `rect` of the resource to the
    /// display. Body after the header: the rect, resource_id,
    /// padding (48 bytes total).
    fn flush_rect(&mut self, x: u32, y: u32, w: u32, h: u32) -> Result<(), GpuError> {
        self.header(cmd::RESOURCE_FLUSH);
        self.rect(24, x, y, w, h);
        self.queue.scratch[40..44].copy_from_slice(&RESOURCE_ID.to_le_bytes());
        self.queue.scratch[44..48].copy_from_slice(&0u32.to_le_bytes());
        self.command(HDR_LEN + 24, resp::OK_NODATA, HDR_LEN)
    }

    /// Paint a rect: copy `pixels` (B8G8R8X8, `w` pixels per
    /// row, `w*h*4` bytes) into the framebuffer at `(x, y)`,
    /// then transfer and flush that rect. A rect outside the
    /// display, or a buffer that does not match the rect, is
    /// [`GpuError::OutOfRange`] — the caller maps it to
    /// `-EINVAL`.
    pub fn blit(&mut self, x: u32, y: u32, w: u32, h: u32, pixels: &[u8]) -> Result<(), GpuError> {
        if w == 0 || h == 0 {
            return Err(GpuError::OutOfRange);
        }
        if x.checked_add(w).is_none_or(|e| e > self.width)
            || y.checked_add(h).is_none_or(|e| e > self.height)
        {
            return Err(GpuError::OutOfRange);
        }
        if (w as u64) * (h as u64) > self.blit_max_pixels() {
            return Err(GpuError::OutOfRange);
        }
        if pixels.len() != (w as usize) * (h as usize) * BYTES_PER_PIXEL {
            return Err(GpuError::OutOfRange);
        }
        let stride = self.width as usize * BYTES_PER_PIXEL;
        let row = w as usize * BYTES_PER_PIXEL;
        for dy in 0..h as usize {
            let dst = (y as usize + dy) * stride + x as usize * BYTES_PER_PIXEL;
            let src = dy * row;
            self.fb[dst..dst + row].copy_from_slice(&pixels[src..src + row]);
        }
        self.transfer_to_host(x, y, w, h)?;
        self.flush_rect(x, y, w, h)?;
        Ok(())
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
    use alloc::vec::Vec;

    /// A simulated virtio-gpu device behind the `Mmio` trait:
    /// a register file plus a command processor, which handles
    /// queue notifications synchronously — the host-test
    /// stand-in for QEMU's `virtio-gpu-device`. The register
    /// file models the banked feature registers properly.
    /// `display_form` selects which display-info form the sim
    /// answers with: `true` for the spec form (num_scanouts at
    /// 24, entry at 32), `false` for the QEMU form (entry at
    /// 24). The sim answers every other command with
    /// `OK_NODATA`.
    struct SimVirtioGpu {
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
        desc_addr: u64,
        avail_addr: u64,
        used_addr: u64,
        next_avail: u16,
        display_form: bool,
        display_w: u32,
        display_h: u32,
        commands_seen: Vec<u32>,
        never_complete: bool,
    }

    impl SimVirtioGpu {
        fn new() -> Self {
            Self {
                features_lo: 0,
                features_hi: 1, // VERSION_1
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
                next_avail: 0,
                display_form: false,
                display_w: 1024,
                display_h: 768,
                commands_seen: Vec::new(),
                never_complete: false,
            }
        }

        fn set_legacy_block(&mut self, base: u64) {
            self.legacy_block = base;
            let num = self.queue_num as u64;
            let align = if self.queue_align == 0 {
                4096
            } else {
                self.queue_align as u64
            };
            let desc = base;
            let avail = desc + num * 16;
            let used = (avail + 4 + num * 2 + 2).div_ceil(align) * align;
            self.desc_addr = desc;
            self.avail_addr = avail;
            self.used_addr = used;
        }

        fn legacy_queue_placed(&self) -> bool {
            self.legacy_queue_base == ((self.legacy_block >> 12) as u32 as u64) << 12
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
            if chain.len() != 2 {
                return;
            }
            let (req_addr, req_len, _, _) = chain[0];
            let (resp_addr, resp_len, _, _) = chain[1];
            let cmd_type = unsafe { core::ptr::read_volatile(req_addr as *const u32) };
            self.commands_seen.push(cmd_type);
            let _ = req_len;
            let resp_type = match cmd_type {
                cmd::GET_DISPLAY_INFO => {
                    let mut resp = [0u8; DISPLAY_INFO_LEN];
                    if self.display_form {
                        // Spec form: num_scanouts 1 at 24, entry at 32.
                        resp[24..28].copy_from_slice(&1u32.to_le_bytes());
                        resp[32..36].copy_from_slice(&0u32.to_le_bytes());
                        resp[36..40].copy_from_slice(&0u32.to_le_bytes());
                        resp[40..44].copy_from_slice(&self.display_w.to_le_bytes());
                        resp[44..48].copy_from_slice(&self.display_h.to_le_bytes());
                        resp[48..52].copy_from_slice(&1u32.to_le_bytes());
                    } else {
                        // QEMU form: entry at 24.
                        resp[24..28].copy_from_slice(&0u32.to_le_bytes());
                        resp[28..32].copy_from_slice(&0u32.to_le_bytes());
                        resp[32..36].copy_from_slice(&self.display_w.to_le_bytes());
                        resp[36..40].copy_from_slice(&self.display_h.to_le_bytes());
                        resp[40..44].copy_from_slice(&1u32.to_le_bytes());
                    }
                    let take = (resp_len as usize).min(DISPLAY_INFO_LEN);
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            resp.as_ptr(),
                            resp_addr as *mut u8,
                            take,
                        );
                    }
                    resp::OK_DISPLAY_INFO
                }
                _ => resp::OK_NODATA,
            };
            unsafe {
                core::ptr::write_volatile(resp_addr as *mut u32, resp_type);
            }
            let used_idx = unsafe { Self::guest_u16(self.used_addr + 2) };
            let used_slot = (used_idx as usize) % (QUEUE_SIZE as usize);
            let elem_at = self.used_addr + 4 + (used_slot * 8) as u64;
            unsafe {
                core::ptr::write_volatile(elem_at as *mut u32, head as u32);
                core::ptr::write_volatile((elem_at + 4) as *mut u32, resp_len);
                core::ptr::write_volatile((self.used_addr + 2) as *mut u16, used_idx + 1);
            }
        }
    }

    impl Mmio for SimVirtioGpu {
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
                reg::DEVICE_ID => VIRTIO_DEV_GPU,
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
                        self.set_legacy_block(block);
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

    #[test]
    fn init_runs_display_info_create_attach_scanout_flush() {
        let mut gpu = VirtioGpu::new(SimVirtioGpu::new()).expect("sim gpu brings up");
        assert_eq!((gpu.width(), gpu.height()), (1024, 768));
        assert_eq!(gpu.framebuffer().len(), 1024 * 768 * 4);
        assert_eq!(
            gpu.mmio_mut().commands_seen,
            alloc::vec![
                cmd::GET_DISPLAY_INFO,
                cmd::RESOURCE_CREATE_2D,
                cmd::RESOURCE_ATTACH_BACKING,
                cmd::SET_SCANOUT,
                cmd::RESOURCE_FLUSH,
            ]
        );
    }

    #[test]
    fn parse_display_info_reads_both_forms() {
        // Spec form.
        let mut resp = [0u8; DISPLAY_INFO_LEN];
        resp[24..28].copy_from_slice(&1u32.to_le_bytes());
        resp[40..44].copy_from_slice(&800u32.to_le_bytes());
        resp[44..48].copy_from_slice(&600u32.to_le_bytes());
        resp[48..52].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(parse_display_info(&resp), Some((800, 600)));
        // QEMU form.
        let mut resp = [0u8; DISPLAY_INFO_LEN];
        resp[32..36].copy_from_slice(&1024u32.to_le_bytes());
        resp[36..40].copy_from_slice(&768u32.to_le_bytes());
        resp[40..44].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(parse_display_info(&resp), Some((1024, 768)));
        // Disabled scanout: no geometry.
        let mut resp = [0u8; DISPLAY_INFO_LEN];
        resp[32..36].copy_from_slice(&1024u32.to_le_bytes());
        resp[36..40].copy_from_slice(&768u32.to_le_bytes());
        assert_eq!(parse_display_info(&resp), None);
        // Short response: no geometry.
        assert_eq!(parse_display_info(&[0u8; 100]), None);
    }

    #[test]
    fn blit_copies_pixels_and_flushes() {
        let mut gpu = VirtioGpu::new(SimVirtioGpu::new()).expect("sim gpu brings up");
        let px = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        gpu.blit(10, 20, 2, 1, &px).unwrap();
        let stride = 1024 * 4;
        let off = 20 * stride + 10 * 4;
        assert_eq!(&gpu.framebuffer()[off..off + 8], &px);
        assert!(gpu
            .mmio_mut()
            .commands_seen
            .contains(&cmd::TRANSFER_TO_HOST_2D));
        assert!(gpu.mmio_mut().commands_seen.contains(&cmd::RESOURCE_FLUSH));
    }

    #[test]
    fn blit_rejects_out_of_range_and_wrong_buffer() {
        let mut gpu = VirtioGpu::new(SimVirtioGpu::new()).expect("sim gpu brings up");
        let px = [0u8; 16];
        assert_eq!(
            gpu.blit(1023, 0, 2, 1, &px),
            Err(GpuError::OutOfRange)
        );
        assert_eq!(gpu.blit(0, 768, 1, 1, &px), Err(GpuError::OutOfRange));
        assert_eq!(gpu.blit(0, 0, 1, 1, &px), Err(GpuError::OutOfRange));
        assert_eq!(gpu.blit(0, 0, 0, 1, &[]), Err(GpuError::OutOfRange));
    }

    /// M7: the blit cap follows the display the device
    /// reported, not a magic 1024×768 — a full-screen blit at
    /// the reported size must pass, and an over-size blit must
    /// still fail cleanly.
    #[test]
    fn blit_max_pixels_follows_the_reported_display_size() {
        let gpu = VirtioGpu::new(SimVirtioGpu::new()).expect("sim gpu brings up");
        assert_eq!(gpu.blit_max_pixels(), 1024 * 768);
        let mut sim = SimVirtioGpu::new();
        sim.display_w = 1280;
        sim.display_h = 800;
        let gpu = VirtioGpu::new(sim).expect("sim gpu brings up");
        assert_eq!((gpu.width(), gpu.height()), (1280, 800));
        assert_eq!(gpu.blit_max_pixels(), 1280 * 800);
        assert_eq!(gpu.framebuffer().len(), 1280 * 800 * 4);
        let mut sim = SimVirtioGpu::new();
        sim.display_w = 800;
        sim.display_h = 600;
        let gpu = VirtioGpu::new(sim).expect("sim gpu brings up");
        assert_eq!(gpu.blit_max_pixels(), 800 * 600);
    }

    #[test]
    fn blit_full_screen_at_1280x800_passes() {
        let mut sim = SimVirtioGpu::new();
        sim.display_w = 1280;
        sim.display_h = 800;
        let mut gpu = VirtioGpu::new(sim).expect("sim gpu brings up");
        // A full 1280×800 frame: 1,024,000 px, 4,096,000 bytes —
        // the old 1024×768 cap rejected this with -EINVAL.
        let px = alloc::vec![0xABu8; 1280 * 800 * 4];
        gpu.blit(0, 0, 1280, 800, &px).unwrap();
        let fb = gpu.framebuffer();
        assert_eq!(fb.len(), 1280 * 800 * 4);
        assert_eq!(&fb[0..4], &[0xAB, 0xAB, 0xAB, 0xAB]);
        assert_eq!(&fb[fb.len() - 4..], &[0xAB, 0xAB, 0xAB, 0xAB]);
        assert!(gpu
            .mmio_mut()
            .commands_seen
            .contains(&cmd::TRANSFER_TO_HOST_2D));
        assert!(gpu.mmio_mut().commands_seen.contains(&cmd::RESOURCE_FLUSH));
    }

    #[test]
    fn blit_full_screen_1024x768_on_1280x800_passes() {
        // The compositor's actual first frame (its staging is a
        // fixed 1024×768) on the bigger display: top-left, the
        // rest of the screen stays black.
        let mut sim = SimVirtioGpu::new();
        sim.display_w = 1280;
        sim.display_h = 800;
        let mut gpu = VirtioGpu::new(sim).expect("sim gpu brings up");
        let px = alloc::vec![0x11u8; 1024 * 768 * 4];
        gpu.blit(0, 0, 1024, 768, &px).unwrap();
        let fb = gpu.framebuffer();
        assert_eq!(&fb[0..4], &[0x11, 0x11, 0x11, 0x11]);
        // Just past the blit's right edge (x=1024, y=0): black.
        assert_eq!(&fb[1024 * 4..1024 * 4 + 4], &[0, 0, 0, 0]);
        // Just past the blit's bottom edge (y=768, x=0): black.
        assert_eq!(&fb[768 * 1280 * 4..768 * 1280 * 4 + 4], &[0, 0, 0, 0]);
    }

    #[test]
    fn blit_over_the_display_size_still_fails() {
        let mut sim = SimVirtioGpu::new();
        sim.display_w = 1280;
        sim.display_h = 800;
        let mut gpu = VirtioGpu::new(sim).expect("sim gpu brings up");
        let px = alloc::vec![0u8; 1281 * 800 * 4];
        assert_eq!(
            gpu.blit(0, 0, 1281, 800, &px),
            Err(GpuError::OutOfRange)
        );
        // Exactly the cap's pixel count, but hanging off the
        // right edge: still out of range.
        let px = alloc::vec![0u8; 1280 * 800 * 4];
        assert_eq!(
            gpu.blit(1, 0, 1280, 800, &px),
            Err(GpuError::OutOfRange)
        );
    }

    #[test]
    fn blit_at_terminal_geometry_places_pixels() {
        // The terminal's surface rect (640, 60, 256×256) blitted
        // into the framebuffer: the pixels land at the right
        // offset and nothing leaks outside the rect.
        let mut gpu = VirtioGpu::new(SimVirtioGpu::new()).expect("sim gpu brings up");
        let mut px = alloc::vec![0u8; 256 * 256 * 4];
        px[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let last = 256 * 256 * 4 - 4;
        px[last..].copy_from_slice(&[0x55, 0x66, 0x77, 0x88]);
        gpu.blit(640, 60, 256, 256, &px).unwrap();
        let fb = gpu.framebuffer();
        let stride = 1024 * 4;
        let off = 60 * stride + 640 * 4;
        assert_eq!(&fb[off..off + 4], &[0x11, 0x22, 0x33, 0x44]);
        let last_off = (60 + 255) * stride + (640 + 255) * 4;
        assert_eq!(&fb[last_off..last_off + 4], &[0x55, 0x66, 0x77, 0x88]);
        // Just left of the rect (x=639, y=60): black.
        assert_eq!(&fb[60 * stride + 639 * 4..60 * stride + 639 * 4 + 4], &[0, 0, 0, 0]);
        // Just above the rect (x=640, y=59): black.
        assert_eq!(&fb[59 * stride + 640 * 4..59 * stride + 640 * 4 + 4], &[0, 0, 0, 0]);
    }

    #[test]
    fn dead_device_times_out() {
        let mut sim = SimVirtioGpu::new();
        sim.never_complete = true;
        match VirtioGpu::new(sim) {
            Err(GpuError::Transport(VirtioError::Timeout)) => {}
            Err(e) => panic!("expected Timeout, got {e:?}"),
            Ok(_) => panic!("expected Timeout, got a gpu"),
        }
    }
}
