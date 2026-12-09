//! Device bring-up (M4): start every virtio-mmio device the
//! DTB names, in the order the old tree's kernel does.
//!
//! Discovery is DTB-based, never a blind slot scan: the DTB is
//! the firmware's own list of what exists, and a slot it does
//! not list is not on the bus — reading its registers faults
//! (on the emulator the fault is not even delegated to S-mode,
//! so a blind probe of slot 4 killed the boot). The DTB is
//! parsed before Sv39 goes live (`discover_dtb`, called from
//! `rustv_kernel_main` before `vm::init`); `init_all` probes
//! only the stashed bases, in DTB order. "Slot `i`" below is
//! the DTB order index, and IRQ for slot `i` is `1 + i` — the
//! DTB lists the nodes in address order with matching
//! `interrupts` values on both QEMU and the emulator.
//!
//! Bring-up order: block first (the disk is the critical path —
//! the mount and the fs self-test run here, before userspace),
//! then GPU, input, net. A device that fails to come up prints
//! its error and the boot continues without it — no disk is a
//! degraded boot (init/sh/hello still run from their embedded
//! ELFs), not a dead one. The GPU is kept behind `with_gpu`
//! for the surface layer; the input devices stay in a list for
//! the IRQ drain; the net device is kept for later TX/RX work.
//!
//! The IRQ drain (`on_virtio_irq`) is called from the PLIC
//! handler for IRQs 1..8: it drains completed input events into
//! the kernel event queue. Block/GPU/net are polled, so their
//! IRQs need no service here (just the PLIC complete, which the
//! handler does).
//!
//! M5 locking: the device statics were plain `static mut`
//! under the single-hart SIE-off discipline. Once tasks spread
//! across harts, the GPU (via `fb_blit`), the input list (via
//! `drain_input` from any hart's `input_poll` and from the
//! PLIC handler), and the net device are all reachable from
//! more than one hart, so each is behind its own spinlock.
//! Lock order: the input-devices lock nests under nothing and
//! the event-queue lock nests under it (`drain_input` pushes
//! into the queue); the GPU and net locks are leaves.

extern crate alloc;

use alloc::vec::Vec;

use crate::blk::VirtioBlkDisk;
use crate::dtb::{self, MAX_VIRTIO_NODES};
use crate::fs;
use crate::gpu::VirtioGpu;
use crate::net::VirtioNetDevice;
use crate::vinput::{self, InputEvent, VirtioInputDevice};
use crate::virtio::{PhysMmio, VirtioMmio, VIRTIO_DEV_BLK, VIRTIO_DEV_GPU, VIRTIO_DEV_INPUT, VIRTIO_DEV_NET, VIRTIO_SLOT_COUNT};

/// The GPU, once brought up (kept for the surface layer's
/// `fb_blit`).
static GPU: crate::heap::SpinLock<Option<VirtioGpu<PhysMmio>>> =
    crate::heap::SpinLock::new(None);

/// The net device, once brought up (kept for later TX/RX work).
static NET: crate::heap::SpinLock<Option<VirtioNetDevice<PhysMmio>>> =
    crate::heap::SpinLock::new(None);

/// The input devices, once brought up (drained by
/// `drain_input`).
static INPUT_DEVS: crate::heap::SpinLock<Vec<VirtioInputDevice<PhysMmio>>> =
    crate::heap::SpinLock::new(Vec::new());

/// The virtio-mmio bases from the DTB (see `discover_dtb`),
/// in DTB order.
static mut DTB_BASES: [u64; MAX_VIRTIO_NODES] = [0; MAX_VIRTIO_NODES];
/// How many entries of `DTB_BASES` are live.
static mut DTB_BASE_COUNT: usize = 0;

/// Parse the DTB at `dtb_ptr` (physical addresses still live)
/// and stash the virtio-mmio bases for `init_all`. Call before
/// `vm::init` enables Sv39 — afterwards the emulator's DTB is
/// unmapped (it sits inside the userspace carve-out). A DTB
/// with no virtio nodes stashes zero bases, and `init_all`
/// boots without devices.
pub fn discover_dtb(dtb_ptr: usize) {
    // SAFETY: boot path, SIE off; the stash is written here
    // and only read by `init_all` after this returns.
    unsafe {
        let count = dtb::virtio_mmio_bases(
            dtb_ptr as *const u8,
            &mut *core::ptr::addr_of_mut!(DTB_BASES),
        );
        *core::ptr::addr_of_mut!(DTB_BASE_COUNT) = count;
    }
}

/// True when a GPU was brought up.
pub fn has_gpu() -> bool {
    GPU.lock().is_some()
}

/// Run `f` with the GPU. `None` when no GPU was brought up (the
/// surface layer turns that into `-ENOSYS`).
pub fn with_gpu<R>(f: impl FnOnce(&mut VirtioGpu<PhysMmio>) -> R) -> Option<R> {
    GPU.lock().as_mut().map(f)
}

/// The net device's MAC address, if a net device was brought up.
pub fn net_mac() -> Option<[u8; 6]> {
    NET.lock().as_ref().map(|n| n.mac())
}

/// Format a MAC address as `xx:xx:xx:xx:xx:xx` (boot-line use).
fn fmt_mac(mac: [u8; 6]) -> alloc::string::String {
    alloc::format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Bring up every virtio-mmio device the DTB named. Prints one
/// line per device (or per failure) and a summary. Called at
/// boot, after the heap and the page tables are live, before
/// userspace loads — the disk mount happens here, so the fs
/// self-test's result is on the boot line before init spawns.
pub fn init_all() {
    // SAFETY: a plain read, with SIE off; the stash is written
    // by `discover_dtb` before this runs.
    let (bases, count) = unsafe {
        (
            *core::ptr::addr_of!(DTB_BASES),
            *core::ptr::addr_of!(DTB_BASE_COUNT),
        )
    };
    if count == 0 {
        crate::println!("virtio: no virtio-mmio nodes in DTB; booting without devices");
        return;
    }
    let mut found = 0;
    for (slot, &base) in bases[..count].iter().enumerate() {
        let base = base as usize;
        // SAFETY: the base came from the DTB's `reg` (a mapped
        // virtio-mmio block — see `vm.rs`); the probe only reads
        // the magic/version/device-id registers.
        let mut probe = unsafe { VirtioMmio::new(PhysMmio::new(base)) };
        let Some(device_id) = probe.probe_device_id() else {
            continue;
        };
        found += 1;
        match device_id {
            VIRTIO_DEV_BLK => init_blk(slot, base),
            VIRTIO_DEV_GPU => init_gpu(slot, base),
            VIRTIO_DEV_INPUT => init_input(slot, base),
            VIRTIO_DEV_NET => init_net(slot, base),
            other => {
                crate::println!("virtio: slot {}: unknown device id {}", slot, other);
            }
        }
    }
    if found == 0 {
        crate::println!("virtio: no devices found (no disk, no gpu, no input, no net)");
    }
}

/// Bring up the block device at `slot` and mount the rustfs
/// partition from it, then run the fs self-test.
fn init_blk(slot: usize, base: usize) {
    // SAFETY: the slot base is a mapped virtio-mmio block; the
    // driver owns the transport from here.
    let mmio = unsafe { PhysMmio::new(base) };
    match VirtioBlkDisk::new(mmio) {
        Ok(disk) => {
            let sectors = disk.sectors();
            crate::println!("virtio: slot {}: blk, {} sectors", slot, sectors);
            match fs::mount(disk) {
                Ok(part) => {
                    crate::println!(
                        "fs: mounted rustfs at LBA {}..{} ({} sectors)",
                        part.first_lba,
                        part.last_lba,
                        part.sectors()
                    );
                    let _ = fs::self_test();
                }
                Err(e) => {
                    crate::println!("fs: mount FAILED ({:?}); booting without a disk", e);
                }
            }
        }
        Err(e) => {
            crate::println!("virtio: slot {}: blk FAILED ({:?})", slot, e);
        }
    }
}

/// Bring up the GPU at `slot`.
fn init_gpu(slot: usize, base: usize) {
    // SAFETY: as in `init_blk`.
    let mmio = unsafe { PhysMmio::new(base) };
    match VirtioGpu::new(mmio) {
        Ok(gpu) => {
            let (w, h) = (gpu.width(), gpu.height());
            crate::println!("virtio: slot {}: gpu, {}x{} display", slot, w, h);
            *GPU.lock() = Some(gpu);
        }
        Err(e) => {
            crate::println!("virtio: slot {}: gpu FAILED ({:?})", slot, e);
        }
    }
}

/// Bring up the input device at `slot`, classify it, and keep it
/// for the IRQ drain.
fn init_input(slot: usize, base: usize) {
    // SAFETY: as in `init_blk`.
    let mmio = unsafe { PhysMmio::new(base) };
    match VirtioInputDevice::new(mmio) {
        Ok(dev) => {
            let kind = match dev.kind() {
                vinput::InputKind::Keyboard => "keyboard",
                vinput::InputKind::Mouse => "mouse",
                vinput::InputKind::Unknown => "unknown input",
            };
            crate::println!("virtio: slot {}: input ({})", slot, kind);
            INPUT_DEVS.lock().push(dev);
        }
        Err(e) => {
            crate::println!("virtio: slot {}: input FAILED ({:?})", slot, e);
        }
    }
}

/// Bring up the net device at `slot` and report its MAC.
fn init_net(slot: usize, base: usize) {
    // SAFETY: as in `init_blk`.
    let mmio = unsafe { PhysMmio::new(base) };
    match VirtioNetDevice::new(mmio) {
        Ok(dev) => {
            let mac = dev.mac();
            crate::println!("virtio: slot {}: net, mac {}", slot, fmt_mac(mac));
            *NET.lock() = Some(dev);
        }
        Err(e) => {
            crate::println!("virtio: slot {}: net FAILED ({:?})", slot, e);
        }
    }
}

/// Drain every input device's completed events into the kernel
/// event queue. Called from the PLIC IRQ handler (the QEMU path)
/// and from `input_poll` before it pops the queue. M5: the
/// list is behind a lock because either path may run on any
/// hart now; the event-queue lock nests under it (push only —
/// `push_events` never touches the device list).
pub fn drain_input() {
    let mut events: Vec<InputEvent> = Vec::new();
    let mut devs = INPUT_DEVS.lock();
    for dev in devs.iter_mut() {
        events.clear();
        dev.drain_into(&mut events);
        vinput::push_events(&events);
    }
}

/// The PLIC handler's virtio dispatch: IRQ `irq` (1..8, slot
/// `irq - 1`) fired. Input devices drain their completions
/// into the kernel event queue; block/GPU/net are polled, so
/// there is nothing to do for them here.
pub fn on_virtio_irq(irq: u32) {
    if (1..=VIRTIO_SLOT_COUNT as u32).contains(&irq) {
        drain_input();
    }
}
