//! Minimal flattened-device-tree reader (M4): find the
//! virtio-mmio nodes' `reg` base addresses.
//!
//! The kernel must NOT probe the virtio-mmio slot range
//! blindly: a slot the firmware did not create is not on the
//! bus, and reading its registers faults (LoadAccessFault) —
//! on the emulator that fault is not even delegated to S-mode,
//! so the boot dies before any handler runs (observed
//! 2026-12-08: the slot-4 probe at `0x10005000` killed the
//! boot). The DTB is the firmware's own list of what exists;
//! probe only that.
//!
//! A malformed or missing DTB yields zero nodes — a degraded
//! boot, never a panic or a fault. Every read is bounds-checked
//! against the blob's own `totalsize`.
//!
//! The DTB must be read while addresses are still physical:
//! the emulator's DTB sits inside the userspace carve-out
//! (`0x87f00000`), which `rustv_hal::vm::init` leaves unmapped, so the
//! caller parses it before enabling Sv39 and stashes the
//! result (see `devices::discover_dtb`).

/// Most virtio-mmio nodes any board here carries (QEMU virt
/// has 8, the emulator 4).
pub const MAX_VIRTIO_NODES: usize = 8;

/// FDT magic (big-endian).
const FDT_MAGIC: u32 = 0xd00d_feed;
/// Structure-block tokens.
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Largest DTB the parser will touch (a real one is a few KiB).
const FDT_MAX_SIZE: usize = 1 << 20;
/// Deepest nesting the walk tracks (real DTBs nest ~4 deep).
const FDT_MAX_DEPTH: usize = 16;

/// One open node: the cell sizes its children use, plus the
/// node's own pending `reg` address and whether it claims
/// `compatible = "virtio,mmio"`. The `reg` is committed at
/// END_NODE, so the property order inside the node does not
/// matter (`reg` may come before or after `compatible`).
#[derive(Clone, Copy)]
struct Frame {
    child_addr_cells: u32,
    child_size_cells: u32,
    pending_reg: Option<u64>,
    is_virtio: bool,
}

fn be32(blob: &[u8], off: usize) -> Option<u32> {
    let b = blob.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// True when the property name at `off_strings + nameoff`
/// equals `want` (a NUL-terminated comparison, no allocation).
fn name_eq(blob: &[u8], off_strings: usize, nameoff: u32, want: &[u8]) -> bool {
    let start = match off_strings.checked_add(nameoff as usize) {
        Some(s) if s < blob.len() => s,
        _ => return false,
    };
    let mut i = 0;
    loop {
        let b = match blob.get(start + i) {
            Some(&b) => b,
            None => return false,
        };
        if i == want.len() {
            return b == 0;
        }
        if b != want[i] {
            return false;
        }
        i += 1;
    }
}

/// True when the `compatible` value (a run of NUL-terminated
/// strings) contains `want` as one whole string.
fn compatible_has(value: &[u8], want: &[u8]) -> bool {
    let mut i = 0;
    while i < value.len() {
        let mut j = i;
        while j < value.len() && value[j] != 0 {
            j += 1;
        }
        if &value[i..j] == want {
            return true;
        }
        i = j + 1;
    }
    false
}

/// The `reg` base addresses of every `compatible =
/// "virtio,mmio"` node in the DTB at `dtb_addr` (in DTB order),
/// up to `MAX_VIRTIO_NODES`, written into `out`. Returns how
/// many were written. `0` when the address is 0, the magic is
/// wrong, or the tree is malformed.
///
/// # Trust boundary (caller contract)
///
/// `dtb_addr` must be the DTB address the firmware handed the
/// kernel (the `a1` handoff at boot — 0 when the firmware
/// passed no DTB), or 0. The header reads below touch the
/// first 8 bytes at that address, and the parser only ever
/// reads within `totalsize` after the header validates (magic
/// + totalsize in range).
///
/// The kernel upholds this by construction:
/// `devices::discover_dtb` is called once at boot with the raw
/// handoff value and never with an arbitrary integer. Passing
/// any other address is a kernel bug, not a HAL bug — the
/// reads may fault.
pub fn virtio_mmio_bases(dtb_addr: usize, out: &mut [u64; MAX_VIRTIO_NODES]) -> usize {
    if dtb_addr == 0 {
        return 0;
    }
    let dtb = dtb_addr as *const u8;
    // Header fields, read unaligned: the blob base is page
    // aligned in practice, but the spec does not promise it.
    // SAFETY: the caller contract above — `dtb_addr` is the
    // firmware's DTB address (or 0, handled above), so the
    // first 8 bytes are readable; `read_unaligned` needs no
    // alignment.
    let magic = u32::from_be_bytes(unsafe { core::ptr::read_unaligned(dtb as *const [u8; 4]) });
    if magic != FDT_MAGIC {
        return 0;
    }
    // SAFETY: as above — the totalsize field is the next 4
    // bytes of the same header.
    let totalsize =
        u32::from_be_bytes(unsafe { core::ptr::read_unaligned(dtb.add(4) as *const [u8; 4]) })
            as usize;
    if !(40..=FDT_MAX_SIZE).contains(&totalsize) {
        return 0;
    }
    // SAFETY: the header validated (magic + totalsize in
    // range), so the caller contract gives a readable blob of
    // `totalsize` bytes at `dtb`; every access below is
    // bounds-checked against this slice.
    let blob = unsafe { core::slice::from_raw_parts(dtb, totalsize) };
    let off_struct = match be32(blob, 8) {
        Some(o) if (o as usize) < totalsize => o as usize,
        _ => return 0,
    };
    let off_strings = match be32(blob, 12) {
        Some(o) if (o as usize) < totalsize => o as usize,
        _ => return 0,
    };
    let mut pos = off_struct;
    let mut depth = 0usize;
    let mut stack = [Frame {
        child_addr_cells: 2,
        child_size_cells: 1,
        pending_reg: None,
        is_virtio: false,
    }; FDT_MAX_DEPTH];
    let mut count = 0usize;
    loop {
        let token = match be32(blob, pos) {
            Some(t) => t,
            None => return count,
        };
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                if depth >= FDT_MAX_DEPTH {
                    return count;
                }
                // Node name: NUL-terminated, padded to 4.
                let mut end = pos;
                while end < totalsize && blob[end] != 0 {
                    end += 1;
                }
                if end >= totalsize {
                    return count;
                }
                pos = (end + 1).div_ceil(4) * 4;
                // Inherit the parent's child-cell sizes (the
                // root inherits the spec defaults, 2 and 1).
                let parent = if depth == 0 {
                    stack[0]
                } else {
                    stack[depth - 1]
                };
                stack[depth] = Frame {
                    child_addr_cells: parent.child_addr_cells,
                    child_size_cells: parent.child_size_cells,
                    pending_reg: None,
                    is_virtio: false,
                };
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return count;
                }
                depth -= 1;
                let frame = stack[depth];
                if frame.is_virtio {
                    if let Some(reg) = frame.pending_reg {
                        if count < MAX_VIRTIO_NODES {
                            out[count] = reg;
                            count += 1;
                        }
                    }
                }
            }
            FDT_PROP => {
                let len = match be32(blob, pos) {
                    Some(l) => l as usize,
                    None => return count,
                };
                let nameoff = match be32(blob, pos + 4) {
                    Some(n) => n,
                    None => return count,
                };
                let val_off = pos + 8;
                let value = match blob.get(val_off..val_off + len) {
                    Some(v) => v,
                    None => return count,
                };
                pos = (val_off + len).div_ceil(4) * 4;
                if depth == 0 {
                    continue;
                }
                // The parent's cell sizes (for the `reg` read
                // below) are copied out before the frame borrow:
                // the borrow checker will not let one borrow of
                // `stack` overlap another.
                let parent_addr_cells = if depth >= 2 {
                    stack[depth - 2].child_addr_cells
                } else {
                    2
                };
                let frame = &mut stack[depth - 1];
                if name_eq(blob, off_strings, nameoff, b"#address-cells") {
                    if len == 4 {
                        if let Some(v) = be32(blob, val_off) {
                            frame.child_addr_cells = v;
                        }
                    }
                } else if name_eq(blob, off_strings, nameoff, b"#size-cells") {
                    if len == 4 {
                        if let Some(v) = be32(blob, val_off) {
                            frame.child_size_cells = v;
                        }
                    }
                } else if name_eq(blob, off_strings, nameoff, b"compatible") {
                    if compatible_has(value, b"virtio,mmio") {
                        frame.is_virtio = true;
                    }
                } else if name_eq(blob, off_strings, nameoff, b"reg") {
                    // The address is read with the PARENT's
                    // cell sizes (the root's children use the
                    // defaults when there is no parent frame).
                    let addr_cells = parent_addr_cells;
                    let need = (addr_cells as usize) * 4;
                    if len >= need && (addr_cells == 1 || addr_cells == 2) {
                        let mut addr: u64 = 0;
                        for i in 0..addr_cells as usize {
                            if let Some(w) = be32(blob, val_off + i * 4) {
                                addr = (addr << 32) | w as u64;
                            }
                        }
                        frame.pending_reg = Some(addr);
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => return count,
            _ => return count,
        }
    }
}

/// The `memory` node's first `reg` entry: `(base, size)`.
///
/// The DTB's `memory` node is the firmware's own statement of
/// how much RAM the machine has — the kernel must read it
/// instead of assuming a size (M7 assumed 1 GiB and died on a
/// 128 MiB machine: the seat program's slot base `0x88000000`
/// was the first byte past RAM). A node matches when its name
/// starts with `memory` (the usual `memory@80000000`) or its
/// `device_type` is `"memory"`. The first `reg` pair wins; a
/// node with no `reg`, a 0 address, a bad magic, or a
/// malformed tree yields `None`.
///
/// # Trust boundary (caller contract)
///
/// Same contract as `virtio_mmio_bases`: `dtb_addr` must be
/// the firmware's DTB address (the `a1` handoff at boot), or
/// 0. The header reads below touch the first 8 bytes at that
/// address, and the parser only ever reads within `totalsize`
/// after the header validates (magic + totalsize in range).
pub fn memory_region(dtb_addr: usize) -> Option<(u64, u64)> {
    if dtb_addr == 0 {
        return None;
    }
    let dtb = dtb_addr as *const u8;
    // SAFETY: the caller contract above — `dtb_addr` is the
    // firmware's DTB address (or 0, handled above), so the
    // first 8 bytes are readable; `read_unaligned` needs no
    // alignment.
    let magic = u32::from_be_bytes(unsafe { core::ptr::read_unaligned(dtb as *const [u8; 4]) });
    if magic != FDT_MAGIC {
        return None;
    }
    // SAFETY: as above — the totalsize field is the next 4
    // bytes of the same header.
    let totalsize =
        u32::from_be_bytes(unsafe { core::ptr::read_unaligned(dtb.add(4) as *const [u8; 4]) })
            as usize;
    if !(40..=FDT_MAX_SIZE).contains(&totalsize) {
        return None;
    }
    // SAFETY: the header validated (magic + totalsize in
    // range), so the caller contract gives a readable blob of
    // `totalsize` bytes at `dtb`; every access below is
    // bounds-checked against this slice.
    let blob = unsafe { core::slice::from_raw_parts(dtb, totalsize) };
    let off_struct = be32(blob, 8).filter(|&o| (o as usize) < totalsize)? as usize;
    let off_strings = be32(blob, 12).filter(|&o| (o as usize) < totalsize)? as usize;
    let mut pos = off_struct;
    let mut depth = 0usize;
    let mut stack = [MemFrame {
        child_addr_cells: 2,
        child_size_cells: 1,
        is_memory: false,
        pending_reg: None,
    }; FDT_MAX_DEPTH];
    loop {
        let token = be32(blob, pos)?;
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                if depth >= FDT_MAX_DEPTH {
                    return None;
                }
                // Node name: NUL-terminated, padded to 4.
                let mut end = pos;
                while end < totalsize && blob[end] != 0 {
                    end += 1;
                }
                if end >= totalsize {
                    return None;
                }
                // `memory@80000000` (or a bare `memory`).
                let name = &blob[pos..end];
                let name_is_memory = name.len() >= 6
                    && &name[..6] == b"memory"
                    && (name.len() == 6 || name[6] == b'@');
                pos = (end + 1).div_ceil(4) * 4;
                // Inherit the parent's child-cell sizes (the
                // root inherits the spec defaults, 2 and 1).
                let parent = if depth == 0 {
                    stack[0]
                } else {
                    stack[depth - 1]
                };
                stack[depth] = MemFrame {
                    child_addr_cells: parent.child_addr_cells,
                    child_size_cells: parent.child_size_cells,
                    is_memory: name_is_memory,
                    pending_reg: None,
                };
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                let frame = stack[depth];
                // The first memory node with a `reg` wins; a
                // memory node without one is skipped, not fatal
                // — a later node may carry the range.
                if frame.is_memory {
                    if let Some(reg) = frame.pending_reg {
                        return Some(reg);
                    }
                }
            }
            FDT_PROP => {
                let len = be32(blob, pos)? as usize;
                let nameoff = be32(blob, pos + 4)?;
                let val_off = pos + 8;
                let value = blob.get(val_off..val_off + len)?;
                pos = (val_off + len).div_ceil(4) * 4;
                if depth == 0 {
                    continue;
                }
                // The parent's cell sizes (for the `reg` read
                // below) are copied out before the frame borrow.
                let parent_addr_cells = if depth >= 2 {
                    stack[depth - 2].child_addr_cells
                } else {
                    2
                };
                let parent_size_cells = if depth >= 2 {
                    stack[depth - 2].child_size_cells
                } else {
                    2
                };
                let frame = &mut stack[depth - 1];
                if name_eq(blob, off_strings, nameoff, b"#address-cells") {
                    if len == 4 {
                        if let Some(v) = be32(blob, val_off) {
                            frame.child_addr_cells = v;
                        }
                    }
                } else if name_eq(blob, off_strings, nameoff, b"#size-cells") {
                    if len == 4 {
                        if let Some(v) = be32(blob, val_off) {
                            frame.child_size_cells = v;
                        }
                    }
                } else if name_eq(blob, off_strings, nameoff, b"device_type") {
                    if compatible_has(value, b"memory") {
                        frame.is_memory = true;
                    }
                } else if name_eq(blob, off_strings, nameoff, b"reg") {
                    // The first (address, size) pair, read with
                    // the PARENT's cell sizes (the root's
                    // children use the defaults when there is no
                    // parent frame). Later pairs (a second RAM
                    // bank) are ignored — both firmwares here
                    // describe one contiguous range.
                    let need = ((parent_addr_cells + parent_size_cells) as usize) * 4;
                    if len >= need
                        && (1..=2).contains(&parent_addr_cells)
                        && (1..=2).contains(&parent_size_cells)
                    {
                        let mut addr: u64 = 0;
                        for i in 0..parent_addr_cells as usize {
                            if let Some(w) = be32(blob, val_off + i * 4) {
                                addr = (addr << 32) | w as u64;
                            }
                        }
                        let mut size: u64 = 0;
                        for i in 0..parent_size_cells as usize {
                            if let Some(w) =
                                be32(blob, val_off + (parent_addr_cells as usize + i) * 4)
                            {
                                size = (size << 32) | w as u64;
                            }
                        }
                        frame.pending_reg = Some((addr, size));
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => return None,
            _ => return None,
        }
    }
}

/// One open node for the memory walk: the cell sizes its
/// children use, whether it claims to be a memory node, and
/// its pending first `reg` pair. The `reg` is committed at
/// END_NODE, so the property order inside the node does not
/// matter.
#[derive(Clone, Copy)]
struct MemFrame {
    child_addr_cells: u32,
    child_size_cells: u32,
    is_memory: bool,
    pending_reg: Option<(u64, u64)>,
}

/// The DTB blob's own `totalsize` (the `[dtb, dtb + totalsize)`
/// range the kernel may read), or `None` for a 0 address, a
/// bad magic, or an out-of-range size. Used for the fit check's
/// DTB-overlap test.
///
/// # Trust boundary (caller contract)
///
/// Same contract as `virtio_mmio_bases`: `dtb_addr` must be
/// the firmware's DTB address, or 0; only the header's first
/// 8 bytes are read.
pub fn blob_size(dtb_addr: usize) -> Option<usize> {
    if dtb_addr == 0 {
        return None;
    }
    let dtb = dtb_addr as *const u8;
    // SAFETY: the caller contract above — `dtb_addr` is the
    // firmware's DTB address (or 0, handled above), so the
    // first 8 bytes are readable; `read_unaligned` needs no
    // alignment.
    let magic = u32::from_be_bytes(unsafe { core::ptr::read_unaligned(dtb as *const [u8; 4]) });
    if magic != FDT_MAGIC {
        return None;
    }
    // SAFETY: as above — the totalsize field is the next 4
    // bytes of the same header.
    let totalsize =
        u32::from_be_bytes(unsafe { core::ptr::read_unaligned(dtb.add(4) as *const [u8; 4]) })
            as usize;
    if (40..=FDT_MAX_SIZE).contains(&totalsize) {
        Some(totalsize)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// A tiny FDT builder (test only): assembles a header,
    /// a structure block, and a strings block.
    struct Builder {
        structure: Vec<u8>,
        strings: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Self {
                structure: Vec::new(),
                strings: Vec::new(),
            }
        }

        fn begin_node(&mut self, name: &str) {
            self.structure
                .extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            self.structure.extend_from_slice(name.as_bytes());
            self.structure.push(0);
            while self.structure.len() % 4 != 0 {
                self.structure.push(0);
            }
        }

        fn end_node(&mut self) {
            self.structure
                .extend_from_slice(&FDT_END_NODE.to_be_bytes());
        }

        fn prop(&mut self, name: &str, value: &[u8]) {
            // Intern the name (a fresh copy each time keeps the
            // builder simple; the parser only needs the offset
            // to resolve).
            let nameoff = self.strings.len() as u32;
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            self.structure.extend_from_slice(&FDT_PROP.to_be_bytes());
            self.structure
                .extend_from_slice(&(value.len() as u32).to_be_bytes());
            self.structure.extend_from_slice(&nameoff.to_be_bytes());
            self.structure.extend_from_slice(value);
            while self.structure.len() % 4 != 0 {
                self.structure.push(0);
            }
        }

        fn prop_u32(&mut self, name: &str, vals: &[u32]) {
            let mut v = Vec::new();
            for w in vals {
                v.extend_from_slice(&w.to_be_bytes());
            }
            self.prop(name, &v);
        }

        fn prop_str(&mut self, name: &str, s: &str) {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            self.prop(name, &v);
        }

        fn build(mut self) -> Vec<u8> {
            self.structure.extend_from_slice(&FDT_END.to_be_bytes());
            let off_struct = 40usize;
            let off_strings = off_struct + self.structure.len();
            let totalsize = off_strings + self.strings.len();
            let mut blob = Vec::with_capacity(totalsize);
            blob.extend_from_slice(&FDT_MAGIC.to_be_bytes());
            blob.extend_from_slice(&(totalsize as u32).to_be_bytes());
            blob.extend_from_slice(&(off_struct as u32).to_be_bytes());
            blob.extend_from_slice(&(off_strings as u32).to_be_bytes());
            blob.extend_from_slice(&16u32.to_be_bytes()); // off_mem_rsvmap
            blob.extend_from_slice(&17u32.to_be_bytes()); // version
            blob.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
            blob.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
            blob.extend_from_slice(&(self.strings.len() as u32).to_be_bytes());
            blob.extend_from_slice(&(self.structure.len() as u32).to_be_bytes());
            blob.extend_from_slice(&self.structure);
            blob.extend_from_slice(&self.strings);
            blob
        }
    }

    /// The emulator/QEMU shape: root with 2/2 cells, a `soc`
    /// node, virtio nodes under it.
    fn emulator_shaped() -> Vec<u8> {
        let mut b = Builder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", &[2]);
        b.prop_u32("#size-cells", &[2]);
        b.prop_str("compatible", "rv64emu,virt");
        b.begin_node("soc");
        b.prop_u32("#address-cells", &[2]);
        b.prop_u32("#size-cells", &[2]);
        b.prop_str("compatible", "simple-bus");
        b.begin_node("virtio@10001000");
        b.prop_str("compatible", "virtio,mmio");
        b.prop_u32("reg", &[0, 0x1000_1000, 0, 0x1000]);
        b.prop_u32("interrupts", &[1]);
        b.end_node();
        b.begin_node("virtio@10002000");
        b.prop_str("compatible", "virtio,mmio");
        b.prop_u32("reg", &[0, 0x1000_2000, 0, 0x1000]);
        b.prop_u32("interrupts", &[2]);
        b.end_node();
        b.begin_node("virtio@10003000");
        b.prop_str("compatible", "virtio,mmio");
        b.prop_u32("reg", &[0, 0x1000_3000, 0, 0x1000]);
        b.prop_u32("interrupts", &[3]);
        b.end_node();
        b.begin_node("uart@10000000");
        b.prop_str("compatible", "ns16550a");
        b.prop_u32("reg", &[0, 0x1000_0000, 0, 0x100]);
        b.end_node();
        b.end_node(); // soc
        b.end_node(); // root
        b.build()
    }

    #[test]
    fn finds_virtio_nodes_in_dtb_order() {
        let blob = emulator_shaped();
        let mut out = [0u64; MAX_VIRTIO_NODES];
        let n = virtio_mmio_bases(blob.as_ptr() as usize, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out[..3], [0x1000_1000, 0x1000_2000, 0x1000_3000]);
    }

    #[test]
    fn reg_before_compatible_still_found() {
        // Property order inside a node must not matter: the
        // reg is committed at END_NODE, not at PROP time.
        let mut b = Builder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", &[2]);
        b.prop_u32("#size-cells", &[2]);
        b.begin_node("virtio@10001000");
        b.prop_u32("reg", &[0, 0x1000_1000, 0, 0x1000]);
        b.prop_str("compatible", "virtio,mmio");
        b.end_node();
        b.end_node();
        let blob = b.build();
        let mut out = [0u64; MAX_VIRTIO_NODES];
        assert_eq!(virtio_mmio_bases(blob.as_ptr() as usize, &mut out), 1);
        assert_eq!(out[0], 0x1000_1000);
    }

    #[test]
    fn malformed_dtb_yields_zero() {
        // 0 is the documented "no DTB" input; the mutated
        // blobs stay live allocations.
        assert_eq!(virtio_mmio_bases(0, &mut [0u64; 8]), 0);
        let mut blob = emulator_shaped();
        blob[0] = 0; // bad magic
        assert_eq!(virtio_mmio_bases(blob.as_ptr() as usize, &mut [0u64; 8]), 0);
        let mut blob = emulator_shaped();
        blob[8] = 0xFF; // off_dt_struct past the end
        blob[9] = 0xFF;
        blob[10] = 0xFF;
        blob[11] = 0xFF;
        assert_eq!(virtio_mmio_bases(blob.as_ptr() as usize, &mut [0u64; 8]), 0);
    }

    /// A DTB with a memory node at the root: 2 address/size
    /// cells, 128 MiB at 0x80000000 (the emulator's shape).
    fn memory_shaped(size: u64) -> Vec<u8> {
        let mut b = Builder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", &[2]);
        b.prop_u32("#size-cells", &[2]);
        b.begin_node("memory@80000000");
        b.prop_str("device_type", "memory");
        b.prop_u32("reg", &[0, 0x8000_0000, (size >> 32) as u32, size as u32]);
        b.end_node();
        b.end_node();
        b.build()
    }

    #[test]
    fn memory_region_reads_the_emulator_shape() {
        let blob = memory_shaped(128 * 1024 * 1024);
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(
            memory_region(blob.as_ptr() as usize),
            Some((0x8000_0000, 128 * 1024 * 1024))
        );
    }

    #[test]
    fn memory_region_reads_the_qemu_shape() {
        let blob = memory_shaped(512 * 1024 * 1024);
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(
            memory_region(blob.as_ptr() as usize),
            Some((0x8000_0000, 512 * 1024 * 1024))
        );
    }

    #[test]
    fn memory_region_matches_by_name_without_device_type() {
        // The name alone (`memory@...`) is enough — the
        // device_type is a second signal, not a requirement.
        let mut b = Builder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", &[2]);
        b.prop_u32("#size-cells", &[2]);
        b.begin_node("memory@80000000");
        b.prop_u32("reg", &[0, 0x8000_0000, 0, 0x0800_0000]);
        b.end_node();
        b.end_node();
        let blob = b.build();
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(
            memory_region(blob.as_ptr() as usize),
            Some((0x8000_0000, 0x0800_0000))
        );
    }

    #[test]
    fn memory_region_reads_one_cell_sizes() {
        // A 32-bit-only DTB: 1 address cell, 1 size cell.
        let mut b = Builder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", &[1]);
        b.prop_u32("#size-cells", &[1]);
        b.begin_node("memory@80000000");
        b.prop_str("device_type", "memory");
        b.prop_u32("reg", &[0x8000_0000, 0x0800_0000]);
        b.end_node();
        b.end_node();
        let blob = b.build();
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(
            memory_region(blob.as_ptr() as usize),
            Some((0x8000_0000, 0x0800_0000))
        );
    }

    #[test]
    fn memory_region_missing_or_regless_yields_none() {
        // No memory node at all (the virtio-only shape).
        let blob = emulator_shaped();
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(memory_region(blob.as_ptr() as usize), None);
        // A memory node with no `reg` is skipped, not fatal.
        let mut b = Builder::new();
        b.begin_node("");
        b.prop_u32("#address-cells", &[2]);
        b.prop_u32("#size-cells", &[2]);
        b.begin_node("memory@80000000");
        b.prop_str("device_type", "memory");
        b.end_node();
        b.end_node();
        let blob = b.build();
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(memory_region(blob.as_ptr() as usize), None);
        // SAFETY: null is the documented "no DTB" input.
        assert_eq!(memory_region(0), None);
    }

    #[test]
    fn blob_size_reports_totalsize() {
        let blob = emulator_shaped();
        // SAFETY: `blob` is a live, well-formed test DTB.
        assert_eq!(blob_size(blob.as_ptr() as usize), Some(blob.len()));
        // SAFETY: null is the documented "no DTB" input.
        assert_eq!(blob_size(0), None);
        let mut bad = emulator_shaped();
        bad[0] = 0; // bad magic
        assert_eq!(blob_size(bad.as_ptr() as usize), None);
    }
}
