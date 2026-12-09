//! Surfaces, the framebuffer takeover, focus, and the task
//! list (M4): the display syscalls' kernel side.
//!
//! The compositor is the one task that owns the display: it
//! calls `fb_takeover()` first (idempotent for the same pid,
//! `-EBUSY` for a second compositor, `-ENOSYS` with no display),
//! and after that the kernel stops mirroring console prints to
//! the display and only the registered compositor may `fb_blit`
//! or `surface_read`. The terminal and the compositor draw
//! through surfaces: `surface_submit` allocates (id 0) or
//! updates (the caller's own id) a surface of at most 256×256
//! pixels, `surface_read` lets the compositor read one back
//! (header + pixels), `surface_destroy` frees it. Focus is one
//! pid (`focus_set`, 0 clears it) — the input routing in
//! `vinput.rs` reads it. `task_list` enumerates the live tasks
//! for the compositor's panel.
//!
//! All state lives in one `DisplayState` behind a spinlock
//! (M5): the display syscalls run in trap context on any hart
//! once tasks spread, so plain `static mut` is a data race.
//! The lock is a leaf — the only call made while holding it is
//! the heap allocation for a surface's pixels, and the heap
//! lock never takes another lock. `fb_blit` deliberately does
//! NOT hold it across the GPU call (see below): the takeover
//! check and the blit are two steps, and a compositor switch
//! between them can only land one frame from the old
//! compositor, which is benign.
//!
//! Surface pixels are heap `Vec`s (at most 256 KiB each, 8
//! surfaces max).

extern crate alloc;

use alloc::vec::Vec;

use crate::devices;
use crate::gpu::{GpuError, FB_BLIT_MAX_PIXELS};
use crate::tasks;

/// Syscall errnos this module returns (the dispatcher negates
/// them into `a0`).
pub const EPERM: i64 = 1;
pub const ESRCH: i64 = 3;
pub const EINVAL: i64 = 22;
pub const ENOSYS: i64 = 38;
pub const EBUSY: i64 = 16;
pub const EFBIG: i64 = 27;
pub const ENOSPC: i64 = 28;

/// Maximum surfaces in the pool (the old tree's bound).
pub const MAX_SURFACES: usize = 8;
/// Maximum surface width/height in pixels.
pub const MAX_SURFACE_W: u32 = 256;
pub const MAX_SURFACE_H: u32 = 256;
/// The surface-read header length in bytes: id, x, y, w, h, z,
/// pixel_len, owner (8 × u32).
pub const SURFACE_HEADER_LEN: usize = 32;
/// One task-list entry's length in bytes: pid u64 + name[16].
pub const TASK_INFO_LEN: usize = 24;
/// A task name's length in the task list (truncated, not
/// NUL-terminated when exactly 16 bytes).
pub const TASK_NAME_LEN: usize = 16;

/// Pack a blit rect (x, y, w, h) into one u64: x bits 0..12, y
/// 12..24, w 24..36, h 36..48 (the old tree's `pack_blit_rect`).
pub const fn pack_blit_rect(x: u32, y: u32, w: u32, h: u32) -> u64 {
    ((x & 0xfff) as u64)
        | (((y & 0xfff) as u64) << 12)
        | (((w & 0xfff) as u64) << 24)
        | (((h & 0xfff) as u64) << 36)
}

/// Unpack a blit rect.
pub const fn unpack_blit_rect(packed: u64) -> (u32, u32, u32, u32) {
    (
        (packed & 0xfff) as u32,
        ((packed >> 12) & 0xfff) as u32,
        ((packed >> 24) & 0xfff) as u32,
        ((packed >> 36) & 0xfff) as u32,
    )
}

/// Pack a surface geometry (x, y, w, h, z) into one u64: the
/// blit rect's fields plus z bits 48..56 (the old tree's
/// `pack_surface_geom`).
pub const fn pack_surface_geom(x: u32, y: u32, w: u32, h: u32, z: u32) -> u64 {
    pack_blit_rect(x, y, w, h) | (((z & 0xff) as u64) << 48)
}

/// Unpack a surface geometry.
pub const fn unpack_surface_geom(packed: u64) -> (u32, u32, u32, u32, u32) {
    let (x, y, w, h) = unpack_blit_rect(packed);
    (x, y, w, h, ((packed >> 48) & 0xff) as u32)
}

/// One surface: its id, its owner's pid, its geometry, and its
/// pixels (B8G8R8X8, `w` pixels per row).
pub struct Surface {
    pub id: u32,
    pub owner: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub z: u32,
    pub pixels: Vec<u8>,
}

/// The display state: the surface pool, the compositor's pid,
/// and the focused pid. One struct behind one lock (M5).
pub struct DisplayState {
    /// The surface pool: slot `i` holds surface id `i + 1`
    /// (ids are 1-based; 0 means "allocate one for me").
    surfaces: [Option<Surface>; MAX_SURFACES],
    /// The compositor's pid, once it has taken over the
    /// framebuffer. `None` until `fb_takeover` succeeds.
    takeover_pid: Option<u32>,
    /// The focused pid (0 = no focus: keyboard events go to
    /// any poller). Set by `focus_set`, read by the input
    /// routing.
    focus_pid: u32,
}

impl DisplayState {
    const fn new() -> Self {
        Self {
            surfaces: [None, None, None, None, None, None, None, None],
            takeover_pid: None,
            focus_pid: 0,
        }
    }
}

static DISPLAY: crate::heap::SpinLock<DisplayState> =
    crate::heap::SpinLock::new(DisplayState::new());

/// The compositor's pid, if one has taken over the framebuffer.
pub fn takeover_pid() -> Option<u32> {
    DISPLAY.lock().takeover_pid
}

/// The focused pid (0 = no focus).
pub fn focus_pid() -> u32 {
    DISPLAY.lock().focus_pid
}

/// `fb_takeover()` for `pid`: 0 on success (idempotent
/// re-takeover by the same pid), `-EBUSY` for a second
/// compositor, `-ENOSYS` with no display.
pub fn fb_takeover(pid: u32) -> Result<(), i64> {
    if !devices::has_gpu() {
        return Err(ENOSYS);
    }
    let mut display = DISPLAY.lock();
    match display.takeover_pid {
        Some(t) if t == pid => Ok(()),
        Some(_) => Err(EBUSY),
        None => {
            display.takeover_pid = Some(pid);
            Ok(())
        }
    }
}

/// `fb_blit(buf, len, packed_rect)` for `pid`: copy the Bgr
/// rect (4 bytes/pixel, caller stride == w) into the kernel
/// framebuffer at (x, y), and flush that rect. Compositor-only
/// (`-EPERM` otherwise); `-ENOSYS` with no display; a short
/// buffer, an out-of-screen rect, or a rect over
/// `FB_BLIT_MAX_PIXELS` is `-EINVAL`.
pub fn fb_blit(pid: u32, pixels: &[u8], packed_rect: u64) -> Result<(), i64> {
    if takeover_pid() != Some(pid) {
        return Err(EPERM);
    }
    let (x, y, w, h) = unpack_blit_rect(packed_rect);
    if (w as u64) * (h as u64) > FB_BLIT_MAX_PIXELS {
        return Err(EINVAL);
    }
    if pixels.len() != (w as usize) * (h as usize) * 4 {
        return Err(EINVAL);
    }
    devices::with_gpu(|gpu| gpu.blit(x, y, w, h, pixels))
        .ok_or(ENOSYS)?
        .map_err(|e| match e {
            GpuError::OutOfRange => EINVAL,
            _ => EINVAL,
        })
}

/// `surface_submit(id, packed_geom, buf)` for `pid`: id 0
/// allocates a new surface and returns its id; id != 0 updates
/// the caller's OWN surface. Pixels must be exactly `w*h*4`
/// bytes. `-EFBIG` for oversize geometry, `-ENOSPC` when the
/// pool is full, `-EPERM` for another task's id, `-ESRCH` for
/// an unknown id.
pub fn surface_submit(
    pid: u32,
    id: u32,
    packed_geom: u64,
    pixels: &[u8],
) -> Result<u32, i64> {
    let (x, y, w, h, z) = unpack_surface_geom(packed_geom);
    if w == 0 || h == 0 || w > MAX_SURFACE_W || h > MAX_SURFACE_H {
        return Err(EFBIG);
    }
    if pixels.len() != (w as usize) * (h as usize) * 4 {
        return Err(EINVAL);
    }
    let mut display = DISPLAY.lock();
    let surfaces = &mut display.surfaces;
    if id == 0 {
        let slot = match surfaces.iter().position(|s| s.is_none()) {
            Some(s) => s,
            None => return Err(ENOSPC),
        };
        let new_id = (slot + 1) as u32;
        surfaces[slot] = Some(Surface {
            id: new_id,
            owner: pid,
            x,
            y,
            w,
            h,
            z,
            pixels: pixels.to_vec(),
        });
        Ok(new_id)
    } else {
        let slot = (id as usize).checked_sub(1).ok_or(ESRCH)?;
        let Some(s) = surfaces.get_mut(slot).and_then(|s| s.as_mut()) else {
            return Err(ESRCH);
        };
        if s.owner != pid {
            return Err(EPERM);
        }
        s.x = x;
        s.y = y;
        s.w = w;
        s.h = h;
        s.z = z;
        s.pixels = pixels.to_vec();
        Ok(id)
    }
}

/// `surface_destroy(id)` for `pid`: the owner's own surface
/// only (`-EPERM` for another task's, `-ESRCH` for an unknown
/// id).
pub fn surface_destroy(pid: u32, id: u32) -> Result<(), i64> {
    let mut display = DISPLAY.lock();
    let surfaces = &mut display.surfaces;
    let slot = (id as usize).checked_sub(1).ok_or(ESRCH)?;
    let Some(s) = surfaces.get_mut(slot).and_then(|s| s.as_mut()) else {
        return Err(ESRCH);
    };
    if s.owner != pid {
        return Err(EPERM);
    }
    surfaces[slot] = None;
    Ok(())
}

/// `surface_read(id, buf)` for `pid`: the header (32 bytes: id,
/// x, y, w, h, z, pixel_len, owner) plus the pixels. An empty
/// buffer (a probe) returns the total bytes needed;
/// compositor-only (`-EPERM` otherwise); `-ESRCH` for an unknown
/// id, `-EINVAL` for a buffer too short to hold the header and
/// pixels.
pub fn surface_read(pid: u32, id: u32, buf: &mut [u8]) -> Result<usize, i64> {
    if takeover_pid() != Some(pid) {
        return Err(EPERM);
    }
    let display = DISPLAY.lock();
    let surfaces = &display.surfaces;
    let slot = (id as usize).checked_sub(1).ok_or(ESRCH)?;
    let Some(s) = surfaces.get(slot).and_then(|s| s.as_ref()) else {
        return Err(ESRCH);
    };
    let total = SURFACE_HEADER_LEN + s.pixels.len();
    if buf.is_empty() {
        return Ok(total);
    }
    if buf.len() < total {
        return Err(EINVAL);
    }
    buf[0..4].copy_from_slice(&s.id.to_le_bytes());
    buf[4..8].copy_from_slice(&s.x.to_le_bytes());
    buf[8..12].copy_from_slice(&s.y.to_le_bytes());
    buf[12..16].copy_from_slice(&s.w.to_le_bytes());
    buf[16..20].copy_from_slice(&s.h.to_le_bytes());
    buf[20..24].copy_from_slice(&s.z.to_le_bytes());
    buf[24..28].copy_from_slice(&(s.pixels.len() as u32).to_le_bytes());
    buf[28..32].copy_from_slice(&s.owner.to_le_bytes());
    buf[SURFACE_HEADER_LEN..total].copy_from_slice(&s.pixels);
    Ok(total)
}

/// `focus_set(target)` for `pid`: 0 on success, `-ESRCH` for an
/// unknown pid; pid 0 clears the focus (keyboard delivery goes
/// back to any poller). The target must be a live task on any
/// hart (M5: the directory answers that — the old per-hart
/// check rejected a live task on another hart).
pub fn focus_set(target: u32) -> Result<(), i64> {
    if target == 0 {
        DISPLAY.lock().focus_pid = 0;
        return Ok(());
    }
    if !tasks::is_live_pid_any(target) {
        return Err(ESRCH);
    }
    DISPLAY.lock().focus_pid = target;
    Ok(())
}

/// `task_list(buf, len)`: `TaskInfo` entries (pid u64 + name
/// [u8; 16] = 24 bytes), in pid order, up to `len / 24` entries.
/// Returns the ENTRY count (the caller indexes `buf[..n]` as
/// entries). A buffer holding no whole entry returns 0, never
/// an error.
pub fn task_list(buf: &mut [u8]) -> usize {
    let capacity = buf.len() / TASK_INFO_LEN;
    let mut count = 0;
    // Pid order across harts, from the global directory — the
    // M4 version iterated the per-hart schedulers directly,
    // which is a data race once tasks spread across harts.
    let entries = tasks::task_list_entries();
    for (pid, name) in entries {
        if count >= capacity {
            break;
        }
        let off = count * TASK_INFO_LEN;
        buf[off..off + 8].copy_from_slice(&(pid as u64).to_le_bytes());
        buf[off + 8..off + TASK_INFO_LEN].copy_from_slice(&name);
        count += 1;
    }
    // The ENTRY count, not the byte count: the compositor
    // indexes `buf[..n]` as entries, so a byte count (96 for
    // 4 entries) panics its panel refresh (observed 2026-12-08:
    // `range end index 96 out of range for slice of length 16`).
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialize the tests that mutate the global surface pool:
    /// the test harness runs tests in parallel threads, and two
    /// pool tests racing would see each other's allocations.
    static TEST_LOCK: crate::heap::SpinLock<()> = crate::heap::SpinLock::new(());

    #[test]
    fn pack_unpack_blit_rect_roundtrips() {
        assert_eq!(pack_blit_rect(10, 20, 30, 40), 0x28_01e_014_00a);
        assert_eq!(unpack_blit_rect(pack_blit_rect(10, 20, 30, 40)), (10, 20, 30, 40));
        assert_eq!(unpack_blit_rect(pack_blit_rect(4095, 4095, 4095, 4095)), (4095, 4095, 4095, 4095));
    }

    #[test]
    fn pack_unpack_surface_geom_roundtrips() {
        let packed = pack_surface_geom(640, 60, 256, 256, 1);
        assert_eq!(unpack_surface_geom(packed), (640, 60, 256, 256, 1));
    }

    #[test]
    fn surface_submit_allocates_updates_and_enforces_ownership() {
        let _g = TEST_LOCK.lock();
        let px = [0u8; 4];
        let geom = pack_surface_geom(0, 0, 1, 1, 0);
        let id = surface_submit(4, 0, geom, &px).unwrap();
        assert_eq!(id, 1);
        // Another task cannot update it.
        assert_eq!(surface_submit(5, id, geom, &px), Err(EPERM));
        // The owner can.
        assert_eq!(surface_submit(4, id, geom, &px), Ok(id));
        // Unknown id.
        assert_eq!(surface_submit(4, 99, geom, &px), Err(ESRCH));
        // Oversize geometry.
        let big = pack_surface_geom(0, 0, 257, 1, 0);
        assert_eq!(surface_submit(4, 0, big, &px), Err(EFBIG));
        // Wrong pixel length.
        assert_eq!(surface_submit(4, 0, geom, &[0u8; 8]), Err(EINVAL));
        assert_eq!(surface_destroy(5, id), Err(EPERM));
        assert_eq!(surface_destroy(4, id), Ok(()));
        assert_eq!(surface_destroy(4, id), Err(ESRCH));
    }

    #[test]
    fn surface_pool_fills_up() {
        let _g = TEST_LOCK.lock();
        let px = [0u8; 4];
        let geom = pack_surface_geom(0, 0, 1, 1, 0);
        let mut ids = Vec::new();
        for _ in 0..MAX_SURFACES {
            ids.push(surface_submit(4, 0, geom, &px).unwrap());
        }
        assert_eq!(surface_submit(4, 0, geom, &px), Err(ENOSPC));
        for id in ids {
            surface_destroy(4, id).unwrap();
        }
    }

    #[test]
    fn fb_takeover_without_a_display_is_enosys() {
        // No GPU in the host test (devices::has_gpu() is false
        // until a GPU is brought up, which never happens here).
        assert_eq!(fb_takeover(6), Err(ENOSYS));
        assert_eq!(takeover_pid(), None);
    }

    #[test]
    fn fb_blit_without_takeover_is_eperm() {
        assert_eq!(fb_blit(6, &[0u8; 4], pack_blit_rect(0, 0, 1, 1)), Err(EPERM));
    }

    #[test]
    fn surface_read_without_takeover_is_eperm() {
        let mut buf = [0u8; 64];
        assert_eq!(surface_read(6, 1, &mut buf), Err(EPERM));
    }

    #[test]
    fn task_list_returns_zero_for_an_empty_buffer() {
        let mut buf = [0u8; 10];
        assert_eq!(task_list(&mut buf), 0);
    }

    #[test]
    fn focus_set_rejects_unknown_pid() {
        assert_eq!(focus_set(999), Err(ESRCH));
        assert_eq!(focus_set(0), Ok(()));
        assert_eq!(focus_pid(), 0);
    }
}
