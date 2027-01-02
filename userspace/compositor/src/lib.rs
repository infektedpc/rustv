//! The RustV compositor (fresh-tree rewrite, 2026-12-22).
//!
//! The old tree's compositor source is not in this sandbox;
//! the contract was recovered from the old ELF's symbols and
//! the kernel code that serves it (see
//! `proactivity/rustv-compositor-terminal/PLAN.md`):
//! `fb_takeover`, a 1024×768 staging framebuffer, client
//! surfaces probed 1..=8 and drawn z-ordered, a task panel
//! fed by `task_list`, mouse pointer, click-to-focus via
//! `focus_set`. Panel layout/colours were unrecoverable —
//! rebuilt in the old shape (task names, focused marked)
//! with scale-2 bold text for accessibility.
//!
//! Deliberate upgrades over the old compositor, all free:
//!
//! - No display (or a session switch revoking the GPU
//!   handle) no longer exits into an init restart loop: it
//!   stays alive and retries takeover, drawing when the
//!   display appears. (Plan decision 5, recommended side.)
//! - It registers its name and sends `ready compositor`
//!   to init (nothing waits on it; correct anyway).
//! - The banner says `(fresh)`, so a first on-box boot can
//!   confirm the fresh compositor shadowed the old-tree ELF
//!   in the kernel's embed lookup.
//! - Damage discipline: the frame is recomposed and blitted
//!   only when something changed (surface set/pixels, panel,
//!   pointer, focus), surface probing is throttled, and
//!   every empty loop iteration yields — no poll-spin
//!   (the cross-project poll-audit pattern).
//!
//! Geometry is parity 1024×768: on a larger display the
//! frame lands top-left (kernel gap 8, `SYS_FB_INFO`, is a
//! separate scoped step). No Linux anything (decision of
//! 2026-12-08): only RustV's syscall surface via `rustv-rt`.
//!
//! Function and UI map: `main` runs the frame loop —
//! `scan_surfaces` discovers client windows, `read_surface`
//! copies each one in, `draw_order`/`hit_test` decide stacking
//! and click targets, `Pointer::apply` tracks the mouse,
//! `parse_panel` turns `task_list` output into the task panel,
//! and `compose` draws surfaces, panel, and pointer into the
//! staging framebuffer that `fb_blit` presents. This is the
//! only program that talks to the display directly; every
//! other UI program reaches the screen through it.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use rustv_fb::{pack, Framebuffer};
use rustv_proto as proto;
use rustv_rt as rt;

/// Staging framebuffer geometry (parity with the old
/// compositor and the kernel's fallback display size).
pub const SCREEN_W: u32 = 1024;
pub const SCREEN_H: u32 = 768;
/// Panel height: scale-2 glyphs (32 px) plus padding.
pub const PANEL_H: u32 = 40;

const BG: [u8; 4] = pack(16, 20, 32);
const PANEL_BG: [u8; 4] = pack(0, 0, 0);
const PANEL_FG: [u8; 4] = pack(255, 255, 255);
const PANEL_FOCUS_FG: [u8; 4] = pack(80, 255, 120);
const POINTER_FG: [u8; 4] = pack(255, 255, 0);

/// How often surfaces are re-probed for changes (ms).
const PROBE_MS: u64 = 50;
/// How often the panel task list refreshes (ms).
const PANEL_MS: u64 = 500;
/// Takeover retry cadence while display-less (ms).
const RETRY_MS: u64 = 500;

/// Idle-wait deadline: the next periodic work due (surface
/// probe / panel refresh / takeover retry), so `input_wait`
/// wakes for mouse input or mail at once and otherwise
/// exactly when the loop has something timed to do. A due
/// time already past returns as-is — the wait answers at
/// once and the loop does the due work (which re-arms its
/// timestamp), so it cannot spin.
fn next_wait_deadline(
    took_over: bool,
    last_probe: u64,
    last_panel: u64,
    last_retry: u64,
) -> u64 {
    let mut due = last_panel.saturating_add(PANEL_MS);
    if took_over {
        due = due.min(last_probe.saturating_add(PROBE_MS));
    } else {
        due = due.min(last_retry.saturating_add(RETRY_MS));
    }
    due
}

// ---------------------------------------------------------------------
// Pure core (host-tested): known surfaces, hit test, panel
// text, pointer state.
// ---------------------------------------------------------------------

/// One client surface as last read from the kernel, with a
/// pixel hash so unchanged surfaces don't force a redraw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownSurface {
    pub header: proto::SurfaceHeader,
    pub hash: u64,
}

/// FNV-1a over surface pixels (change detection only).
pub fn pixel_hash(pixels: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in pixels {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Sort surface indices by (z, id) — draw order, bottom
/// first. Stable and total, so frames are deterministic.
pub fn draw_order(surfaces: &[KnownSurface]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..surfaces.len()).collect();
    idx.sort_by_key(|&i| (surfaces[i].header.z, surfaces[i].header.id));
    idx
}

/// Topmost surface containing (x, y), if any: highest z,
/// then highest id (last drawn wins the click).
pub fn hit_test(surfaces: &[KnownSurface], x: i32, y: i32) -> Option<KnownSurface> {
    draw_order(surfaces)
        .into_iter()
        .rev()
        .map(|i| surfaces[i])
        .find(|s| {
            let h = s.header;
            x >= h.x as i32 && x < (h.x + h.w) as i32 && y >= h.y as i32 && y < (h.y + h.h) as i32
        })
}

/// One panel entry: pid + display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelTask {
    pub pid: u32,
    pub name: String,
}

/// Parse a `task_list` buffer of `count` entries.
pub fn parse_panel(buf: &[u8], count: usize) -> Vec<PanelTask> {
    let mut tasks = Vec::new();
    for i in 0..count {
        let off = i * proto::TASK_INFO_LEN;
        let Some((pid, name)) = buf.get(off..).and_then(proto::parse_task_entry) else {
            break;
        };
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        tasks.push(PanelTask {
            pid,
            name: String::from_utf8_lossy(&name[..end]).into_owned(),
        });
    }
    tasks
}

/// Pointer state: position clamped to the screen, left
/// button edge detection for clicks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pointer {
    pub x: i32,
    pub y: i32,
    pub left_down: bool,
}

impl Pointer {
    /// Pointer centred on screen, button released.
    pub fn new() -> Self {
        Self {
            x: (SCREEN_W / 2) as i32,
            y: (SCREEN_H / 2) as i32,
            left_down: false,
        }
    }

    /// Apply one input event; returns true when it was a
    /// left-button press (a click at the current position).
    pub fn apply(&mut self, ev: proto::InputEvent) -> bool {
        if ev.kind != proto::INPUT_KIND_MOUSE {
            return false;
        }
        match (ev.ev_type, ev.code) {
            (proto::EV_REL, proto::REL_X) => self.x += ev.value,
            (proto::EV_REL, proto::REL_Y) => self.y += ev.value,
            (proto::EV_ABS, proto::ABS_X) => self.x = ev.value,
            (proto::EV_ABS, proto::ABS_Y) => self.y = ev.value,
            (proto::EV_KEY, proto::BTN_LEFT) => {
                let down = ev.value != 0;
                let click = down && !self.left_down;
                self.left_down = down;
                return click;
            }
            _ => return false,
        }
        self.x = self.x.clamp(0, SCREEN_W as i32 - 1);
        self.y = self.y.clamp(0, SCREEN_H as i32 - 1);
        false
    }
}

impl Default for Pointer {
    fn default() -> Self {
        Self::new()
    }
}

/// Compose one frame into `fb`: background, surfaces in
/// draw order (each surface drawn by the caller's
/// callback, one at a time so only one scratch buffer is
/// needed and no pixels touch the heap), panel, pointer.
pub fn compose<F: FnMut(&mut Framebuffer, KnownSurface)>(
    fb: &mut Framebuffer,
    surfaces: &[KnownSurface],
    panel: &[PanelTask],
    focused_pid: u32,
    pointer: Pointer,
    mut draw_one: F,
) {
    fb.fill(BG);
    for i in draw_order(surfaces) {
        draw_one(fb, surfaces[i]);
    }
    // Panel: black bar, scale-2 bold white task names,
    // focused task in green with a `*` marker.
    fb.fill_rect(0, 0, SCREEN_W, PANEL_H, PANEL_BG);
    let mut x = fb.draw_text(8, 4, b"RustV", PANEL_FG, 2);
    for task in panel {
        x += 24;
        let focused = task.pid == focused_pid && focused_pid != 0;
        let fg = if focused { PANEL_FOCUS_FG } else { PANEL_FG };
        if focused {
            x = fb.draw_text(x, 4, b"*", fg, 2);
        }
        x = fb.draw_text(x, 4, task.name.as_bytes(), fg, 2);
        if x > SCREEN_W as i32 - 64 {
            break;
        }
    }
    // Pointer: a chunky yellow arrow block with a black
    // outline, visible at a glance.
    fb.fill_rect(pointer.x, pointer.y, 14, 20, pack(0, 0, 0));
    fb.fill_rect(pointer.x + 2, pointer.y + 2, 10, 16, POINTER_FG);
    fb.fill_rect(pointer.x + 2, pointer.y + 14, 16, 4, POINTER_FG);
}

// ---------------------------------------------------------------------
// Static buffers: staging (3 MiB) + one surface scratch
// (256 KiB + header). Far over the 64 KiB heap, so BSS —
// the sh `rect` lesson. Budget: 3 MiB + 256 KiB + code
// stays under the 4 MiB image limit; checked in the gate
// by segment span, not discovered at runtime.
// ---------------------------------------------------------------------

struct Staging(UnsafeCell<[u8; (SCREEN_W * SCREEN_H * 4) as usize]>);
unsafe impl Sync for Staging {}
static STAGING: Staging = Staging(UnsafeCell::new([0; (SCREEN_W * SCREEN_H * 4) as usize]));

struct Scratch(UnsafeCell<[u8; proto::SURFACE_HEADER_LEN + 256 * 256 * 4]>);
unsafe impl Sync for Scratch {}
static SCRATCH: Scratch = Scratch(UnsafeCell::new(
    [0; proto::SURFACE_HEADER_LEN + 256 * 256 * 4],
));

/// Read surface `id` into `scratch`, returning its
/// header and the end of its pixel bytes in the buffer
/// (clamped to what the kernel actually returned).
/// `None` when the surface is gone or unreadable —
/// vanished mid-probe (owner died, kernel reaped) is a
/// skip, not an error.
fn read_surface(id: u32, scratch: &mut [u8]) -> Option<(proto::SurfaceHeader, usize)> {
    // No zero-length probe: an empty slice's dangling
    // pointer fails the kernel's buffer_ok (EFAULT), so
    // read straight into the max-size scratch instead.
    let n = rt::surface_read(id, scratch);
    if n < proto::SURFACE_HEADER_LEN as i64 {
        return None;
    }
    let header = proto::parse_surface_header(scratch)?;
    let end = (proto::SURFACE_HEADER_LEN + header.pixel_len as usize).min(n as usize);
    Some((header, end))
}

/// Probe ids 1..=8 and read each live surface into the
/// scratch, returning the known set. Surfaces that vanish
/// mid-probe (owner died, kernel reaped) are skipped.
fn scan_surfaces() -> Vec<KnownSurface> {
    let mut known = Vec::new();
    for id in 1..=proto::MAX_SURFACES {
        // SAFETY: single-threaded userspace; scratch is
        // only touched here and in the compose reader,
        // never re-entrantly.
        let scratch = unsafe { &mut *SCRATCH.0.get() };
        let Some((header, end)) = read_surface(id, scratch) else {
            continue;
        };
        known.push(KnownSurface {
            header,
            hash: pixel_hash(&scratch[proto::SURFACE_HEADER_LEN..end]),
        });
    }
    known
}

/// The compositor: register, take over (retrying while
/// display-less instead of exit-looping), then compose on
/// change. Never returns.
pub fn main() -> i32 {
    let _ = rt::register_name("compositor");
    rt::print("compositor: starting (fresh)\n");
    if let Ok(init) = u32::try_from(rt::lookup_name("init")) {
        let _ = rt::msg_send(init, b"ready compositor");
    }

    let mut took_over = false;
    let mut reported_wait = false;
    let mut surfaces: Vec<KnownSurface> = Vec::new();
    let mut panel: Vec<PanelTask> = Vec::new();
    let mut pointer = Pointer::new();
    let mut focused_pid: u32 = 0;
    let mut dirty = true;
    let mut frames: u64 = 0;
    let mut last_probe = 0u64;
    let mut last_panel = 0u64;
    let mut last_retry = 0u64;
    let mut ev_buf = [0u8; proto::INPUT_EVENT_LEN];
    let mut task_buf = [0u8; proto::TASK_INFO_LEN * 32];

    loop {
        let now = rt::uptime();
        let mut did_work = false;

        if !took_over && (last_retry == 0 || now.saturating_sub(last_retry) >= RETRY_MS) {
            last_retry = now;
            match rt::fb_takeover() {
                0 => {
                    took_over = true;
                    dirty = true;
                    rt::print("compositor: display taken over (fresh)\n");
                }
                r if !reported_wait => {
                    reported_wait = true;
                    rt::print(&format!(
                        "compositor: no display yet (errno {}), retrying\n",
                        -r
                    ));
                }
                _ => {}
            }
        }

        // Mouse input (kernel routes it only to us once we
        // hold takeover; before that it may arrive anyway).
        loop {
            let n = rt::input_poll(&mut ev_buf);
            if n <= 0 {
                break;
            }
            did_work = true;
            let Some(ev) = proto::parse_input_event(&ev_buf) else {
                break;
            };
            let before = (pointer.x, pointer.y);
            if pointer.apply(ev) {
                // Click: focus the topmost surface's owner,
                // or clear focus on empty desktop/panel.
                let target = hit_test(&surfaces, pointer.x, pointer.y)
                    .map(|s| s.header.owner_pid)
                    .unwrap_or(0);
                if rt::focus_set(target) == 0 {
                    focused_pid = target;
                    if target != 0 {
                        let name = panel
                            .iter()
                            .find(|t| t.pid == target)
                            .map(|t| t.name.as_str())
                            .unwrap_or("?");
                        rt::print(&format!("focus: {name} (pid {target})\n"));
                    }
                }
                dirty = true;
            } else if (pointer.x, pointer.y) != before {
                dirty = true;
            }
        }

        if took_over && now.saturating_sub(last_probe) >= PROBE_MS {
            last_probe = now;
            let scanned = scan_surfaces();
            if scanned != surfaces {
                surfaces = scanned;
                dirty = true;
            }
        }

        if now.saturating_sub(last_panel) >= PANEL_MS {
            last_panel = now;
            let n = rt::task_list(&mut task_buf);
            if n > 0 {
                let fresh = parse_panel(&task_buf, n as usize);
                if fresh != panel {
                    panel = fresh;
                    dirty = true;
                }
            }
        }

        if took_over && dirty {
            dirty = false;
            did_work = true;
            // SAFETY: single-threaded; staging/scratch are
            // only touched in this loop.
            let staging = unsafe { &mut *STAGING.0.get() };
            {
                let mut fb = Framebuffer::new(staging, SCREEN_W, SCREEN_H);
                // Draw each surface straight from the scratch
                // buffer: copying 256 KiB of pixels to the
                // heap would blow the 64 KiB user heap.
                compose(
                    &mut fb,
                    &surfaces,
                    &panel,
                    focused_pid,
                    pointer,
                    |fb, known| {
                        let scratch = unsafe { &mut *SCRATCH.0.get() };
                        let Some((header, end)) = read_surface(known.header.id, scratch) else {
                            return;
                        };
                        fb.draw_surface(
                            header.x as i32,
                            header.y as i32,
                            header.w,
                            header.h,
                            &scratch[proto::SURFACE_HEADER_LEN..end],
                        );
                    },
                );
            }
            let r = rt::fb_blit(staging, proto::pack_blit_rect(0, 0, SCREEN_W, SCREEN_H));
            if r == 0 {
                frames += 1;
                if frames == 1 {
                    rt::print(&format!(
                        "compositor: first frame blitted at {} ms ({} surfaces, {} panel tasks)\n",
                        rt::uptime(),
                        surfaces.len(),
                        panel.len()
                    ));
                }
            }
            if r != 0 {
                // Display vanished / handle revoked (session
                // switch): drop back to takeover retry. The
                // kernel clears takeover on our death only,
                // so re-takeover by our pid is idempotent
                // once the grant lands again.
                rt::print(&format!(
                    "compositor: fb_blit failed (errno {}), re-taking over\n",
                    -r
                ));
                took_over = false;
                reported_wait = true;
                last_retry = 0;
            }
        }

        if !did_work {
            // Block until mouse input / mail, or the next
            // periodic probe/panel/retry is due — no yield
            // spin. A kernel without `input_wait` (or a
            // revoked INPUT handle) answers an errno at
            // once; degrade to the old yield, never a spin.
            let deadline =
                next_wait_deadline(took_over, last_probe, last_panel, last_retry);
            if rt::input_wait(deadline, false) < 0 {
                rt::yield_now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;

    fn surf(id: u32, x: u32, y: u32, z: u32, owner: u32) -> KnownSurface {
        KnownSurface {
            header: proto::SurfaceHeader {
                id,
                x,
                y,
                w: 100,
                h: 100,
                z,
                pixel_len: 100 * 100 * 4,
                owner_pid: owner,
            },
            hash: 0,
        }
    }

    #[test]
    fn wait_deadline_is_the_next_periodic_work() {
        // Taken over: the 50 ms surface probe dominates.
        assert_eq!(next_wait_deadline(true, 1000, 1000, 0), 1050);
        // Panel due sooner than the probe: panel wins.
        assert_eq!(next_wait_deadline(true, 1000, 600, 0), 1050);
        assert_eq!(next_wait_deadline(true, 2000, 600, 0), 1100);
        // Display-less: takeover retry vs panel, sooner wins.
        assert_eq!(next_wait_deadline(false, 0, 1000, 1200), 1500);
        assert_eq!(next_wait_deadline(false, 0, 2000, 1200), 1700);
        // Saturates instead of wrapping.
        assert_eq!(next_wait_deadline(true, u64::MAX, u64::MAX, 0), u64::MAX);
    }

    #[test]
    fn draw_order_is_z_then_id_and_hit_test_picks_topmost() {
        let surfaces = vec![
            surf(1, 0, 0, 5, 10),
            surf(2, 0, 0, 1, 11),
            surf(3, 50, 50, 5, 12),
        ];
        assert_eq!(draw_order(&surfaces), vec![1, 0, 2]);
        // Overlap of all three: highest z, then highest id.
        assert_eq!(hit_test(&surfaces, 60, 60).unwrap().header.owner_pid, 12);
        assert_eq!(hit_test(&surfaces, 10, 10).unwrap().header.owner_pid, 10);
        assert!(hit_test(&surfaces, 500, 500).is_none());
    }

    #[test]
    fn panel_parse_reads_pid_and_name() {
        let mut buf = [0u8; proto::TASK_INFO_LEN * 2];
        buf[0..8].copy_from_slice(&7u64.to_le_bytes());
        buf[8..15].copy_from_slice(b"seat\0\0\0");
        buf[24..32].copy_from_slice(&9u64.to_le_bytes());
        buf[32..40].copy_from_slice(b"terminal");
        let panel = parse_panel(&buf, 2);
        assert_eq!(
            panel[0],
            PanelTask {
                pid: 7,
                name: "seat".into()
            }
        );
        assert_eq!(panel[1].name, "terminal");
        assert!(parse_panel(&buf, 0).is_empty());
    }

    #[test]
    fn pointer_moves_clamps_and_clicks_on_press_edge() {
        let mut p = Pointer::new();
        let rel = |code, value| proto::InputEvent {
            kind: proto::INPUT_KIND_MOUSE,
            ev_type: proto::EV_REL,
            code,
            value,
        };
        assert!(!p.apply(rel(proto::REL_X, 10_000)));
        assert_eq!(p.x, SCREEN_W as i32 - 1);
        assert!(!p.apply(rel(proto::REL_Y, -10_000)));
        assert_eq!(p.y, 0);
        let btn = |value| proto::InputEvent {
            kind: proto::INPUT_KIND_MOUSE,
            ev_type: proto::EV_KEY,
            code: proto::BTN_LEFT,
            value,
        };
        assert!(p.apply(btn(1)), "press is a click");
        assert!(!p.apply(btn(1)), "held is not another click");
        assert!(!p.apply(btn(0)));
        assert!(p.apply(btn(1)));
        // Keyboard events never move the pointer.
        let key = proto::InputEvent {
            kind: proto::INPUT_KIND_KEYBOARD,
            ev_type: proto::EV_KEY,
            code: 30,
            value: 1,
        };
        assert!(!p.apply(key));
    }

    #[test]
    fn compose_draws_surface_panel_and_pointer() {
        let mut buf = vec![0u8; (SCREEN_W * SCREEN_H * 4) as usize];
        let surfaces = vec![surf(1, 640, 60, 2, 9)];
        let panel = vec![PanelTask {
            pid: 9,
            name: "terminal".into(),
        }];
        let mut fb = Framebuffer::new(&mut buf, SCREEN_W, SCREEN_H);
        compose(
            &mut fb,
            &surfaces,
            &panel,
            9,
            Pointer::new(),
            |fb, known| {
                assert_eq!(known.header.id, 1);
                let px = [pack(200, 30, 30); 100 * 100].concat();
                fb.draw_surface(640, 60, 100, 100, &px);
            },
        );
        assert!(fb.non_background_pixels(BG) > 100 * 100, "surface landed");
        let at = |fb: &Framebuffer, x: u32, y: u32| {
            let off = ((y * SCREEN_W + x) * 4) as usize;
            [
                fb.pixels[off],
                fb.pixels[off + 1],
                fb.pixels[off + 2],
                fb.pixels[off + 3],
            ]
        };
        assert_eq!(at(&fb, 650, 70), pack(200, 30, 30));
        assert_eq!(at(&fb, 0, 0), PANEL_BG);
        assert_ne!(fb.checksum(), 0);
    }

    #[test]
    fn pixel_hash_detects_change() {
        assert_eq!(pixel_hash(b"abcd"), pixel_hash(b"abcd"));
        assert_ne!(pixel_hash(b"abcd"), pixel_hash(b"abce"));
    }
}
