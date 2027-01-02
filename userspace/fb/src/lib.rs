//! Shared framebuffer helpers for the RustV display
//! programs (fresh-tree rewrite of the old `rustv_fb`,
//! 2026-12-22). Pure drawing over a caller-owned B8G8R8X8
//! pixel buffer: no syscalls, no allocation, host-testable.
//! The compositor draws into its staging framebuffer with
//! this; the terminal renders its cell grid into a surface
//! buffer with the same glyphs, so both agree on text.
//!
//! Text is an 8×16 bold bitmap font (see `font.rs`) drawn
//! at an integer scale — scale 2 (16×32 cells) is the
//! default for anything presented to the user (large, high-contrast).
//!
//! Function and UI map: `Framebuffer::fill`/`fill_rect` paint
//! backgrounds and panels, `draw_glyph`/`draw_text` render
//! large high-contrast text, and `draw_surface` copies a
//! client window into a larger frame. The terminal uses the
//! text functions for its grid; the compositor uses
//! `draw_surface` and `fill_rect` for windows and the task
//! panel. No function here touches hardware — callers present
//! the finished buffer through the kernel.

#![no_std]

mod font;

/// Glyph cell width in pixels (at scale 1).
pub const GLYPH_W: u32 = 8;
/// Glyph cell height in pixels (at scale 1).
pub const GLYPH_H: u32 = 16;

/// Pack an RGB colour into the kernel's B8G8R8X8 pixel
/// layout (bytes B, G, R, X in memory).
pub const fn pack(r: u8, g: u8, b: u8) -> [u8; 4] {
    [b, g, r, 0xff]
}

/// Unpack a B8G8R8X8 pixel into (r, g, b).
pub const fn unpack(px: [u8; 4]) -> (u8, u8, u8) {
    (px[2], px[1], px[0])
}

/// The glyph rows for a byte; non-printable bytes render
/// as `?` so bad input is visible, never blank.
pub fn glyph_for(byte: u8) -> &'static [u8; 16] {
    if (0x20..=0x7e).contains(&byte) {
        &font::GLYPHS[(byte - 0x20) as usize]
    } else {
        &font::GLYPHS[(b'?' - 0x20) as usize]
    }
}

/// Fill a pixel span with one colour by exponential
/// `copy_within` doubling (memmove), not per-pixel writes:
/// in a debug build under emulation a per-pixel loop over
/// a 786k-pixel frame took ~3 s of guest time; doubling
/// is ~20 memmoves.
fn fill_span(span: &mut [u8], colour: [u8; 4]) {
    if span.len() < 4 {
        return;
    }
    span[0..4].copy_from_slice(&colour);
    let mut filled = 4;
    while filled < span.len() {
        let n = filled.min(span.len() - filled);
        span.copy_within(0..n, filled);
        filled += n;
    }
}

/// A borrowed pixel buffer with geometry. `pixels` is
/// `w * h * 4` bytes, row stride `w` pixels.
pub struct Framebuffer<'a> {
    pub pixels: &'a mut [u8],
    pub w: u32,
    pub h: u32,
}

impl<'a> Framebuffer<'a> {
    /// Wrap `pixels` as a `w` by `h` framebuffer.
    pub fn new(pixels: &'a mut [u8], w: u32, h: u32) -> Self {
        Self { pixels, w, h }
    }

    /// Fill the whole buffer with one colour.
    pub fn fill(&mut self, colour: [u8; 4]) {
        self.fill_rect(0, 0, self.w, self.h, colour);
    }

    /// Fill a rect, clipped to the buffer. Coordinates are
    /// signed so partially off-screen rects clip cleanly.
    pub fn fill_rect(&mut self, x: i32, y: i32, w: u32, h: u32, colour: [u8; 4]) {
        let (x0, y0) = (x.max(0), y.max(0));
        let x1 = (x + w as i32).min(self.w as i32);
        let y1 = (y + h as i32).min(self.h as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        // Row-slice fills, not per-pixel puts: a full-screen
        // fill is 786k pixels and the compositor runs a
        // debug build under emulation — per-pixel function
        // calls made one frame take seconds of guest time.
        let stride = self.w as usize * 4;
        for yy in y0..y1 {
            let row_start = yy as usize * stride + x0 as usize * 4;
            let row_end = yy as usize * stride + x1 as usize * 4;
            if row_end > self.pixels.len() {
                break;
            }
            fill_span(&mut self.pixels[row_start..row_end], colour);
        }
    }

    /// Draw one glyph with its top-left at (x, y), each
    /// font pixel expanded to a `scale`×`scale` block.
    /// Only foreground pixels are written (transparent
    /// background — fill the cell first for opaque text).
    pub fn draw_glyph(&mut self, x: i32, y: i32, byte: u8, fg: [u8; 4], scale: u32) {
        let scale = scale.max(1);
        let rows = glyph_for(byte);
        for (ry, row) in rows.iter().enumerate() {
            for rx in 0..8u32 {
                if row & (0x80 >> rx) != 0 {
                    self.fill_rect(
                        x + (rx * scale) as i32,
                        y + (ry as u32 * scale) as i32,
                        scale,
                        scale,
                        fg,
                    );
                }
            }
        }
    }

    /// Draw a byte string left to right; returns the x
    /// just past the last glyph. No wrapping, no newline
    /// handling — callers own layout.
    pub fn draw_text(&mut self, x: i32, y: i32, text: &[u8], fg: [u8; 4], scale: u32) -> i32 {
        let scale = scale.max(1);
        let mut cx = x;
        for &byte in text {
            self.draw_glyph(cx, y, byte, fg, scale);
            cx += (GLYPH_W * scale) as i32;
        }
        cx
    }

    /// Blit a client surface (B8G8R8X8, stride `sw`) at
    /// (x, y), clipped to this buffer on every edge.
    pub fn draw_surface(&mut self, x: i32, y: i32, sw: u32, sh: u32, pixels: &[u8]) {
        // Clip once, then copy row slices (same debug-build
        // reasoning as fill_rect).
        let sx0 = (-x).max(0) as u32;
        let sy0 = (-y).max(0) as u32;
        let dx0 = x.max(0) as u32;
        let dy0 = y.max(0) as u32;
        let copy_w = sw.saturating_sub(sx0).min(self.w.saturating_sub(dx0));
        let copy_h = sh.saturating_sub(sy0).min(self.h.saturating_sub(dy0));
        for row in 0..copy_h {
            let src = (((sy0 + row) * sw + sx0) * 4) as usize;
            let dst = (((dy0 + row) * self.w + dx0) * 4) as usize;
            let len = copy_w as usize * 4;
            if src + len > pixels.len() || dst + len > self.pixels.len() {
                return;
            }
            self.pixels[dst..dst + len].copy_from_slice(&pixels[src..src + len]);
        }
    }

    /// Count pixels that differ from `background` (the old
    /// tree's test helper shape: proves text/surfaces
    /// actually landed).
    pub fn non_background_pixels(&self, background: [u8; 4]) -> usize {
        // as_chunks is not stable on this toolchain yet.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        let count = self
            .pixels
            .chunks_exact(4)
            .filter(|px| *px != background)
            .count();
        count
    }

    /// FNV-1a checksum of the pixel bytes (frame-identity
    /// checks in tests; not a security hash).
    pub fn checksum(&self) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in self.pixels.iter() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;

    #[test]
    fn pack_unpack_round_trips_bgrx() {
        assert_eq!(pack(0x11, 0x22, 0x33), [0x33, 0x22, 0x11, 0xff]);
        assert_eq!(unpack(pack(0x11, 0x22, 0x33)), (0x11, 0x22, 0x33));
    }

    #[test]
    fn glyph_renders_non_background_pixels_and_space_does_not() {
        let mut buf = vec![0u8; 64 * 32 * 4];
        let bg = pack(0, 0, 0);
        let mut fb = Framebuffer::new(&mut buf, 64, 32);
        fb.fill(bg);
        assert_eq!(fb.non_background_pixels(bg), 0);
        fb.draw_glyph(0, 0, b'A', pack(255, 255, 255), 2);
        assert!(
            fb.non_background_pixels(bg) > 50,
            "bold A at scale 2 is chunky"
        );
        let before = fb.checksum();
        fb.draw_glyph(32, 0, b' ', pack(255, 255, 255), 2);
        assert_eq!(fb.checksum(), before, "space draws nothing");
        fb.draw_glyph(48, 0, 0x01, pack(255, 255, 255), 1);
        assert_ne!(fb.checksum(), before, "control byte renders as ?");
    }

    #[test]
    fn fill_rect_and_surface_clip_to_edges() {
        let mut buf = vec![0u8; 16 * 16 * 4];
        let bg = pack(0, 0, 0);
        let mut fb = Framebuffer::new(&mut buf, 16, 16);
        fb.fill(bg);
        fb.fill_rect(-4, -4, 8, 8, pack(255, 0, 0));
        assert_eq!(
            fb.non_background_pixels(bg),
            16,
            "only the on-screen quarter lands"
        );
        let surf = [pack(0, 255, 0); 4].concat();
        fb.draw_surface(14, 14, 2, 2, &surf);
        assert_eq!(fb.non_background_pixels(bg), 20);
        // Fully off-screen is a no-op, not a panic.
        fb.draw_surface(-100, 0, 2, 2, &surf);
        fb.fill_rect(100, 100, 8, 8, pack(1, 2, 3));
        assert_eq!(fb.non_background_pixels(bg), 20);
    }

    #[test]
    fn draw_text_advances_by_scaled_cell() {
        let mut buf = vec![0u8; 128 * 32 * 4];
        let mut fb = Framebuffer::new(&mut buf, 128, 32);
        assert_eq!(
            fb.draw_text(4, 0, b"RustV", pack(255, 255, 255), 2),
            4 + 5 * 16
        );
    }
}
