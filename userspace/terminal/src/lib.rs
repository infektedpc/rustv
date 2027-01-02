//! The RustV terminal (fresh-tree rewrite, 2026-12-22).
//!
//! The old tree's terminal source is not in this sandbox;
//! the contract was recovered from the old ELF's symbols
//! and the kernel code that serves it (see
//! `proactivity/rustv-compositor-terminal/PLAN.md`): it
//! **embeds the shell in-process** (the old ELF linked the
//! whole `rustv_sh` library; `TerminalBackend` intercepted
//! its fd 1/2 writes into a cell grid), renders the grid
//! into a 256×256 pixel buffer, and `surface_submit`s it
//! at **(640, 60), z 2**, reusing its surface id. Input is
//! `input_poll` keyboard events (evdev codes) through a
//! keymap with shift/caps state. The separate `sh` service
//! stays the UART shell; this is a second, graphical shell
//! instance. The fresh shell exposes exactly the seam this
//! needs ([`rustv_sh::Sink`]), so the builtins exist once.
//!
//! Deliberate choices where the old contract is
//! unrecoverable (plan decisions 4/7, recommended sides):
//!
//! - Geometry parity: 256×256 surface, 8×16 glyphs at
//!   scale 1 ⇒ **32 cols × 16 rows**, white bold text on
//!   black. Scale 2 would be 16×8 cells — `help` unusable;
//!   the surface bound (256 px/side) is the kernel's, so
//!   bigger text needs a multi-surface window, a separate
//!   scoped step. Long lines wrap (not truncate).
//!   Scrollback (2026-12-23): rows that scroll off the
//!   16-row grid are kept (128 rows); PgUp/PgDn page
//!   through them, so `help`'s head is reachable again.
//!   Typing snaps back to the live bottom; output while
//!   scrolled back keeps the view anchored; `clear`
//!   purges scrollback with the grid.
//! - It registers its name and sends `ready terminal` to
//!   init (nothing waits on it; correct anyway), and the
//!   UART banner + window banner say `(fresh)`, so a first
//!   on-box boot can confirm the fresh terminal shadowed
//!   the old-tree ELF in the kernel's embed lookup.
//! - `exit` in the window exits the terminal (destroying
//!   its surface first); init restarts it
//!   (`restart = "always"`) with a fresh window — the same
//!   supervisor proof the UART shell's `exit` gives.
//! - Damage discipline: render + re-submit only when the
//!   screen changed, submit failures retry throttled,
//!   every empty loop iteration yields — no poll-spin
//!   (the cross-project poll-audit pattern). Without a
//!   compositor the surface still lands in the kernel
//!   pool and nobody draws it; the terminal neither dies
//!   nor spins re-submitting.
//!
//! No GPU handle, no takeover: submit + input only. No
//! Linux anything (decision of 2026-12-08): only RustV's syscall
//! surface via `rustv-rt`.
//!
//! Function and UI map: `Keymap::feed` translates keyboard
//! events to bytes, `Terminal::feed_bytes`/`feed_editor` route
//! them to the embedded shell's line editor (intercepting
//! PgUp/PgDn for scrollback), `TermScreen::write` interprets
//! shell output into the cell grid, `render` draws the grid
//! with the `fb` crate, and `main` submits the result as a
//! surface for the compositor to place on screen.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::cell::UnsafeCell;
use rustv_fb::{pack, Framebuffer};
use rustv_proto as proto;
use rustv_rt as rt;
use rustv_sh::{Feed, Flow, LineEditor};

/// Surface geometry: parity with the old terminal (pinned
/// by the kernel relay test — 256×256 at (640, 60), z 2).
pub const SURFACE_X: u32 = 640;
pub const SURFACE_Y: u32 = 60;
pub const SURFACE_W: u32 = 256;
pub const SURFACE_H: u32 = 256;
pub const SURFACE_Z: u32 = 2;

/// Cell grid: 256 px / 8 px glyphs, 256 px / 16 px rows.
pub const COLS: usize = 32;
pub const ROWS: usize = 16;

/// Rows of scrollback kept above the live grid (4 KiB of
/// cells). PgUp/PgDn page through them a screen at a time.
pub const SCROLLBACK_ROWS: usize = 128;

const BG: [u8; 4] = pack(0, 0, 0);
const FG: [u8; 4] = pack(255, 255, 255);

/// Printed in the window at startup, before the first
/// prompt. ASCII only — the glyph table is printable
/// ASCII, and the shell banner's em-dash would vanish.
pub const BANNER: &str = "rustv terminal (fresh)\ntype `help` for builtins\n";

/// How often a failed surface submit is retried (ms) —
/// a full kernel pool or a session-switch revoke window
/// must not become a spin.
const SUBMIT_RETRY_MS: u64 = 1000;

/// Idle heartbeat (ms): with no submit retry pending, the
/// wait deadline is this far out — keyboard/mail wakes are
/// immediate, so the heartbeat only bounds a missed wake.
const IDLE_WAIT_MS: u64 = 1000;

/// Idle-wait deadline: a throttled submit retry's due time
/// when dirty, else one heartbeat from `now`.
fn next_wait_deadline(now: u64, dirty: bool, last_submit_fail: u64) -> u64 {
    if dirty && last_submit_fail != 0 {
        last_submit_fail.saturating_add(SUBMIT_RETRY_MS)
    } else {
        now.saturating_add(IDLE_WAIT_MS)
    }
}

// ---------------------------------------------------------------------
// The cell-grid screen (pure, host-tested).
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscState {
    Normal,
    Esc,
    /// Inside CSI; collecting parameter bytes (0x30..=0x3f)
    /// until a final byte (0x40..=0x7e). Only the first
    /// parameter digit matters here (`2J` vs `J`).
    Csi {
        param: u8,
    },
}

/// A 32×16 cell grid + cursor, interpreting the byte
/// stream the shell emits: printable ASCII, `\n`, `\r`,
/// backspace, tab, and the ANSI sequences the shell
/// actually sends (`ESC[2J` clear, `ESC[H` home, `ESC[K`
/// erase-to-end-of-line). Everything else is swallowed,
/// never rendered as garbage. Lines wrap; the grid
/// scrolls at the bottom, and scrolled-off rows land in
/// a [`SCROLLBACK_ROWS`]-row ring the view can page back
/// through ([`TermScreen::page_up`]/`page_down`).
pub struct TermScreen {
    cells: [u8; COLS * ROWS],
    /// Ring of scrolled-off rows; `hist_head` is the
    /// oldest row, `hist_len` rows are valid. Boxed:
    /// 4 KiB inline overflowed the 16 KiB user stack
    /// when `Terminal` moved by value in debug builds
    /// (sandbox boot fault, 2026-12-23).
    history: Box<[[u8; COLS]]>,
    hist_head: usize,
    hist_len: usize,
    /// Rows the view is scrolled back from the live
    /// bottom (0 = live). Never exceeds `hist_len`.
    view_offset: usize,
    cx: usize,
    cy: usize,
    esc: EscState,
}

impl Default for TermScreen {
    fn default() -> Self {
        Self::new()
    }
}

impl TermScreen {
    /// Blank grid, empty scrollback, cursor at top-left.
    pub fn new() -> Self {
        Self {
            cells: [b' '; COLS * ROWS],
            history: vec![[b' '; COLS]; SCROLLBACK_ROWS].into_boxed_slice(),
            hist_head: 0,
            hist_len: 0,
            view_offset: 0,
            cx: 0,
            cy: 0,
            esc: EscState::Normal,
        }
    }

    /// Rows currently in scrollback.
    pub fn scrollback_len(&self) -> usize {
        self.hist_len
    }

    /// Rows the view is scrolled back (0 = live bottom).
    pub fn view_offset(&self) -> usize {
        self.view_offset
    }

    /// Page the view one screen toward older output,
    /// clamped at the oldest scrollback row.
    pub fn page_up(&mut self) {
        self.view_offset = (self.view_offset + ROWS).min(self.hist_len);
    }

    /// Page the view one screen toward the live bottom.
    pub fn page_down(&mut self) {
        self.view_offset = self.view_offset.saturating_sub(ROWS);
    }

    /// Snap the view to the live bottom (typing does).
    pub fn scroll_to_bottom(&mut self) {
        self.view_offset = 0;
    }

    /// The row shown at view row `row`: history rows
    /// first, then the live grid, shifted by the offset.
    fn view_row(&self, row: usize) -> &[u8] {
        let idx = self.hist_len + row - self.view_offset;
        if idx < self.hist_len {
            &self.history[(self.hist_head + idx) % SCROLLBACK_ROWS]
        } else {
            let live = idx - self.hist_len;
            &self.cells[live * COLS..(live + 1) * COLS]
        }
    }

    /// Cursor (col, row). Col may be `COLS` — the
    /// pending-wrap position after filling the last cell.
    pub fn cursor(&self) -> (usize, usize) {
        (self.cx, self.cy)
    }

    /// The visible view as text: rows right-trimmed,
    /// joined with `\n` (scrollback rows when paged
    /// back). For tests and debugging; the window
    /// renders pixels, not this.
    pub fn text(&self) -> String {
        let mut s = String::new();
        for row in 0..ROWS {
            let line = self.view_row(row);
            let end = line.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
            s.push_str(&String::from_utf8_lossy(&line[..end]));
            if row + 1 < ROWS {
                s.push('\n');
            }
        }
        s
    }

    /// Clear grid + scrollback and return the view to
    /// the live bottom. Cursor untouched: `ESC[2J`
    /// relies on the following `ESC[H` to home it.
    fn clear_grid(&mut self) {
        self.cells = [b' '; COLS * ROWS];
        self.hist_head = 0;
        self.hist_len = 0;
        self.view_offset = 0;
    }

    /// Clear grid + scrollback, home the cursor, and
    /// return the view to the live bottom.
    pub fn clear(&mut self) {
        self.clear_grid();
        self.cx = 0;
        self.cy = 0;
    }

    fn scroll_up(&mut self) {
        // The top row leaves the grid into the ring;
        // a full ring evicts its oldest row.
        let slot = (self.hist_head + self.hist_len) % SCROLLBACK_ROWS;
        self.history[slot].copy_from_slice(&self.cells[..COLS]);
        if self.hist_len < SCROLLBACK_ROWS {
            self.hist_len += 1;
        } else {
            self.hist_head = (self.hist_head + 1) % SCROLLBACK_ROWS;
        }
        self.cells.copy_within(COLS.., 0);
        self.cells[(ROWS - 1) * COLS..].fill(b' ');
        // Output while paged back keeps the view
        // anchored on the same rows, not yanked down.
        if self.view_offset > 0 {
            self.view_offset = (self.view_offset + 1).min(self.hist_len);
        }
    }

    fn newline(&mut self) {
        self.cx = 0;
        if self.cy + 1 >= ROWS {
            self.scroll_up();
        } else {
            self.cy += 1;
        }
    }

    fn put_char(&mut self, byte: u8) {
        if self.cx >= COLS {
            self.newline();
        }
        self.cells[self.cy * COLS + self.cx] = byte;
        self.cx += 1;
    }

    /// Feed shell output bytes into the grid.
    pub fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_byte(byte);
        }
    }

    fn write_byte(&mut self, byte: u8) {
        match self.esc {
            EscState::Esc => {
                self.esc = if byte == b'[' {
                    EscState::Csi { param: 0 }
                } else {
                    EscState::Normal
                };
                return;
            }
            EscState::Csi { param } => {
                match byte {
                    0x30..=0x39 => {
                        // Keep the first digit only: 2J is
                        // the one parameterized sequence
                        // the shell sends.
                        if param == 0 {
                            self.esc = EscState::Csi { param: byte };
                        }
                    }
                    0x40..=0x7e => {
                        self.esc = EscState::Normal;
                        match byte {
                            b'J' if param == b'2' => {
                                // The shell's `clear`: grid
                                // and scrollback both go
                                // (cursor homed by the
                                // `ESC[H` that follows).
                                self.clear_grid();
                            }
                            b'H' => {
                                self.cx = 0;
                                self.cy = 0;
                            }
                            b'K' => {
                                let start = self.cy * COLS + self.cx.min(COLS);
                                let end = (self.cy + 1) * COLS;
                                self.cells[start..end].fill(b' ');
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
                return;
            }
            EscState::Normal => {}
        }
        match byte {
            b'\n' => self.newline(),
            b'\r' => self.cx = 0,
            0x08 => self.cx = self.cx.saturating_sub(1),
            b'\t' => {
                let next = (self.cx / 8 + 1) * 8;
                if next >= COLS {
                    self.newline();
                } else {
                    self.cx = next;
                }
            }
            0x1b => self.esc = EscState::Esc,
            0x20..=0x7e => self.put_char(byte),
            // Bell, DEL, raw high bytes (UTF-8 punctuation
            // in shell output): swallowed, not rendered.
            _ => {}
        }
    }

    /// Render the visible view into a 256×256 B8G8R8X8
    /// buffer: white bold glyphs on black, cursor as a
    /// solid block (inverted glyph when it sits on
    /// text). Paged back, the cursor is hidden — it
    /// lives on the live grid, not in history.
    pub fn render(&self, pixels: &mut [u8]) {
        let mut fb = Framebuffer::new(pixels, SURFACE_W, SURFACE_H);
        fb.fill(BG);
        for row in 0..ROWS {
            fb.draw_text(0, (row * 16) as i32, self.view_row(row), FG, 1);
        }
        if self.view_offset > 0 {
            return;
        }
        let cx = self.cx.min(COLS - 1);
        fb.fill_rect((cx * 8) as i32, (self.cy * 16) as i32, 8, 16, FG);
        let under = self.cells[self.cy * COLS + cx];
        if under != b' ' {
            fb.draw_glyph((cx * 8) as i32, (self.cy * 16) as i32, under, BG, 1);
        }
    }
}

// ---------------------------------------------------------------------
// The keymap: evdev codes -> shell input bytes (pure,
// host-tested). Codes are the kernel's vinput table
// (Linux evdev KEY_* numbering — virtio-keyboard speaks
// it natively). US layout; shift + caps-lock + ctrl state.
// ---------------------------------------------------------------------

/// Bytes one key event produced (arrows are 3-byte escape
/// sequences, Delete/Home/End/PgUp/PgDn up to 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyBytes {
    buf: [u8; 4],
    len: usize,
}

impl KeyBytes {
    const EMPTY: Self = Self {
        buf: [0; 4],
        len: 0,
    };

    fn one(byte: u8) -> Self {
        Self {
            buf: [byte, 0, 0, 0],
            len: 1,
        }
    }

    fn seq(bytes: &[u8]) -> Self {
        let mut buf = [0; 4];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self {
            buf,
            len: bytes.len(),
        }
    }

    /// The translated bytes for this key event.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// True when the key event produced no bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// (unshifted, shifted) for the punctuation/digit rows.
fn punct(code: u16) -> Option<(u8, u8)> {
    Some(match code {
        2 => (b'1', b'!'),
        3 => (b'2', b'@'),
        4 => (b'3', b'#'),
        5 => (b'4', b'$'),
        6 => (b'5', b'%'),
        7 => (b'6', b'^'),
        8 => (b'7', b'&'),
        9 => (b'8', b'*'),
        10 => (b'9', b'('),
        11 => (b'0', b')'),
        12 => (b'-', b'_'),
        13 => (b'=', b'+'),
        26 => (b'[', b'{'),
        27 => (b']', b'}'),
        39 => (b';', b':'),
        40 => (b'\'', b'"'),
        41 => (b'`', b'~'),
        43 => (b'\\', b'|'),
        51 => (b',', b'<'),
        52 => (b'.', b'>'),
        53 => (b'/', b'?'),
        _ => return None,
    })
}

/// The letter on a key, lowercase.
fn letter(code: u16) -> Option<u8> {
    Some(match code {
        16 => b'q',
        17 => b'w',
        18 => b'e',
        19 => b'r',
        20 => b't',
        21 => b'y',
        22 => b'u',
        23 => b'i',
        24 => b'o',
        25 => b'p',
        30 => b'a',
        31 => b's',
        32 => b'd',
        33 => b'f',
        34 => b'g',
        35 => b'h',
        36 => b'j',
        37 => b'k',
        38 => b'l',
        44 => b'z',
        45 => b'x',
        46 => b'c',
        47 => b'v',
        48 => b'b',
        49 => b'n',
        50 => b'm',
        _ => return None,
    })
}

/// Modifier state + translation. Press (value 1) and
/// repeat (value 2) produce bytes; release (0) only
/// updates modifiers. Caps-lock toggles on press only.
#[derive(Debug, Default)]
pub struct Keymap {
    shift_l: bool,
    shift_r: bool,
    ctrl_l: bool,
    ctrl_r: bool,
    caps: bool,
}

impl Keymap {
    /// No modifiers held, caps-lock off.
    pub fn new() -> Self {
        Self::default()
    }

    fn shift(&self) -> bool {
        self.shift_l || self.shift_r
    }

    fn ctrl(&self) -> bool {
        self.ctrl_l || self.ctrl_r
    }

    /// Translate one input event. Non-keyboard events
    /// (mouse — the compositor's), SYN reports, and
    /// unmapped keys produce nothing.
    pub fn feed(&mut self, ev: proto::InputEvent) -> KeyBytes {
        if ev.kind != proto::INPUT_KIND_KEYBOARD || ev.ev_type != proto::EV_KEY {
            return KeyBytes::EMPTY;
        }
        // Modifiers first: they produce no bytes, and
        // their state must track press AND release.
        match ev.code {
            42 => self.shift_l = ev.value != 0,
            54 => self.shift_r = ev.value != 0,
            29 => self.ctrl_l = ev.value != 0,
            97 => self.ctrl_r = ev.value != 0,
            58 if ev.value == 1 => self.caps = !self.caps,
            _ => {}
        }
        if ev.value == 0 {
            return KeyBytes::EMPTY;
        }
        // Navigation keys: escape sequences. PgUp/PgDn
        // are intercepted by `Terminal` for scrollback;
        // the rest the line editor swallows whole today
        // (no history yet — that contract is future
        // work, and sending the real sequences keeps
        // the seam honest).
        match ev.code {
            103 => return KeyBytes::seq(b"\x1b[A"),  // up
            108 => return KeyBytes::seq(b"\x1b[B"),  // down
            106 => return KeyBytes::seq(b"\x1b[C"),  // right
            105 => return KeyBytes::seq(b"\x1b[D"),  // left
            102 => return KeyBytes::seq(b"\x1b[H"),  // home
            107 => return KeyBytes::seq(b"\x1b[F"),  // end
            104 => return KeyBytes::seq(b"\x1b[5~"), // pgup
            109 => return KeyBytes::seq(b"\x1b[6~"), // pgdn
            111 => return KeyBytes::seq(b"\x1b[3~"), // delete
            _ => {}
        }
        if let Some(l) = letter(ev.code) {
            if self.ctrl() {
                return KeyBytes::one(l & 0x1f);
            }
            let upper = self.shift() ^ self.caps;
            return KeyBytes::one(if upper { l.to_ascii_uppercase() } else { l });
        }
        if let Some((lo, hi)) = punct(ev.code) {
            if self.ctrl() {
                // Ctrl-[ is ESC, Ctrl-] is GS; other
                // ctrl-punctuation has no shell meaning.
                return match lo {
                    b'[' => KeyBytes::one(0x1b),
                    b']' => KeyBytes::one(0x1d),
                    _ => KeyBytes::EMPTY,
                };
            }
            return KeyBytes::one(if self.shift() { hi } else { lo });
        }
        KeyBytes::one(match ev.code {
            1 => 0x1b,   // esc
            14 => 0x7f,  // backspace (editor takes 0x7f/0x08)
            15 => b'\t', // tab
            28 => b'\r', // enter (editor submits, swallows LF)
            57 => {
                if self.ctrl() {
                    0
                } else {
                    b' '
                }
            }
            _ => return KeyBytes::EMPTY,
        })
    }
}

// ---------------------------------------------------------------------
// The terminal core: screen + embedded shell (host-tested
// end to end — keyboard bytes in, shell output on screen).
// ---------------------------------------------------------------------

/// Outcome of matching one byte against PgUp/PgDn.
enum Pending {
    /// Partial sequence held in `pending`.
    Held,
    /// Complete PgUp/PgDn; the view paged.
    Paged,
    /// Not a paging sequence; replay held bytes.
    Flush,
}

/// Screen + line editor + the embedded shell. The main
/// loop owns syscalls; this owns what typing does.
pub struct Terminal {
    pub screen: TermScreen,
    editor: LineEditor,
    /// Bytes of a possible PgUp/PgDn sequence
    /// (`ESC[5~`/`ESC[6~`) held back from the editor
    /// until the sequence completes or mismatches —
    /// key events can split across `feed_bytes` calls.
    pending: [u8; 3],
    pending_len: usize,
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

impl Terminal {
    /// Fresh screen and editor, shell not yet started.
    pub fn new() -> Self {
        let mut term = Self {
            screen: TermScreen::new(),
            editor: LineEditor::new(),
            pending: [0; 3],
            pending_len: 0,
        };
        term.screen.write(BANNER.as_bytes());
        term.screen.write(rustv_sh::PROMPT.as_bytes());
        term
    }

    /// Feed input bytes (from the keymap) through the
    /// line editor, echoing to the screen and running
    /// submitted lines in the embedded shell. PgUp/PgDn
    /// page the scrollback instead of reaching the
    /// editor; any other input snaps the view back to
    /// the live bottom first. Returns `Some(code)` when
    /// the shell said `exit`.
    pub fn feed_bytes(&mut self, bytes: &[u8]) -> Option<i32> {
        for &byte in bytes {
            if self.pending_len > 0 || byte == 0x1b {
                match self.feed_pending(byte) {
                    Pending::Held | Pending::Paged => continue,
                    Pending::Flush => {
                        // Not PgUp/PgDn: replay the held
                        // bytes to the editor (it swallows
                        // escape sequences whole), then
                        // fall through with this byte.
                        let held = self.pending;
                        let held_len = self.pending_len;
                        self.pending_len = 0;
                        self.screen.scroll_to_bottom();
                        for &b in &held[..held_len] {
                            if let Some(code) = self.feed_editor(b) {
                                return Some(code);
                            }
                        }
                        if byte == 0x1b {
                            // This ESC may itself start a
                            // PgUp/PgDn sequence: hold it.
                            self.pending = [0x1b, 0, 0];
                            self.pending_len = 1;
                            continue;
                        }
                    }
                }
            }
            self.screen.scroll_to_bottom();
            if let Some(code) = self.feed_editor(byte) {
                return Some(code);
            }
        }
        None
    }

    /// Match `byte` against the PgUp/PgDn sequences,
    /// holding partial matches in `pending`.
    fn feed_pending(&mut self, byte: u8) -> Pending {
        const PGUP: &[u8] = b"\x1b[5~";
        const PGDN: &[u8] = b"\x1b[6~";
        let mut cand = [0u8; 4];
        cand[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
        cand[self.pending_len] = byte;
        let cand = &cand[..self.pending_len + 1];
        if cand == PGUP {
            self.pending_len = 0;
            self.screen.page_up();
            return Pending::Paged;
        }
        if cand == PGDN {
            self.pending_len = 0;
            self.screen.page_down();
            return Pending::Paged;
        }
        if PGUP.starts_with(cand) || PGDN.starts_with(cand) {
            self.pending[..cand.len()].copy_from_slice(cand);
            self.pending_len = cand.len();
            return Pending::Held;
        }
        Pending::Flush
    }

    /// One byte into the line editor + embedded shell.
    fn feed_editor(&mut self, byte: u8) -> Option<i32> {
        match self.editor.feed(byte) {
            Feed::Echo => self.screen.write(&[byte]),
            Feed::Backspace => self.screen.write(b"\x08 \x08"),
            // No speaker in a surface; a full line
            // just refuses the byte.
            Feed::Bell => {}
            Feed::Interrupt => {
                self.screen.write(b"^C\n");
                self.screen.write(rustv_sh::PROMPT.as_bytes());
            }
            Feed::ClearLine => {
                self.screen.write(b"\r\x1b[K");
                let line = self.editor.prompt_line();
                self.screen.write(line.as_bytes());
            }
            Feed::Submit => {
                self.screen.write(b"\n");
                let line = String::from_utf8_lossy(self.editor.as_bytes()).into_owned();
                self.editor.clear();
                let screen = &mut self.screen;
                let flow = rustv_sh::run_line(line.trim(), &mut |b| screen.write(b));
                match flow {
                    Flow::Exit(code) => return Some(code),
                    Flow::Continue => {
                        self.screen.write(rustv_sh::PROMPT.as_bytes());
                    }
                }
            }
            Feed::Ignored => {}
        }
        None
    }

    /// Drain the mailbox into the screen (`ipc:` lines,
    /// prompt redrawn — the UART shell's behaviour).
    /// Returns true when anything printed.
    pub fn drain_mailbox(&mut self) -> bool {
        let screen = &mut self.screen;
        rustv_sh::drain_mailbox(&self.editor, &mut |b| screen.write(b))
    }
}

// ---------------------------------------------------------------------
// The main loop: input_poll + mailbox + surface submit.
// ---------------------------------------------------------------------

/// The surface pixel buffer: 256 KiB — four times the
/// 64 KiB user heap, so a static BSS buffer (the sh
/// `rect` lesson). `UnsafeCell` keeps it out of
/// `.rodata`; userspace is single-threaded.
struct SurfacePixels(UnsafeCell<[u8; (SURFACE_W * SURFACE_H * 4) as usize]>);
unsafe impl Sync for SurfacePixels {}
static PIXELS: SurfacePixels =
    SurfacePixels(UnsafeCell::new([0; (SURFACE_W * SURFACE_H * 4) as usize]));

/// The terminal: register, banner window, submit the
/// surface, then poll keyboard + mailbox, blocking in
/// `input_wait` when idle. Re-renders/re-submits only on
/// change.
/// Never returns except via the shell's `exit` (init
/// restarts it, `restart = "always"`).
pub fn main() -> i32 {
    let _ = rt::register_name("terminal");
    rt::print("terminal: starting (fresh)\n");
    if let Ok(init) = u32::try_from(rt::lookup_name("init")) {
        let _ = rt::msg_send(init, b"ready terminal");
    }

    let mut term = Terminal::new();
    let mut keymap = Keymap::new();
    let mut surface_id: u32 = 0;
    let mut dirty = true;
    let mut last_submit_fail = 0u64;
    let mut submit_error_reported = false;
    let mut input_error_reported = false;
    let geom = proto::pack_surface_geom(SURFACE_X, SURFACE_Y, SURFACE_W, SURFACE_H, SURFACE_Z);
    let mut ev_buf = [0u8; proto::INPUT_EVENT_LEN];

    loop {
        let mut did_work = false;

        if term.drain_mailbox() {
            dirty = true;
            did_work = true;
        }

        // Keyboard events. The kernel routes them to the
        // focused pid (compositor click-to-focus); focus
        // 0 means any poller may take them. Between a
        // session switch's revoke and re-grant this is
        // -EPERM — report once, keep the window alive.
        loop {
            match rt::input_poll(&mut ev_buf) {
                1 => {
                    did_work = true;
                    input_error_reported = false;
                    let Some(ev) = proto::parse_input_event(&ev_buf) else {
                        break;
                    };
                    let bytes = keymap.feed(ev);
                    if bytes.is_empty() {
                        continue;
                    }
                    dirty = true;
                    if let Some(code) = term.feed_bytes(bytes.as_slice()) {
                        if surface_id != 0 {
                            let _ = rt::surface_destroy(surface_id);
                        }
                        rt::print(&format!("terminal: shell exit {code}, exiting\n"));
                        return code;
                    }
                }
                r if r < 0 && r != -proto::EAGAIN => {
                    if !input_error_reported {
                        input_error_reported = true;
                        rt::print(&format!(
                            "terminal: input_poll errno {}, waiting for grant\n",
                            -r
                        ));
                    }
                    break;
                }
                _ => break,
            }
        }

        if dirty {
            let now = rt::uptime();
            if last_submit_fail == 0 || now.saturating_sub(last_submit_fail) >= SUBMIT_RETRY_MS {
                // SAFETY: single-threaded; PIXELS is only
                // touched in this loop.
                let pixels = unsafe { &mut *PIXELS.0.get() };
                term.screen.render(pixels);
                let r = rt::surface_submit(surface_id, geom, pixels);
                if r > 0 {
                    if surface_id == 0 {
                        rt::print(&format!(
                            "terminal: surface {r} {}x{} at {},{} (fresh)\n",
                            SURFACE_W, SURFACE_H, SURFACE_X, SURFACE_Y
                        ));
                    }
                    surface_id = r as u32;
                    dirty = false;
                    submit_error_reported = false;
                    did_work = true;
                } else if r == 0 {
                    dirty = false;
                    did_work = true;
                } else {
                    // Pool full (-ENOSPC), surface reaped
                    // under us (-ESRCH: forget the id and
                    // re-allocate next retry), or a revoke
                    // window. Report once, retry throttled
                    // — never spin, never die.
                    if r == -proto::ESRCH || r == -proto::EPERM {
                        // Gone, or the slot was reaped and
                        // re-allocated to someone else.
                        surface_id = 0;
                    }
                    if !submit_error_reported {
                        submit_error_reported = true;
                        rt::print(&format!(
                            "terminal: surface_submit errno {}, retrying\n",
                            -r
                        ));
                    }
                    last_submit_fail = now;
                }
            }
        }

        if !did_work {
            // Block until keyboard input / mail, a submit
            // retry is due, or the heartbeat — no yield
            // spin. Errno (old kernel, revoked INPUT
            // handle) degrades to the old yield.
            let deadline =
                next_wait_deadline(rt::uptime(), dirty, last_submit_fail);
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

    fn key(code: u16, value: i32) -> proto::InputEvent {
        proto::InputEvent {
            kind: proto::INPUT_KIND_KEYBOARD,
            ev_type: proto::EV_KEY,
            code,
            value,
        }
    }

    /// Type a string through the keymap as press+release
    /// pairs (lowercase letters, digits, space, enter as
    /// `\n`), returning the bytes the shell would see.
    fn type_str(km: &mut Keymap, s: &str) -> alloc::vec::Vec<u8> {
        let code_of = |c: u8| -> u16 {
            match c {
                b'a'..=b'z' => (16..=50).find(|&code| letter(code) == Some(c)).unwrap(),
                b'1'..=b'9' => (c - b'1') as u16 + 2,
                b'0' => 11,
                b' ' => 57,
                b'\n' => 28,
                _ => panic!("type_str: unmapped {c}"),
            }
        };
        let mut out = alloc::vec::Vec::new();
        for c in s.bytes() {
            out.extend_from_slice(km.feed(key(code_of(c), 1)).as_slice());
            out.extend_from_slice(km.feed(key(code_of(c), 0)).as_slice());
        }
        out
    }

    #[test]
    fn wait_deadline_is_retry_due_or_heartbeat() {
        assert_eq!(next_wait_deadline(5000, false, 0), 6000);
        assert_eq!(next_wait_deadline(5000, true, 0), 6000);
        // Dirty with a throttled submit: wake at retry due,
        // even when that is sooner than the heartbeat.
        assert_eq!(next_wait_deadline(5000, true, 4500), 5500);
        // Clean again: the stale fail time is ignored.
        assert_eq!(next_wait_deadline(5000, false, 4500), 6000);
        assert_eq!(next_wait_deadline(u64::MAX, false, 0), u64::MAX);
    }

    #[test]
    fn screen_writes_wraps_and_scrolls() {
        let mut scr = TermScreen::new();
        scr.write(b"hello\nworld");
        assert_eq!(scr.cursor(), (5, 1));
        assert!(scr.text().starts_with("hello\nworld\n"));
        // Exactly COLS chars: pending wrap, no scroll yet;
        // the next char wraps to the following row.
        let mut scr = TermScreen::new();
        scr.write(&[b'x'; COLS]);
        assert_eq!(scr.cursor(), (COLS, 0));
        scr.write(b"y");
        assert_eq!(scr.cursor(), (1, 1));
        // Fill past the bottom: oldest rows scroll off.
        let mut scr = TermScreen::new();
        for i in 0..ROWS + 2 {
            scr.write(format!("row{i}\n").as_bytes());
        }
        let text = scr.text();
        assert!(!text.contains("row0\n"), "scrolled off: {text}");
        assert!(text.contains(&format!("row{}", ROWS + 1)));
        assert_eq!(scr.cursor().1, ROWS - 1);
    }

    #[test]
    fn screen_interprets_shell_ansi_and_controls() {
        let mut scr = TermScreen::new();
        scr.write(b"junk junk\nmore");
        // The `clear` builtin's exact output.
        scr.write(b"\x1b[2J\x1b[H");
        assert_eq!(scr.cursor(), (0, 0));
        assert!(scr.text().trim().is_empty());
        // Erase-to-EOL + CR (the ipc redraw shape).
        scr.write(b"rustv> partial");
        scr.write(b"\r\x1b[K");
        assert_eq!(scr.cursor(), (0, 0));
        assert!(scr.text().trim().is_empty());
        // Backspace moves, tab stops, bell/high bytes drop.
        scr.write(b"ab\x08c");
        assert!(scr.text().starts_with("ac"));
        scr.write(b"\tx");
        assert_eq!(scr.cursor(), (9, 0));
        scr.write(b"\x07\xe2\x80\x94y");
        assert_eq!(scr.cursor(), (10, 0), "bell + UTF-8 dash swallowed");
        // Unknown CSI is swallowed whole, not printed.
        scr.write(b"\x1b[31mz");
        assert_eq!(scr.cursor(), (11, 0));
    }

    #[test]
    fn screen_renders_text_and_cursor_block() {
        let mut scr = TermScreen::new();
        scr.write(b"hi");
        let mut buf = vec![0u8; (SURFACE_W * SURFACE_H * 4) as usize];
        scr.render(&mut buf);
        let fb = Framebuffer::new(&mut buf, SURFACE_W, SURFACE_H);
        assert!(fb.non_background_pixels(BG) > 100, "glyphs + cursor");
        // Cursor block at col 2: solid FG at its corner.
        let off = (2 * 8 * 4) as usize;
        assert_eq!(&fb.pixels[off..off + 4], &FG);
        // Empty screen still shows the cursor block only.
        let scr = TermScreen::new();
        let mut buf = vec![0u8; (SURFACE_W * SURFACE_H * 4) as usize];
        scr.render(&mut buf);
        let fb = Framebuffer::new(&mut buf, SURFACE_W, SURFACE_H);
        assert_eq!(fb.non_background_pixels(BG), 8 * 16);
    }

    #[test]
    fn keymap_letters_shift_caps_and_release() {
        let mut km = Keymap::new();
        assert_eq!(km.feed(key(30, 1)).as_slice(), b"a");
        assert!(km.feed(key(30, 0)).is_empty(), "release types nothing");
        assert_eq!(km.feed(key(30, 2)).as_slice(), b"a", "repeat types");
        // Shift held: uppercase + shifted punctuation.
        km.feed(key(42, 1));
        assert_eq!(km.feed(key(30, 1)).as_slice(), b"A");
        assert_eq!(km.feed(key(2, 1)).as_slice(), b"!");
        km.feed(key(42, 0));
        assert_eq!(km.feed(key(30, 1)).as_slice(), b"a");
        // Caps toggles on press only, letters only.
        km.feed(key(58, 1));
        km.feed(key(58, 0));
        assert_eq!(km.feed(key(30, 1)).as_slice(), b"A");
        assert_eq!(km.feed(key(2, 1)).as_slice(), b"1", "caps ignores digits");
        // Shift+caps cancels for letters.
        km.feed(key(54, 1));
        assert_eq!(km.feed(key(30, 1)).as_slice(), b"a");
        km.feed(key(54, 0));
        km.feed(key(58, 1));
        assert_eq!(km.feed(key(30, 1)).as_slice(), b"a");
    }

    #[test]
    fn keymap_ctrl_specials_and_non_keyboard() {
        let mut km = Keymap::new();
        km.feed(key(29, 1)); // left ctrl
        assert_eq!(km.feed(key(46, 1)).as_slice(), &[0x03], "ctrl-c");
        assert_eq!(km.feed(key(22, 1)).as_slice(), &[0x15], "ctrl-u");
        assert_eq!(km.feed(key(26, 1)).as_slice(), &[0x1b], "ctrl-[");
        km.feed(key(29, 0));
        assert_eq!(km.feed(key(28, 1)).as_slice(), b"\r", "enter");
        assert_eq!(km.feed(key(14, 1)).as_slice(), &[0x7f], "backspace");
        assert_eq!(km.feed(key(57, 1)).as_slice(), b" ", "space");
        assert_eq!(km.feed(key(103, 1)).as_slice(), b"\x1b[A", "up arrow");
        assert_eq!(km.feed(key(111, 1)).as_slice(), b"\x1b[3~", "delete");
        assert!(km.feed(key(59, 1)).is_empty(), "F1 unmapped");
        // Mouse + SYN events are the compositor's, not ours.
        let mouse = proto::InputEvent {
            kind: proto::INPUT_KIND_MOUSE,
            ev_type: proto::EV_KEY,
            code: proto::BTN_LEFT,
            value: 1,
        };
        assert!(km.feed(mouse).is_empty());
        let syn = proto::InputEvent {
            kind: proto::INPUT_KIND_KEYBOARD,
            ev_type: proto::EV_SYN,
            code: 0,
            value: 0,
        };
        assert!(km.feed(syn).is_empty());
    }

    #[test]
    fn end_to_end_shell_in_terminal_via_keyboard_events() {
        // The old test's shape (PLAN M7): keyboard events
        // in, shell output on the screen.
        let mut term = Terminal::new();
        let mut km = Keymap::new();
        assert!(term.screen.text().contains("rustv terminal (fresh)"));
        assert!(term.screen.text().contains("rustv>"));
        let bytes = type_str(&mut km, "echo hello window\n");
        assert_eq!(term.feed_bytes(&bytes), None);
        let text = term.screen.text();
        assert!(text.contains("rustv> echo hello window"), "{text}");
        assert!(text.contains("hello window"), "{text}");
        // Unknown command + a fresh prompt after it.
        let bytes = type_str(&mut km, "frobnicate\n");
        assert_eq!(term.feed_bytes(&bytes), None);
        assert!(term.screen.text().contains("unknown command: frobnicate"));
        // Backspace editing: type "echx", erase, "o ok".
        let mut bytes = type_str(&mut km, "echx");
        bytes.extend_from_slice(km.feed(key(14, 1)).as_slice());
        bytes.extend_from_slice(&type_str(&mut km, "o ok\n"));
        assert_eq!(term.feed_bytes(&bytes), None);
        assert!(term.screen.text().contains("ok"), "{}", term.screen.text());
        // Ctrl-C discards the line; exit leaves the shell.
        let mut bytes = type_str(&mut km, "junk");
        km.feed(key(29, 1));
        bytes.extend_from_slice(km.feed(key(46, 1)).as_slice());
        km.feed(key(29, 0));
        assert_eq!(term.feed_bytes(&bytes), None);
        assert!(term.screen.text().contains("^C"));
        let bytes = type_str(&mut km, "exit 3\n");
        assert_eq!(term.feed_bytes(&bytes), Some(3));
    }

    #[test]
    fn help_wraps_within_the_grid() {
        // 32 cols is narrow: help lines wrap, nothing is
        // lost off the right edge, and the prompt returns.
        let mut term = Terminal::new();
        assert_eq!(term.feed_bytes(b"help\n"), None);
        let text = term.screen.text();
        // 16 rows: help's head scrolls into scrollback;
        // the tail — rect, fault — and the prompt stay
        // visible live. Nothing is lost off the right
        // edge: long lines wrap.
        for name in ["rect", "fault", "submit a"] {
            assert!(text.contains(name), "help tail shows {name}: {text}");
        }
        // The last visible row is the fresh prompt (help
        // scrolled; the prompt is what the user acts on).
        let last = text.lines().rfind(|l| !l.is_empty()).unwrap();
        assert_eq!(last, "rustv>");
    }

    #[test]
    fn scrollback_pages_clamps_and_evicts_oldest() {
        let mut scr = TermScreen::new();
        for i in 0..40 {
            scr.write(format!("row{i}\n").as_bytes());
        }
        // 40 rows written, 15 live above the cursor row:
        // the rest are in scrollback, none lost yet.
        assert_eq!(scr.scrollback_len(), 25);
        assert!(!scr.text().contains("row0\n"), "live: {}", scr.text());
        scr.page_up();
        assert_eq!(scr.view_offset(), ROWS);
        assert!(scr.text().contains("row9\n"), "paged: {}", scr.text());
        scr.page_up();
        assert_eq!(scr.view_offset(), 25, "clamped at oldest");
        assert!(scr.text().starts_with("row0\n"), "top: {}", scr.text());
        scr.page_down();
        scr.page_down();
        assert_eq!(scr.view_offset(), 0, "clamped at live");
        assert!(scr.text().contains("row39"));
        // Ring eviction: far past capacity, oldest go,
        // newest stay, length pins at the cap.
        for i in 40..300 {
            scr.write(format!("row{i}\n").as_bytes());
        }
        assert_eq!(scr.scrollback_len(), SCROLLBACK_ROWS);
        scr.page_up();
        scr.page_up();
        scr.page_up();
        scr.page_up();
        scr.page_up();
        scr.page_up();
        scr.page_up();
        scr.page_up();
        assert_eq!(scr.view_offset(), SCROLLBACK_ROWS);
        assert!(!scr.text().contains("row0\n"), "evicted: {}", scr.text());
        assert!(
            scr.text().contains("row157\n"),
            "oldest kept: {}",
            scr.text()
        );
    }

    #[test]
    fn scrollback_view_anchors_under_new_output() {
        let mut scr = TermScreen::new();
        for i in 0..40 {
            scr.write(format!("row{i}\n").as_bytes());
        }
        scr.page_up();
        let before = scr.text();
        // Async output (an ipc: line) must not yank the
        // paged-back view to different rows.
        scr.write(b"ipc: hello\n");
        assert_eq!(scr.text(), before);
        assert_eq!(scr.view_offset(), ROWS + 1);
        // Clear purges scrollback with the grid.
        scr.write(b"\x1b[2J\x1b[H");
        assert_eq!(scr.scrollback_len(), 0);
        assert_eq!(scr.view_offset(), 0);
        assert!(scr.text().trim().is_empty());
    }

    #[test]
    fn pgup_pgdn_keys_page_and_typing_snaps_back() {
        // End to end: help's head, scrolled off live, is
        // reachable with PgUp; typing returns to live.
        let mut term = Terminal::new();
        let mut km = Keymap::new();
        assert_eq!(term.feed_bytes(b"help\n"), None);
        assert!(term.screen.scrollback_len() > 0);
        assert!(!term.screen.text().contains("builtins:"));
        let pgup = km.feed(key(104, 1));
        assert_eq!(pgup.as_slice(), b"\x1b[5~");
        assert_eq!(term.feed_bytes(pgup.as_slice()), None);
        assert!(term.screen.view_offset() > 0);
        assert!(
            term.screen.text().contains("print th"),
            "help middle: {}",
            term.screen.text()
        );
        // A second PgUp (clamped) reaches the head.
        assert_eq!(term.feed_bytes(pgup.as_slice()), None);
        assert!(
            term.screen.text().contains("builtins:"),
            "help head: {}",
            term.screen.text()
        );
        // PgDn back to the prompt.
        let pgdn = km.feed(key(109, 1));
        for _ in 0..3 {
            assert_eq!(term.feed_bytes(pgdn.as_slice()), None);
        }
        assert_eq!(term.screen.view_offset(), 0);
        // Split sequence across feed_bytes calls pages too.
        assert_eq!(term.feed_bytes(b"\x1b["), None);
        assert_eq!(term.feed_bytes(b"5~"), None);
        assert!(term.screen.view_offset() > 0);
        // Typing snaps to live and reaches the editor.
        assert_eq!(term.feed_bytes(b"x"), None);
        assert_eq!(term.screen.view_offset(), 0);
        assert!(term.screen.text().contains("rustv> x"));
        // Other escape sequences still reach the editor
        // (swallowed there) and snap the view.
        assert_eq!(term.feed_bytes(b"\x1b[5~"), None);
        assert!(term.screen.view_offset() > 0);
        assert_eq!(term.feed_bytes(b"\x1b[A"), None);
        assert_eq!(term.screen.view_offset(), 0);
        assert!(term.screen.text().contains("rustv> x"));
    }

    #[test]
    fn clear_builtin_clears_the_window() {
        let mut term = Terminal::new();
        assert_eq!(term.feed_bytes(b"echo stuff\n"), None);
        assert!(term.screen.text().contains("stuff"));
        assert_eq!(term.feed_bytes(b"clear\n"), None);
        let text = term.screen.text();
        assert!(!text.contains("stuff"), "{text}");
        assert!(text.starts_with("rustv>"), "prompt at home: {text}");
    }
}
