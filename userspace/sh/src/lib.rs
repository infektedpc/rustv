//! The RustV shell (fresh-tree rewrite, 2026-12-22).
//!
//! The old tree's sh source is not in this sandbox; the
//! observable contract was recovered from the old ELF's
//! strings and the milestone proofs (see
//! `proactivity/rustv-sh-rewrite/PLAN.md`): prompt `rustv> `,
//! the fourteen builtins in [`HELP`], mailbox lines printed
//! as `ipc: <payload>`, errors by errno name, and
//! `unknown command: … (type \`help\`)`.
//!
//! Deliberate upgrades over the old shell, all free:
//!
//! - It registers its name (`register_name("sh")` — the old
//!   sh never did; the kernel's task-directory fallback made
//!   hello's lookup work anyway, registering is still the
//!   correct thing).
//! - `uname` says `riscv64`. The old ELF said `x86_64` on a
//!   riscv64 OS; that is plainly a bug, not a contract.
//! - `ping` drives the M8 net syscalls (`net_ping` /
//!   `net_ping_poll`). The old ELF predates them and used
//!   SYS_PING, which is now a kernel no-op returning 0 —
//!   byte-parity there would be a ping that always lies.
//! - Async `ipc:` output redraws the prompt and the
//!   half-typed line instead of garbling it.
//! - The banner says `(fresh)`, so a first on-box boot can
//!   confirm the fresh shell shadowed the old-tree ELF in
//!   the kernel's embed lookup instead of debugging the
//!   wrong shell.
//!
//! Shape, like hello/net: pure logic (line editor, parser,
//! builtin argument checks, input-event decoding, error
//! lines) is host-testable; syscalls live only at the edges
//! (the builtins, `main`). All output goes through the
//! [`Sink`] seam — fd 1 here, the terminal's cell grid
//! when the terminal embeds this shell in-process (the
//! old terminal's `TerminalBackend` shape). No Linux
//! anything (decision of 2026-12-08): the shell talks only to
//! RustV's own syscall surface via `rustv-rt`.
//!
//! Function and UI map: `LineEditor::feed` turns input bytes
//! into an edited command line, `run_line` parses and
//! dispatches it to the `builtin_*` handlers, and all output
//! goes through the `out`/`out_bytes` sink seam — the serial
//! console when the shell runs standalone, the terminal's cell
//! grid when it runs embedded. `drain_mailbox` prints service
//! replies (`ipc: ...`) between prompts.

#![no_std]

extern crate alloc;

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use rustv_proto as proto;
use rustv_rt as rt;

/// The prompt (the old shell's, verbatim).
pub const PROMPT: &str = "rustv> ";

/// Printed once at startup, before the first prompt.
pub const BANNER: &str = "rustv shell (fresh) — type `help` for builtins\n";

/// The `help` builtin's output: the old ELF's builtin list.
pub const HELP: &str = "\
rustv shell builtins:
  help                  print this list
  echo <text>           print text
  uptime                milliseconds since boot
  uname                 system identification
  clear                 clear the screen
  exit [code]           exit the shell (init restarts it)
  msg <pid> <text>      send text to a task's mailbox
  ls [path]             list a directory (default /)
  cat <path>            print a file
  write <path> <text>   write text to a file on the disk
  ping [ip]             ping an address (default 10.0.2.2)
  input [count]         print input events (default 10, 2 s window)
  rect <x> <y> <w> <h> <color>
                        submit a solid-color surface
  fault                 read hello's slot (isolation proof; kills the shell)
";

/// `uname` output. The old ELF said `x86_64`; fixed to the
/// architecture RustV actually runs on (see module docs).
pub const UNAME: &str = "RustV 0.1.0 riscv64 rustv\n";

/// Longest line the editor holds. Past it, bytes are refused
/// with a bell rather than silently dropped or wrapping.
pub const MAX_LINE: usize = 256;

// ---------------------------------------------------------------------
// The line editor (pure state machine, host-tested).
// ---------------------------------------------------------------------

/// What one fed byte did to the line. The caller owns all
/// output: echo the byte, erase one cell, submit, redraw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    /// Nothing to show (a swallowed escape sequence, a
    /// control byte with no binding, the LF of a CRLF pair).
    Ignored,
    /// A printable byte was appended; echo it.
    Echo,
    /// Backspace removed a byte; erase one cell.
    Backspace,
    /// Enter: the line is complete (still in the editor —
    /// copy it out, then `clear`).
    Submit,
    /// Ctrl-C: the line was discarded; show `^C` + prompt.
    Interrupt,
    /// Ctrl-U: the line was discarded; redraw prompt + line.
    ClearLine,
    /// The line is full; ring the bell, byte refused.
    Bell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscState {
    Normal,
    Esc,
    Csi,
}

/// A minimal line editor: printable bytes, backspace,
/// Ctrl-C/Ctrl-U, Enter. Arrow-key escape sequences are
/// swallowed whole (no history — that contract belongs to
/// the terminal rewrite). The kernel stdin queue is raw
/// bytes with no line discipline, so all of this is ours.
pub struct LineEditor {
    buf: [u8; MAX_LINE],
    len: usize,
    esc: EscState,
    /// Swallow one LF right after a CR submit, so a CRLF
    /// sender does not submit a second, empty line.
    skip_lf: bool,
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

impl LineEditor {
    pub const fn new() -> Self {
        Self {
            buf: [0; MAX_LINE],
            len: 0,
            esc: EscState::Normal,
            skip_lf: false,
        }
    }

    /// The line as typed (bytes; may be non-UTF8 if the
    /// sender sent raw bytes — the parser lossy-decodes).
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// True when nothing has been typed on this line.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Discard the current line and reset escape state.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Prompt + line, for the redraw after async output
    /// (an `ipc:` line landing mid-typing).
    pub fn prompt_line(&self) -> String {
        let mut s = String::from(PROMPT);
        s.push_str(&String::from_utf8_lossy(self.as_bytes()));
        s
    }

    /// Feed one stdin byte.
    pub fn feed(&mut self, byte: u8) -> Feed {
        match self.esc {
            EscState::Esc => {
                self.esc = if byte == b'[' {
                    EscState::Csi
                } else {
                    EscState::Normal
                };
                return Feed::Ignored;
            }
            EscState::Csi => {
                // CSI ends at a final byte 0x40..=0x7e.
                if (0x40..=0x7e).contains(&byte) {
                    self.esc = EscState::Normal;
                }
                return Feed::Ignored;
            }
            EscState::Normal => {}
        }
        if self.skip_lf {
            self.skip_lf = false;
            if byte == b'\n' {
                return Feed::Ignored;
            }
        }
        match byte {
            b'\r' => {
                self.skip_lf = true;
                Feed::Submit
            }
            b'\n' => Feed::Submit,
            0x08 | 0x7f => {
                if self.len == 0 {
                    Feed::Ignored
                } else {
                    self.len -= 1;
                    Feed::Backspace
                }
            }
            0x03 => {
                // Ctrl-C
                self.clear();
                Feed::Interrupt
            }
            0x15 => {
                // Ctrl-U
                self.clear();
                Feed::ClearLine
            }
            0x1b => {
                self.esc = EscState::Esc;
                Feed::Ignored
            }
            // Printable ASCII, plus raw high bytes (UTF-8
            // passes through byte-wise and echoes as sent).
            0x20..=0x7e | 0x80..=0xff => {
                if self.len >= MAX_LINE {
                    Feed::Bell
                } else {
                    self.buf[self.len] = byte;
                    self.len += 1;
                    Feed::Echo
                }
            }
            _ => Feed::Ignored,
        }
    }
}

// ---------------------------------------------------------------------
// Parsing and pure builtin helpers (host-tested).
// ---------------------------------------------------------------------

/// Split a line into whitespace-separated words.
pub fn split_args(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

/// The remainder of `line` after its first `words`
/// whitespace-separated words, with the separating
/// whitespace stripped but inner spacing preserved — what
/// `echo`/`msg`/`write` print or send as `<text>`.
pub fn rest_after(line: &str, words: usize) -> &str {
    let mut rest = line.trim_start();
    for _ in 0..words {
        match rest.find(char::is_whitespace) {
            Some(i) => rest = rest[i..].trim_start(),
            None => return "",
        }
    }
    rest.trim_end()
}

/// A non-negative decimal integer, or `None` for anything
/// else (signs, hex, junk, overflow). No panics, whatever
/// was typed.
pub fn parse_u32(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in s.as_bytes() {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((c - b'0') as u32)?;
    }
    Some(v)
}

/// Parse a dotted quad (`10.0.2.2`) into the u32 the kernel
/// wants (big-endian byte order, as in `NetStatus`).
pub fn parse_ip(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let mut ip: u32 = 0;
    for _ in 0..4 {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        let v = parse_u32(part)?;
        if v > 255 {
            return None;
        }
        ip = (ip << 8) | v;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(ip)
}

/// `uptime` output for `ms` since boot.
pub fn uptime_line(ms: u64) -> String {
    format!("uptime: {ms} ms\n")
}

/// The unknown-command line (the old shell's wording).
pub fn unknown_line(cmd: &str) -> String {
    format!("unknown command: {cmd} (type `help`)\n")
}

/// One error line: `{context}: {ERRNO} ({ret})`. `ret` is
/// the syscall's negative errno, as returned.
pub fn errno_line(context: &str, ret: i64) -> String {
    format!("{context}: {} ({ret})\n", proto::errno_name(-ret))
}

/// A `rect` color by name, as B8G8R8X8 bytes (the surface
/// pixel format). The old shell's color set.
pub fn color(name: &str) -> Option<[u8; 4]> {
    Some(match name {
        "grey" | "gray" => [128, 128, 128, 0],
        "red" => [0, 0, 255, 0],
        "green" => [0, 255, 0, 0],
        "blue" => [255, 0, 0, 0],
        "cyan" => [255, 255, 0, 0],
        _ => return None,
    })
}

/// A validated `rect` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RectArgs {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub color: [u8; 4],
}

/// Validate `rect` arguments. `Err` is the exact line to
/// print (usage, or the old shell's unknown-color line).
/// x/y fit the geometry packing's 12 bits; w/h are the
/// kernel's surface bound, 1..=256 per side.
pub fn parse_rect(args: &[&str]) -> Result<RectArgs, String> {
    const USAGE: &str = "usage: rect <x> <y> <w> <h> <color>\n";
    if args.len() != 5 {
        return Err(USAGE.to_owned());
    }
    let num = |s: &str| parse_u32(s).ok_or_else(|| USAGE.to_owned());
    let (x, y, w, h) = (num(args[0])?, num(args[1])?, num(args[2])?, num(args[3])?);
    if x > 0xfff || y > 0xfff || !(1..=256).contains(&w) || !(1..=256).contains(&h) {
        return Err(USAGE.to_owned());
    }
    let color = color(args[4]).ok_or_else(|| format!("rect: unknown color '{}'\n", args[4]))?;
    Ok(RectArgs { x, y, w, h, color })
}

/// The `input` count: default 10, else 1..=64 (the old
/// shell's bound). `None` means print the usage line.
pub fn parse_input_count(arg: Option<&str>) -> Option<u32> {
    match arg {
        None => Some(10),
        Some(s) => parse_u32(s).filter(|n| (1..=64).contains(n)),
    }
}

/// Decode one 12-byte kernel input event (kind u16,
/// ev_type u16, code u16, pad, value i32 at offset 8 — see
/// `kernel/src/vinput.rs`) into its print line, without the
/// trailing newline. Kinds: 1 keyboard, 2 mouse. Types are
/// evdev's: 0 syn, 1 key, 2 rel, 3 abs.
pub fn format_input_event(buf: &[u8]) -> String {
    if buf.len() < 12 {
        return format!("input: short event ({} bytes)", buf.len());
    }
    let kind = u16::from_le_bytes([buf[0], buf[1]]);
    let ev_type = u16::from_le_bytes([buf[2], buf[3]]);
    let code = u16::from_le_bytes([buf[4], buf[5]]);
    let value = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if ev_type == 0 {
        return "input: syn report".to_owned();
    }
    let kind_name = match kind {
        1 => "keyboard",
        2 => "mouse",
        _ => return format!("input: unknown kind {kind} type {ev_type} code {code} value {value}"),
    };
    match ev_type {
        1 => {
            let action = match value {
                0 => "release",
                1 => "press",
                2 => "repeat",
                _ => return format!("input: {kind_name} key code {code} value {value}"),
            };
            format!("input: {kind_name} key code {code} {action}")
        }
        2 => format!("input: {kind_name} rel code {code} value {value}"),
        3 => format!("input: {kind_name} abs code {code} value {value}"),
        _ => format!("input: {kind_name} type {ev_type} code {code} value {value}"),
    }
}

// ---------------------------------------------------------------------
// Output and the builtin executor (syscall edges).
// ---------------------------------------------------------------------

/// Write all of `bytes` to `fd`, retrying short writes (the
/// kernel caps one UART write at 1024 bytes and one file
/// write at `FS_IO_MAX`). Returns the total written, or the
/// first negative errno. A zero-progress write is `-EIO`,
/// never an infinite loop.
fn write_all(fd: i32, bytes: &[u8]) -> i64 {
    let mut done = 0usize;
    while done < bytes.len() {
        let r = rt::write(fd, &bytes[done..]);
        if r < 0 {
            return r;
        }
        if r == 0 {
            return -proto::EIO;
        }
        done += r as usize;
    }
    done as i64
}

/// The shell's output seam: every byte the shell prints
/// (banner, prompt, builtin output, `ipc:` lines) goes
/// through a caller-supplied sink. The UART shell passes
/// fd 1; the terminal passes its cell grid — the old
/// terminal embedded the shell in-process exactly this
/// way (`TerminalBackend` intercepting fd 1/2), and the
/// fresh terminal does the same through this seam instead
/// of a second copy of the builtins.
pub type Sink<'a> = &'a mut dyn FnMut(&[u8]);

/// Print through the sink, whole string, however long.
fn out(sink: Sink, s: &str) {
    sink(s.as_bytes());
}

fn out_bytes(sink: Sink, bytes: &[u8]) {
    sink(bytes);
}

/// What running one line decided: keep going, or exit the
/// shell with this code (init restarts it, `restart =
/// "always"` — the exit/restart cycle is the proof the
/// supervisor owns the shell).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Exit(i32),
}

/// Run one submitted line. Empty lines are a no-op (just a
/// fresh prompt from the caller).
pub fn run_line(line: &str, sink: Sink) -> Flow {
    let args = split_args(line);
    let Some((&cmd, rest)) = args.split_first() else {
        return Flow::Continue;
    };
    match cmd {
        "help" => out(sink, HELP),
        "echo" => out(sink, &format!("{}\n", rest_after(line, 1))),
        "uptime" => out(sink, &uptime_line(rt::uptime())),
        "uname" => out(sink, UNAME),
        // ANSI clear + home. The old shell's mechanism is
        // not evidenced in its strings (no escape sequence
        // found); the terminal rewrite will define the real
        // contract. On the serial console this is what a
        // terminal emulator expects.
        "clear" => out(sink, "\x1b[2J\x1b[H"),
        "exit" => {
            let code = rest.first().and_then(|s| parse_u32(s)).unwrap_or(0);
            return Flow::Exit(code as i32);
        }
        "msg" => builtin_msg(sink, line, rest),
        "ls" => builtin_ls(sink, rest),
        "cat" => builtin_cat(sink, rest),
        "write" => builtin_write(sink, line, rest),
        "ping" => builtin_ping(sink, rest),
        "input" => builtin_input(sink, rest),
        "rect" => builtin_rect(sink, rest),
        "fault" => builtin_fault(sink),
        _ => out(sink, &unknown_line(cmd)),
    }
    Flow::Continue
}

/// `msg <pid> <text>`: raw text to a task's mailbox. This
/// is how the shell reaches init (`msg 1 initctl status`
/// style — init spawns a transient initctl and forwards).
fn builtin_msg(sink: Sink, line: &str, args: &[&str]) {
    let text = rest_after(line, 2);
    let Some(pid) = args.first().and_then(|s| parse_u32(s)) else {
        out(sink, "usage: msg <pid> <text>\n");
        return;
    };
    if text.is_empty() {
        out(sink, "usage: msg <pid> <text>\n");
        return;
    }
    let r = rt::msg_send(pid, text.as_bytes());
    if r < 0 {
        out(sink, &errno_line(&format!("msg: pid {pid}"), r));
    } else {
        out(sink, &format!("msg: sent {r} bytes to pid {pid}\n"));
    }
}

/// `ls [path]`: one directory entry per `read` call
/// (`"name\n"` / `"name/\n"`), collected and sorted (the
/// kernel returns inode order; the old shell sorted).
/// Bounded collection — a directory past the cap prints
/// what it has plus a truncation note instead of eating
/// the 64 KiB heap.
fn builtin_ls(sink: Sink, args: &[&str]) {
    if args.len() > 1 {
        out(sink, "usage: ls [path]\n");
        return;
    }
    let path = args.first().copied().unwrap_or("/");
    let fd = rt::open(path, proto::O_RDONLY | proto::O_DIRECTORY);
    if fd < 0 {
        out(sink, &errno_line(&format!("ls: {path}"), fd));
        return;
    }
    let fd = fd as i32;
    let mut entries: Vec<String> = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 256];
    loop {
        let r = rt::read(fd, &mut buf);
        if r < 0 {
            out(sink, &errno_line(&format!("ls: {path}"), r));
            break;
        }
        if r == 0 {
            break;
        }
        let entry = String::from_utf8_lossy(&buf[..r as usize]);
        let entry = entry.trim_end_matches('\n');
        if entries.len() >= 512 {
            truncated = true;
            break;
        }
        entries.push(entry.to_owned());
    }
    let _ = rt::close(fd);
    entries.sort();
    for entry in &entries {
        out(sink, &format!("{entry}\n"));
    }
    if truncated {
        out(sink, "ls: … (truncated)\n");
    }
}

/// `cat <path>`: stream the file in `FS_IO_MAX` chunks,
/// never whole-file (64 KiB heap). A final newline is added
/// when the file does not end with one, so the next prompt
/// starts on its own line.
fn builtin_cat(sink: Sink, args: &[&str]) {
    let Some(&path) = args.first() else {
        out(sink, "usage: cat <path>\n");
        return;
    };
    if args.len() > 1 {
        out(sink, "usage: cat <path>\n");
        return;
    }
    let fd = rt::open(path, proto::O_RDONLY);
    if fd < 0 {
        out(sink, &errno_line(&format!("cat: {path}"), fd));
        return;
    }
    let fd = fd as i32;
    let mut buf = [0u8; proto::FS_IO_MAX];
    let mut last: Option<u8> = None;
    loop {
        let r = rt::read(fd, &mut buf);
        if r < 0 {
            out(sink, &errno_line(&format!("cat: {path}"), r));
            break;
        }
        if r == 0 {
            break;
        }
        let chunk = &buf[..r as usize];
        out_bytes(sink, chunk);
        last = chunk.last().copied();
    }
    let _ = rt::close(fd);
    if let Some(b) = last {
        if b != b'\n' {
            out(sink, "\n");
        }
    }
}

/// `write <path> <text>`: create/truncate and write the
/// text plus a trailing newline (a text file `cat` reads
/// back cleanly; the old shell's exact choice is not
/// evidenced in its strings). `O_CREAT` auto-creates
/// parents kernel-side.
fn builtin_write(sink: Sink, line: &str, args: &[&str]) {
    let text = rest_after(line, 2);
    let Some(&path) = args.first() else {
        out(sink, "usage: write <path> <text>\n");
        return;
    };
    if text.is_empty() {
        out(sink, "usage: write <path> <text>\n");
        return;
    }
    let fd = rt::open(path, proto::O_WRONLY | proto::O_CREAT | proto::O_TRUNC);
    if fd < 0 {
        out(sink, &errno_line(&format!("write: {path}"), fd));
        return;
    }
    let fd = fd as i32;
    let body = format!("{text}\n");
    let r = write_all(fd, body.as_bytes());
    let _ = rt::close(fd);
    if r < 0 {
        out(sink, &errno_line(&format!("write: {path}"), r));
    } else {
        out(sink, &format!("write: wrote {r} bytes to {path}\n"));
    }
}

/// `ping [ip]`: start the M8 ICMP echo, poll sleeping a tick
/// until the round-trip, an errno, or a shell-side deadline
/// (the kernel timeout is 5 s; the deadline only guards a
/// kernel that never answers, so the prompt always comes
/// back). No net device is a printed state, not a death.
fn builtin_ping(sink: Sink, args: &[&str]) {
    if args.len() > 1 {
        out(sink, "usage: ping [ip] (e.g. ping 10.0.2.2)\n");
        return;
    }
    let target = args.first().copied().unwrap_or("10.0.2.2");
    let Some(ip) = parse_ip(target) else {
        out(sink, "usage: ping [ip] (e.g. ping 10.0.2.2)\n");
        return;
    };
    let r = rt::net_ping(ip, 5000);
    if r < 0 {
        if r == -proto::ENODEV {
            out(sink, "ping: no network device\n");
        } else {
            out(sink, &errno_line(&format!("ping: {target}"), r));
        }
        return;
    }
    let deadline = rt::uptime() + 6000;
    loop {
        match rt::net_ping_poll() {
            r if r >= 0 => {
                out(sink, &format!("ping: reply from {target}: time={r} ms\n"));
                return;
            }
            r if r == -proto::EAGAIN => {
                if rt::uptime() >= deadline {
                    out(
                        sink,
                        &errno_line(&format!("ping: {target}"), -proto::ETIMEDOUT),
                    );
                    return;
                }
                // Sleep one tick between polls (the net
                // service's shape); errno degrades to yield.
                rt::sleep_ms(rt::TICK_MS);
            }
            r => {
                if r == -proto::ENODEV {
                    out(sink, "ping: no network device\n");
                } else {
                    out(sink, &errno_line(&format!("ping: {target}"), r));
                }
                return;
            }
        }
    }
}

/// `input [count]`: print up to `count` input events in a
/// 2 s window. Needs the live INPUT READ handle the seat
/// grants at spawn; between a session switch's revoke and
/// re-grant that is `-EPERM` — printed, shell lives. Stdin
/// (the prompt) is not handle-gated and keeps working.
fn builtin_input(sink: Sink, args: &[&str]) {
    if args.len() > 1 {
        out(sink, "usage: input [count] (1..=64)\n");
        return;
    }
    let Some(count) = parse_input_count(args.first().copied()) else {
        out(sink, "usage: input [count] (1..=64)\n");
        return;
    };
    let deadline = rt::uptime() + 2000;
    let mut got = 0u32;
    let mut buf = [0u8; 12];
    while got < count {
        match rt::input_poll(&mut buf) {
            1 => {
                out(sink, &format!("{}\n", format_input_event(&buf)));
                got += 1;
            }
            r if r == -proto::EAGAIN => {
                if rt::uptime() >= deadline {
                    break;
                }
                // Block until an event lands or the window
                // closes; errno degrades to yield.
                if rt::input_wait(deadline, false) < 0 {
                    rt::yield_now();
                }
            }
            r if r < 0 => {
                out(sink, &errno_line("input", r));
                return;
            }
            r => {
                out(sink, &format!("input: unexpected return {r}\n"));
                return;
            }
        }
    }
    if got == 0 {
        out(sink, "input: no events\n");
    }
}

/// The `rect` pixel buffer: a full 256×256 surface is
/// 256 KiB — four times the 64 KiB user heap, so it cannot
/// be a heap allocation (alloc failure would panic → exit 1
/// → restart loop). A static BSS buffer instead: the slot
/// is 16 MiB and the image grows by exactly this. The
/// `UnsafeCell` keeps it out of `.rodata` (the rt heap's
/// load-bearing lesson); userspace is single-threaded, so
/// the `Sync` impl cannot race.
struct RectPixels(UnsafeCell<[u8; 256 * 256 * 4]>);
unsafe impl Sync for RectPixels {}
static RECT_PIXELS: RectPixels = RectPixels(UnsafeCell::new([0; 256 * 256 * 4]));

/// `rect <x> <y> <w> <h> <color>`: fill the static buffer
/// with the solid color and submit it. Without a
/// compositor the surface still lands in the kernel's
/// 8-slot table; a full table is `-ENOSPC`, printed, and
/// the shell lives. Each `rect` allocates a fresh surface
/// (id 0), like the old shell.
fn builtin_rect(sink: Sink, args: &[&str]) {
    let rect = match parse_rect(args) {
        Ok(r) => r,
        Err(line) => {
            out(sink, &line);
            return;
        }
    };
    let need = (rect.w * rect.h * 4) as usize;
    // SAFETY: single-threaded userspace; nothing else
    // touches the buffer, and the slice does not outlive
    // the submit call.
    let pixels = unsafe { &mut *RECT_PIXELS.0.get() };
    for i in (0..need).step_by(4) {
        pixels[i..i + 4].copy_from_slice(&rect.color);
    }
    let geom = proto::pack_surface_geom(rect.x, rect.y, rect.w, rect.h, 0);
    let r = rt::surface_submit(0, geom, &pixels[..need]);
    if r < 0 {
        out(sink, &errno_line("rect", r));
    } else {
        out(
            sink,
            &format!(
                "rect: surface {r} {}x{} at {},{}\n",
                rect.w, rect.h, rect.x, rect.y
            ),
        );
    }
}

/// `fault`: deliberately read hello's slot (`0x8300_0000`)
/// — the per-task page-table proof. With isolation this
/// faults and kills only the shell; init restarts it
/// (`restart = "always"`) and the prompt returns, other
/// services untouched. That restart is the proof. The one
/// contained `unsafe` read in the shell, and it is the
/// builtin's whole purpose.
fn builtin_fault(sink: Sink) {
    out(sink, "fault: reading 0x83000000 (hello's slot)...\n");
    // SAFETY: deliberately not safe — that is the point.
    // The address is another task's slot; the read either
    // faults (isolation holds, this task dies) or returns
    // a word (shared table, printed below). Volatile so
    // the compiler cannot elide or invent the access.
    let v = unsafe { core::ptr::read_volatile(0x8300_0000usize as *const u32) };
    out(
        sink,
        &format!("fault: read {v:#010x} — no fault (shared table, no isolation)\n"),
    );
}

// ---------------------------------------------------------------------
// The main loop: stdin + mailbox + input_wait.
// ---------------------------------------------------------------------

/// Drain the mailbox, printing each message as
/// `ipc: <payload>`. Returns true when anything printed.
/// Async output must not garble a half-typed line: erase
/// the current line, print, then redraw prompt + line.
pub fn drain_mailbox(editor: &LineEditor, sink: Sink) -> bool {
    let mut printed = false;
    let mut buf = [0u8; proto::MAILBOX_MSG_MAX];
    loop {
        let n = rt::msg_try_recv(&mut buf);
        if n <= 0 {
            break;
        }
        let payload = String::from_utf8_lossy(&buf[..n as usize]);
        let payload = payload.trim_end_matches(['\n', '\r']);
        if !printed && !editor.is_empty() {
            out(sink, "\r\x1b[K");
        }
        out(sink, &format!("ipc: {payload}\n"));
        printed = true;
    }
    if printed {
        out(sink, &editor.prompt_line());
    }
    printed
}

/// The shell: register the name, banner, prompt, then poll
/// stdin and the mailbox, blocking in `input_wait` (stdin
/// flag) when idle — the last yield-poll loop in userspace
/// (init/net/compositor/terminal already block). Never
/// returns except via `exit`.
pub fn main() -> i32 {
    let _ = rt::register_name("sh");
    // The UART backend: shell output is fd 1, whole
    // writes however long (the kernel caps one write).
    let mut uart = |bytes: &[u8]| {
        let _ = write_all(1, bytes);
    };
    let sink: Sink = &mut uart;
    out(sink, BANNER);
    let mut editor = LineEditor::new();
    out(sink, PROMPT);
    let mut stdin_buf = [0u8; 64];
    let mut stdin_error_reported = false;
    loop {
        let mut did_work = drain_mailbox(&editor, sink);
        match rt::read(0, &mut stdin_buf) {
            n if n > 0 => {
                did_work = true;
                stdin_error_reported = false;
                for &byte in &stdin_buf[..n as usize] {
                    match editor.feed(byte) {
                        Feed::Echo => out_bytes(sink, &[byte]),
                        Feed::Backspace => out(sink, "\x08 \x08"),
                        Feed::Bell => out(sink, "\x07"),
                        Feed::Interrupt => {
                            out(sink, "^C\n");
                            out(sink, PROMPT);
                        }
                        Feed::ClearLine => {
                            out(sink, "\r\x1b[K");
                            out(sink, &editor.prompt_line());
                        }
                        Feed::Submit => {
                            out(sink, "\n");
                            let line = String::from_utf8_lossy(editor.as_bytes()).into_owned();
                            editor.clear();
                            if let Flow::Exit(code) = run_line(line.trim(), sink) {
                                return code;
                            }
                            out(sink, PROMPT);
                        }
                        Feed::Ignored => {}
                    }
                }
            }
            // Stdin should never error; report once, not
            // once per poll, and keep the mailbox alive.
            r if r < 0 && r != -proto::EAGAIN && !stdin_error_reported => {
                out(sink, &errno_line("sh: stdin", r));
                out(sink, &editor.prompt_line());
                stdin_error_reported = true;
            }
            _ => {}
        }
        if !did_work {
            // Block until stdin bytes / a deliverable input
            // event / mail, or the 1 s heartbeat — no yield
            // spin. Errno (old kernel, revoked INPUT
            // handle) degrades to the old yield; stdin
            // itself is not handle-gated, so the prompt
            // keeps working either way.
            if rt::input_wait(rt::uptime().saturating_add(1000), true) < 0 {
                rt::yield_now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(ed: &mut LineEditor, bytes: &[u8]) -> Feed {
        let mut last = Feed::Ignored;
        for &b in bytes {
            last = ed.feed(b);
        }
        last
    }

    #[test]
    fn editor_echoes_backspaces_and_submits() {
        let mut ed = LineEditor::new();
        assert_eq!(feed_all(&mut ed, b"help"), Feed::Echo);
        assert_eq!(ed.as_bytes(), b"help");
        assert_eq!(ed.feed(0x7f), Feed::Backspace);
        assert_eq!(ed.as_bytes(), b"hel");
        assert_eq!(ed.feed(b'p'), Feed::Echo);
        assert_eq!(ed.feed(b'\n'), Feed::Submit);
        // The line is still there for the caller to copy out.
        assert_eq!(ed.as_bytes(), b"help");
        ed.clear();
        assert!(ed.is_empty());
        // Backspace on an empty line is a no-op, not a wrap.
        assert_eq!(ed.feed(0x08), Feed::Ignored);
    }

    #[test]
    fn editor_crlf_submits_once_and_ctrl_keys_discard() {
        let mut ed = LineEditor::new();
        feed_all(&mut ed, b"ls");
        assert_eq!(ed.feed(b'\r'), Feed::Submit);
        assert_eq!(ed.feed(b'\n'), Feed::Ignored, "LF of CRLF swallowed");
        ed.clear();
        feed_all(&mut ed, b"junk");
        assert_eq!(ed.feed(0x03), Feed::Interrupt);
        assert!(ed.is_empty());
        feed_all(&mut ed, b"junk");
        assert_eq!(ed.feed(0x15), Feed::ClearLine);
        assert!(ed.is_empty());
    }

    #[test]
    fn editor_swallows_escape_sequences_and_caps_the_line() {
        let mut ed = LineEditor::new();
        feed_all(&mut ed, b"ab");
        // Up-arrow: ESC [ A — nothing enters the line.
        assert_eq!(feed_all(&mut ed, b"\x1b[A"), Feed::Ignored);
        assert_eq!(ed.as_bytes(), b"ab");
        // Fill to the cap; the next byte bells, line intact.
        let mut ed = LineEditor::new();
        for _ in 0..MAX_LINE {
            assert_eq!(ed.feed(b'x'), Feed::Echo);
        }
        assert_eq!(ed.feed(b'x'), Feed::Bell);
        assert_eq!(ed.as_bytes().len(), MAX_LINE);
        assert_eq!(ed.prompt_line().len(), PROMPT.len() + MAX_LINE);
    }

    #[test]
    fn prompt_line_redraws_prompt_and_partial_line() {
        let mut ed = LineEditor::new();
        assert_eq!(ed.prompt_line(), "rustv> ");
        feed_all(&mut ed, b"cat /hel");
        assert_eq!(ed.prompt_line(), "rustv> cat /hel");
    }

    #[test]
    fn parser_splits_and_preserves_rest_spacing() {
        assert_eq!(split_args("  ls   /  "), alloc::vec!["ls", "/"]);
        assert!(split_args("   ").is_empty());
        assert_eq!(rest_after("echo hello   world", 1), "hello   world");
        assert_eq!(rest_after("msg 3 initctl status", 2), "initctl status");
        assert_eq!(rest_after("write /a.txt hi there", 2), "hi there");
        assert_eq!(rest_after("echo", 1), "");
        assert_eq!(rest_after("echo   ", 1), "");
    }

    #[test]
    fn numbers_and_ips_parse_strictly() {
        assert_eq!(parse_u32("0"), Some(0));
        assert_eq!(parse_u32("64"), Some(64));
        assert_eq!(parse_u32(""), None);
        assert_eq!(parse_u32("-1"), None);
        assert_eq!(parse_u32("1x"), None);
        assert_eq!(parse_u32("4294967296"), None, "overflow is None");
        assert_eq!(parse_ip("10.0.2.2"), Some(0x0a000202));
        assert_eq!(parse_ip("10.0.2"), None);
        assert_eq!(parse_ip("10.0.2.256"), None);
        assert_eq!(parse_ip("10.0.2.x"), None);
    }

    #[test]
    fn builtin_lines_match_the_old_contract() {
        assert_eq!(uptime_line(70), "uptime: 70 ms\n");
        assert_eq!(UNAME, "RustV 0.1.0 riscv64 rustv\n");
        assert_eq!(
            unknown_line("frobnicate"),
            "unknown command: frobnicate (type `help`)\n"
        );
        assert_eq!(errno_line("cat: /nope", -2), "cat: /nope: ENOENT (-2)\n");
        assert_eq!(errno_line("input", -1), "input: EPERM (-1)\n");
        // Every builtin is in the help list.
        for name in [
            "help", "echo", "uptime", "uname", "clear", "exit", "msg", "ls", "cat", "write",
            "ping", "input", "rect", "fault",
        ] {
            assert!(HELP.contains(name), "help lists {name}");
        }
    }

    #[test]
    fn rect_args_validate_geometry_and_color() {
        let r = parse_rect(&["10", "20", "30", "40", "red"]).unwrap();
        assert_eq!((r.x, r.y, r.w, r.h), (10, 20, 30, 40));
        assert_eq!(r.color, [0, 0, 255, 0], "B8G8R8X8 red");
        assert_eq!(color("grey"), color("gray"));
        assert_eq!(color("cyan"), Some([255, 255, 0, 0]));
        assert_eq!(
            parse_rect(&["0", "0", "8", "8", "mauve"]).unwrap_err(),
            "rect: unknown color 'mauve'\n"
        );
        assert!(parse_rect(&["0", "0", "0", "8", "red"]).is_err(), "w 0");
        assert!(parse_rect(&["0", "0", "257", "8", "red"]).is_err(), "w 257");
        assert!(
            parse_rect(&["4096", "0", "8", "8", "red"]).is_err(),
            "x 12-bit"
        );
        assert!(parse_rect(&["0", "0", "8", "red"]).is_err(), "arity");
        assert!(parse_rect(&["x", "0", "8", "8", "red"]).is_err(), "junk");
    }

    #[test]
    fn input_count_bounds_match_the_old_shell() {
        assert_eq!(parse_input_count(None), Some(10));
        assert_eq!(parse_input_count(Some("1")), Some(1));
        assert_eq!(parse_input_count(Some("64")), Some(64));
        assert_eq!(parse_input_count(Some("0")), None);
        assert_eq!(parse_input_count(Some("65")), None);
        assert_eq!(parse_input_count(Some("many")), None);
    }

    #[test]
    fn input_events_decode_by_kind_and_type() {
        let ev = |kind: u16, ev_type: u16, code: u16, value: i32| {
            let mut buf = [0u8; 12];
            buf[0..2].copy_from_slice(&kind.to_le_bytes());
            buf[2..4].copy_from_slice(&ev_type.to_le_bytes());
            buf[4..6].copy_from_slice(&code.to_le_bytes());
            buf[8..12].copy_from_slice(&value.to_le_bytes());
            format_input_event(&buf)
        };
        assert_eq!(ev(1, 0, 0, 0), "input: syn report");
        assert_eq!(ev(1, 1, 0x1e, 1), "input: keyboard key code 30 press");
        assert_eq!(ev(1, 1, 0x1e, 0), "input: keyboard key code 30 release");
        assert_eq!(ev(1, 1, 0x1e, 2), "input: keyboard key code 30 repeat");
        assert_eq!(ev(2, 2, 0, -5), "input: mouse rel code 0 value -5");
        assert_eq!(ev(2, 3, 1, 400), "input: mouse abs code 1 value 400");
        assert_eq!(
            ev(9, 1, 3, 1),
            "input: unknown kind 9 type 1 code 3 value 1"
        );
        assert_eq!(format_input_event(&[0; 4]), "input: short event (4 bytes)");
    }

    #[test]
    fn run_line_writes_through_the_sink_seam() {
        // The terminal embeds the shell through this seam:
        // builtin output must land in the caller's sink,
        // not fd 1 (on the host fd 1 would be the test
        // harness's stdout).
        let mut buf: Vec<u8> = Vec::new();
        let flow = run_line("echo hello terminal", &mut |b| buf.extend_from_slice(b));
        assert_eq!(flow, Flow::Continue);
        assert_eq!(buf, b"hello terminal\n");
        buf.clear();
        assert_eq!(
            run_line("frobnicate", &mut |b| buf.extend_from_slice(b)),
            Flow::Continue
        );
        assert_eq!(buf, b"unknown command: frobnicate (type `help`)\n");
        buf.clear();
        assert_eq!(
            run_line("clear", &mut |b| buf.extend_from_slice(b)),
            Flow::Continue
        );
        assert_eq!(buf, b"\x1b[2J\x1b[H", "terminal interprets this");
        assert_eq!(run_line("exit 3", &mut |_| {}), Flow::Exit(3));
        assert_eq!(run_line("   ", &mut |_| {}), Flow::Continue);
    }
}
