//! RustV M6 userspace protocol (shared by init, seat,
//! initctl, and the host manifest compiler).
//!
//! Three things live here, and only here, so the kernel, the
//! userspace programs, and the host tooling cannot drift apart:
//!
//! 1. **The manifest** (`Manifest` / `Service` / `Restart`):
//!    the services PID 1 starts, in TOML on disk, compiled by
//!    `manifest-gen` into a postcard blob the kernel embeds.
//!    Init deserializes the blob at boot; a malformed blob
//!    means the rescue shell, never a panic.
//! 2. **The initctl IPC messages** (`InitMsg` / `InitReply`):
//!    postcard over the mailbox. `InitMsg` is the payload of a
//!    `MailboxMsg`; the kernel stamps the sender pid and its
//!    capability summary onto the envelope, so init can trust
//!    `sender_caps` without the sender ever touching it.
//! 3. **The `MailboxMsg` envelope** (`MailboxMsg::HEADER_LEN`
//!    = 9, `parse` / `build`): `sender_pid` u32 LE,
//!    `sender_caps` u32 LE, `len` u8, then the payload. The
//!    kernel writes the identical layout (`write_mailbox_envelope`
//!    in `syscall.rs`); both sides pin it with host tests.
//!
//! Syscall numbers are mirrored here from the kernel's
//! `syscall.rs` (the kernel cannot be a dependency of
//! userspace, and a second definition is how a drift silently
//! breaks every program — both sides pin the numbers with
//! host tests, so a drift fails loudly in one of them).

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------
// Syscall numbers (mirrored from kernel/src/syscall.rs).
// ---------------------------------------------------------------------

pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_YIELD: u64 = 24;
pub const SYS_GETPID: u64 = 39;
pub const SYS_SPAWN: u64 = 57;
pub const SYS_EXIT: u64 = 60;
pub const SYS_UPTIME: u64 = 1000;
pub const SYS_MSG_SEND: u64 = 1001;
pub const SYS_MSG_RECV: u64 = 1002;
pub const SYS_MSG_TRY_RECV: u64 = 1003;
pub const SYS_PING: u64 = 1004;
pub const SYS_INPUT_POLL: u64 = 1005;
pub const SYS_FB_TAKEOVER: u64 = 1006;
pub const SYS_FB_BLIT: u64 = 1007;
pub const SYS_SURFACE_SUBMIT: u64 = 1008;
pub const SYS_SURFACE_DESTROY: u64 = 1009;
pub const SYS_SURFACE_READ: u64 = 1010;
pub const SYS_FOCUS_SET: u64 = 1011;
pub const SYS_TASK_LIST: u64 = 1012;
pub const SYS_MSG_RECV_STAMPED: u64 = 1013;
pub const SYS_MSG_TRY_RECV_STAMPED: u64 = 1014;
pub const SYS_REGISTER_NAME: u64 = 1015;
pub const SYS_LOOKUP_NAME: u64 = 1016;
pub const SYS_SPAWN_CAPS: u64 = 1017;
pub const SYS_HANDLE_GRANT: u64 = 1018;
pub const SYS_SESSION_SWITCH: u64 = 1019;
pub const SYS_TERMINATE: u64 = 1020;
/// M8 (net): fill the caller's `NetStatus` (28 bytes).
pub const SYS_NET_STATUS: u64 = 1021;
/// M8 (net): start an ICMP echo to an IPv4 address.
pub const SYS_NET_PING: u64 = 1022;
/// M8 (net): poll the ping in flight.
pub const SYS_NET_PING_POLL: u64 = 1023;
/// Net (2026-12-27): start a DNS A-record query
/// (name_ptr, name_len, timeout_ms).
pub const SYS_NET_DNS: u64 = 1024;
/// Net (2026-12-27): poll the DNS query in flight; a
/// resolved address returns in the same big-endian byte
/// order `NetStatus` fields use.
pub const SYS_NET_DNS_POLL: u64 = 1025;
/// Timed wait (2026-12-29): block until an uptime-ms
/// deadline (`SYS_UPTIME` clock); a mailbox delivery or
/// termination wakes the sleeper early, so callers loop.
pub const SYS_SLEEP_UNTIL: u64 = 1026;
/// Input wait (2026-12-29): block until a deliverable input
/// event (returns 1, not consumed), an uptime-ms deadline,
/// a mailbox delivery, or termination (returns 0). Needs a
/// live INPUT READ handle, like `SYS_INPUT_POLL`.
pub const SYS_INPUT_WAIT: u64 = 1027;
/// `SYS_INPUT_WAIT` flag: also wake on pending UART stdin
/// bytes (the shell's idle wait).
pub const INPUT_WAIT_STDIN: u64 = 1;
/// Longest DNS name `SYS_NET_DNS` accepts (mirrors the
/// kernel's `DNS_NAME_MAX`; a trailing dot may add one).
pub const DNS_NAME_MAX: usize = 253;

/// Errnos the userspace programs check for (Linux numbers,
/// as the kernel returns them negated).
pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const ESRCH: i64 = 3;
pub const EINTR: i64 = 4;
pub const EIO: i64 = 5;
pub const E2BIG: i64 = 7;
pub const EBADF: i64 = 9;
pub const ECHILD: i64 = 10;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EFAULT: i64 = 14;
pub const EBUSY: i64 = 16;
pub const EEXIST: i64 = 17;
pub const ENODEV: i64 = 19;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const EFBIG: i64 = 27;
pub const ENOSPC: i64 = 28;
pub const ENAMETOOLONG: i64 = 36;
pub const ENOSYS: i64 = 38;
pub const EADDRNOTAVAIL: i64 = 99;
pub const ENETUNREACH: i64 = 101;
pub const ETIMEDOUT: i64 = 110;
pub const ECONNREFUSED: i64 = 111;
pub const EHOSTUNREACH: i64 = 113;

/// The printable name of a (positive) errno, for shell error
/// lines. The kernel returns errnos negated, so callers pass
/// `-ret`. Unknown values read as `EUNKNOWN` — printing a
/// made-up name would be worse than admitting the gap.
pub fn errno_name(errno: i64) -> &'static str {
    match errno {
        EPERM => "EPERM",
        ENOENT => "ENOENT",
        ESRCH => "ESRCH",
        EINTR => "EINTR",
        EIO => "EIO",
        E2BIG => "E2BIG",
        EBADF => "EBADF",
        ECHILD => "ECHILD",
        EAGAIN => "EAGAIN",
        ENOMEM => "ENOMEM",
        EFAULT => "EFAULT",
        EBUSY => "EBUSY",
        EEXIST => "EEXIST",
        ENODEV => "ENODEV",
        ENOTDIR => "ENOTDIR",
        EISDIR => "EISDIR",
        EINVAL => "EINVAL",
        EFBIG => "EFBIG",
        ENOSPC => "ENOSPC",
        ENAMETOOLONG => "ENAMETOOLONG",
        ENOSYS => "ENOSYS",
        EADDRNOTAVAIL => "EADDRNOTAVAIL",
        ENETUNREACH => "ENETUNREACH",
        ETIMEDOUT => "ETIMEDOUT",
        ECONNREFUSED => "ECONNREFUSED",
        EHOSTUNREACH => "EHOSTUNREACH",
        _ => "EUNKNOWN",
    }
}

/// Open flags (mirrored from `kernel/src/fs.rs` `flags` — the
/// Linux values, which the kernel passes through unchanged).
/// `O_CREAT` auto-creates parents; opening a directory
/// without `O_DIRECTORY` is `-EISDIR`, opening a file with
/// it is `-ENOTDIR`.
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0o100;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_DIRECTORY: u32 = 0o200000;

/// Most bytes one file `read`/`write` moves per syscall (the
/// kernel's `FS_IO_MAX`); a longer request is a short count
/// and the caller retries.
pub const FS_IO_MAX: usize = 4096;

/// Pack a surface geometry (x, y, w, h, z) into the u64
/// `surface_submit` takes: x bits 0..12, y 12..24, w 24..36,
/// h 36..48, z 48..56 (mirrored from
/// `kernel/src/surfaces.rs` `pack_surface_geom`). Fields are
/// masked, not range-checked — the kernel rejects w/h of 0
/// (`-EINVAL`) or over 256 (`-EFBIG`).
pub const fn pack_surface_geom(x: u32, y: u32, w: u32, h: u32, z: u32) -> u64 {
    pack_blit_rect(x, y, w, h) | (((z & 0xff) as u64) << 48)
}

/// Pack a blit rect (x, y, w, h) into the u64 `fb_blit`
/// takes: x bits 0..12, y 12..24, w 24..36, h 36..48
/// (mirrored from `kernel/src/surfaces.rs` `pack_blit_rect`).
pub const fn pack_blit_rect(x: u32, y: u32, w: u32, h: u32) -> u64 {
    ((x & 0xfff) as u64)
        | (((y & 0xfff) as u64) << 12)
        | (((w & 0xfff) as u64) << 24)
        | (((h & 0xfff) as u64) << 36)
}

/// Unpack a blit rect packed by [`pack_blit_rect`].
pub const fn unpack_blit_rect(packed: u64) -> (u32, u32, u32, u32) {
    (
        (packed & 0xfff) as u32,
        ((packed >> 12) & 0xfff) as u32,
        ((packed >> 24) & 0xfff) as u32,
        ((packed >> 36) & 0xfff) as u32,
    )
}

/// Unpack a surface geometry packed by [`pack_surface_geom`].
pub const fn unpack_surface_geom(packed: u64) -> (u32, u32, u32, u32, u32) {
    let (x, y, w, h) = unpack_blit_rect(packed);
    (x, y, w, h, ((packed >> 48) & 0xff) as u32)
}

/// Bytes in a `surface_read` header (8 × u32 LE: id, x, y,
/// w, h, z, pixel_len, owner_pid — mirrored from
/// `kernel/src/surfaces.rs` `SURFACE_HEADER_LEN`).
pub const SURFACE_HEADER_LEN: usize = 32;
/// Most surfaces in the kernel pool (ids 1..=8).
pub const MAX_SURFACES: u32 = 8;
/// Largest surface width/height in pixels.
pub const MAX_SURFACE_DIM: u32 = 256;

/// A parsed `surface_read` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceHeader {
    pub id: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub z: u32,
    pub pixel_len: u32,
    pub owner_pid: u32,
}

/// Parse a `surface_read` header; `None` if `buf` is short.
pub fn parse_surface_header(buf: &[u8]) -> Option<SurfaceHeader> {
    if buf.len() < SURFACE_HEADER_LEN {
        return None;
    }
    let f = |i: usize| u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
    Some(SurfaceHeader {
        id: f(0),
        x: f(4),
        y: f(8),
        w: f(12),
        h: f(16),
        z: f(20),
        pixel_len: f(24),
        owner_pid: f(28),
    })
}

/// Bytes in one `task_list` entry (pid u64 + name[16]).
pub const TASK_INFO_LEN: usize = 24;
/// Bytes in a `task_list` entry's name field.
pub const TASK_NAME_LEN: usize = 16;

/// Parse one `task_list` entry into (pid, name bytes);
/// `None` if `buf` is short. The name is NUL-padded, not
/// NUL-terminated when exactly 16 bytes.
pub fn parse_task_entry(buf: &[u8]) -> Option<(u32, [u8; TASK_NAME_LEN])> {
    if buf.len() < TASK_INFO_LEN {
        return None;
    }
    let pid = u64::from_le_bytes(buf[0..8].try_into().ok()?) as u32;
    let mut name = [0u8; TASK_NAME_LEN];
    name.copy_from_slice(&buf[8..TASK_INFO_LEN]);
    Some((pid, name))
}

/// Input event kinds (`kernel/src/vinput.rs` `kind`).
pub const INPUT_KIND_UNKNOWN: u16 = 0;
pub const INPUT_KIND_KEYBOARD: u16 = 1;
pub const INPUT_KIND_MOUSE: u16 = 2;
/// evdev event types (`kernel/src/vinput.rs` `ev`).
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;
/// Mouse codes: REL_X/REL_Y axes, BTN_LEFT button.
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const ABS_X: u16 = 0;
pub const ABS_Y: u16 = 1;
pub const BTN_LEFT: u16 = 0x110;
/// Bytes in one `input_poll` event record.
pub const INPUT_EVENT_LEN: usize = 12;

/// One decoded `input_poll` event: kind @0, ev_type @2,
/// code @4, 2 pad bytes, value i32 @8 (all LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputEvent {
    pub kind: u16,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

/// Decode an `input_poll` record; `None` if `buf` is short.
pub fn parse_input_event(buf: &[u8]) -> Option<InputEvent> {
    if buf.len() < INPUT_EVENT_LEN {
        return None;
    }
    Some(InputEvent {
        kind: u16::from_le_bytes([buf[0], buf[1]]),
        ev_type: u16::from_le_bytes([buf[2], buf[3]]),
        code: u16::from_le_bytes([buf[4], buf[5]]),
        value: i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
    })
}

/// Handle objects (mirrored from kernel/src/handles.rs —
/// the seat grants these, so the numbers must match).
pub const OBJ_GPU: u8 = 1;
pub const OBJ_INPUT: u8 = 2;
pub const OBJ_INIT_CONTROL: u8 = 3;

/// Handle rights (mirrored from kernel/src/handles.rs).
pub const RIGHT_READ: u8 = 0x01;
pub const RIGHT_WRITE: u8 = 0x02;
pub const RIGHT_GRANT: u8 = 0x04;
pub const RIGHT_REVOKE: u8 = 0x08;

/// Maximum bytes in one mailbox message (the kernel's bound).
pub const MAILBOX_MSG_MAX: usize = 256;
/// Maximum messages in one task's mailbox (the kernel's bound).
pub const MAILBOX_CAP: usize = 8;

// ---------------------------------------------------------------------
// Capability bits (one vocabulary — see kernel/src/handles.rs).
// ---------------------------------------------------------------------

pub const CAP_INIT_CONTROL: u32 = 1 << 0;
pub const CAP_GPU_GRANT: u32 = 1 << 1;
pub const CAP_INPUT_GRANT: u32 = 1 << 2;
pub const CAP_GPU_REVOKE: u32 = 1 << 3;
pub const CAP_INPUT_REVOKE: u32 = 1 << 4;

/// The capability names a manifest may use, and the bit each
/// one maps to. `"gpu"` / `"input"` are device-access caps:
/// they are NOT spawn caps — the seat grants those as derived
/// handles, so a manifest that asks for them is an error (the
/// compiler rejects it, loudly, instead of silently minting a
/// handle the seat should own).
pub fn cap_bit(name: &str) -> Option<u32> {
    match name {
        "init-control" => Some(CAP_INIT_CONTROL),
        "gpu-grant" => Some(CAP_GPU_GRANT),
        "input-grant" => Some(CAP_INPUT_GRANT),
        "gpu-revoke" => Some(CAP_GPU_REVOKE),
        "input-revoke" => Some(CAP_INPUT_REVOKE),
        _ => None,
    }
}

/// True when `name` is a device-access cap (`"gpu"` /
/// `"input"`): valid in a service's grant list, never as a
/// spawn cap. `manifest-gen` rejects it in `capabilities`
/// with a message pointing at the seat instead.
pub fn is_device_cap(name: &str) -> bool {
    matches!(name, "gpu" | "input")
}

// ---------------------------------------------------------------------
// The manifest (R1).
// ---------------------------------------------------------------------

/// A service's restart policy (the manifest's `restart`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Restart {
    /// Never restart: a stopped service stays stopped.
    Never,
    /// Restart when it exits non-zero or faults; a clean
    /// exit (0) stays stopped.
    #[default]
    OnFailure,
    /// Always restart, unless it was stopped by `initctl stop`
    /// (a manual stop is never respawned — the old tree's
    /// initctl semantics).
    Always,
}

/// One service in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    /// The service name: its spawn-table name, its mailbox
    /// alias, and the name `initctl` addresses it by.
    pub name: String,
    /// The program to exec (a spawn-table name; usually the
    /// same as `name`).
    pub exec: String,
    /// Arguments (spawned programs ignore argv in M6 — the
    /// field is reserved for the day they do not; a manifest
    /// that sets it is an error until then).
    #[serde(default)]
    pub args: Vec<String>,
    /// Restart policy (default `on-failure`).
    #[serde(default)]
    pub restart: Restart,
    /// Spawn capabilities, by name (`"init-control"`,
    /// `"gpu-grant"`, …). Device caps (`"gpu"`, `"input"`)
    /// are rejected here — the seat grants those.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Services that must be running before this one starts
    /// (an ordering edge, not a dependency check — init waits
    /// for the named service's `ready` message).
    #[serde(default)]
    pub after: Vec<String>,
    /// Services that should be started, but this one does not
    /// wait for them (reserved for the dependency work after
    /// M6; a manifest that sets it is an error until then).
    #[serde(default)]
    pub wants: Vec<String>,
}

/// The whole manifest: the services PID 1 starts, in
/// `services.toml` order (the order is the spawn order when
/// no `after` edge says otherwise).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub services: Vec<Service>,
}

impl Manifest {
    /// The service named `name`, if the manifest declares it.
    pub fn service(&self, name: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.name == name)
    }

    /// Validate the manifest the way `manifest-gen` does
    /// (init re-checks the compiled blob with the same rules,
    /// so a hand-built blob cannot smuggle a bad service in):
    /// names are non-empty and unique, exec is non-empty,
    /// `args`/`wants` are empty (reserved), capabilities are
    /// known spawn caps (never device caps), and every `after`
    /// names a service that exists. Returns the first problem
    /// as a human-readable string.
    pub fn validate(&self) -> Result<(), String> {
        for (i, s) in self.services.iter().enumerate() {
            if s.name.is_empty() {
                return Err(format!("service {i}: empty name"));
            }
            if s.name.len() > 16 {
                return Err(format!("service '{}': name longer than 16 bytes", s.name));
            }
            if self.services[..i].iter().any(|o| o.name == s.name) {
                return Err(format!("service '{}': duplicate name", s.name));
            }
            if s.exec.is_empty() {
                return Err(format!("service '{}': empty exec", s.name));
            }
            if !s.args.is_empty() {
                return Err(format!(
                    "service '{}': args are reserved in M6 (spawn ignores argv)",
                    s.name
                ));
            }
            if !s.wants.is_empty() {
                return Err(format!("service '{}': wants is reserved in M6", s.name));
            }
            for c in &s.capabilities {
                if is_device_cap(c) {
                    return Err(format!(
                        "service '{}': capability '{}' is a device cap — \
                         the seat grants it, it is not a spawn cap",
                        s.name, c
                    ));
                }
                if cap_bit(c).is_none() {
                    return Err(format!("service '{}': unknown capability '{}'", s.name, c));
                }
            }
            for a in &s.after {
                if self.service(a).is_none() {
                    return Err(format!(
                        "service '{}': after '{}' names no service",
                        s.name, a
                    ));
                }
                if a == &s.name {
                    return Err(format!("service '{}': after itself", s.name));
                }
            }
        }
        Ok(())
    }

    /// The spawn-cap bits for `service` (its `capabilities`,
    /// mapped through `cap_bit`; validated names only).
    pub fn caps_for(&self, service: &Service) -> u32 {
        service
            .capabilities
            .iter()
            .filter_map(|c| cap_bit(c))
            .fold(0, |acc, b| acc | b)
    }
}

// ---------------------------------------------------------------------
// The stamped mailbox envelope (R4).
// ---------------------------------------------------------------------

/// The `MailboxMsg` wire envelope: `sender_pid` u32 LE,
/// `sender_caps` u32 LE, `len` u8, then the payload. Nine
/// header bytes, fixed layout, no padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxMsg {
    /// The kernel-stamped sender pid (0 = the kernel itself).
    pub sender_pid: u32,
    /// The kernel-stamped capability summary of the sender.
    pub sender_caps: u32,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

impl MailboxMsg {
    /// Header length in bytes.
    pub const HEADER_LEN: usize = 9;

    /// Parse a stamped receive buffer (`9 + len` bytes) into
    /// the envelope. `None` when the buffer is too short for
    /// its own declared length.
    pub fn parse(buf: &[u8]) -> Option<MailboxMsg> {
        if buf.len() < Self::HEADER_LEN {
            return None;
        }
        let sender_pid = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let sender_caps = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let len = buf[8] as usize;
        if buf.len() < Self::HEADER_LEN + len {
            return None;
        }
        Some(MailboxMsg {
            sender_pid,
            sender_caps,
            payload: buf[Self::HEADER_LEN..Self::HEADER_LEN + len].to_vec(),
        })
    }

    /// Build the wire bytes for a message (what the kernel
    /// writes into the receiver's buffer). Userspace builds
    /// one only for tests — on the wire the kernel is the only
    /// writer of the envelope.
    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.sender_pid.to_le_bytes());
        out.extend_from_slice(&self.sender_caps.to_le_bytes());
        out.push(self.payload.len() as u8);
        out.extend_from_slice(&self.payload);
        out
    }
}

// ---------------------------------------------------------------------
// The network status block (M8).
// ---------------------------------------------------------------------

/// The `NetStatus` the kernel fills for `SYS_NET_STATUS`:
/// the lease and the link, in one 28-byte `repr(C)` block.
/// Mirrors `kernel/src/stack.rs` — the numbers and the layout
/// must match, or the userspace read is garbage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct NetStatus {
    /// `NET_FLAG_*` bits.
    pub flags: u32,
    /// This host's IPv4 address (big-endian byte order), 0
    /// when no lease is held.
    pub ip: u32,
    /// The lease's netmask.
    pub netmask: u32,
    /// The default gateway.
    pub gateway: u32,
    /// The DNS server from the lease (0 when none offered).
    pub dns: u32,
    /// This host's MAC address.
    pub mac: [u8; 6],
    /// Reserved (zero).
    pub reserved: [u8; 2],
}

/// The net device is present.
pub const NET_FLAG_UP: u32 = 1;
/// A DHCP lease is held (ip/netmask/gateway are valid).
pub const NET_FLAG_LEASED: u32 = 2;

/// A `core::fmt::Write` over a byte slice, for formatting
/// into a fixed buffer without an allocator.
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        if self.n + bytes.len() > self.buf.len() {
            return Err(core::fmt::Error);
        }
        self.buf[self.n..self.n + bytes.len()].copy_from_slice(bytes);
        self.n += bytes.len();
        Ok(())
    }
}

impl NetStatus {
    /// Write `addr` as a dotted quad into `buf` (a dotted
    /// quad is at most 15 bytes); returns the bytes written.
    /// The fields hold the address in big-endian byte order,
    /// so the bytes print in order.
    pub fn fmt_ip_into(addr: u32, buf: &mut [u8]) -> usize {
        let b = addr.to_be_bytes();
        let mut w = SliceWriter { buf, n: 0 };
        let _ = core::fmt::write(&mut w, format_args!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]));
        w.n
    }

    /// Write the lease address as a dotted quad into `buf`;
    /// returns the bytes written.
    pub fn ip_str_into(&self, buf: &mut [u8]) -> usize {
        Self::fmt_ip_into(self.ip, buf)
    }
}

// ---------------------------------------------------------------------
// The initctl IPC protocol (postcard over the mailbox).
// ---------------------------------------------------------------------

/// A command to PID 1 (the payload of a `MailboxMsg` sent to
/// init). Postcard-serialized; the kernel's envelope stamps
/// the sender, so init checks `sender_caps` for the mutating
/// commands instead of trusting anything in the payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InitMsg {
    /// Start a stopped service (by manifest name).
    Start { name: String },
    /// Stop a running service (by manifest name). A manual
    /// stop is never respawned, even under `Always`.
    Stop { name: String },
    /// Stop, then start again (a restart counts as a restart,
    /// not a manual stop).
    Restart { name: String },
    /// Ask for the status of every service.
    Status,
    /// Ask for the status of one service.
    StatusOne { name: String },
    /// Ask init to shut the system down (a halt; the kernel
    /// parks). Requires `InitControl`.
    Shutdown,
    /// Ask for a session switch: init forwards it to the seat,
    /// the seat bumps the session generation (revoking every
    /// derived handle of the old generation) and re-grants the
    /// live services under the new one. Requires `InitControl`.
    SessionSwitch,
}

/// One service's status, as init reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    /// `"running"`, `"stopped"`, `"starting"`, or `"failed"`.
    pub state: String,
    /// The live pid, or 0 when not running.
    pub pid: u32,
    /// Restarts since boot (a manual stop does not count).
    pub restarts: u32,
    /// The last exit code, or -1 when it never ran / never exited.
    pub last_exit: i32,
}

/// PID 1's reply to an `InitMsg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InitReply {
    /// The command succeeded.
    Ok,
    /// The status of every service.
    StatusAll(Vec<ServiceStatus>),
    /// The status of one service.
    StatusOne(ServiceStatus),
    /// The command failed: a human-readable reason.
    Err(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn syscall_numbers_match_the_kernel() {
        assert_eq!(SYS_READ, 0);
        assert_eq!(SYS_WRITE, 1);
        assert_eq!(SYS_OPEN, 2);
        assert_eq!(SYS_CLOSE, 3);
        assert_eq!(SYS_YIELD, 24);
        assert_eq!(SYS_GETPID, 39);
        assert_eq!(SYS_SPAWN, 57);
        assert_eq!(SYS_EXIT, 60);
        assert_eq!(SYS_UPTIME, 1000);
        assert_eq!(SYS_MSG_SEND, 1001);
        assert_eq!(SYS_MSG_RECV, 1002);
        assert_eq!(SYS_MSG_TRY_RECV, 1003);
        assert_eq!(SYS_MSG_RECV_STAMPED, 1013);
        assert_eq!(SYS_MSG_TRY_RECV_STAMPED, 1014);
        assert_eq!(SYS_REGISTER_NAME, 1015);
        assert_eq!(SYS_LOOKUP_NAME, 1016);
        assert_eq!(SYS_SPAWN_CAPS, 1017);
        assert_eq!(SYS_HANDLE_GRANT, 1018);
        assert_eq!(SYS_SESSION_SWITCH, 1019);
        assert_eq!(SYS_TERMINATE, 1020);
        assert_eq!(SYS_NET_STATUS, 1021);
        assert_eq!(SYS_NET_PING, 1022);
        assert_eq!(SYS_NET_PING_POLL, 1023);
        assert_eq!(SYS_NET_DNS, 1024);
        assert_eq!(SYS_NET_DNS_POLL, 1025);
        assert_eq!(SYS_SLEEP_UNTIL, 1026);
        assert_eq!(SYS_INPUT_WAIT, 1027);
        assert_eq!(INPUT_WAIT_STDIN, 1);
        assert_eq!(DNS_NAME_MAX, 253);
    }

    #[test]
    fn open_flags_and_errno_names_match_the_kernel() {
        assert_eq!(O_RDONLY, 0);
        assert_eq!(O_WRONLY, 1);
        assert_eq!(O_RDWR, 2);
        assert_eq!(O_CREAT, 0o100);
        assert_eq!(O_TRUNC, 0o1000);
        assert_eq!(O_APPEND, 0o2000);
        assert_eq!(O_DIRECTORY, 0o200000);
        assert_eq!(FS_IO_MAX, 4096);
        // The shell prints errors by name; every errno the
        // kernel returns must have one.
        for (errno, name) in [
            (EPERM, "EPERM"),
            (ENOENT, "ENOENT"),
            (ESRCH, "ESRCH"),
            (EINTR, "EINTR"),
            (EIO, "EIO"),
            (E2BIG, "E2BIG"),
            (EBADF, "EBADF"),
            (ECHILD, "ECHILD"),
            (EAGAIN, "EAGAIN"),
            (ENOMEM, "ENOMEM"),
            (EFAULT, "EFAULT"),
            (EBUSY, "EBUSY"),
            (EEXIST, "EEXIST"),
            (ENODEV, "ENODEV"),
            (ENOTDIR, "ENOTDIR"),
            (EISDIR, "EISDIR"),
            (EINVAL, "EINVAL"),
            (EFBIG, "EFBIG"),
            (ENOSPC, "ENOSPC"),
            (ENAMETOOLONG, "ENAMETOOLONG"),
            (ENOSYS, "ENOSYS"),
            (ETIMEDOUT, "ETIMEDOUT"),
            (ECONNREFUSED, "ECONNREFUSED"),
            (EHOSTUNREACH, "EHOSTUNREACH"),
        ] {
            assert_eq!(errno_name(errno), name);
        }
        assert_eq!(errno_name(0), "EUNKNOWN");
        assert_eq!(errno_name(9999), "EUNKNOWN");
    }

    #[test]
    fn pack_surface_geom_matches_the_kernel_layout() {
        // Same vectors the kernel pins: x 0..12, y 12..24,
        // w 24..36, h 36..48, z 48..56.
        assert_eq!(pack_surface_geom(10, 20, 30, 40, 0), 0x28_01e_014_00a);
        assert_eq!(
            pack_surface_geom(10, 20, 30, 40, 5),
            0x28_01e_014_00a | (5u64 << 48)
        );
        // Fields mask instead of bleeding into neighbours.
        assert_eq!(pack_surface_geom(0x1fff, 0, 0, 0, 0), 0xfff);
        assert_eq!(pack_surface_geom(0, 0, 0, 0, 0x1ff), 0xffu64 << 48);
        assert_eq!(
            unpack_blit_rect(pack_blit_rect(10, 20, 30, 40)),
            (10, 20, 30, 40)
        );
        assert_eq!(
            unpack_surface_geom(pack_surface_geom(640, 60, 256, 256, 2)),
            (640, 60, 256, 256, 2)
        );
    }

    #[test]
    fn surface_header_task_entry_and_input_event_parse() {
        let mut hdr = [0u8; SURFACE_HEADER_LEN];
        for (i, v) in [3u32, 640, 60, 256, 256, 2, 262144, 7].iter().enumerate() {
            hdr[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        let h = parse_surface_header(&hdr).unwrap();
        assert_eq!(
            (h.id, h.x, h.y, h.w, h.h, h.z, h.owner_pid),
            (3, 640, 60, 256, 256, 2, 7)
        );
        assert_eq!(h.pixel_len, 262144);
        assert!(parse_surface_header(&hdr[..31]).is_none());

        let mut entry = [0u8; TASK_INFO_LEN];
        entry[0..8].copy_from_slice(&9u64.to_le_bytes());
        entry[8..16].copy_from_slice(b"terminal");
        let (pid, name) = parse_task_entry(&entry).unwrap();
        assert_eq!(pid, 9);
        assert_eq!(&name[..8], b"terminal");
        assert!(parse_task_entry(&entry[..23]).is_none());

        let mut ev = [0u8; INPUT_EVENT_LEN];
        ev[0..2].copy_from_slice(&INPUT_KIND_MOUSE.to_le_bytes());
        ev[2..4].copy_from_slice(&EV_REL.to_le_bytes());
        ev[4..6].copy_from_slice(&REL_X.to_le_bytes());
        ev[8..12].copy_from_slice(&(-5i32).to_le_bytes());
        assert_eq!(
            parse_input_event(&ev),
            Some(InputEvent {
                kind: 2,
                ev_type: 2,
                code: 0,
                value: -5
            })
        );
        assert!(parse_input_event(&ev[..11]).is_none());
    }

    #[test]
    fn net_status_is_28_bytes_with_the_kernel_layout() {
        // The kernel fills exactly this block (see
        // `kernel/src/stack.rs`); the size and the field
        // offsets are the contract.
        assert_eq!(core::mem::size_of::<NetStatus>(), 28);
        let st = NetStatus {
            flags: NET_FLAG_UP | NET_FLAG_LEASED,
            ip: 0x0a000201,
            netmask: 0xffffff00,
            gateway: 0x0a000202,
            dns: 0x08080808,
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            reserved: [0; 2],
        };
        let mut buf = [0u8; 16];
        assert_eq!(st.ip_str_into(&mut buf), 8);
        assert_eq!(&buf[..8], b"10.0.2.1");
        let n = NetStatus::fmt_ip_into(st.gateway, &mut buf);
        assert_eq!(&buf[..n], b"10.0.2.2");
        let n = NetStatus::fmt_ip_into(st.dns, &mut buf);
        assert_eq!(&buf[..n], b"8.8.8.8");
        // A short buffer truncates without panicking (the
        // writer stops at the first piece that does not fit).
        let mut tiny = [0u8; 4];
        let n = NetStatus::fmt_ip_into(st.ip, &mut tiny);
        assert_eq!(n, 4);
        assert_eq!(&tiny[..n], b"10.0");
    }

    #[test]
    fn mailbox_envelope_round_trips() {
        let m = MailboxMsg {
            sender_pid: 4,
            sender_caps: CAP_INIT_CONTROL,
            payload: b"hello".to_vec(),
        };
        let wire = m.build();
        assert_eq!(wire.len(), 9 + 5);
        let back = MailboxMsg::parse(&wire).unwrap();
        assert_eq!(back, m);
        // A truncated buffer is None, not a panic.
        assert!(MailboxMsg::parse(&wire[..8]).is_none());
        assert!(MailboxMsg::parse(&wire[..10]).is_none());
        // A lying length byte is None.
        let mut lying = wire.clone();
        lying[8] = 200;
        assert!(MailboxMsg::parse(&lying).is_none());
    }

    #[test]
    fn init_protocol_round_trips_through_postcard() {
        let msg = InitMsg::Restart {
            name: "compositor".into(),
        };
        let bytes = postcard::to_allocvec(&msg).unwrap();
        let back: InitMsg = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back, msg);
        let reply = InitReply::StatusAll(alloc::vec![ServiceStatus {
            name: "sh".into(),
            state: "running".into(),
            pid: 4,
            restarts: 1,
            last_exit: -1,
        }]);
        let bytes = postcard::to_allocvec(&reply).unwrap();
        let back: InitReply = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back, reply);
    }

    #[test]
    fn manifest_validates_names_caps_and_after_edges() {
        let mut m = Manifest::default();
        m.services.push(Service {
            name: "sh".into(),
            exec: "sh".into(),
            args: vec![],
            restart: Restart::Always,
            capabilities: vec![],
            after: vec![],
            wants: vec![],
        });
        assert!(m.validate().is_ok());
        // Duplicate name.
        m.services.push(Service {
            name: "sh".into(),
            exec: "sh".into(),
            args: vec![],
            restart: Restart::Never,
            capabilities: vec![],
            after: vec![],
            wants: vec![],
        });
        assert!(m.validate().is_err());
        m.services.pop();
        // Unknown capability.
        m.services[0].capabilities.push("teleport".into());
        assert!(m.validate().is_err());
        m.services[0].capabilities.clear();
        // Device cap as a spawn cap.
        m.services[0].capabilities.push("gpu".into());
        assert!(m.validate().is_err());
        m.services[0].capabilities.clear();
        // After an unknown service.
        m.services[0].after.push("ghost".into());
        assert!(m.validate().is_err());
        m.services[0].after.clear();
        // After itself.
        m.services[0].after.push("sh".into());
        assert!(m.validate().is_err());
    }

    #[test]
    fn cap_bits_map_one_way() {
        assert_eq!(cap_bit("init-control"), Some(CAP_INIT_CONTROL));
        assert_eq!(cap_bit("gpu-grant"), Some(CAP_GPU_GRANT));
        assert_eq!(cap_bit("gpu"), None, "device caps are not spawn caps");
        assert!(is_device_cap("gpu"));
        assert!(is_device_cap("input"));
        assert!(!is_device_cap("gpu-grant"));
    }

    #[test]
    fn handle_objects_and_rights_match_the_kernel() {
        assert_eq!(OBJ_GPU, 1);
        assert_eq!(OBJ_INPUT, 2);
        assert_eq!(OBJ_INIT_CONTROL, 3);
        assert_eq!(RIGHT_READ, 0x01);
        assert_eq!(RIGHT_WRITE, 0x02);
        assert_eq!(RIGHT_GRANT, 0x04);
        assert_eq!(RIGHT_REVOKE, 0x08);
    }
}
