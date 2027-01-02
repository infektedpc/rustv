//! The net service (M8): the userspace front of the kernel's
//! network stack.
//!
//! It registers the name `net`, tells init it is ready
//! (`ready net`), and answers text commands on its mailbox:
//!
//! ```text
//! ping <ip|name>     — ICMP echo to the address (a name is
//!                        resolved first, via the DNS query
//!                        below), prints the round-trip time
//!                        (or why it failed)
//! resolve <name>     — DNS A-record query to the lease's
//!                        DNS server, prints the address
//! status             — the MAC, the DHCP lease (or "no lease
//!                        yet"), the gateway, the DNS server
//! ```
//!
//! Init forwards `net <cmd>` text to it (see
//! `userspace/init`), so from the shell it is
//! `msg 3 net ping 10.0.2.2` — sh's `msg` builtin sends raw
//! text to a pid's mailbox, and PID 1 forwards the `net`
//! prefix on. The service speaks only through the net
//! syscalls (`net_status` / `net_ping` / `net_ping_poll` /
//! `net_dns` / `net_dns_poll`); it never touches a device
//! directly.
//!
//! No net device (the sandbox emulator has none — its virtio
//! bus carries block, GPU and input only) is a normal state,
//! not a crash: `status` prints `net: no net device` and the
//! service keeps running. Exiting would only make init
//! restart it forever under `restart = "always"`.
//!
//! Idle shape (2026-12-29): the service has no timers of its
//! own, so idle it blocks on its mailbox (`msg_recv_stamped`,
//! like the seat) instead of try-recv + yield per scheduler
//! round. While a ping/DNS query is in flight it sleeps one
//! timer tick between polls (`sleep_until`, early-woken by
//! any message — queued mail is handled after the command,
//! exactly as under the old yield loop).

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use rustv_proto::{MailboxMsg, NetStatus, NET_FLAG_LEASED, NET_FLAG_UP};
use rustv_rt as rt;

/// Parse a dotted quad (`10.0.2.2`) into the u32 the kernel
/// wants (big-endian byte order, as in `NetStatus`). `None`
/// for anything malformed — never a panic, whatever the
/// mailbox holds.
pub fn parse_ip(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let mut ip: u32 = 0;
    for _ in 0..4 {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        let mut v: u32 = 0;
        for &c in part.as_bytes() {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as u32;
            if v > 255 {
                return None;
            }
        }
        ip = (ip << 8) | v;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(ip)
}

/// The one-line status report for a `NetStatus` (the `status`
/// command's body, minus the `net: ` prefix).
pub fn status_line(st: &NetStatus) -> String {
    let mac = st.mac;
    if st.flags & NET_FLAG_UP == 0 {
        return format!(
            "no net device (mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
    }
    let mut line = format!(
        "mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    if st.flags & NET_FLAG_LEASED == 0 {
        line.push_str(" — no lease yet");
        return line;
    }
    let mut ipb = [0u8; 16];
    let mut maskb = [0u8; 16];
    let mut gwb = [0u8; 16];
    let mut dnsb = [0u8; 16];
    let n = NetStatus::fmt_ip_into(st.ip, &mut ipb);
    let ip = core::str::from_utf8(&ipb[..n]).unwrap_or("?");
    let n = NetStatus::fmt_ip_into(st.netmask, &mut maskb);
    let mask = core::str::from_utf8(&maskb[..n]).unwrap_or("?");
    let n = NetStatus::fmt_ip_into(st.gateway, &mut gwb);
    let gw = core::str::from_utf8(&gwb[..n]).unwrap_or("?");
    let n = NetStatus::fmt_ip_into(st.dns, &mut dnsb);
    let dns = core::str::from_utf8(&dnsb[..n]).unwrap_or("?");
    format!("{line} — lease {ip}/{mask} gw {gw} dns {dns}")
}

/// What a `ping` argument is: a dotted quad to echo
/// directly, a name to resolve first, or neither — a
/// dotted-numeric string that is not a valid quad
/// (`256.1.1.1`) is a bad address, not a name to send to
/// DNS (the kernel would reject it as a name anyway; this
/// keeps the error the one the user meant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingTarget<'a> {
    Ip(u32),
    Name(&'a str),
    Bad,
}

pub fn classify_ping_target(arg: &str) -> PingTarget<'_> {
    if let Some(ip) = parse_ip(arg) {
        return PingTarget::Ip(ip);
    }
    if !arg.is_empty()
        && arg.bytes().all(|c| c.is_ascii_digit() || c == b'.')
    {
        return PingTarget::Bad;
    }
    if arg.is_empty() || arg.bytes().any(|c| c.is_ascii_whitespace()) {
        return PingTarget::Bad;
    }
    PingTarget::Name(arg)
}

/// The failure line for a ping that did not come back (the
/// kernel's errno, in words). `err` is the syscall's negative
/// errno, as returned — the match negates it before comparing
/// against the positive constants.
pub fn ping_error_line(ip: u32, err: i64) -> String {
    let mut buf = [0u8; 16];
    let n = NetStatus::fmt_ip_into(ip, &mut buf);
    let ip = core::str::from_utf8(&buf[..n]).unwrap_or("?");
    let why = match -err {
        rustv_proto::ENODEV => "no net device",
        rustv_proto::EADDRNOTAVAIL => "no lease yet",
        rustv_proto::ENETUNREACH => "network unreachable",
        rustv_proto::EHOSTUNREACH => "host unreachable",
        rustv_proto::ETIMEDOUT => "request timed out",
        rustv_proto::ECONNREFUSED => "connection refused",
        rustv_proto::EBUSY => "a ping is already running",
        _ => "error",
    };
    format!("net: ping {ip}: {why} (errno {err})")
}

/// The failure line for a DNS query that did not resolve
/// (the kernel's negative errno, in words — same sign
/// convention as [`ping_error_line`]).
pub fn dns_error_line(name: &str, err: i64) -> String {
    let why = match -err {
        rustv_proto::ENODEV => "no net device",
        rustv_proto::EADDRNOTAVAIL => "no lease or no DNS server yet",
        rustv_proto::ENETUNREACH => "network unreachable",
        rustv_proto::EHOSTUNREACH => "DNS server unreachable",
        rustv_proto::ETIMEDOUT => "request timed out",
        rustv_proto::ECONNREFUSED => "DNS server refused the query",
        rustv_proto::ENOENT => "no such host",
        rustv_proto::EINVAL => "bad name",
        rustv_proto::EBUSY => "a query is already running",
        _ => "error",
    };
    format!("net: resolve {name}: {why} (errno {err})")
}

/// One parsed mailbox command. Arity is strict, like
/// initctl's `parse_command`: a trailing word rejects the
/// whole command to usage, so `resolve example.com extra`
/// never sends `example.com extra` to DNS and
/// `ping 10.0.2.2 extra` is a usage error, not a bad
/// address. Surrounding/repeated whitespace still parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetCommand<'a> {
    Ping(&'a str),
    Resolve(&'a str),
    Status,
}

pub fn parse_command(text: &str) -> Option<NetCommand<'_>> {
    let mut parts = text.split_whitespace();
    let verb = parts.next()?;
    let arg = parts.next();
    if parts.next().is_some() {
        return None;
    }
    match (verb, arg) {
        ("ping", Some(arg)) => Some(NetCommand::Ping(arg)),
        ("resolve", Some(arg)) => Some(NetCommand::Resolve(arg)),
        ("status", None) => Some(NetCommand::Status),
        _ => None,
    }
}

/// How long to sleep between ping/DNS polls: one timer tick
/// (10 ms, the kernel's wake precision). The round-trip the
/// kernel reports is measured kernel-side, so this only
/// bounds how late the result prints, never the value.
pub const POLL_WAIT_MS: u64 = 10;

/// How many one-tick sleeps to wait for init to register
/// its name at startup before proceeding without the
/// `ready net` message (~10 s worst case; normally the
/// first lookup lands, since init registers before spawning
/// services). Mail arriving meanwhile queues in the mailbox
/// and is handled once the service loop starts.
pub const INIT_LOOKUP_TRIES: usize = 1000;

/// Sleep until the next poll (`rt::sleep_ms` degrades to a
/// yield on a kernel without `sleep_until`, never a spin).
fn wait_poll() {
    rt::sleep_ms(POLL_WAIT_MS);
}

/// The net service's runtime state. It holds no state beyond
/// its name registration: init's pid is only needed at
/// startup, for the `ready net` message.
#[derive(Default)]
pub struct Net;

impl Net {
    /// Register the name, find init, announce readiness.
    /// Init registers its name before spawning services, so
    /// the lookup should land at once; it retries anyway
    /// (sleeping one tick between tries, not yield-spinning)
    /// rather than giving up and dying — a service that
    /// exits at boot is restarted forever, and a loud retry
    /// loop beats a silent death.
    pub fn new() -> Net {
        let _ = rt::register_name("net");
        let mut init_pid = 0;
        for _ in 0..INIT_LOOKUP_TRIES {
            let r = rt::lookup_name("init");
            if r > 0 {
                init_pid = r as u32;
                break;
            }
            rt::sleep_ms(rt::TICK_MS);
        }
        if init_pid > 0 {
            let _ = rt::msg_send(init_pid, b"ready net");
        }
        Net
    }

    /// Handle one mailbox message (the stamped envelope
    /// stripped by the caller). Text only; anything else is
    /// ignored, never a panic.
    pub fn handle_message(&mut self, buf: &[u8]) {
        let Some(env) = MailboxMsg::parse(buf) else {
            return;
        };
        let Ok(text) = core::str::from_utf8(&env.payload) else {
            return;
        };
        let text = text.trim();
        match parse_command(text) {
            Some(NetCommand::Ping(arg)) => self.on_ping(arg),
            Some(NetCommand::Resolve(arg)) => self.on_resolve(arg),
            Some(NetCommand::Status) => self.on_status(),
            None if !text.is_empty() => {
                rt::print("net: usage: ping <ip|name> | resolve <name> | status\n");
            }
            None => {}
        }
    }

    /// `ping <ip|name>`: a name is resolved first (the DNS
    /// query, same as `resolve`), then the echo runs to the
    /// address it returned — off-link included, the kernel
    /// routes it via the lease gateway. Prints the
    /// round-trip or the reason it failed.
    fn on_ping(&mut self, arg: &str) {
        let ip = match classify_ping_target(arg) {
            PingTarget::Ip(ip) => ip,
            PingTarget::Bad => {
                rt::print(&format!("net: bad address '{arg}'\n"));
                return;
            }
            PingTarget::Name(name) => match self.resolve(name) {
                Ok(ip) => {
                    let mut buf = [0u8; 16];
                    let n = NetStatus::fmt_ip_into(ip, &mut buf);
                    let shown = core::str::from_utf8(&buf[..n]).unwrap_or("?");
                    rt::print(&format!("net: ping {name} ({shown})\n"));
                    ip
                }
                Err(r) => {
                    rt::print(&format!("{}\n", dns_error_line(name, r)));
                    return;
                }
            },
        };
        match rt::net_ping(ip, 5000) {
            r if r < 0 => {
                rt::print(&format!("{}\n", ping_error_line(ip, r)));
                return;
            }
            _ => {}
        }
        loop {
            match rt::net_ping_poll() {
                r if r >= 0 => {
                    let mut buf = [0u8; 16];
                    let n = NetStatus::fmt_ip_into(ip, &mut buf);
                    let ip = core::str::from_utf8(&buf[..n]).unwrap_or("?");
                    rt::print(&format!("net: reply from {ip}: time={r} ms\n"));
                    return;
                }
                r if r == -rustv_proto::EAGAIN => {
                    wait_poll();
                }
                r => {
                    rt::print(&format!("{}\n", ping_error_line(ip, r)));
                    return;
                }
            }
        }
    }

    /// `resolve <name>`: start the DNS query, then poll
    /// until it finishes (sleeping a tick between polls,
    /// like `on_ping`). Prints the address or the reason it
    /// failed. The name is validated kernel-side; a bad one
    /// comes back `-EINVAL`, never a panic here.
    fn on_resolve(&mut self, name: &str) {
        match self.resolve(name) {
            Ok(ip) => {
                let mut buf = [0u8; 16];
                let n = NetStatus::fmt_ip_into(ip, &mut buf);
                let shown = core::str::from_utf8(&buf[..n]).unwrap_or("?");
                rt::print(&format!("net: {name} is {shown}\n"));
            }
            Err(r) => {
                rt::print(&format!("{}\n", dns_error_line(name, r)));
            }
        }
    }

    /// Run one DNS query to completion: the address
    /// (userspace order, as the syscall returns it) or the
    /// negative errno. Shared by `resolve` and ping-by-name.
    fn resolve(&mut self, name: &str) -> Result<u32, i64> {
        match rt::net_dns(name, 5000) {
            r if r < 0 => return Err(r),
            _ => {}
        }
        loop {
            match rt::net_dns_poll() {
                r if r >= 0 => return Ok(r as u32),
                r if r == -rustv_proto::EAGAIN => {
                    wait_poll();
                }
                r => return Err(r),
            }
        }
    }

    /// `status`: read the block and print it. `-ENODEV` (no
    /// device — the sandbox) is a state, not a failure: it
    /// prints the same line the formatter would, from a
    /// zeroed block.
    fn on_status(&mut self) {
        let mut raw = [0u8; 28];
        match rt::net_status(&mut raw) {
            0 => {
                let st = NetStatus {
                    flags: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
                    ip: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
                    netmask: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
                    gateway: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
                    dns: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
                    mac: [raw[20], raw[21], raw[22], raw[23], raw[24], raw[25]],
                    reserved: [0; 2],
                };
                rt::print(&format!("net: {}\n", status_line(&st)));
            }
            r if r == -rustv_proto::ENODEV => {
                rt::print("net: no net device\n");
            }
            r => {
                rt::print(&format!("net: status failed (errno {r})\n"));
            }
        }
    }

    /// The service loop: block on the mailbox, handle one
    /// message, repeat. No timers of its own, so no wakeups
    /// while idle (the seat's shape); termination wakes a
    /// blocked recv kernel-side. Never returns.
    pub fn run(&mut self) -> ! {
        let mut buf = [0u8; 512];
        loop {
            let n = rt::msg_recv_stamped(&mut buf);
            if n > 0 {
                self.handle_message(&buf[..n as usize]);
            }
        }
    }
}

/// The binary entry: build the service and run it.
pub fn main() -> i32 {
    let mut net = Net::new();
    net.run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_accepts_dotted_quads() {
        assert_eq!(parse_ip("10.0.2.2"), Some(0x0a000202));
        assert_eq!(parse_ip("0.0.0.0"), Some(0));
        assert_eq!(parse_ip("255.255.255.255"), Some(0xffffffff));
        assert_eq!(parse_ip("192.168.1.1"), Some(0xc0a80101));
    }

    #[test]
    fn parse_ip_rejects_malformed_input() {
        assert_eq!(parse_ip(""), None);
        assert_eq!(parse_ip("10.0.2"), None);
        assert_eq!(parse_ip("10.0.2.2.1"), None);
        assert_eq!(parse_ip("10.0.2.256"), None);
        assert_eq!(parse_ip("10.0.2.x"), None);
        assert_eq!(parse_ip("10..2.2"), None);
        assert_eq!(parse_ip("10.0.2.2 "), None);
        assert_eq!(parse_ip(" 10.0.2.2"), None);
    }

    #[test]
    fn status_line_covers_no_device_no_lease_and_leased() {
        let down = NetStatus {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ..NetStatus::default()
        };
        assert!(status_line(&down).starts_with("no net device"));
        let up = NetStatus {
            flags: NET_FLAG_UP,
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ..NetStatus::default()
        };
        assert!(status_line(&up).contains("no lease yet"));
        let leased = NetStatus {
            flags: NET_FLAG_UP | NET_FLAG_LEASED,
            ip: 0x0a00020f,
            netmask: 0xffffff00,
            gateway: 0x0a000202,
            dns: 0x08080808,
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            reserved: [0; 2],
        };
        let line = status_line(&leased);
        assert!(line.contains("10.0.2.15/255.255.255.0"), "{line}");
        assert!(line.contains("gw 10.0.2.2"), "{line}");
        assert!(line.contains("dns 8.8.8.8"), "{line}");
    }

    #[test]
    fn ping_error_lines_name_the_failure() {
        // The service passes the syscall's NEGATIVE errno.
        assert!(ping_error_line(0x0a000202, -rustv_proto::ETIMEDOUT)
            .contains("request timed out"));
        assert!(ping_error_line(0x0a000202, -rustv_proto::ENODEV)
            .contains("no net device"));
        assert!(ping_error_line(0x0a000202, -rustv_proto::EHOSTUNREACH)
            .contains("host unreachable"));
        assert!(ping_error_line(0x0a000202, -rustv_proto::ECONNREFUSED)
            .contains("connection refused"));
        assert!(ping_error_line(0x0a000202, -999).contains("error"));
        // The line carries the `net: ` prefix and the errno.
        let line = ping_error_line(0x0a000202, -rustv_proto::ENODEV);
        assert!(line.starts_with("net: ping 10.0.2.2: "), "{line}");
        assert!(line.contains("(errno -19)"), "{line}");
    }

    #[test]
    fn ping_target_classifies_ip_name_and_bad() {
        assert_eq!(classify_ping_target("10.0.2.2"), PingTarget::Ip(0x0a000202));
        assert_eq!(
            classify_ping_target("example.com"),
            PingTarget::Name("example.com")
        );
        assert_eq!(
            classify_ping_target("example.com."),
            PingTarget::Name("example.com.")
        );
        // Dotted-numeric but not a quad: bad address, never
        // sent to DNS as a name.
        assert_eq!(classify_ping_target("256.1.1.1"), PingTarget::Bad);
        assert_eq!(classify_ping_target("10.0.2"), PingTarget::Bad);
        assert_eq!(classify_ping_target(""), PingTarget::Bad);
        assert_eq!(classify_ping_target("bad name"), PingTarget::Bad);
    }

    #[test]
    fn parse_command_is_strict_arity() {
        assert_eq!(
            parse_command("ping 10.0.2.2"),
            Some(NetCommand::Ping("10.0.2.2"))
        );
        assert_eq!(
            parse_command("resolve example.com"),
            Some(NetCommand::Resolve("example.com"))
        );
        assert_eq!(parse_command("status"), Some(NetCommand::Status));
        // Trailing words reject to usage, never execute.
        assert_eq!(parse_command("ping 10.0.2.2 extra"), None);
        assert_eq!(parse_command("resolve example.com extra"), None);
        assert_eq!(parse_command("status please"), None);
        // Missing argument / unknown verb / empty.
        assert_eq!(parse_command("ping"), None);
        assert_eq!(parse_command("resolve"), None);
        assert_eq!(parse_command("explode x"), None);
        assert_eq!(parse_command(""), None);
        // Whitespace shape is still forgiving.
        assert_eq!(
            parse_command("  ping   example.com  "),
            Some(NetCommand::Ping("example.com"))
        );
    }

    #[test]
    fn poll_wait_is_one_kernel_tick() {
        // The saturation arithmetic moved to rt::sleep_deadline
        // (pinned there); what net owns is the cadence: one
        // tick between ping/DNS polls and init-lookup retries.
        assert_eq!(POLL_WAIT_MS, 10);
        assert_eq!(POLL_WAIT_MS, rt::TICK_MS);
        assert_eq!(INIT_LOOKUP_TRIES, 1000);
    }

    #[test]
    fn dns_error_lines_name_the_failure() {
        assert!(dns_error_line("example.com", -rustv_proto::ENOENT)
            .contains("no such host"));
        assert!(dns_error_line("example.com", -rustv_proto::ENODEV)
            .contains("no net device"));
        assert!(dns_error_line("bad name!", -rustv_proto::EINVAL)
            .contains("bad name"));
        assert!(dns_error_line("example.com", -rustv_proto::ECONNREFUSED)
            .contains("refused"));
        let line = dns_error_line("example.com", -rustv_proto::ETIMEDOUT);
        assert!(line.starts_with("net: resolve example.com: "), "{line}");
        assert!(line.contains("(errno -110)"), "{line}");
    }
}
