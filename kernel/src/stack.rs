//! The network stack (M8): Ethernet + ARP + DHCP + ICMP echo
//! + DNS (2026-12-27).
//!
//! Pure packet logic — no device access, no syscalls, no time
//! source of its own. The driver (`net.rs`) hands it received
//! frames, the tick (`netstack::poll_tick`) drives its timers,
//! and it answers through an outbox (`Vec<Vec<u8>>` of Ethernet
//! frames to transmit). Everything is host-testable: the
//! DHCP/ARP/ICMP exchange is proven against a fake peer in the
//! tests below, and the same code runs against QEMU's user
//! networking on the reference machine.
//!
//! What it does, and what it deliberately does not:
//! - Ethernet encode/decode, ARP request/reply with an 8-entry
//!   cache, a DHCP client (Discover/Offer/Request/Ack, retries
//!   every 2 s), ICMP echo request/reply with one ping in
//!   flight at a time, and a DNS A-record client (one query in
//!   flight, retransmits every 2 s) against the lease's DNS
//!   server.
//! - No routing table, one default route: an on-link
//!   destination (same subnet as the lease) is reached
//!   directly, an off-link one via the lease gateway's MAC
//!   (the IP destination stays the target) — DNS first
//!   (2026-12-27, leases commonly point DNS off-link), ping
//!   the same way from 2026-12-29, so an address `resolve`
//!   returns can actually be pinged. Off-link with no
//!   gateway in the lease is `-ENETUNREACH`. Lease
//!   renewal (2026-12-26): at half the lease (T1) the client
//!   re-Requests the same address (broadcast, like the
//!   initial Request — no unicast path is assumed), retries
//!   every 2 s, and an Ack rebinds with a fresh clock; a Nak
//!   or a lease that expires unrenewed drops back to
//!   Discovering instead of keeping a dead address forever.
//!   A lease time of 0 (server sent no option 51) keeps the
//!   old keep-until-reboot behaviour.
//! - Time is ticks (10 ms each, the kernel's `timer` clock),
//!   passed in by the caller — the stack never reads a clock.
//!   That is what makes the state machine host-testable.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::syscall::{
    EADDRNOTAVAIL, EAGAIN, EBUSY, ECONNREFUSED, EHOSTUNREACH, EINVAL, EIO, ENOENT,
    ENETUNREACH, ETIMEDOUT,
};

/// Ethernet ethertypes.
pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IPV4: u16 = 0x0800;
/// Ethernet header length.
pub const ETH_HDR_LEN: usize = 14;
/// Ethernet broadcast address.
pub const ETH_BROADCAST: [u8; 6] = [0xff; 6];

/// IP protocols.
pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_UDP: u8 = 17;
/// IPv4 header length (no options).
pub const IP_HDR_LEN: usize = 20;
/// UDP header length.
pub const UDP_HDR_LEN: usize = 8;

/// DHCP ports (RFC 2131): server 67, client 68.
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
/// DHCP message types (option 53).
pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;
pub const DHCP_NAK: u8 = 6;

/// DNS ports (RFC 1035): server 53; our client port is
/// "RV" (0x5256), like the ping identifier.
pub const DNS_SERVER_PORT: u16 = 53;
pub const DNS_CLIENT_PORT: u16 = 0x5256;
/// DNS record type A / class IN — the only query we send.
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_CLASS_IN: u16 = 1;
/// Longest DNS name we accept (RFC 1035 §2.3.4), without a
/// trailing dot.
pub const DNS_NAME_MAX: usize = 253;
/// DNS retransmit interval, in ticks (2 s).
pub const DNS_RETRY_TICKS: u64 = 200;

/// ICMP types: 8 = echo request, 0 = echo reply,
/// 3 = destination unreachable, 11 = time exceeded
/// (the error types fast-fail an in-flight ping/DNS query
/// instead of leaving it to its full timeout, 2026-12-30).
pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_DEST_UNREACH: u8 = 3;
pub const ICMP_TIME_EXCEEDED: u8 = 11;
/// The ICMP identifier every echo request carries ("RV").
pub const PING_ID: u16 = 0x5256;

/// DHCP retransmit interval, in ticks (2 s).
pub const DHCP_RETRY_TICKS: u64 = 200;
/// ARP resolution timeout, in ticks (2 s).
pub const ARP_TIMEOUT_TICKS: u64 = 200;
/// ARP cache entry lifetime, in ticks (60 s).
pub const ARP_EXPIRE_TICKS: u64 = 6000;
/// ARP cache size.
pub const ARP_CACHE_LEN: usize = 8;
/// Minimum DHCP message size (BOOTP, RFC 2131 §2): the fixed
/// 236-byte header plus the cookie and options, padded.
pub const DHCP_MIN_LEN: usize = 300;

/// Build an IPv4 address from dotted octets. The first octet
/// is the low byte, so `ip.to_le_bytes()` is the wire order.
pub const fn ip4(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

/// The IPv4 broadcast address.
pub const IP_BROADCAST: u32 = ip4(255, 255, 255, 255);

/// Convert a kernel-order address (`ip4` order: first octet
/// in the low byte) to the userspace order the net syscalls
/// speak (first octet in the high byte — `10.0.2.15` is
/// `0x0a00_020f`, as `rustv-proto` documents and the shell's
/// `parse_ip` produces). The two orders differ by a byte
/// swap, and the seam was unconverted until 2026-12-27:
/// `net status` printed the lease reversed and every
/// userspace `ping` was `-ENETUNREACH`, because each side's
/// host tests were self-consistent and no test crossed the
/// syscall boundary. Convert exactly once, at that boundary:
/// `NetStatus::to_bytes` on the way out, `do_net_ping` /
/// `do_net_dns_poll` in `syscall.rs`.
pub const fn ip_to_user(ip: u32) -> u32 {
    ip.swap_bytes()
}

/// Convert a userspace-order address (see [`ip_to_user`])
/// to kernel `ip4` order.
pub const fn ip_from_user(ip: u32) -> u32 {
    ip.swap_bytes()
}

/// The next hop toward `dst` under the one default route:
/// `dst` itself when on-link, else the lease `gateway`,
/// else `None` (off-link, no gateway — `-ENETUNREACH`).
/// The frame goes to the next hop's MAC; the IP
/// destination stays `dst`.
pub const fn next_hop(our_ip: u32, netmask: u32, gateway: u32, dst: u32) -> Option<u32> {
    if dst & netmask == our_ip & netmask {
        Some(dst)
    } else if gateway != 0 {
        Some(gateway)
    } else {
        None
    }
}

/// Format an IPv4 address as dotted decimal.
pub fn fmt_ip(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        ip & 0xff,
        (ip >> 8) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 24) & 0xff
    )
}

/// Format a MAC address as `xx:xx:xx:xx:xx:xx`.
pub fn fmt_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// The internet checksum (RFC 1071): 16-bit big-endian words,
/// folded carries, one's complement. An odd trailing byte is
/// the high byte of the last word.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Wrap a payload in an Ethernet frame.
pub fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH_HDR_LEN + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Build a 28-byte ARP packet. `op` is 1 (request) or 2
/// (reply); `spa`/`tpa` are IPv4 addresses in `ip4` order.
pub fn arp_packet(op: u16, sha: [u8; 6], spa: u32, tha: [u8; 6], tpa: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(28);
    p.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    p.extend_from_slice(&0x0800u16.to_be_bytes()); // ptype: IPv4
    p.push(6); // hlen
    p.push(4); // plen
    p.extend_from_slice(&op.to_be_bytes());
    p.extend_from_slice(&sha);
    p.extend_from_slice(&spa.to_le_bytes());
    p.extend_from_slice(&tha);
    p.extend_from_slice(&tpa.to_le_bytes());
    p
}

/// Build an IPv4 packet: a 20-byte header (no options) plus
/// the payload. `id` is the caller's IP identifier. The header
/// checksum is computed; the payload is untouched.
pub fn ipv4_packet(src: u32, dst: u32, proto: u8, id: u16, payload: &[u8]) -> Vec<u8> {
    let total = (IP_HDR_LEN + payload.len()) as u16;
    let mut h = [0u8; IP_HDR_LEN];
    h[0] = 0x45; // version 4, IHL 5
    h[2..4].copy_from_slice(&total.to_be_bytes());
    h[4..6].copy_from_slice(&id.to_be_bytes());
    h[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF, offset 0
    h[8] = 64; // TTL
    h[9] = proto;
    h[12..16].copy_from_slice(&src.to_le_bytes());
    h[16..20].copy_from_slice(&dst.to_le_bytes());
    let csum = checksum(&h);
    h[10..12].copy_from_slice(&csum.to_be_bytes());
    let mut p = Vec::with_capacity(IP_HDR_LEN + payload.len());
    p.extend_from_slice(&h);
    p.extend_from_slice(payload);
    p
}

/// Build a UDP datagram (IPv4 + UDP) with a correct UDP
/// checksum over the pseudo-header. `src_port`/`dst_port` are
/// host order.
pub fn udp_packet(
    src: u32,
    dst: u32,
    src_port: u16,
    dst_port: u16,
    id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = (UDP_HDR_LEN + payload.len()) as u16;
    let mut u = [0u8; UDP_HDR_LEN];
    u[0..2].copy_from_slice(&src_port.to_be_bytes());
    u[2..4].copy_from_slice(&dst_port.to_be_bytes());
    u[4..6].copy_from_slice(&total.to_be_bytes());
    // Checksum over the pseudo-header + UDP header (checksum
    // field zero) + payload; a computed 0 is sent as 0xffff
    // (RFC 768: 0 means "not computed").
    let mut pseudo = Vec::with_capacity(12 + UDP_HDR_LEN + payload.len());
    pseudo.extend_from_slice(&src.to_le_bytes());
    pseudo.extend_from_slice(&dst.to_le_bytes());
    pseudo.push(0);
    pseudo.push(IP_PROTO_UDP);
    pseudo.extend_from_slice(&total.to_be_bytes());
    pseudo.extend_from_slice(&u);
    pseudo.extend_from_slice(payload);
    let csum = checksum(&pseudo);
    u[6..8].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
    let mut p = Vec::with_capacity(UDP_HDR_LEN + payload.len());
    p.extend_from_slice(&u);
    p.extend_from_slice(payload);
    ipv4_packet(src, dst, IP_PROTO_UDP, id, &p)
}

/// Build an ICMP echo message (request or reply): type, code 0,
/// checksum, identifier, sequence, then `data`.
pub fn icmp_echo(typ: u8, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + data.len());
    m.push(typ);
    m.push(0);
    m.extend_from_slice(&[0, 0]); // checksum, filled below
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(data);
    let csum = checksum(&m);
    m[2..4].copy_from_slice(&csum.to_be_bytes());
    m
}

/// The errno an ICMP error reports, as a positive value:
/// destination-unreachable code 0 (net) / 6 (dest network
/// unknown) is `ENETUNREACH`, code 3 (port) is
/// `ECONNREFUSED` — the DNS server that is not listening —
/// and every other unreachable code (host, protocol,
/// admin-prohibited, ...) plus time-exceeded is
/// `EHOSTUNREACH`. `None` for a type that is not an error
/// we act on.
pub fn icmp_error_errno(typ: u8, code: u8) -> Option<i64> {
    match (typ, code) {
        (ICMP_DEST_UNREACH, 0 | 6) => Some(ENETUNREACH),
        (ICMP_DEST_UNREACH, 3) => Some(ECONNREFUSED),
        (ICMP_DEST_UNREACH, _) => Some(EHOSTUNREACH),
        (ICMP_TIME_EXCEEDED, _) => Some(EHOSTUNREACH),
        _ => None,
    }
}

/// Build a DHCP message (BOOTP + magic cookie + options),
/// padded to `DHCP_MIN_LEN`. `msg_type` is 1 (Discover) or 3
/// (Request); for a Request, `requested` and `server` are the
/// offered address and the server identifier (both `None` for
/// a Discover). The parameter-request list asks for subnet
/// mask (1), router (3), DNS (6), lease time (51).
pub fn dhcp_message(
    msg_type: u8,
    xid: u32,
    mac: [u8; 6],
    requested: Option<u32>,
    server: Option<u32>,
) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    m[0] = 1; // op: bootrequest
    m[1] = 1; // htype: Ethernet
    m[2] = 6; // hlen
    m[4..8].copy_from_slice(&xid.to_be_bytes());
    m[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // flags: broadcast
    m[28..34].copy_from_slice(&mac);
    m[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    let mut opts = Vec::new();
    opts.extend_from_slice(&[53, 1, msg_type]);
    if let (Some(req), Some(srv)) = (requested, server) {
        opts.extend_from_slice(&[50, 4]);
        opts.extend_from_slice(&req.to_le_bytes());
        opts.extend_from_slice(&[54, 4]);
        opts.extend_from_slice(&srv.to_le_bytes());
    }
    opts.extend_from_slice(&[55, 4, 1, 3, 6, 51]);
    opts.push(255); // end
    m.extend_from_slice(&opts);
    m.resize(DHCP_MIN_LEN, 0);
    m
}

/// A parsed DHCP reply: the fields the client needs. Options
/// the server did not send stay 0 (the caller treats a 0
/// netmask/gateway as "not offered" — QEMU's server sends
/// all of them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DhcpReply {
    /// Option 53: 2 = Offer, 5 = Ack, 6 = Nak.
    pub msg_type: u8,
    /// `yiaddr`: the address on offer / acknowledged.
    pub yiaddr: u32,
    /// Option 54: the server identifier.
    pub server: u32,
    /// Option 1: subnet mask.
    pub netmask: u32,
    /// Option 3: router (first entry).
    pub gateway: u32,
    /// Option 6: DNS server (first entry).
    pub dns: u32,
    /// Option 51: lease time in seconds.
    pub lease_s: u32,
}

/// Parse a DHCP reply's UDP payload. `xid` is the transaction
/// this client is waiting on — a reply for another xid is not
/// ours and is dropped. Returns `None` for anything malformed
/// (short, wrong op, wrong cookie, truncated options).
pub fn parse_dhcp(payload: &[u8], xid: u32) -> Option<DhcpReply> {
    if payload.len() < 240 || payload[0] != 2 {
        return None;
    }
    if u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) != xid {
        return None;
    }
    if payload[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut r = DhcpReply {
        yiaddr: u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]),
        ..Default::default()
    };
    let mut i = 240;
    while i < payload.len() {
        let code = payload[i];
        if code == 0 {
            i += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        if i + 1 >= payload.len() {
            return None;
        }
        let len = payload[i + 1] as usize;
        if i + 2 + len > payload.len() {
            return None;
        }
        let v = &payload[i + 2..i + 2 + len];
        let first_u32 = |v: &[u8]| -> u32 {
            if v.len() >= 4 {
                u32::from_le_bytes([v[0], v[1], v[2], v[3]])
            } else {
                0
            }
        };
        match code {
            53 if len == 1 => r.msg_type = v[0],
            54 => r.server = first_u32(v),
            51 if len == 4 => r.lease_s = u32::from_be_bytes([v[0], v[1], v[2], v[3]]),
            1 => r.netmask = first_u32(v),
            3 => r.gateway = first_u32(v),
            6 => r.dns = first_u32(v),
            _ => {}
        }
        i += 2 + len;
    }
    if r.msg_type == 0 {
        return None;
    }
    Some(r)
}

/// Build a DNS A-record query for `name` (RFC 1035 §4.1):
/// RD set, one question, type A class IN. A single trailing
/// dot is accepted and stripped. `None` for a name we will
/// not put on the wire: empty, over [`DNS_NAME_MAX`], an
/// empty or over-63-byte label, or a label that does not
/// start and end alphanumeric (interior `-`/`_` allowed).
pub fn dns_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > DNS_NAME_MAX {
        return None;
    }
    let mut q = Vec::with_capacity(12 + name.len() + 6);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // an/ns/ar counts
    for label in name.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return None;
        }
        if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        {
            return None;
        }
        q.push(b.len() as u8);
        q.extend_from_slice(b);
    }
    q.push(0); // root label
    q.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    q.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(q)
}

/// Skip a (possibly compressed) DNS name at `pos`, returning
/// the offset just past it. A compression pointer is
/// terminal for skipping (its target is never followed), but
/// the target must land inside the packet — a pointer into
/// the void is malformed, not a name.
fn dns_skip_name(payload: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *payload.get(pos)? as usize;
        match len & 0xc0 {
            0 => {
                if len == 0 {
                    return Some(pos + 1);
                }
                pos += 1 + len;
                if pos > payload.len() {
                    return None;
                }
            }
            0xc0 => {
                let hi = (len & 0x3f) as usize;
                let lo = *payload.get(pos + 1)? as usize;
                if (hi << 8) | lo >= payload.len() {
                    return None;
                }
                return Some(pos + 2);
            }
            _ => return None, // 0x40/0x80 label types: not ours
        }
    }
}

/// Parse a DNS response's UDP payload for transaction `id`.
/// `None` = not ours or malformed (drop it, keep waiting —
/// the DHCP rule). `Some(Err(errno))` = the server answered
/// and the answer is a failure: `-ENOENT` for NXDOMAIN or a
/// reply with no A record, `-EIO` for other rcodes and for
/// truncation (TC — we have no TCP to retry over).
/// `Some(Ok(ip))` = the first A record, kernel `ip4` order;
/// CNAMEs and other types are skipped, so a CNAME chain
/// that ends in an A record in the same reply resolves.
pub fn parse_dns_response(payload: &[u8], id: u16) -> Option<Result<u32, i64>> {
    if payload.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([payload[0], payload[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 == 0 {
        return None; // QR clear: a query, not a response
    }
    if flags & 0x0200 != 0 {
        return Some(Err(-EIO)); // TC: truncated, no TCP fallback
    }
    match flags & 0x000f {
        0 => {}
        3 => return Some(Err(-ENOENT)), // NXDOMAIN
        _ => return Some(Err(-EIO)),
    }
    let qd = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let an = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = dns_skip_name(payload, pos)?;
        pos = pos.checked_add(4)?; // qtype + qclass
        if pos > payload.len() {
            return None;
        }
    }
    for _ in 0..an {
        pos = dns_skip_name(payload, pos)?;
        if pos + 10 > payload.len() {
            return None;
        }
        let typ = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let class = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
        let rdlen = u16::from_be_bytes([payload[pos + 8], payload[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > payload.len() {
            return None;
        }
        if typ == DNS_TYPE_A && class == DNS_CLASS_IN && rdlen == 4 {
            let r = &payload[pos..pos + 4];
            return Some(Ok(u32::from_le_bytes([r[0], r[1], r[2], r[3]])));
        }
        pos += rdlen;
    }
    Some(Err(-ENOENT))
}

/// One ARP cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArpEntry {
    ip: u32,
    mac: [u8; 6],
    /// Tick the entry was last learned/seen.
    seen: u64,
    valid: bool,
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            ip: 0,
            mac: [0; 6],
            seen: 0,
            valid: false,
        }
    }
}

/// The DHCP client's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dhcp {
    /// Sending Discovers every `DHCP_RETRY_TICKS`.
    Discovering { xid: u32, last_tx: u64 },
    /// Offer received; sending Requests every retry.
    Requesting {
        xid: u32,
        server: u32,
        offered: u32,
        last_tx: u64,
    },
    /// Lease held. `xid` is the transaction that bound it;
    /// a renewal Request uses `xid + 1`. `bound_at` is the
    /// tick the Ack landed; renewal starts at half the
    /// lease, expiry at the full lease. `renewing`/`last_tx`
    /// track the in-flight renewal's retransmits.
    Bound {
        ip: u32,
        netmask: u32,
        gateway: u32,
        dns: u32,
        lease_s: u32,
        server: u32,
        xid: u32,
        bound_at: u64,
        renewing: bool,
        last_tx: u64,
    },
}

/// The one ping in flight (or its just-finished result).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ping {
    /// Nothing running, nothing to report.
    Idle,
    /// Echo not sent yet: waiting on ARP for `next_hop`
    /// (the target itself on-link, else the gateway).
    ArpWait {
        target: u32,
        next_hop: u32,
        seq: u16,
        since: u64,
        timeout_ticks: u64,
    },
    /// Echo sent, waiting on the reply.
    Waiting {
        target: u32,
        seq: u16,
        since: u64,
        timeout_ticks: u64,
    },
    /// Finished: the round-trip in ms, or a negative errno.
    /// Consumed (back to `Idle`) by the next `ping_poll`.
    Done(i64),
}

/// The one DNS query in flight (or its just-finished
/// result). The query bytes are kept so a retransmit sends
/// the identical packet (same transaction id).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Dns {
    /// Nothing running, nothing to report.
    Idle,
    /// Query not sent yet: waiting on ARP for `next_hop`
    /// (the server itself on-link, else the gateway).
    ArpWait {
        server: u32,
        next_hop: u32,
        id: u16,
        query: Vec<u8>,
        since: u64,
        timeout_ticks: u64,
    },
    /// Query sent, waiting on the reply; retransmitted
    /// every `DNS_RETRY_TICKS` until the timeout.
    Waiting {
        server: u32,
        dst_mac: [u8; 6],
        id: u16,
        query: Vec<u8>,
        since: u64,
        last_tx: u64,
        timeout_ticks: u64,
    },
    /// Finished: the resolved address (kernel `ip4` order,
    /// as a positive i64) or a negative errno. Consumed
    /// (back to `Idle`) by the next `dns_poll`.
    Done(i64),
}

/// The network stack: our MAC, the DHCP lease, the ARP cache,
/// and the one ping / DNS query in flight. Created when the
/// net device comes up; the DHCP client starts Discovering
/// immediately.
pub struct NetStack {
    mac: [u8; 6],
    dhcp: Dhcp,
    arp: [ArpEntry; ARP_CACHE_LEN],
    arp_next: usize,
    ping: Ping,
    dns: Dns,
    seq: u16,
    dns_id: u16,
    ip_id: u16,
}

impl NetStack {
    /// Create the stack for `mac`, Discovering from `now`.
    pub fn new(mac: [u8; 6], now: u64) -> Self {
        let xid = u32::from_le_bytes([mac[2], mac[3], mac[4], mac[5]]) ^ (now as u32);
        Self {
            mac,
            dhcp: Dhcp::Discovering {
                xid,
                last_tx: now.wrapping_sub(DHCP_RETRY_TICKS),
            },
            arp: [ArpEntry::empty(); ARP_CACHE_LEN],
            arp_next: 0,
            ping: Ping::Idle,
            dns: Dns::Idle,
            seq: 0,
            // Seeded from the MAC so the first transaction id
            // is not a constant an off-path sender can guess
            // blind; it increments per query after that. The
            // reply filter is source IP + port + id.
            dns_id: u16::from_le_bytes([mac[4], mac[5]]),
            ip_id: 0,
        }
    }

    /// Our MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// The leased address, if DHCP has bound one.
    pub fn ip(&self) -> Option<u32> {
        match self.dhcp {
            Dhcp::Bound { ip, .. } => Some(ip),
            _ => None,
        }
    }

    /// The lease (address, netmask, gateway, DNS), if bound.
    pub fn lease(&self) -> Option<(u32, u32, u32, u32)> {
        match self.dhcp {
            Dhcp::Bound {
                ip,
                netmask,
                gateway,
                dns,
                ..
            } => Some((ip, netmask, gateway, dns)),
            _ => None,
        }
    }

    /// True once DHCP has bound a lease.
    pub fn bound(&self) -> bool {
        self.ip().is_some()
    }

    fn next_ip_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    /// Look an address up in the ARP cache. Expired entries
    /// (older than `ARP_EXPIRE_TICKS`) do not count.
    pub fn arp_lookup(&self, ip: u32, now: u64) -> Option<[u8; 6]> {
        self.arp.iter().find_map(|e| {
            if e.valid && e.ip == ip && now.wrapping_sub(e.seen) < ARP_EXPIRE_TICKS {
                Some(e.mac)
            } else {
                None
            }
        })
    }

    /// Learn (or refresh) a cache entry. The oldest slot is
    /// replaced round-robin when the cache is full.
    fn arp_learn(&mut self, ip: u32, mac: [u8; 6], now: u64) {
        if ip == 0 {
            return;
        }
        if let Some(e) = self.arp.iter_mut().find(|e| e.valid && e.ip == ip) {
            e.mac = mac;
            e.seen = now;
            return;
        }
        let slot = self.arp_next;
        self.arp_next = (self.arp_next + 1) % ARP_CACHE_LEN;
        self.arp[slot] = ArpEntry {
            ip,
            mac,
            seen: now,
            valid: true,
        };
    }

    /// Send a DHCP Discover (broadcast, no address yet).
    fn send_discover(&mut self, xid: u32, tx_out: &mut Vec<Vec<u8>>) {
        let payload = dhcp_message(DHCP_DISCOVER, xid, self.mac, None, None);
        let udp = udp_packet(
            0,
            IP_BROADCAST,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            self.next_ip_id(),
            &payload,
        );
        tx_out.push(eth_frame(ETH_BROADCAST, self.mac, ETH_IPV4, &udp));
    }

    /// Send a DHCP Request for `offered` from `server`.
    fn send_request(&mut self, xid: u32, server: u32, offered: u32, tx_out: &mut Vec<Vec<u8>>) {
        let payload = dhcp_message(DHCP_REQUEST, xid, self.mac, Some(offered), Some(server));
        let udp = udp_packet(
            0,
            IP_BROADCAST,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            self.next_ip_id(),
            &payload,
        );
        tx_out.push(eth_frame(ETH_BROADCAST, self.mac, ETH_IPV4, &udp));
    }

    /// Send an ICMP echo request to `target` (whose MAC is
    /// `dst_mac`), with `seq`. The 32-byte payload is the
    /// sequence repeated, so a corrupted reply is visible.
    fn send_echo(&mut self, target: u32, dst_mac: [u8; 6], seq: u16, tx_out: &mut Vec<Vec<u8>>) {
        let src = self.ip().unwrap_or(0);
        let data = [seq as u8; 32];
        let icmp = icmp_echo(ICMP_ECHO_REQUEST, PING_ID, seq, &data);
        let ip = ipv4_packet(src, target, IP_PROTO_ICMP, self.next_ip_id(), &icmp);
        tx_out.push(eth_frame(dst_mac, self.mac, ETH_IPV4, &ip));
    }

    /// Send the DNS `query` to `server` (whose next-hop MAC
    /// is `dst_mac` — the gateway's when the server is
    /// off-link; the IP destination is the server either way).
    fn send_dns(
        &mut self,
        server: u32,
        dst_mac: [u8; 6],
        query: &[u8],
        tx_out: &mut Vec<Vec<u8>>,
    ) {
        let src = self.ip().unwrap_or(0);
        let udp = udp_packet(
            src,
            server,
            DNS_CLIENT_PORT,
            DNS_SERVER_PORT,
            self.next_ip_id(),
            query,
        );
        tx_out.push(eth_frame(dst_mac, self.mac, ETH_IPV4, &udp));
    }

    /// Drive the timers: DHCP retransmits, the ARP waits, the
    /// ping/DNS timeouts. Called once per tick by the glue.
    pub fn poll(&mut self, now: u64, tx_out: &mut Vec<Vec<u8>>) {
        match self.dhcp {
            Dhcp::Discovering { xid, last_tx } => {
                if now.wrapping_sub(last_tx) >= DHCP_RETRY_TICKS {
                    self.send_discover(xid, tx_out);
                    self.dhcp = Dhcp::Discovering {
                        xid,
                        last_tx: now,
                    };
                }
            }
            Dhcp::Requesting {
                xid,
                server,
                offered,
                last_tx,
            } => {
                if now.wrapping_sub(last_tx) >= DHCP_RETRY_TICKS {
                    self.send_request(xid, server, offered, tx_out);
                    self.dhcp = Dhcp::Requesting {
                        xid,
                        server,
                        offered,
                        last_tx: now,
                    };
                }
            }
            Dhcp::Bound {
                ip,
                lease_s,
                server,
                xid,
                bound_at,
                renewing,
                last_tx,
                ..
            } => {
                // Ticks are 10 ms, so a lease of `lease_s`
                // seconds is `lease_s * 100` ticks. lease_s
                // 0 = server sent no option 51: no clock.
                if lease_s > 0 {
                    let lease_ticks = lease_s as u64 * 100;
                    let elapsed = now.wrapping_sub(bound_at);
                    if elapsed >= lease_ticks {
                        // Expired unrenewed: the address is
                        // no longer ours. Start over, and
                        // Discover now rather than next retry.
                        let xid = xid.wrapping_add(1);
                        self.send_discover(xid, tx_out);
                        self.dhcp = Dhcp::Discovering {
                            xid,
                            last_tx: now,
                        };
                    } else if elapsed >= lease_ticks / 2
                        && (!renewing
                            || now.wrapping_sub(last_tx) >= DHCP_RETRY_TICKS)
                    {
                        // T1: re-Request the same address.
                        self.send_request(xid.wrapping_add(1), server, ip, tx_out);
                        if let Dhcp::Bound {
                            renewing, last_tx, ..
                        } = &mut self.dhcp
                        {
                            *renewing = true;
                            *last_tx = now;
                        }
                    }
                }
            }
        }
        match self.ping {
            Ping::ArpWait { since, .. } if now.wrapping_sub(since) >= ARP_TIMEOUT_TICKS => {
                self.ping = Ping::Done(-EHOSTUNREACH);
            }
            Ping::Waiting {
                since,
                timeout_ticks,
                ..
            } if now.wrapping_sub(since) >= timeout_ticks => {
                self.ping = Ping::Done(-ETIMEDOUT);
            }
            _ => {}
        }
        // DNS timers, same shape as ping's, plus the UDP
        // retransmit ping does not need (ICMP is one shot;
        // a dropped DNS datagram should not cost the whole
        // timeout).
        let dns_action = match &self.dns {
            Dns::ArpWait { since, .. }
                if now.wrapping_sub(*since) >= ARP_TIMEOUT_TICKS =>
            {
                Some(Dns::Done(-EHOSTUNREACH))
            }
            Dns::Waiting {
                since,
                timeout_ticks,
                ..
            } if now.wrapping_sub(*since) >= *timeout_ticks => {
                Some(Dns::Done(-ETIMEDOUT))
            }
            Dns::Waiting {
                server,
                dst_mac,
                query,
                last_tx,
                ..
            } if now.wrapping_sub(*last_tx) >= DNS_RETRY_TICKS => {
                let (server, dst_mac, query) = (*server, *dst_mac, query.clone());
                self.send_dns(server, dst_mac, &query, tx_out);
                if let Dns::Waiting { last_tx, .. } = &mut self.dns {
                    *last_tx = now;
                }
                None
            }
            _ => None,
        };
        if let Some(done) = dns_action {
            self.dns = done;
        }
    }

    /// Handle one received Ethernet frame. Unknown, malformed,
    /// or not-for-us frames are dropped silently. The sender's
    /// MAC is learned from any IPv4 frame's Ethernet source —
    /// without it, an ICMP reply to a host we never ARPed for
    /// would have nowhere to go.
    pub fn rx(&mut self, frame: &[u8], now: u64, tx_out: &mut Vec<Vec<u8>>) {
        if frame.len() < ETH_HDR_LEN {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_ARP => self.rx_arp(&frame[ETH_HDR_LEN..], now, tx_out),
            ETH_IPV4 => {
                let mut src_mac = [0u8; 6];
                src_mac.copy_from_slice(&frame[6..12]);
                self.rx_ipv4(&frame[ETH_HDR_LEN..], src_mac, now, tx_out)
            }
            _ => {}
        }
    }

    fn rx_arp(&mut self, pkt: &[u8], now: u64, tx_out: &mut Vec<Vec<u8>>) {
        if pkt.len() < 28 {
            return;
        }
        let htype = u16::from_be_bytes([pkt[0], pkt[1]]);
        let ptype = u16::from_be_bytes([pkt[2], pkt[3]]);
        if htype != 1 || ptype != 0x0800 || pkt[4] != 6 || pkt[5] != 4 {
            return;
        }
        let op = u16::from_be_bytes([pkt[6], pkt[7]]);
        let mut sha = [0u8; 6];
        sha.copy_from_slice(&pkt[8..14]);
        let spa = u32::from_le_bytes([pkt[14], pkt[15], pkt[16], pkt[17]]);
        let mut tha = [0u8; 6];
        tha.copy_from_slice(&pkt[18..24]);
        let tpa = u32::from_le_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
        // Learn the sender (any ARP packet teaches us).
        self.arp_learn(spa, sha, now);
        match op {
            2 => {
                // Reply: does it resolve the ping's ARP wait?
                if let Ping::ArpWait {
                    target,
                    next_hop,
                    seq,
                    timeout_ticks,
                    ..
                } = self.ping
                {
                    if spa == next_hop {
                        self.ping = Ping::Waiting {
                            target,
                            seq,
                            since: now,
                            timeout_ticks,
                        };
                        self.send_echo(target, sha, seq, tx_out);
                    }
                }
                // ...or the DNS query's?
                let dns_wait = match &self.dns {
                    Dns::ArpWait {
                        server,
                        next_hop,
                        id,
                        query,
                        timeout_ticks,
                        ..
                    } if spa == *next_hop => Some((
                        *server,
                        *id,
                        query.clone(),
                        *timeout_ticks,
                    )),
                    _ => None,
                };
                if let Some((server, id, query, timeout_ticks)) = dns_wait {
                    self.send_dns(server, sha, &query, tx_out);
                    self.dns = Dns::Waiting {
                        server,
                        dst_mac: sha,
                        id,
                        query,
                        since: now,
                        last_tx: now,
                        timeout_ticks,
                    };
                }
            }
            1 => {
                // Request for our address: answer it.
                if let Some(our_ip) = self.ip() {
                    if tpa == our_ip {
                        let reply = arp_packet(2, self.mac, our_ip, sha, spa);
                        tx_out.push(eth_frame(sha, self.mac, ETH_ARP, &reply));
                    }
                }
            }
            _ => {}
        }
    }

    /// The timeout the current ping was started with, in ticks.
    /// (Kept as a method for the tests; the ArpWait → Waiting
    /// transition reads it from the pattern instead.)
    #[allow(dead_code)]
    fn ping_timeout_ticks(&self) -> u64 {
        match self.ping {
            Ping::ArpWait { timeout_ticks, .. } => timeout_ticks,
            Ping::Waiting { timeout_ticks, .. } => timeout_ticks,
            _ => 100,
        }
    }

    fn rx_ipv4(
        &mut self,
        pkt: &[u8],
        src_mac: [u8; 6],
        now: u64,
        tx_out: &mut Vec<Vec<u8>>,
    ) {
        if pkt.len() < IP_HDR_LEN || pkt[0] != 0x45 {
            return;
        }
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total < IP_HDR_LEN || total > pkt.len() {
            return;
        }
        if checksum(&pkt[..IP_HDR_LEN]) != 0 {
            return;
        }
        // Drop fragments (MF set or a non-zero offset).
        let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if frag & 0x3fff != 0 {
            return;
        }
        let src = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        let dst = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        // Learn the sender — but only an on-link sender's
        // MAC is its own. An off-link frame arrives with the
        // gateway's Ethernet source; learning src -> gateway
        // MAC would poison the cache with a route disguised
        // as a host entry (and a later on-link move of that
        // address would keep sending to the gateway). While
        // unbound there is no subnet to judge by, and the
        // DHCP server's MAC is worth learning.
        let on_link = match self.lease() {
            Some((our_ip, netmask, _, _)) => src & netmask == our_ip & netmask,
            None => true,
        };
        if on_link {
            self.arp_learn(src, src_mac, now);
        }
        let our_ip = self.ip();
        let payload = &pkt[IP_HDR_LEN..total];
        match pkt[9] {
            IP_PROTO_ICMP => {
                // ICMP is only for us (or broadcast, which no
                // echo request ever is — the check is cheap).
                if Some(dst) == our_ip || dst == IP_BROADCAST {
                    self.rx_icmp(src, dst, payload, now, tx_out);
                }
            }
            IP_PROTO_UDP => {
                // A DHCP server may unicast the Offer/Ack to
                // the address it is offering — an address we
                // do not own yet. So UDP to port 68 passes
                // regardless of the destination IP; the xid
                // match in `parse_dhcp` is the real filter.
                // Any other UDP (DNS replies included) must
                // be for us.
                let dhcp_port = payload.len() >= 4
                    && u16::from_be_bytes([payload[2], payload[3]]) == DHCP_CLIENT_PORT;
                if dhcp_port || Some(dst) == our_ip || dst == IP_BROADCAST {
                    self.rx_udp(src, dst, payload, now, tx_out);
                }
            }
            _ => {}
        }
    }

    fn rx_icmp(&mut self, src: u32, dst: u32, payload: &[u8], now: u64, tx_out: &mut Vec<Vec<u8>>) {
        if payload.len() < 8 {
            return;
        }
        if checksum(payload) != 0 {
            return;
        }
        // Error types carry a code and quote the packet that
        // provoked them; echo carries code 0 only. (The old
        // blanket `payload[1] != 0` drop threw every error
        // away, so a gateway's "destination unreachable"
        // left ping/DNS hanging to their full timeouts.)
        if icmp_error_errno(payload[0], payload[1]).is_some() {
            self.rx_icmp_error(payload);
            return;
        }
        if payload[1] != 0 {
            return;
        }
        let id = u16::from_be_bytes([payload[4], payload[5]]);
        let seq = u16::from_be_bytes([payload[6], payload[7]]);
        match payload[0] {
            ICMP_ECHO_REQUEST => {
                // Answer requests addressed to us.
                if Some(dst) == self.ip() {
                    let reply = icmp_echo(ICMP_ECHO_REPLY, id, seq, &payload[8..]);
                    let ip = ipv4_packet(
                        dst,
                        src,
                        IP_PROTO_ICMP,
                        self.next_ip_id(),
                        &reply,
                    );
                    // Reply via the next hop toward the
                    // requester (the gateway for an off-link
                    // requester, whose own MAC we never see).
                    let hop = self
                        .lease()
                        .and_then(|(our_ip, netmask, gateway, _)| {
                            next_hop(our_ip, netmask, gateway, src)
                        });
                    if let Some(dmac) = hop.and_then(|h| self.arp_lookup(h, now)) {
                        tx_out.push(eth_frame(dmac, self.mac, ETH_IPV4, &ip));
                    }
                }
            }
            ICMP_ECHO_REPLY => {
                if id != PING_ID {
                    return;
                }
                if let Ping::Waiting {
                    target,
                    seq: want,
                    since,
                    ..
                } = self.ping
                {
                    if src == target && seq == want {
                        let rtt = now.wrapping_sub(since) * 10;
                        self.ping = Ping::Done(rtt as i64);
                    }
                }
            }
            _ => {}
        }
    }

    /// An ICMP error (destination unreachable / time
    /// exceeded): fast-fail the in-flight ping or DNS query
    /// it quotes, instead of leaving it to time out. The
    /// quote (RFC 792: the original IP header + first 8
    /// payload bytes) is the filter, the way the xid is for
    /// DHCP: quoted source must be our lease address, and
    /// the quoted destination/protocol/ports-or-id+seq must
    /// be the exact packet we sent. The error's own sender
    /// is not checked — a gateway reporting for an off-link
    /// target is the normal case. Only `Waiting` state can
    /// be failed: in `ArpWait` nothing was sent yet, so an
    /// error quoting it cannot be about us.
    fn rx_icmp_error(&mut self, payload: &[u8]) {
        let Some(errno) = icmp_error_errno(payload[0], payload[1]) else {
            return;
        };
        let Some(our_ip) = self.ip() else {
            return;
        };
        let quoted = &payload[8..];
        if quoted.len() < IP_HDR_LEN + 8 || quoted[0] >> 4 != 4 {
            return;
        }
        let ihl = (quoted[0] & 0x0f) as usize * 4;
        if ihl < IP_HDR_LEN || quoted.len() < ihl + 8 {
            return;
        }
        let q_src = u32::from_le_bytes([quoted[12], quoted[13], quoted[14], quoted[15]]);
        let q_dst = u32::from_le_bytes([quoted[16], quoted[17], quoted[18], quoted[19]]);
        if q_src != our_ip {
            return;
        }
        let q = &quoted[ihl..ihl + 8];
        match quoted[9] {
            IP_PROTO_ICMP => {
                // Quoted echo request: type/code, id, seq.
                if q[0] != ICMP_ECHO_REQUEST || q[1] != 0 {
                    return;
                }
                let id = u16::from_be_bytes([q[4], q[5]]);
                let seq = u16::from_be_bytes([q[6], q[7]]);
                if id == PING_ID {
                    if let Ping::Waiting {
                        target,
                        seq: want,
                        ..
                    } = self.ping
                    {
                        if q_dst == target && seq == want {
                            self.ping = Ping::Done(-errno);
                        }
                    }
                }
            }
            IP_PROTO_UDP => {
                // Quoted UDP header: our DNS client port to
                // the server's port 53.
                let src_port = u16::from_be_bytes([q[0], q[1]]);
                let dst_port = u16::from_be_bytes([q[2], q[3]]);
                if src_port == DNS_CLIENT_PORT && dst_port == DNS_SERVER_PORT {
                    if let Dns::Waiting { server, .. } = self.dns {
                        if q_dst == server {
                            self.dns = Dns::Done(-errno);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn rx_udp(&mut self, src: u32, _dst: u32, payload: &[u8], now: u64, tx_out: &mut Vec<Vec<u8>>) {
        if payload.len() < UDP_HDR_LEN {
            return;
        }
        let src_port = u16::from_be_bytes([payload[0], payload[1]]);
        let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        let udp_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
        if udp_len < UDP_HDR_LEN || udp_len > payload.len() {
            return;
        }
        let body = &payload[UDP_HDR_LEN..udp_len];
        match (src_port, dst_port) {
            (DHCP_SERVER_PORT, DHCP_CLIENT_PORT) => {
                self.rx_dhcp(body, now, tx_out)
            }
            (DNS_SERVER_PORT, DNS_CLIENT_PORT) => self.rx_dns(src, body),
            _ => {}
        }
    }

    /// A DNS reply: only the server we asked, only the
    /// transaction we sent (see `parse_dns_response`).
    fn rx_dns(&mut self, src: u32, payload: &[u8]) {
        let Dns::Waiting { server, id, .. } = self.dns else {
            return;
        };
        if src != server {
            return;
        }
        if let Some(result) = parse_dns_response(payload, id) {
            self.dns = Dns::Done(match result {
                Ok(ip) => ip as i64,
                Err(e) => e,
            });
        }
    }

    fn rx_dhcp(&mut self, dhcp: &[u8], now: u64, tx_out: &mut Vec<Vec<u8>>) {
        let xid = match self.dhcp {
            Dhcp::Discovering { xid, .. } => xid,
            Dhcp::Requesting { xid, .. } => xid,
            // Bound: only a renewal in flight expects a
            // reply, under the renewal xid (bind xid + 1).
            Dhcp::Bound {
                xid,
                renewing: true,
                ..
            } => xid.wrapping_add(1),
            Dhcp::Bound { .. } => return,
        };
        let Some(reply) = parse_dhcp(dhcp, xid) else {
            return;
        };
        match (self.dhcp, reply.msg_type) {
            (Dhcp::Discovering { xid, .. }, DHCP_OFFER) => {
                self.send_request(xid, reply.server, reply.yiaddr, tx_out);
                self.dhcp = Dhcp::Requesting {
                    xid,
                    server: reply.server,
                    offered: reply.yiaddr,
                    last_tx: now,
                };
            }
            (Dhcp::Requesting { xid, .. }, DHCP_ACK) => {
                self.dhcp = Dhcp::Bound {
                    ip: reply.yiaddr,
                    netmask: reply.netmask,
                    gateway: reply.gateway,
                    dns: reply.dns,
                    lease_s: reply.lease_s,
                    server: reply.server,
                    xid,
                    bound_at: now,
                    renewing: false,
                    last_tx: now,
                };
            }
            (Dhcp::Requesting { xid, .. }, DHCP_NAK) => {
                self.dhcp = Dhcp::Discovering {
                    xid: xid.wrapping_add(1),
                    last_tx: now.wrapping_sub(DHCP_RETRY_TICKS),
                };
            }
            (
                Dhcp::Bound {
                    ip,
                    netmask,
                    gateway,
                    dns,
                    lease_s,
                    server,
                    xid,
                    renewing: true,
                    ..
                },
                DHCP_ACK,
            ) => {
                // Renewal Ack: rebind with a fresh clock.
                // Fields the Ack omitted (0) keep their
                // bound values instead of being wiped.
                self.dhcp = Dhcp::Bound {
                    ip: if reply.yiaddr != 0 { reply.yiaddr } else { ip },
                    netmask: if reply.netmask != 0 {
                        reply.netmask
                    } else {
                        netmask
                    },
                    gateway: if reply.gateway != 0 {
                        reply.gateway
                    } else {
                        gateway
                    },
                    dns: if reply.dns != 0 { reply.dns } else { dns },
                    lease_s: if reply.lease_s != 0 {
                        reply.lease_s
                    } else {
                        lease_s
                    },
                    server: if reply.server != 0 {
                        reply.server
                    } else {
                        server
                    },
                    xid: xid.wrapping_add(1),
                    bound_at: now,
                    renewing: false,
                    last_tx: now,
                };
            }
            (
                Dhcp::Bound {
                    xid,
                    renewing: true,
                    ..
                },
                DHCP_NAK,
            ) => {
                // Renewal refused: the address is gone.
                self.dhcp = Dhcp::Discovering {
                    xid: xid.wrapping_add(2),
                    last_tx: now.wrapping_sub(DHCP_RETRY_TICKS),
                };
            }
            _ => {}
        }
    }

    /// Start an ICMP echo to `target`, with `timeout_ms`
    /// (clamped to 100 ms..30 s). Returns 0 when the echo (or
    /// its ARP resolution) is under way, or a negative errno:
    /// `-EADDRNOTAVAIL` with no lease yet, `-EBUSY` while a
    /// ping is already in flight, `-ENETUNREACH` for an
    /// off-link target with no gateway in the lease to
    /// reach it through (the one default route).
    pub fn ping_start(
        &mut self,
        target: u32,
        timeout_ms: u32,
        now: u64,
        tx_out: &mut Vec<Vec<u8>>,
    ) -> i64 {
        let Some((our_ip, netmask, gateway, _)) = self.lease() else {
            return -EADDRNOTAVAIL;
        };
        if !matches!(self.ping, Ping::Idle | Ping::Done(_)) {
            return -EBUSY;
        }
        let Some(hop) = next_hop(our_ip, netmask, gateway, target) else {
            return -ENETUNREACH;
        };
        let timeout_ticks = ((timeout_ms as u64) / 10).clamp(10, 3000);
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some(dmac) = self.arp_lookup(hop, now) {
            self.send_echo(target, dmac, seq, tx_out);
            self.ping = Ping::Waiting {
                target,
                seq,
                since: now,
                timeout_ticks,
            };
        } else {
            let req = arp_packet(1, self.mac, our_ip, [0; 6], hop);
            tx_out.push(eth_frame(ETH_BROADCAST, self.mac, ETH_ARP, &req));
            self.ping = Ping::ArpWait {
                target,
                next_hop: hop,
                seq,
                since: now,
                timeout_ticks,
            };
        }
        0
    }

    /// Poll the ping in flight: `-EAGAIN` while it is still
    /// running, the round-trip in ms when the reply arrived,
    /// a negative errno when it failed (`-ETIMEDOUT`,
    /// `-EHOSTUNREACH`), `-EINVAL` when no ping has ever
    /// started. A finished result is consumed: the next poll
    /// answers `-EINVAL` again.
    pub fn ping_poll(&mut self, _now: u64) -> i64 {
        match self.ping {
            Ping::Idle => -EINVAL,
            Ping::ArpWait { .. } | Ping::Waiting { .. } => -EAGAIN,
            Ping::Done(v) => {
                self.ping = Ping::Idle;
                v
            }
        }
    }

    /// Start a DNS A-record query for `name` to the lease's
    /// DNS server, with `timeout_ms` (clamped to
    /// 100 ms..30 s). Returns 0 when the query (or its ARP
    /// resolution) is under way, or a negative errno:
    /// `-EADDRNOTAVAIL` with no lease or no DNS server in
    /// the lease, `-EBUSY` while a query is in flight,
    /// `-EINVAL` for a name we will not put on the wire,
    /// `-ENETUNREACH` for an off-link server with no gateway
    /// in the lease to reach it through.
    pub fn dns_start(
        &mut self,
        name: &str,
        timeout_ms: u32,
        now: u64,
        tx_out: &mut Vec<Vec<u8>>,
    ) -> i64 {
        let Some((our_ip, netmask, gateway, server)) = self.lease() else {
            return -EADDRNOTAVAIL;
        };
        if server == 0 {
            return -EADDRNOTAVAIL;
        }
        if matches!(self.dns, Dns::ArpWait { .. } | Dns::Waiting { .. }) {
            return -EBUSY;
        }
        self.dns_id = self.dns_id.wrapping_add(1);
        let id = self.dns_id;
        let Some(query) = dns_query(id, name) else {
            return -EINVAL;
        };
        let Some(next_hop) = next_hop(our_ip, netmask, gateway, server) else {
            return -ENETUNREACH;
        };
        let timeout_ticks = ((timeout_ms as u64) / 10).clamp(10, 3000);
        if let Some(dmac) = self.arp_lookup(next_hop, now) {
            self.send_dns(server, dmac, &query, tx_out);
            self.dns = Dns::Waiting {
                server,
                dst_mac: dmac,
                id,
                query,
                since: now,
                last_tx: now,
                timeout_ticks,
            };
        } else {
            let req = arp_packet(1, self.mac, our_ip, [0; 6], next_hop);
            tx_out.push(eth_frame(ETH_BROADCAST, self.mac, ETH_ARP, &req));
            self.dns = Dns::ArpWait {
                server,
                next_hop,
                id,
                query,
                since: now,
                timeout_ticks,
            };
        }
        0
    }

    /// Poll the DNS query in flight: `-EAGAIN` while it is
    /// still running, the resolved address (kernel `ip4`
    /// order, as a positive i64 — the syscall layer converts
    /// to userspace order) when the reply arrived, a
    /// negative errno when it failed (`-ENOENT`,
    /// `-ETIMEDOUT`, `-EHOSTUNREACH`, `-EIO`), `-EINVAL`
    /// when no query has ever started. A finished result is
    /// consumed, like `ping_poll`'s.
    pub fn dns_poll(&mut self, _now: u64) -> i64 {
        match self.dns {
            Dns::Idle => -EINVAL,
            Dns::ArpWait { .. } | Dns::Waiting { .. } => -EAGAIN,
            Dns::Done(v) => {
                self.dns = Dns::Idle;
                v
            }
        }
    }
}

/// The network status a userspace program reads with
/// `SYS_NET_STATUS`: a fixed 28-byte struct, `repr(C)`, so the
/// kernel and userspace agree on the layout (mirrored in
/// `rustv-proto`; both sides pin it with host tests).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetStatus {
    /// Bit 0: a net device is present. Bit 1: DHCP bound.
    pub flags: u32,
    /// Leased address, 0 when unbound.
    pub ip: u32,
    /// Leased netmask, 0 when unbound.
    pub netmask: u32,
    /// Leased gateway, 0 when unbound.
    pub gateway: u32,
    /// Leased DNS server, 0 when unbound.
    pub dns: u32,
    /// The device's MAC address.
    pub mac: [u8; 6],
    /// Reserved (zero).
    pub _reserved: [u8; 2],
}

/// `NetStatus.flags` bit: a net device is present.
pub const NET_STATUS_HAS_DEVICE: u32 = 1;
/// `NetStatus.flags` bit: DHCP has bound a lease.
pub const NET_STATUS_BOUND: u32 = 2;

impl NetStatus {
    /// The 28-byte wire form `SYS_NET_STATUS` copies to the
    /// caller: the `repr(C)` layout above, fields little-endian
    /// (the target's native order — written out field by field
    /// so the kernel needs no unsafe to produce them). The
    /// address fields cross the syscall seam here: this struct
    /// holds kernel `ip4` order, userspace reads
    /// first-octet-high order, so each address is swapped
    /// before encoding (see [`ip_to_user`]).
    pub fn to_bytes(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&ip_to_user(self.ip).to_le_bytes());
        out[8..12].copy_from_slice(&ip_to_user(self.netmask).to_le_bytes());
        out[12..16].copy_from_slice(&ip_to_user(self.gateway).to_le_bytes());
        out[16..20].copy_from_slice(&ip_to_user(self.dns).to_le_bytes());
        out[20..26].copy_from_slice(&self.mac);
        out[26..28].copy_from_slice(&self._reserved);
        out
    }
}

impl NetStack {
    /// Fill the status struct for `SYS_NET_STATUS`.
    pub fn status(&self) -> NetStatus {
        let (ip, netmask, gateway, dns) = self.lease().unwrap_or((0, 0, 0, 0));
        NetStatus {
            flags: NET_STATUS_HAS_DEVICE
                | if self.bound() { NET_STATUS_BOUND } else { 0 },
            ip,
            netmask,
            gateway,
            dns,
            mac: self.mac,
            _reserved: [0; 2],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUR_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const SERVER_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
    const SERVER_IP: u32 = ip4(10, 0, 2, 2);
    const OFFERED_IP: u32 = ip4(10, 0, 2, 15);

    /// A stack under test with its transmit outbox.
    struct Harness {
        stack: NetStack,
        out: Vec<Vec<u8>>,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                stack: NetStack::new(OUR_MAC, 0),
                out: Vec::new(),
            }
        }

        fn poll(&mut self, now: u64) {
            self.stack.poll(now, &mut self.out);
        }

        fn rx(&mut self, frame: &[u8], now: u64) {
            self.stack.rx(frame, now, &mut self.out);
        }

        fn take_out(&mut self) -> Vec<Vec<u8>> {
            core::mem::take(&mut self.out)
        }

        /// Drive the DHCP exchange against the fake server and
        /// assert the lease binds.
        fn bind(&mut self) {
            self.bind_with_dns(SERVER_IP);
        }

        /// `bind`, with the lease's DNS server set to `dns`
        /// (0 = the server offered none).
        fn bind_with_dns(&mut self, dns: u32) {
            self.poll(0);
            let frames = self.take_out();
            assert_eq!(frames.len(), 1, "first poll sends one Discover");
            let xid = dhcp_xid_of(&frames[0]);
            let offer = dhcp_reply_frame_dns(xid, DHCP_OFFER, OFFERED_IP, SERVER_IP, dns);
            self.rx(&offer, 10);
            let frames = self.take_out();
            assert_eq!(frames.len(), 1, "Offer draws one Request");
            let ack = dhcp_reply_frame_dns(xid, DHCP_ACK, OFFERED_IP, SERVER_IP, dns);
            self.rx(&ack, 20);
            assert!(self.stack.bound(), "Ack binds the lease");
            assert_eq!(self.stack.ip(), Some(OFFERED_IP));
            assert_eq!(
                self.stack.lease(),
                Some((OFFERED_IP, ip4(255, 255, 255, 0), SERVER_IP, dns))
            );
        }
    }

    /// The xid of a DHCP message inside an Ethernet frame.
    fn dhcp_xid_of(frame: &[u8]) -> u32 {
        let udp = &frame[ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN..];
        u32::from_be_bytes([udp[4], udp[5], udp[6], udp[7]])
    }

    /// A fake DHCP server reply (Offer/Ack/Nak) as a full
    /// Ethernet frame from the server, DNS = the server.
    fn dhcp_reply_frame(xid: u32, msg_type: u8, yiaddr: u32, server: u32) -> Vec<u8> {
        dhcp_reply_frame_dns(xid, msg_type, yiaddr, server, server)
    }

    /// `dhcp_reply_frame` with an explicit DNS option
    /// (0 = option 6 omitted entirely).
    fn dhcp_reply_frame_dns(
        xid: u32,
        msg_type: u8,
        yiaddr: u32,
        server: u32,
        dns: u32,
    ) -> Vec<u8> {
        let mut m = vec![0u8; 240];
        m[0] = 2; // op: bootreply
        m[1] = 1;
        m[2] = 6;
        m[4..8].copy_from_slice(&xid.to_be_bytes());
        m[16..20].copy_from_slice(&yiaddr.to_le_bytes());
        m[20..24].copy_from_slice(&server.to_le_bytes());
        m[28..34].copy_from_slice(&SERVER_MAC);
        m[236..240].copy_from_slice(&[99, 130, 83, 99]);
        let mut opts = Vec::new();
        opts.extend_from_slice(&[53, 1, msg_type]);
        opts.extend_from_slice(&[54, 4]);
        opts.extend_from_slice(&server.to_le_bytes());
        opts.extend_from_slice(&[51, 4]);
        opts.extend_from_slice(&3600u32.to_be_bytes());
        opts.extend_from_slice(&[1, 4]);
        opts.extend_from_slice(&ip4(255, 255, 255, 0).to_le_bytes());
        opts.extend_from_slice(&[3, 4]);
        opts.extend_from_slice(&server.to_le_bytes());
        if dns != 0 {
            opts.extend_from_slice(&[6, 4]);
            opts.extend_from_slice(&dns.to_le_bytes());
        }
        opts.push(255);
        m.extend_from_slice(&opts);
        m.resize(DHCP_MIN_LEN, 0);
        let udp = udp_packet(
            server,
            IP_BROADCAST,
            DHCP_SERVER_PORT,
            DHCP_CLIENT_PORT,
            1,
            &m,
        );
        eth_frame(ETH_BROADCAST, SERVER_MAC, ETH_IPV4, &udp)
    }

    /// A fake ARP reply: `sender` answers for `sender_ip`.
    fn arp_reply_frame(sender_mac: [u8; 6], sender_ip: u32) -> Vec<u8> {
        let pkt = arp_packet(2, sender_mac, sender_ip, OUR_MAC, OFFERED_IP);
        eth_frame(OUR_MAC, sender_mac, ETH_ARP, &pkt)
    }

    /// Turn a captured echo request frame into its echo reply.
    fn echo_reply_frame(req: &[u8]) -> Vec<u8> {
        let ip = &req[ETH_HDR_LEN..];
        let icmp = &ip[IP_HDR_LEN..];
        let id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
        let reply = icmp_echo(ICMP_ECHO_REPLY, id, seq, &icmp[8..]);
        let src = u32::from_le_bytes([ip[16], ip[17], ip[18], ip[19]]);
        let dst = u32::from_le_bytes([ip[12], ip[13], ip[14], ip[15]]);
        let pkt = ipv4_packet(src, dst, IP_PROTO_ICMP, 2, &reply);
        let mut dst_mac = [0u8; 6];
        dst_mac.copy_from_slice(&req[6..12]);
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&req[0..6]);
        eth_frame(dst_mac, src_mac, ETH_IPV4, &pkt)
    }

    /// An ICMP error frame from `from_ip`/`from_mac` quoting
    /// `req`'s IP header + first 8 payload bytes (RFC 792),
    /// as a gateway or the target itself would send it.
    fn icmp_error_frame(
        req: &[u8],
        from_ip: u32,
        from_mac: [u8; 6],
        typ: u8,
        code: u8,
    ) -> Vec<u8> {
        let ip = &req[ETH_HDR_LEN..];
        let mut msg = vec![typ, code, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&ip[..IP_HDR_LEN + 8]);
        let csum = checksum(&msg);
        msg[2..4].copy_from_slice(&csum.to_be_bytes());
        let pkt = ipv4_packet(from_ip, OFFERED_IP, IP_PROTO_ICMP, 9, &msg);
        eth_frame(OUR_MAC, from_mac, ETH_IPV4, &pkt)
    }

    #[test]
    fn checksum_properties_hold() {
        // A packet that carries its own checksum sums to 0.
        let p = ipv4_packet(ip4(10, 0, 2, 15), ip4(10, 0, 2, 2), 1, 7, b"hello");
        assert_eq!(checksum(&p[..IP_HDR_LEN]), 0);
        assert_eq!(checksum(&[]), 0xffff);
        assert_eq!(checksum(&[0xff, 0xff]), 0);
        // Odd length: the trailing byte is the high byte.
        assert_eq!(checksum(&[0x12]), !(0x1200u16));
    }

    #[test]
    fn ip_format_round_trips() {
        assert_eq!(fmt_ip(ip4(10, 0, 2, 15)), "10.0.2.15");
        assert_eq!(fmt_ip(IP_BROADCAST), "255.255.255.255");
        assert_eq!(fmt_mac(OUR_MAC), "52:54:00:12:34:56");
    }

    #[test]
    fn dhcp_message_has_the_right_shape() {
        let m = dhcp_message(DHCP_DISCOVER, 0x12345678, OUR_MAC, None, None);
        assert_eq!(m.len(), DHCP_MIN_LEN);
        assert_eq!(m[0], 1); // bootrequest
        assert_eq!(m[1], 1);
        assert_eq!(m[2], 6);
        assert_eq!(u32::from_be_bytes([m[4], m[5], m[6], m[7]]), 0x12345678);
        assert_eq!(u16::from_be_bytes([m[10], m[11]]), 0x8000); // broadcast flag
        assert_eq!(&m[28..34], &OUR_MAC);
        assert_eq!(&m[236..240], &[99, 130, 83, 99]);
        // Option 53 = Discover, then 55, then end.
        assert_eq!(&m[240..243], &[53, 1, DHCP_DISCOVER]);
    }

    #[test]
    fn dhcp_reply_parses() {
        let mut h = Harness::new();
        h.poll(0);
        let frames = h.take_out();
        let xid = dhcp_xid_of(&frames[0]);
        let payload = {
            let f = dhcp_reply_frame(xid, DHCP_OFFER, OFFERED_IP, SERVER_IP);
            f[ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN..].to_vec()
        };
        let r = parse_dhcp(&payload, xid).expect("offer parses");
        assert_eq!(r.msg_type, DHCP_OFFER);
        assert_eq!(r.yiaddr, OFFERED_IP);
        assert_eq!(r.server, SERVER_IP);
        assert_eq!(r.netmask, ip4(255, 255, 255, 0));
        assert_eq!(r.gateway, SERVER_IP);
        assert_eq!(r.dns, SERVER_IP);
        assert_eq!(r.lease_s, 3600);
        assert!(parse_dhcp(&payload, xid + 1).is_none(), "wrong xid dropped");
        assert!(parse_dhcp(&payload[..100], xid).is_none(), "short dropped");
    }

    #[test]
    fn dhcp_binds_through_offer_and_ack() {
        let mut h = Harness::new();
        h.bind();
        assert!(h.stack.bound());
    }

    #[test]
    fn dhcp_retries_the_discover_every_two_seconds() {
        let mut h = Harness::new();
        h.poll(0);
        assert_eq!(h.take_out().len(), 1);
        h.poll(100);
        assert_eq!(h.take_out().len(), 0, "no retry before 2 s");
        h.poll(200);
        assert_eq!(h.take_out().len(), 1, "retry at 2 s");
    }

    #[test]
    fn dhcp_nak_restarts_discovery() {
        let mut h = Harness::new();
        h.poll(0);
        let frames = h.take_out();
        let xid = dhcp_xid_of(&frames[0]);
        let offer = dhcp_reply_frame(xid, DHCP_OFFER, OFFERED_IP, SERVER_IP);
        h.rx(&offer, 10);
        assert_eq!(h.take_out().len(), 1, "Request sent");
        let nak = dhcp_reply_frame(xid, DHCP_NAK, OFFERED_IP, SERVER_IP);
        h.rx(&nak, 20);
        assert!(!h.stack.bound(), "Nak does not bind");
        h.poll(20);
        assert_eq!(h.take_out().len(), 1, "Discover restarts after Nak");
    }

    #[test]
    fn arp_cache_learns_and_expires() {
        let mut h = Harness::new();
        assert_eq!(h.stack.arp_lookup(SERVER_IP, 0), None);
        h.rx(&arp_reply_frame(SERVER_MAC, SERVER_IP), 0);
        assert_eq!(h.stack.arp_lookup(SERVER_IP, 0), Some(SERVER_MAC));
        assert_eq!(h.stack.arp_lookup(SERVER_IP, ARP_EXPIRE_TICKS - 1), Some(SERVER_MAC));
        assert_eq!(h.stack.arp_lookup(SERVER_IP, ARP_EXPIRE_TICKS), None);
    }

    #[test]
    fn ping_needs_a_lease_first() {
        let mut h = Harness::new();
        let r = h.stack.ping_start(SERVER_IP, 1000, 0, &mut h.out);
        assert_eq!(r, -EADDRNOTAVAIL);
    }

    #[test]
    fn next_hop_is_the_one_default_route() {
        let (our, mask, gw) = (ip4(10, 0, 2, 15), ip4(255, 255, 255, 0), ip4(10, 0, 2, 2));
        assert_eq!(next_hop(our, mask, gw, ip4(10, 0, 2, 3)), Some(ip4(10, 0, 2, 3)));
        assert_eq!(next_hop(our, mask, gw, ip4(8, 8, 8, 8)), Some(gw));
        assert_eq!(next_hop(our, mask, 0, ip4(8, 8, 8, 8)), None);
        assert_eq!(next_hop(our, mask, 0, ip4(10, 0, 2, 3)), Some(ip4(10, 0, 2, 3)));
    }

    #[test]
    fn ping_off_link_goes_via_the_gateway() {
        // The address `resolve` returns is usually off-link:
        // the echo's frame MAC is the gateway's (learned from
        // DHCP), the IP destination stays the target, and the
        // reply — IP source the target, Ethernet source the
        // gateway — completes the ping without poisoning the
        // ARP cache with target -> gateway-MAC.
        let mut h = Harness::new();
        h.bind();
        let target = ip4(93, 184, 216, 34);
        assert_eq!(h.stack.ping_start(target, 1000, 30, &mut h.out), 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "echo out at once, no ARP");
        assert_eq!(&frames[0][0..6], &SERVER_MAC, "gateway MAC");
        let ip = &frames[0][ETH_HDR_LEN..];
        assert_eq!(
            u32::from_le_bytes([ip[16], ip[17], ip[18], ip[19]]),
            target,
            "IP destination is the target"
        );
        let reply = echo_reply_frame(&frames[0]);
        h.rx(&reply, 35);
        assert_eq!(h.stack.ping_poll(35), 50);
        assert_eq!(h.stack.arp_lookup(target, 35), None, "no cache poison");
        assert_eq!(h.stack.arp_lookup(SERVER_IP, 35), Some(SERVER_MAC));
    }

    #[test]
    fn ping_off_link_arps_for_the_gateway_not_the_target() {
        // Gateway MAC expired from the cache: the ARP wait is
        // for the gateway, and its reply releases the echo to
        // the off-link target.
        let mut h = Harness::new();
        h.bind();
        let target = ip4(8, 8, 8, 8);
        let now = 30 + ARP_EXPIRE_TICKS;
        assert_eq!(h.stack.ping_start(target, 1000, now, &mut h.out), 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(u16::from_be_bytes([frames[0][12], frames[0][13]]), ETH_ARP);
        let tpa = u32::from_le_bytes([
            frames[0][ETH_HDR_LEN + 24],
            frames[0][ETH_HDR_LEN + 25],
            frames[0][ETH_HDR_LEN + 26],
            frames[0][ETH_HDR_LEN + 27],
        ]);
        assert_eq!(tpa, SERVER_IP, "ARP asks for the gateway");
        // A reply for the target itself does not release it...
        h.rx(&arp_reply_frame([0x52, 0x54, 0, 0x12, 0x34, 0x99], target), now + 5);
        assert!(h.take_out().is_empty());
        assert_eq!(h.stack.ping_poll(now + 5), -EAGAIN);
        // ...the gateway's does.
        h.rx(&arp_reply_frame(SERVER_MAC, SERVER_IP), now + 10);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][0..6], &SERVER_MAC);
        let reply = echo_reply_frame(&frames[0]);
        h.rx(&reply, now + 15);
        assert_eq!(h.stack.ping_poll(now + 15), 50);
    }

    #[test]
    fn icmp_request_from_off_link_is_answered_via_gateway() {
        let mut h = Harness::new();
        h.bind();
        let req_icmp = icmp_echo(ICMP_ECHO_REQUEST, 0x1234, 7, b"probe");
        let pkt = ipv4_packet(ip4(8, 8, 4, 4), OFFERED_IP, IP_PROTO_ICMP, 3, &req_icmp);
        // Arrives with the gateway's Ethernet source.
        let frame = eth_frame(OUR_MAC, SERVER_MAC, ETH_IPV4, &pkt);
        h.rx(&frame, 50);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "one echo reply");
        assert_eq!(&frames[0][0..6], &SERVER_MAC, "reply via gateway MAC");
        let ip = &frames[0][ETH_HDR_LEN..];
        assert_eq!(
            u32::from_le_bytes([ip[16], ip[17], ip[18], ip[19]]),
            ip4(8, 8, 4, 4),
            "IP destination is the requester"
        );
        assert_eq!(h.stack.arp_lookup(ip4(8, 8, 4, 4), 50), None, "no cache poison");
    }

    #[test]
    fn ping_round_trip_through_arp_and_icmp() {
        let mut h = Harness::new();
        h.bind();
        // 10.0.2.3 never appeared in the DHCP exchange, so its
        // MAC is unknown: the ping starts with an ARP request.
        let target = ip4(10, 0, 2, 3);
        let target_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x58];
        let r = h.stack.ping_start(target, 1000, 30, &mut h.out);
        assert_eq!(r, 0);
        // First frame out is the ARP request (target unknown).
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(u16::from_be_bytes([frames[0][12], frames[0][13]]), ETH_ARP);
        assert_eq!(h.stack.ping_poll(30), -EAGAIN);
        // The ARP reply resolves it: the echo goes out.
        h.rx(&arp_reply_frame(target_mac, target), 40);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(u16::from_be_bytes([frames[0][12], frames[0][13]]), ETH_IPV4);
        assert_eq!(frames[0][ETH_HDR_LEN + 9], IP_PROTO_ICMP);
        // The echo reply completes it: 10 ticks after the echo
        // was sent at tick 40 — 100 ms.
        let reply = echo_reply_frame(&frames[0]);
        h.rx(&reply, 50);
        assert_eq!(h.stack.ping_poll(50), 100);
        // Consumed: the next poll answers -EINVAL.
        assert_eq!(h.stack.ping_poll(50), -EINVAL);
    }

    #[test]
    fn ping_to_a_learned_host_skips_arp() {
        let mut h = Harness::new();
        h.bind();
        // The gateway's MAC was learned from the DHCP Offer/Ack
        // frames, so the echo goes out at once — no ARP request.
        let r = h.stack.ping_start(SERVER_IP, 1000, 30, &mut h.out);
        assert_eq!(r, 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(u16::from_be_bytes([frames[0][12], frames[0][13]]), ETH_IPV4);
        let reply = echo_reply_frame(&frames[0]);
        h.rx(&reply, 35);
        assert_eq!(h.stack.ping_poll(35), 50);
    }

    #[test]
    fn ping_busy_while_in_flight() {
        let mut h = Harness::new();
        h.bind();
        assert_eq!(h.stack.ping_start(SERVER_IP, 1000, 30, &mut h.out), 0);
        assert_eq!(
            h.stack.ping_start(SERVER_IP, 1000, 30, &mut h.out),
            -EBUSY
        );
    }

    #[test]
    fn ping_arp_timeout_is_host_unreachable() {
        let mut h = Harness::new();
        h.bind();
        // 10.0.2.3 never answers: the ARP wait times out.
        assert_eq!(
            h.stack.ping_start(ip4(10, 0, 2, 3), 1000, 30, &mut h.out),
            0
        );
        h.take_out(); // the ARP request
        h.poll(30 + ARP_TIMEOUT_TICKS);
        assert_eq!(h.stack.ping_poll(30 + ARP_TIMEOUT_TICKS), -EHOSTUNREACH);
    }

    #[test]
    fn ping_reply_timeout_is_etimedout() {
        let mut h = Harness::new();
        h.bind();
        // Pre-learn the gateway so no ARP round-trip happens.
        h.rx(&arp_reply_frame(SERVER_MAC, SERVER_IP), 30);
        assert_eq!(h.stack.ping_start(SERVER_IP, 1000, 40, &mut h.out), 0);
        h.take_out(); // the echo
        h.poll(40 + 100); // 1000 ms timeout
        assert_eq!(h.stack.ping_poll(40 + 100), -ETIMEDOUT);
    }

    #[test]
    fn ping_icmp_unreachable_fast_fails_instead_of_timing_out() {
        // Off-link ping; the gateway answers destination-
        // unreachable (host) quoting our echo. The ping
        // completes with that errno at once, not -ETIMEDOUT
        // after the full timeout. A quote of some other
        // sequence is not ours and is ignored first.
        let mut h = Harness::new();
        h.bind();
        let target = ip4(93, 184, 216, 34);
        assert_eq!(h.stack.ping_start(target, 5000, 30, &mut h.out), 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "echo via gateway");
        let mut other = frames[0].clone();
        other[ETH_HDR_LEN + IP_HDR_LEN + 7] ^= 0xff; // quoted seq
        let wrong = icmp_error_frame(
            &other,
            SERVER_IP,
            SERVER_MAC,
            ICMP_DEST_UNREACH,
            1,
        );
        h.rx(&wrong, 35);
        assert_eq!(h.stack.ping_poll(35), -EAGAIN, "wrong quote ignored");
        let err = icmp_error_frame(
            &frames[0],
            SERVER_IP,
            SERVER_MAC,
            ICMP_DEST_UNREACH,
            1,
        );
        h.rx(&err, 40);
        assert_eq!(h.stack.ping_poll(40), -EHOSTUNREACH);
        // The errno table: net / port / the rest / non-error.
        assert_eq!(icmp_error_errno(ICMP_DEST_UNREACH, 0), Some(ENETUNREACH));
        assert_eq!(icmp_error_errno(ICMP_DEST_UNREACH, 3), Some(ECONNREFUSED));
        assert_eq!(icmp_error_errno(ICMP_DEST_UNREACH, 13), Some(EHOSTUNREACH));
        assert_eq!(icmp_error_errno(ICMP_TIME_EXCEEDED, 0), Some(EHOSTUNREACH));
        assert_eq!(icmp_error_errno(ICMP_ECHO_REPLY, 0), None);
    }

    #[test]
    fn icmp_requests_to_us_are_answered() {
        let mut h = Harness::new();
        h.bind();
        let req_icmp = icmp_echo(ICMP_ECHO_REQUEST, 0x1234, 7, b"probe");
        let pkt = ipv4_packet(SERVER_IP, OFFERED_IP, IP_PROTO_ICMP, 3, &req_icmp);
        let frame = eth_frame(OUR_MAC, SERVER_MAC, ETH_IPV4, &pkt);
        h.rx(&frame, 50);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "one echo reply");
        let icmp = &frames[0][ETH_HDR_LEN + IP_HDR_LEN..];
        assert_eq!(icmp[0], ICMP_ECHO_REPLY);
        assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), 0x1234);
        assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 7);
    }

    #[test]
    fn malformed_frames_are_dropped_silently() {
        let mut h = Harness::new();
        h.rx(&[0u8; 5], 0); // runt
        h.rx(&[0u8; 20], 0); // unknown ethertype
        // IPv4 with a bad header checksum.
        let mut bad = ipv4_packet(OFFERED_IP, SERVER_IP, IP_PROTO_ICMP, 1, b"x");
        bad[10] ^= 0xff; // the header checksum field
        h.rx(&eth_frame(OUR_MAC, SERVER_MAC, ETH_IPV4, &bad), 0);
        assert_eq!(h.take_out().len(), 0, "nothing transmitted");
        assert!(!h.stack.bound());
    }

    #[test]
    fn net_status_layout_is_28_bytes() {
        assert_eq!(core::mem::size_of::<NetStatus>(), 28);
        let s = NetStack::new(OUR_MAC, 0).status();
        assert_eq!(s.flags, NET_STATUS_HAS_DEVICE);
        assert_eq!(s.ip, 0);
        assert_eq!(s.mac, OUR_MAC);
        // `to_bytes` is the wire form: fields little-endian at
        // their `repr(C)` offsets, MAC at 20, reserved zero.
        // The struct holds kernel `ip4` order; the bytes hold
        // the userspace order (first octet high), so a reader
        // doing `u32::from_le_bytes` gets 0x0a00_020f for
        // 10.0.2.15 — the seam the shell's `parse_ip` speaks.
        let b = NetStatus {
            flags: 3,
            ip: ip4(10, 0, 2, 15),
            netmask: ip4(255, 255, 255, 0),
            gateway: ip4(10, 0, 2, 2),
            dns: ip4(10, 0, 2, 3),
            mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
            _reserved: [0, 0],
        }
        .to_bytes();
        assert_eq!(&b[0..4], &[3, 0, 0, 0]);
        assert_eq!(&b[4..8], &[0x0f, 0x02, 0x00, 0x0a]);
        assert_eq!(&b[8..12], &[0x00, 0xff, 0xff, 0xff]);
        assert_eq!(&b[12..16], &[0x02, 0x02, 0x00, 0x0a]);
        assert_eq!(&b[16..20], &[0x03, 0x02, 0x00, 0x0a]);
        assert_eq!(&b[20..26], &[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        assert_eq!(&b[26..28], &[0, 0]);
    }

    #[test]
    fn net_status_shows_the_lease_when_bound() {
        let mut h = Harness::new();
        h.bind();
        let s = h.stack.status();
        assert_eq!(s.flags, NET_STATUS_HAS_DEVICE | NET_STATUS_BOUND);
        assert_eq!(s.ip, OFFERED_IP);
        assert_eq!(s.gateway, SERVER_IP);
        assert_eq!(s.dns, SERVER_IP);
    }

    // The fixture lease is 3600 s bound at tick 20, so T1
    // (half lease) is tick 20 + 180_000 and expiry is tick
    // 20 + 360_000 (100 ticks per second).
    #[test]
    fn dhcp_renews_at_half_lease_and_ack_rebinds() {
        let mut h = Harness::new();
        h.bind();
        // Before T1: silence.
        h.poll(180_019);
        assert!(h.take_out().is_empty(), "no renewal before T1");
        // At T1: one renewal Request, lease still held.
        h.poll(180_020);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "T1 sends one renewal Request");
        assert!(h.stack.bound(), "address kept while renewing");
        assert_eq!(h.stack.ip(), Some(OFFERED_IP));
        // No retransmit inside the retry interval...
        h.poll(180_020 + DHCP_RETRY_TICKS - 1);
        assert!(h.take_out().is_empty(), "renewal waits out the retry");
        // ...but one after it, same renewal xid.
        h.poll(180_020 + DHCP_RETRY_TICKS);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "renewal retransmits after 2 s");
        let xid = dhcp_xid_of(&frames[0]);
        // Ack rebinds and restarts the clock: the next T1
        // is a half lease after this Ack, not the old one.
        let ack = dhcp_reply_frame(xid, DHCP_ACK, OFFERED_IP, SERVER_IP);
        h.rx(&ack, 180_500);
        assert!(h.stack.bound());
        h.poll(180_500 + 179_999);
        assert!(h.take_out().is_empty(), "clock restarted at renewal Ack");
        h.poll(180_500 + 180_000);
        assert_eq!(h.take_out().len(), 1, "second T1 renews again");
    }

    #[test]
    fn dhcp_lease_expiry_without_ack_rediscovers() {
        let mut h = Harness::new();
        h.bind();
        // T1 renewal goes unanswered...
        h.poll(180_020);
        assert_eq!(h.take_out().len(), 1);
        // ...and at full expiry the address is dropped and
        // a Discover goes out in the same poll.
        h.poll(360_020);
        assert!(!h.stack.bound(), "expired lease is not kept");
        assert_eq!(h.stack.ip(), None);
        assert_eq!(h.take_out().len(), 1, "expiry sends a Discover");
    }

    #[test]
    fn dhcp_renewal_nak_drops_the_lease() {
        let mut h = Harness::new();
        h.bind();
        h.poll(180_020);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        let xid = dhcp_xid_of(&frames[0]);
        let nak = dhcp_reply_frame(xid, DHCP_NAK, OFFERED_IP, SERVER_IP);
        h.rx(&nak, 180_100);
        assert!(!h.stack.bound(), "Nak drops the lease at once");
        // Back to Discovering: the next poll Discovers.
        h.poll(180_100);
        assert_eq!(h.take_out().len(), 1, "Discover after renewal Nak");
    }

    #[test]
    fn ip_user_order_is_the_shells_parse_ip_order() {
        // The syscall seam, pinned: userspace `parse_ip`
        // ("10.0.2.2") produces 0x0a00_0202, and the kernel
        // must read that as ip4(10, 0, 2, 2) — and hand
        // addresses back in the same order.
        assert_eq!(ip_from_user(0x0a00_0202), ip4(10, 0, 2, 2));
        assert_eq!(ip_to_user(ip4(10, 0, 2, 15)), 0x0a00_020f);
        assert_eq!(ip_to_user(ip_from_user(0xc0a8_0101)), 0xc0a8_0101);
    }

    #[test]
    fn dns_query_has_the_right_shape() {
        let q = dns_query(0x1234, "example.com").expect("valid name");
        assert_eq!(u16::from_be_bytes([q[0], q[1]]), 0x1234);
        assert_eq!(u16::from_be_bytes([q[2], q[3]]), 0x0100); // RD
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1); // qdcount
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        // A trailing dot is the same name.
        assert_eq!(dns_query(0x1234, "example.com."), Some(q));
        for bad in [
            "",
            ".",
            "example..com",
            "-bad.com",
            "bad-.com",
            "exa mple.com",
            "example.com!",
        ] {
            assert!(dns_query(1, bad).is_none(), "{bad:?} rejected");
        }
        let long_label = "a".repeat(64);
        assert!(dns_query(1, &long_label).is_none(), "label over 63 rejected");
    }

    /// A fake DNS response payload: the question echoed,
    /// then `answers` raw resource records appended.
    fn dns_response(id: u16, flags: u16, ancount: u16, answers: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&flags.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        m.extend_from_slice(&ancount.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        m.extend_from_slice(answers);
        m
    }

    /// One answer record with a compression pointer back to
    /// the question name (offset 12).
    fn dns_answer(typ: u16, rdata: &[u8]) -> Vec<u8> {
        let mut a = vec![0xc0, 0x0c];
        a.extend_from_slice(&typ.to_be_bytes());
        a.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        a.extend_from_slice(&300u32.to_be_bytes()); // TTL
        a.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        a.extend_from_slice(rdata);
        a
    }

    #[test]
    fn dns_response_parses_a_with_compression() {
        let m = dns_response(0x1234, 0x8180, 1, &dns_answer(1, &[93, 184, 216, 34]));
        assert_eq!(
            parse_dns_response(&m, 0x1234),
            Some(Ok(ip4(93, 184, 216, 34)))
        );
        assert_eq!(parse_dns_response(&m, 0x1235), None, "wrong id dropped");
        assert_eq!(parse_dns_response(&m[..20], 0x1234), None, "truncated dropped");
        // A query (QR clear) is not a response.
        let q = dns_response(0x1234, 0x0100, 0, &[]);
        assert_eq!(parse_dns_response(&q, 0x1234), None);
    }

    #[test]
    fn dns_response_skips_cname_and_names_failures() {
        // CNAME first, A second: the A wins.
        let mut answers = dns_answer(5, b"\x03www\xc0\x0c");
        answers.extend_from_slice(&dns_answer(1, &[10, 0, 2, 99]));
        let m = dns_response(7, 0x8180, 2, &answers);
        assert_eq!(parse_dns_response(&m, 7), Some(Ok(ip4(10, 0, 2, 99))));
        // NXDOMAIN and no-A are -ENOENT; SERVFAIL and TC -EIO.
        let nx = dns_response(7, 0x8183, 0, &[]);
        assert_eq!(parse_dns_response(&nx, 7), Some(Err(-ENOENT)));
        let empty = dns_response(7, 0x8180, 0, &[]);
        assert_eq!(parse_dns_response(&empty, 7), Some(Err(-ENOENT)));
        let servfail = dns_response(7, 0x8182, 0, &[]);
        assert_eq!(parse_dns_response(&servfail, 7), Some(Err(-EIO)));
        let truncated = dns_response(7, 0x8380, 0, &[]);
        assert_eq!(parse_dns_response(&truncated, 7), Some(Err(-EIO)));
    }

    #[test]
    fn dns_needs_a_lease_and_a_dns_server() {
        let mut h = Harness::new();
        assert_eq!(
            h.stack.dns_start("example.com", 5000, 0, &mut h.out),
            -EADDRNOTAVAIL,
            "no lease yet"
        );
        assert_eq!(h.stack.dns_poll(0), -EINVAL, "nothing started");
        let mut h = Harness::new();
        h.bind_with_dns(0);
        assert_eq!(
            h.stack.dns_start("example.com", 5000, 30, &mut h.out),
            -EADDRNOTAVAIL,
            "lease carried no DNS server"
        );
        let mut h = Harness::new();
        h.bind();
        assert_eq!(
            h.stack.dns_start("bad name!", 5000, 30, &mut h.out),
            -EINVAL,
            "name we will not put on the wire"
        );
    }

    /// Turn a captured DNS query frame into its response
    /// frame (A = 93.184.216.34), from `server`.
    fn dns_reply_frame(req: &[u8], server: u32, server_mac: [u8; 6]) -> Vec<u8> {
        let udp = &req[ETH_HDR_LEN + IP_HDR_LEN..];
        let query = &udp[UDP_HDR_LEN..];
        let id = u16::from_be_bytes([query[0], query[1]]);
        let resp = dns_response(id, 0x8180, 1, &dns_answer(1, &[93, 184, 216, 34]));
        let pkt = udp_packet(
            server,
            OFFERED_IP,
            DNS_SERVER_PORT,
            DNS_CLIENT_PORT,
            4,
            &resp,
        );
        eth_frame(OUR_MAC, server_mac, ETH_IPV4, &pkt)
    }

    #[test]
    fn dns_round_trip_through_arp() {
        // The lease's DNS server is 10.0.2.3, which never
        // appeared in the DHCP exchange: its MAC is unknown,
        // so the query starts with an ARP request.
        let dns_ip = ip4(10, 0, 2, 3);
        let dns_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x59];
        let mut h = Harness::new();
        h.bind_with_dns(dns_ip);
        assert_eq!(h.stack.dns_start("example.com", 5000, 30, &mut h.out), 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(u16::from_be_bytes([frames[0][12], frames[0][13]]), ETH_ARP);
        assert_eq!(h.stack.dns_poll(30), -EAGAIN);
        assert_eq!(
            h.stack.dns_start("example.org", 5000, 30, &mut h.out),
            -EBUSY,
            "one query at a time"
        );
        // The ARP reply resolves it: the query goes out to
        // port 53 at the server's MAC.
        h.rx(&arp_reply_frame(dns_mac, dns_ip), 40);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][0..6], &dns_mac);
        let udp = &frames[0][ETH_HDR_LEN + IP_HDR_LEN..];
        assert_eq!(
            u16::from_be_bytes([udp[2], udp[3]]),
            DNS_SERVER_PORT
        );
        // A reply from the wrong host is ignored...
        let wrong = dns_reply_frame(&frames[0], SERVER_IP, SERVER_MAC);
        h.rx(&wrong, 45);
        assert_eq!(h.stack.dns_poll(45), -EAGAIN);
        // ...the server's reply resolves it.
        let reply = dns_reply_frame(&frames[0], dns_ip, dns_mac);
        h.rx(&reply, 50);
        assert_eq!(h.stack.dns_poll(50), ip4(93, 184, 216, 34) as i64);
        assert_eq!(h.stack.dns_poll(50), -EINVAL, "result consumed");
    }

    #[test]
    fn dns_off_link_server_goes_via_the_gateway() {
        // Lease DNS 8.8.8.8 is off-link: the frame's MAC is
        // the gateway's (learned from DHCP), the IP
        // destination stays 8.8.8.8, and no ARP is needed.
        let mut h = Harness::new();
        h.bind_with_dns(ip4(8, 8, 8, 8));
        assert_eq!(h.stack.dns_start("example.com", 5000, 30, &mut h.out), 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "query out at once, no ARP");
        assert_eq!(&frames[0][0..6], &SERVER_MAC, "gateway MAC");
        let ip = &frames[0][ETH_HDR_LEN..];
        assert_eq!(
            u32::from_le_bytes([ip[16], ip[17], ip[18], ip[19]]),
            ip4(8, 8, 8, 8),
            "IP destination is the DNS server"
        );
    }

    #[test]
    fn dns_retransmits_then_times_out() {
        let mut h = Harness::new();
        h.bind(); // DNS = gateway, MAC already learned
        assert_eq!(h.stack.dns_start("example.com", 5000, 30, &mut h.out), 0);
        assert_eq!(h.take_out().len(), 1, "first query");
        h.poll(30 + DNS_RETRY_TICKS - 1);
        assert!(h.take_out().is_empty(), "no retransmit before 2 s");
        h.poll(30 + DNS_RETRY_TICKS);
        assert_eq!(h.take_out().len(), 1, "retransmit at 2 s");
        h.poll(30 + 500);
        assert_eq!(h.stack.dns_poll(30 + 500), -ETIMEDOUT);
    }

    #[test]
    fn dns_icmp_port_unreachable_is_econnrefused() {
        // The lease's DNS address answers ICMP port-
        // unreachable quoting our query (nothing listening
        // on 53): the query fails at once with
        // -ECONNREFUSED instead of retransmitting to the
        // timeout. A quote with the wrong client port is
        // not ours and is ignored first.
        let mut h = Harness::new();
        h.bind(); // DNS = gateway, MAC already learned
        assert_eq!(h.stack.dns_start("example.com", 5000, 30, &mut h.out), 0);
        let frames = h.take_out();
        assert_eq!(frames.len(), 1, "query out");
        let mut other = frames[0].clone();
        other[ETH_HDR_LEN + IP_HDR_LEN + 1] ^= 0xff; // quoted src port
        let wrong = icmp_error_frame(
            &other,
            SERVER_IP,
            SERVER_MAC,
            ICMP_DEST_UNREACH,
            3,
        );
        h.rx(&wrong, 35);
        assert_eq!(h.stack.dns_poll(35), -EAGAIN, "wrong quote ignored");
        let err = icmp_error_frame(
            &frames[0],
            SERVER_IP,
            SERVER_MAC,
            ICMP_DEST_UNREACH,
            3,
        );
        h.rx(&err, 40);
        assert_eq!(h.stack.dns_poll(40), -ECONNREFUSED);
    }
}
