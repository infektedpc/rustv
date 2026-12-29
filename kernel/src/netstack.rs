//! The network subsystem glue (M8): one lock around the
//! device + the stack, the tick poll, and the syscall-facing
//! methods.
//!
//! The device and the stack are always touched together — a
//! received frame goes straight into the stack, a ping start
//! transmits through the device — and the tick poll and the
//! syscall path can run on different harts. So one lock
//! covers both, and there is no lock order to get wrong.
//! Everything behind the lock is plain `&mut` methods; the
//! lock is taken once per call, never re-entered, and never
//! held across a print (the DHCP lease line is printed after
//! the poll drops it).

extern crate alloc;

#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use crate::net::{VirtioNetDevice, RX_BUF_LEN};
use crate::stack::{fmt_ip, NetStack, NetStatus};
use crate::syscall::ENODEV;
use crate::timer;
use rustv_hal::heap::SpinLock;
use rustv_hal::virtio::{Mmio, PhysMmio};

/// The device + the stack, together behind one lock.
pub struct NetSubsystem<M: Mmio> {
    dev: VirtioNetDevice<M>,
    stack: NetStack,
}

impl<M: Mmio> NetSubsystem<M> {
    /// Create the subsystem for a brought-up device. The DHCP
    /// client starts Discovering from `now`.
    pub fn new(dev: VirtioNetDevice<M>, now: u64) -> Self {
        let mac = dev.mac();
        Self {
            dev,
            stack: NetStack::new(mac, now),
        }
    }

    /// The device's MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.dev.mac()
    }

    /// True once DHCP has bound a lease.
    pub fn bound(&self) -> bool {
        self.stack.bound()
    }

    /// The lease (address, netmask, gateway, DNS), if bound.
    pub fn lease(&self) -> Option<(u32, u32, u32, u32)> {
        self.stack.lease()
    }

    /// One poll step: drain received frames into the stack,
    /// drive the DHCP/ping timers, transmit what the stack
    /// queued. Returns `true` when the stack became bound
    /// during this poll (the lease line's trigger).
    pub fn poll(&mut self, now: u64) -> bool {
        let was_bound = self.stack.bound();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut buf = [0u8; RX_BUF_LEN];
        while let Some(n) = self.dev.poll_rx(&mut buf) {
            self.stack.rx(&buf[..n], now, &mut out);
        }
        self.stack.poll(now, &mut out);
        for f in out {
            let _ = self.dev.transmit(&f);
        }
        !was_bound && self.stack.bound()
    }

    /// Fill the `SYS_NET_STATUS` struct.
    pub fn status(&self) -> NetStatus {
        self.stack.status()
    }

    /// Start an ICMP echo (`SYS_NET_PING`): 0 when under way,
    /// a negative errno otherwise (see `NetStack::ping_start`).
    pub fn ping_start(&mut self, ip: u32, timeout_ms: u32, now: u64) -> i64 {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let r = self.stack.ping_start(ip, timeout_ms, now, &mut out);
        for f in out {
            let _ = self.dev.transmit(&f);
        }
        r
    }

    /// Poll the ping in flight (`SYS_NET_PING_POLL`).
    pub fn ping_poll(&mut self, now: u64) -> i64 {
        self.stack.ping_poll(now)
    }

    /// Start a DNS A-record query (`SYS_NET_DNS`): 0 when
    /// under way, a negative errno otherwise (see
    /// `NetStack::dns_start`).
    pub fn dns_start(&mut self, name: &str, timeout_ms: u32, now: u64) -> i64 {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let r = self.stack.dns_start(name, timeout_ms, now, &mut out);
        for f in out {
            let _ = self.dev.transmit(&f);
        }
        r
    }

    /// Poll the DNS query in flight (`SYS_NET_DNS_POLL`).
    /// The resolved address is kernel `ip4` order; the
    /// syscall layer converts it to userspace order.
    pub fn dns_poll(&mut self, now: u64) -> i64 {
        self.stack.dns_poll(now)
    }

    /// The device, for tests (the fake peer drives it).
    #[cfg(test)]
    pub fn device_mut(&mut self) -> &mut VirtioNetDevice<M> {
        &mut self.dev
    }
}

/// The installed subsystem, if a net device was brought up.
static NETSTACK: SpinLock<Option<NetSubsystem<PhysMmio>>> = SpinLock::new(None);

/// Install the brought-up device: the stack is created for
/// its MAC and DHCP starts Discovering at once. Called once
/// from `devices::init_net`.
pub fn install(dev: VirtioNetDevice<PhysMmio>) {
    *NETSTACK.lock() = Some(NetSubsystem::new(dev, timer::ticks()));
}

/// The device's MAC address, if a net device was brought up.
pub fn net_mac() -> Option<[u8; 6]> {
    NETSTACK.lock().as_ref().map(|s| s.mac())
}

/// One tick's network work: drain RX, drive DHCP/ping timers,
/// transmit. Hart 0 only (the tick fires per-hart; the poll
/// must run exactly once). Prints the lease line once, when
/// DHCP binds — after the lock is dropped, never under it.
/// Called from `timer::on_tick` with SIE off.
pub fn poll_tick(hart: usize) {
    if hart != 0 {
        return;
    }
    let became_bound = {
        let mut guard = NETSTACK.lock();
        let Some(sub) = guard.as_mut() else {
            return;
        };
        sub.poll(timer::ticks())
    };
    if became_bound {
        if let Some((ip, mask, gw, dns)) =
            NETSTACK.lock().as_ref().and_then(|s| s.lease())
        {
            crate::println!(
                "net: dhcp lease {} / {} gw {} dns {}",
                fmt_ip(ip),
                fmt_ip(mask),
                fmt_ip(gw),
                fmt_ip(dns)
            );
        }
    }
}

/// `SYS_NET_STATUS`: the status struct, or `-ENODEV` with no
/// net device.
pub fn status() -> Result<NetStatus, i64> {
    NETSTACK
        .lock()
        .as_ref()
        .map(|s| s.status())
        .ok_or(-ENODEV)
}

/// `SYS_NET_PING`: start an echo, or a negative errno (no
/// device, no lease, busy, off-link with no gateway — see
/// `NetStack::ping_start`).
pub fn ping_start(ip: u32, timeout_ms: u32) -> i64 {
    let mut guard = NETSTACK.lock();
    let Some(sub) = guard.as_mut() else {
        return -ENODEV;
    };
    sub.ping_start(ip, timeout_ms, timer::ticks())
}

/// `SYS_NET_PING_POLL`: the ping in flight, or `-ENODEV`
/// with no net device.
pub fn ping_poll() -> i64 {
    let mut guard = NETSTACK.lock();
    let Some(sub) = guard.as_mut() else {
        return -ENODEV;
    };
    sub.ping_poll(timer::ticks())
}

/// `SYS_NET_DNS`: start an A-record query for `name`, or a
/// negative errno (no device, no lease, no DNS server,
/// busy, bad name — see `NetStack::dns_start`).
pub fn dns_start(name: &str, timeout_ms: u32) -> i64 {
    let mut guard = NETSTACK.lock();
    let Some(sub) = guard.as_mut() else {
        return -ENODEV;
    };
    sub.dns_start(name, timeout_ms, timer::ticks())
}

/// `SYS_NET_DNS_POLL`: the query in flight, or `-ENODEV`
/// with no net device. A resolved address is kernel `ip4`
/// order; the syscall layer converts it.
pub fn dns_poll() -> i64 {
    let mut guard = NETSTACK.lock();
    let Some(sub) = guard.as_mut() else {
        return -ENODEV;
    };
    sub.dns_poll(timer::ticks())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::SimNetForTest;
    use crate::stack::{
        arp_packet, eth_frame, icmp_echo, ip4, ipv4_packet, udp_packet, DHCP_ACK,
        DHCP_CLIENT_PORT, DHCP_DISCOVER, DHCP_OFFER, DHCP_REQUEST, DHCP_SERVER_PORT,
        DNS_CLIENT_PORT, DNS_SERVER_PORT, ETH_ARP, ETH_BROADCAST, ETH_IPV4,
        ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IP_BROADCAST, IP_PROTO_ICMP,
    };

    const OUR_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const SERVER_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
    const SERVER_IP: u32 = ip4(10, 0, 2, 2);
    const OFFERED_IP: u32 = ip4(10, 0, 2, 15);

    /// A fake peer on the wire: a DHCP server, an ARP
    /// responder, an ICMP echo responder, and a DNS server
    /// (every name resolves to 93.184.216.34), all in one. It
    /// eats the frames the guest transmits (taken from the
    /// sim) and injects the answers back through the sim.
    /// The guest's stack + the real driver run against it,
    /// end to end, in host tests.
    struct FakePeer<'a> {
        sub: &'a mut NetSubsystem<SimNetForTest>,
    }

    impl<'a> FakePeer<'a> {
        /// Answer every transmitted frame, then run one poll
        /// step at `now` so the answers are processed. Loops
        /// until no new frames appear (a Discover draws an
        /// Offer, which draws a Request, which draws an Ack —
        /// three rounds to bind), bounded so a chatty stack
        /// cannot spin the test forever.
        fn answer_and_poll(&mut self, now: u64) {
            // The poll first: it is what transmits (the Discover,
            // the Request, the echo). Then answer what came out
            // and poll again, until no new frames appear.
            self.sub.poll(now);
            for _ in 0..4 {
                let frames = self.sub.device_mut().mmio_mut().take_tx_frames();
                if frames.is_empty() {
                    break;
                }
                for f in frames {
                    self.answer(&f);
                }
                self.sub.poll(now);
            }
        }

        fn answer(&mut self, frame: &[u8]) {
            if frame.len() < 14 {
                return;
            }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            match ethertype {
                ETH_ARP => self.answer_arp(&frame[14..]),
                ETH_IPV4 => self.answer_ipv4(&frame[14..]),
                _ => {}
            }
        }

        fn answer_arp(&mut self, pkt: &[u8]) {
            if pkt.len() < 28 {
                return;
            }
            let op = u16::from_be_bytes([pkt[6], pkt[7]]);
            if op != 1 {
                return;
            }
            let tpa = u32::from_le_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
            if tpa != SERVER_IP {
                return;
            }
            let mut sha = [0u8; 6];
            sha.copy_from_slice(&pkt[8..14]);
            let spa = u32::from_le_bytes([pkt[14], pkt[15], pkt[16], pkt[17]]);
            let reply = arp_packet(2, SERVER_MAC, SERVER_IP, sha, spa);
            let frame = eth_frame(sha, SERVER_MAC, ETH_ARP, &reply);
            self.sub.device_mut().mmio_mut().inject_rx(&frame);
        }

        fn answer_ipv4(&mut self, pkt: &[u8]) {
            if pkt.len() < 20 || pkt[0] != 0x45 {
                return;
            }
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total > pkt.len() {
                return;
            }
            let src = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
            let dst = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
            let payload = &pkt[20..total];
            match pkt[9] {
                IP_PROTO_ICMP => self.answer_icmp(src, dst, payload),
                17 => self.answer_udp(src, payload),
                _ => {}
            }
        }

        fn answer_icmp(&mut self, src: u32, dst: u32, payload: &[u8]) {
            if payload.len() < 8 || payload[0] != ICMP_ECHO_REQUEST {
                return;
            }
            let id = u16::from_be_bytes([payload[4], payload[5]]);
            let seq = u16::from_be_bytes([payload[6], payload[7]]);
            let reply = icmp_echo(ICMP_ECHO_REPLY, id, seq, &payload[8..]);
            // The peer is also the gateway: an echo to an
            // off-link dst is answered with that dst as the
            // IP source, still from the gateway's MAC.
            let pkt = ipv4_packet(dst, src, IP_PROTO_ICMP, 9, &reply);
            let frame = eth_frame(OUR_MAC, SERVER_MAC, ETH_IPV4, &pkt);
            self.sub.device_mut().mmio_mut().inject_rx(&frame);
        }

        fn answer_dns(&mut self, src: u32, payload: &[u8]) {
            let query = &payload[8..];
            if query.len() < 12 {
                return;
            }
            // Echo the question, append one A answer with a
            // compression pointer back to it.
            let mut m = Vec::new();
            m.extend_from_slice(&query[0..2]); // id
            m.extend_from_slice(&0x8180u16.to_be_bytes());
            m.extend_from_slice(&1u16.to_be_bytes()); // qd
            m.extend_from_slice(&1u16.to_be_bytes()); // an
            m.extend_from_slice(&[0, 0, 0, 0]);
            m.extend_from_slice(&query[12..]);
            m.extend_from_slice(&[0xc0, 0x0c]);
            m.extend_from_slice(&1u16.to_be_bytes()); // type A
            m.extend_from_slice(&1u16.to_be_bytes()); // class IN
            m.extend_from_slice(&300u32.to_be_bytes()); // TTL
            m.extend_from_slice(&4u16.to_be_bytes());
            m.extend_from_slice(&[93, 184, 216, 34]);
            let udp = udp_packet(
                SERVER_IP,
                src,
                DNS_SERVER_PORT,
                DNS_CLIENT_PORT,
                11,
                &m,
            );
            let frame = eth_frame(OUR_MAC, SERVER_MAC, ETH_IPV4, &udp);
            self.sub.device_mut().mmio_mut().inject_rx(&frame);
        }

        fn answer_udp(&mut self, src: u32, payload: &[u8]) {
            if payload.len() < 8 {
                return;
            }
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            if dst_port == DNS_SERVER_PORT {
                self.answer_dns(src, payload);
                return;
            }
            if dst_port != DHCP_SERVER_PORT {
                return;
            }
            let dhcp = &payload[8..];
            if dhcp.len() < 240 || dhcp[0] != 1 {
                return;
            }
            let xid = u32::from_be_bytes([dhcp[4], dhcp[5], dhcp[6], dhcp[7]]);
            let msg_type = dhcp[240 + 2];
            let reply_type = match msg_type {
                DHCP_DISCOVER => DHCP_OFFER,
                DHCP_REQUEST => DHCP_ACK,
                _ => return,
            };
            let mut m = vec![0u8; 240];
            m[0] = 2;
            m[1] = 1;
            m[2] = 6;
            m[4..8].copy_from_slice(&xid.to_be_bytes());
            m[16..20].copy_from_slice(&OFFERED_IP.to_le_bytes());
            m[20..24].copy_from_slice(&SERVER_IP.to_le_bytes());
            m[28..34].copy_from_slice(&SERVER_MAC);
            m[236..240].copy_from_slice(&[99, 130, 83, 99]);
            let mut opts = Vec::new();
            opts.extend_from_slice(&[53, 1, reply_type]);
            opts.extend_from_slice(&[54, 4]);
            opts.extend_from_slice(&SERVER_IP.to_le_bytes());
            opts.extend_from_slice(&[51, 4]);
            opts.extend_from_slice(&3600u32.to_be_bytes());
            opts.extend_from_slice(&[1, 4]);
            opts.extend_from_slice(&ip4(255, 255, 255, 0).to_le_bytes());
            opts.extend_from_slice(&[3, 4]);
            opts.extend_from_slice(&SERVER_IP.to_le_bytes());
            opts.extend_from_slice(&[6, 4]);
            opts.extend_from_slice(&SERVER_IP.to_le_bytes());
            opts.push(255);
            m.extend_from_slice(&opts);
            m.resize(300, 0);
            let udp = udp_packet(
                SERVER_IP,
                IP_BROADCAST,
                DHCP_SERVER_PORT,
                DHCP_CLIENT_PORT,
                8,
                &m,
            );
            let frame = eth_frame(ETH_BROADCAST, SERVER_MAC, ETH_IPV4, &udp);
            self.sub.device_mut().mmio_mut().inject_rx(&frame);
        }
    }

    /// Build a subsystem on the simulated device, with the
    /// legacy blocks handed over (see the net driver tests).
    fn subsystem() -> NetSubsystem<SimNetForTest> {
        let mut dev = VirtioNetDevice::new(SimNetForTest::new()).expect("sim net brings up");
        let rx_block = dev.queue_block(0);
        let tx_block = dev.queue_block(1);
        dev.mmio_mut().set_legacy_block(0, rx_block);
        dev.mmio_mut().set_legacy_block(1, tx_block);
        NetSubsystem::new(dev, 0)
    }

    #[test]
    fn dhcp_and_ping_end_to_end_against_a_fake_peer() {
        let mut sub = subsystem();
        let mut peer = FakePeer { sub: &mut sub };
        // Tick 0: the Discover goes out; the peer offers.
        peer.answer_and_poll(0);
        assert!(peer.sub.bound(), "Offer + Ack bind the lease");
        assert_eq!(peer.sub.lease(), Some((OFFERED_IP, ip4(255, 255, 255, 0), SERVER_IP, SERVER_IP)));
        // Ping the gateway: the echo goes out at once (the
        // gateway MAC was learned from the DHCP frames) and
        // the peer answers it.
        let r = peer.sub.ping_start(SERVER_IP, 1000, 10);
        assert_eq!(r, 0);
        peer.answer_and_poll(12);
        let rtt = peer.sub.ping_poll(12);
        assert!((0..=100).contains(&rtt), "rtt {rtt} ms");
    }

    #[test]
    fn poll_returns_true_only_on_the_binding_poll() {
        let mut sub = subsystem();
        assert!(!sub.poll(0), "no lease yet: Discover only");
        let mut peer = FakePeer { sub: &mut sub };
        peer.answer_and_poll(1);
        assert!(peer.sub.bound());
        assert!(!peer.sub.poll(2), "already bound: no transition");
    }

    #[test]
    fn subsystem_without_a_peer_keeps_discovering() {
        let mut sub = subsystem();
        for t in [0u64, 200, 400] {
            assert!(!sub.poll(t));
        }
        assert!(!sub.bound());
        // Three Discovers went out, unanswered.
        assert_eq!(sub.device_mut().mmio_mut().take_tx_frames().len(), 3);
    }

    #[test]
    fn dns_end_to_end_against_a_fake_peer() {
        let mut sub = subsystem();
        let mut peer = FakePeer { sub: &mut sub };
        peer.answer_and_poll(0);
        assert!(peer.sub.bound(), "lease bound, DNS = the server");
        // No query yet: poll is -EINVAL, a bad name is too.
        assert_eq!(peer.sub.dns_poll(5), -crate::syscall::EINVAL);
        assert_eq!(peer.sub.dns_start("bad name!", 5000, 5), -crate::syscall::EINVAL);
        let r = peer.sub.dns_start("example.com", 5000, 10);
        assert_eq!(r, 0);
        peer.answer_and_poll(12);
        assert_eq!(
            peer.sub.dns_poll(12),
            ip4(93, 184, 216, 34) as i64,
            "resolved through the real driver + stack"
        );
    }

    #[test]
    fn resolve_then_ping_off_link_end_to_end() {
        // The chain `msg 3 net ping example.com` runs: DNS
        // returns an off-link address, the ping to it goes
        // via the gateway, the reply (IP source the target,
        // Ethernet source the gateway) completes it — all
        // through the real driver.
        let mut sub = subsystem();
        let mut peer = FakePeer { sub: &mut sub };
        peer.answer_and_poll(0);
        assert!(peer.sub.bound());
        assert_eq!(peer.sub.dns_start("example.com", 5000, 10), 0);
        peer.answer_and_poll(12);
        let resolved = peer.sub.dns_poll(12);
        assert_eq!(resolved, ip4(93, 184, 216, 34) as i64);
        assert_eq!(peer.sub.ping_start(resolved as u32, 1000, 20), 0);
        peer.answer_and_poll(22);
        let rtt = peer.sub.ping_poll(22);
        assert!((0..=100).contains(&rtt), "rtt {rtt} ms");
    }

    #[test]
    fn ping_without_a_lease_is_eaddrnotavail() {
        let mut sub = subsystem();
        assert_eq!(sub.ping_start(SERVER_IP, 1000, 0), -crate::syscall::EADDRNOTAVAIL);
        assert_eq!(sub.ping_poll(0), -crate::syscall::EINVAL);
    }
}
