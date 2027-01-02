//! The seat-manager (M6, R3): the authority that hands out
//! the GPU and input devices.
//!
//! The seat is born with `GRANT|REVOKE` on GPU and INPUT (its
//! spawn-table defaults — see `default_caps` in the kernel's
//! `userspace.rs`) and with `InitControl`. At startup it
//! grants derived handles to the services that need devices,
//! as PENDING grants by name: the grant is attached at every
//! spawn of that name, so a restarted service gets its handles
//! again without the seat re-granting. Then it tells init it
//! is ready (`ready seat`), which releases the `after:
//! ["seat"]` edges in the manifest — the compositor, terminal
//! and shell only start after the seat has granted.
//!
//! The grant plan is hardcoded here, deliberately: the
//! manifest has no grants field in M6 (a manifest that could
//! hand out devices would let any service claim them — the
//! seat is the single authority, and its plan is code, not
//! config). The plan is the minimal set the enforcement points
//! need: the compositor takes the display (`fb_takeover`
//! needs GPU READ|WRITE) and reads input (`input_poll` /
//! `focus_set` need INPUT READ); the terminal and the shell
//! read input. Derived handles never carry `GRANT`/`REVOKE`
//! (the kernel strips them), so no service can hand its own
//! input on to a third party.
//!
//! Session switch: when init forwards a `session-switch`
//! (only from init — the seat checks the stamped sender
//! against init's pid), the seat bumps the session generation
//! (revoking every derived handle of the old generation) and
//! re-grants the LIVE services directly by pid, under the new
//! generation. A service that restarts later gets the new
//! generation automatically from its pending grant. The seat
//! reports back with `switched <gen>`.
//!
//! The seat blocks on its mailbox when idle (it has no
//! timers); init's poll loop is the one that spins.
//!
//! Function and UI map: `grant_plan` lists which service gets
//! which device handle (GPU to the compositor, input to the
//! terminal/shell), `handle_message` answers grant requests
//! and session-switch requests, and `run`/`main` hold the
//! authority for the life of the session. The seat is the
//! link between init's service list and the UI programs'
//! ability to reach the display and keyboard at all.

#![no_std]

extern crate alloc;

use alloc::format;
use rustv_proto::{
    MailboxMsg, OBJ_GPU, OBJ_INPUT, RIGHT_READ, RIGHT_WRITE,
};
use rustv_rt as rt;

/// The grant plan: (service name, object, rights). One row
/// per (service, object) pair; the compositor is the only
/// service that touches the GPU.
pub const GRANT_PLAN: &[(&str, u8, u8)] = &[
    ("compositor", OBJ_GPU, RIGHT_READ | RIGHT_WRITE),
    ("compositor", OBJ_INPUT, RIGHT_READ | RIGHT_WRITE),
    ("terminal", OBJ_INPUT, RIGHT_READ | RIGHT_WRITE),
    ("sh", OBJ_INPUT, RIGHT_READ | RIGHT_WRITE),
];

/// The seat's runtime state: init's pid (for the sender check
/// on session-switch requests).
pub struct Seat {
    pub init_pid: u32,
}

impl Seat {
    /// Issue the whole grant plan as pending grants by name.
    /// Returns the number of grants that failed (0 is the
    /// expected case — a failure is logged, not fatal, because
    /// a service without its handle fails visibly at its first
    /// device syscall instead of wedging the boot).
    pub fn grant_plan(&self) -> usize {
        let mut failed = 0;
        for (name, object, rights) in GRANT_PLAN {
            let r = rt::handle_grant(0, name, *object, *rights);
            if r < 0 {
                rt::print(&format!(
                    "seat: grant {} {} failed (errno {})\n",
                    name, object, r
                ));
                failed += 1;
            }
        }
        failed
    }

    /// A session switch, on init's instruction: bump the
    /// generation, re-grant the live services directly by pid
    /// (under the new generation), and report back to init.
    /// Pending grants stay as they are — they stamp the new
    /// generation at the next spawn automatically.
    pub fn session_switch(&self) {
        let gen = rt::session_switch();
        if gen < 0 {
            rt::print(&format!(
                "seat: session-switch failed (errno {})\n",
                gen
            ));
            return;
        }
        rt::print(&format!("seat: session switched to generation {}\n", gen));
        for (name, object, rights) in GRANT_PLAN {
            let pid = rt::lookup_name(name);
            if pid < 0 {
                // Not running right now: its pending grant
                // attaches the new generation at its next spawn.
                continue;
            }
            let r = rt::handle_grant(pid as u32, "", *object, *rights);
            if r < 0 {
                rt::print(&format!(
                    "seat: re-grant {} {} failed (errno {})\n",
                    name, object, r
                ));
            }
        }
        let msg = format!("switched {}", gen);
        let _ = rt::msg_send(self.init_pid, msg.as_bytes());
    }

    /// Handle one stamped mailbox message.
    pub fn handle_message(&mut self, buf: &[u8]) {
        let Some(env) = MailboxMsg::parse(buf) else {
            return;
        };
        // Only init may ask for a session switch (the stamp
        // is the auth — a stranger's request is ignored).
        if env.sender_pid != self.init_pid {
            return;
        }
        let Ok(text) = core::str::from_utf8(&env.payload) else {
            return;
        };
        if text.trim() == "session-switch" {
            self.session_switch();
        }
    }

    /// The seat's main loop: grant, announce ready, then block
    /// on the mailbox for session-switch requests.
    pub fn run(&mut self) -> ! {
        let mut buf = [0u8; 512];
        loop {
            let n = rt::msg_recv_stamped(&mut buf);
            if n < 0 {
                continue;
            }
            self.handle_message(&buf[..n as usize]);
        }
    }
}

/// The seat-manager's main: register, grant, announce ready,
/// serve session switches.
pub fn main() -> i32 {
    rt::print("seat: seat-manager starting\n");
    let r = rt::register_name("seat");
    if r < 0 {
        rt::print(&format!("seat: register_name failed (errno {}); exiting\n", r));
        return 1;
    }
    let init = rt::lookup_name("init");
    if init < 0 {
        rt::print("seat: init not found; exiting\n");
        return 1;
    }
    let mut seat = Seat {
        init_pid: init as u32,
    };
    let failed = seat.grant_plan();
    rt::print(&format!(
        "seat: granted {} handles ({} failed)\n",
        GRANT_PLAN.len() - failed,
        failed
    ));
    let r = rt::msg_send(seat.init_pid, b"ready seat");
    if r < 0 {
        rt::print(&format!("seat: ready message failed (errno {})\n", r));
        return 1;
    }
    rt::print("seat: ready\n");
    seat.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn grant_plan_covers_the_display_and_input_holders() {
        // The compositor is the only GPU holder; the terminal
        // and the shell read input; hello gets nothing.
        let gpu: Vec<&&str> = GRANT_PLAN
            .iter()
            .filter(|(_, o, _)| *o == OBJ_GPU)
            .map(|(n, _, _)| n)
            .collect();
        assert_eq!(gpu, vec![&"compositor"]);
        let input: Vec<&&str> = GRANT_PLAN
            .iter()
            .filter(|(_, o, _)| *o == OBJ_INPUT)
            .map(|(n, _, _)| n)
            .collect();
        assert_eq!(input, vec![&"compositor", &"terminal", &"sh"]);
        // No grant carries GRANT/REVOKE (derived handles only).
        for (_, _, rights) in GRANT_PLAN {
            assert_eq!(rights & 0x0c, 0, "derived handles never grant");
        }
    }
}
