//! The initctl client (M6): the structured IPC client for PID 1.
//!
//! How it is run: the shell has no spawn-by-name path, so init
//! spawns initctl on demand (`msg 3 initctl <cmd>`) and forwards
//! the command text as initctl's first mailbox message. Initctl
//! verifies that message came from init (the kernel-stamped
//! sender pid — a stranger's command is ignored, and initctl
//! keeps waiting), parses it, sends the postcard `InitMsg` to
//! init, blocks for the `InitReply`, prints it, and exits.
//!
//! Commands: `status`, `status <name>`, `start <name>`,
//! `stop <name>`, `restart <name>`, `session-switch`,
//! `shutdown`, `help`. A `stop` actually stops: init kills the
//! service and marks it manually stopped, so it is never
//! respawned even under `Always` — the old tree's initctl
//! semantics. Status shows state, pid, restart count, and last
//! exit, exactly as init reports them.
//!
//! Initctl is born with the `InitControl` capability (its
//! spawn-table default), which is what authorizes its mutating
//! commands: init checks the kernel-stamped `sender_caps` on
//! every `InitMsg`, so a program without the capability gets
//! `Err` back instead of a stop.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use rustv_proto::{InitMsg, InitReply, MailboxMsg, ServiceStatus};
use rustv_rt as rt;

/// Parse a command line (`status`, `stop sh`, …) into an
/// `InitMsg`. `None` prints the usage instead.
///
/// Arity is strict: a trailing word rejects the whole
/// command, so `shutdown now` or `stop sh extra` can never
/// silently execute as `shutdown` / `stop sh` (the same
/// strictness net's `parse_ip` applies to trailing junk).
pub fn parse_command(cmd: &str) -> Option<InitMsg> {
    let mut parts = cmd.split_whitespace();
    let verb = parts.next()?;
    let name = parts.next();
    if parts.next().is_some() {
        return None;
    }
    match (verb, name) {
        ("status", None) => Some(InitMsg::Status),
        ("status", Some(name)) => Some(InitMsg::StatusOne {
            name: name.to_string(),
        }),
        ("start", Some(name)) => Some(InitMsg::Start {
            name: name.to_string(),
        }),
        ("stop", Some(name)) => Some(InitMsg::Stop {
            name: name.to_string(),
        }),
        ("restart", Some(name)) => Some(InitMsg::Restart {
            name: name.to_string(),
        }),
        ("session-switch", None) => Some(InitMsg::SessionSwitch),
        ("shutdown", None) => Some(InitMsg::Shutdown),
        _ => None,
    }
}

/// Render one service status line.
pub fn format_status(s: &ServiceStatus) -> String {
    format!(
        "{:<12} {:<10} pid {:<5} restarts {:<3} last exit {}\n",
        s.name, s.state, s.pid, s.restarts, s.last_exit
    )
}

/// Render a reply for the console. Returns the exit code
/// (0 on Ok/Status, 1 on Err).
pub fn print_reply(reply: &InitReply) -> i32 {
    match reply {
        InitReply::Ok => {
            rt::print("ok\n");
            0
        }
        InitReply::StatusAll(all) => {
            for s in all {
                rt::print(&format_status(s));
            }
            0
        }
        InitReply::StatusOne(s) => {
            rt::print(&format_status(s));
            0
        }
        InitReply::Err(e) => {
            rt::print(&format!("initctl: {}\n", e));
            1
        }
    }
}

pub fn usage() -> i32 {
    rt::print("usage: initctl status [name] | start <name> | stop <name> | restart <name> | session-switch | shutdown\n");
    1
}

/// Wait for init's command text (the first mailbox message),
/// ignoring anything not stamped from init's pid.
fn wait_for_command(init_pid: u32) -> Option<String> {
    let mut buf = [0u8; 512];
    loop {
        let n = rt::msg_recv_stamped(&mut buf);
        if n < 0 {
            continue;
        }
        let Some(env) = MailboxMsg::parse(&buf[..n as usize]) else {
            continue;
        };
        if env.sender_pid != init_pid {
            continue;
        }
        return Some(String::from_utf8_lossy(&env.payload).into_owned());
    }
}

/// Send `msg` to init and wait for its reply.
fn ask(init_pid: u32, msg: &InitMsg) -> Option<InitReply> {
    let bytes = postcard::to_allocvec(msg).ok()?;
    if rt::msg_send(init_pid, &bytes) < 0 {
        return None;
    }
    let mut buf = [0u8; 512];
    loop {
        let n = rt::msg_recv_stamped(&mut buf);
        if n < 0 {
            continue;
        }
        let Some(env) = MailboxMsg::parse(&buf[..n as usize]) else {
            continue;
        };
        if env.sender_pid != init_pid {
            continue;
        }
        return postcard::from_bytes::<InitReply>(&env.payload).ok();
    }
}

/// Initctl's main: take the command from init, run it, print
/// the reply, exit.
pub fn main() -> i32 {
    let init = rt::lookup_name("init");
    if init < 0 {
        rt::print("initctl: init not found\n");
        return 1;
    }
    let init_pid = init as u32;
    let Some(cmd) = wait_for_command(init_pid) else {
        return 1;
    };
    let cmd = cmd.trim();
    if cmd == "help" || cmd.is_empty() {
        return usage();
    }
    let Some(msg) = parse_command(cmd) else {
        rt::print(&format!("initctl: unknown command '{}'\n", cmd));
        return usage();
    };
    match ask(init_pid, &msg) {
        Some(reply) => print_reply(&reply),
        None => {
            rt::print("initctl: no reply from init\n");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_command_reads_the_verbs() {
        assert_eq!(parse_command("status"), Some(InitMsg::Status));
        assert_eq!(
            parse_command("status sh"),
            Some(InitMsg::StatusOne {
                name: "sh".into()
            })
        );
        assert_eq!(
            parse_command("stop compositor"),
            Some(InitMsg::Stop {
                name: "compositor".into()
            })
        );
        assert_eq!(
            parse_command("restart terminal"),
            Some(InitMsg::Restart {
                name: "terminal".into()
            })
        );
        assert_eq!(parse_command("session-switch"), Some(InitMsg::SessionSwitch));
        assert_eq!(parse_command("shutdown"), Some(InitMsg::Shutdown));
        assert_eq!(parse_command("start"), None, "start needs a name");
        assert_eq!(parse_command("stop"), None, "stop needs a name");
        assert_eq!(parse_command("restart"), None, "restart needs a name");
        assert_eq!(parse_command("explode"), None);
        assert_eq!(parse_command(""), None);
        // Strict arity: trailing words reject, never execute.
        assert_eq!(parse_command("shutdown now"), None);
        assert_eq!(parse_command("session-switch please"), None);
        assert_eq!(parse_command("stop sh extra"), None);
        assert_eq!(parse_command("status sh extra"), None);
        assert_eq!(parse_command("start sh now"), None);
        // Surrounding whitespace is still fine.
        assert_eq!(parse_command("  status  "), Some(InitMsg::Status));
    }

    #[test]
    fn format_status_shows_state_pid_restarts_and_last_exit() {
        let s = ServiceStatus {
            name: "sh".into(),
            state: "running".into(),
            pid: 4,
            restarts: 2,
            last_exit: -1,
        };
        let line = format_status(&s);
        assert!(line.contains("sh"));
        assert!(line.contains("running"));
        assert!(line.contains("pid 4"));
        assert!(line.contains("restarts 2"));
        assert!(line.contains("last exit -1"));
    }
}
