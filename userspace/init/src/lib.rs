//! RustV PID 1 (M6): manifest-driven service supervisor.
//!
//! Init reads the compiled manifest blob at boot and starts
//! what's in it — no hardcoded service list. The blob is
//! produced by `manifest-gen` from `services.toml` at build
//! time (see `build.rs`); when the blob is missing or
//! malformed, init falls back to the built-in service list
//! (the rescue: the shell still starts, so the user can type
//! — a malformed config is never a panic, never a dead boot).
//!
//! Supervision: init spawns each service, watches its exit
//! notifications (`exit <pid> <code>` from the kernel), and
//! restarts it per its manifest policy (`never` /
//! `on-failure` / `always`, with a 1 s backoff). A manual
//! stop (`initctl stop`) is never respawned, even under
//! `always` — the old tree's initctl semantics. A restart
//! counts as a restart, not a manual stop. Exits are matched
//! by PID, not by name, so a stale exit from a previous
//! instance cannot kill a fresh one (the stop-then-start
//! race).
//!
//! The initctl protocol is postcard over the mailbox
//! (`InitMsg` / `InitReply`, see `rustv-proto`). Mutating
//! commands (`Start`, `Stop`, `Restart`, `Shutdown`,
//! `SessionSwitch`) require the `InitControl` capability in
//! the kernel-stamped `sender_caps` — init trusts the stamp,
//! never anything in the payload. Read-only `Status` is open
//! to every task. A `Status` reply goes back to the sender's
//! pid (the stamped sender, not a name in the payload).
//!
//! Ordering: a service with `after: ["seat"]` starts only
//! after the seat's `ready` message (or a 5 s timeout, after
//! which init starts it anyway and logs the timeout — a
//! service that never signals ready must not wedge the boot).
//!
//! The wait loop: init drains its mailbox with non-blocking
//! stamped receives, spawns what's due, then blocks in
//! `sleep_until` (2026-12-29) until its next timer deadline
//! (a restart backoff or an `after` ready-timeout), capped
//! at a 1 s heartbeat. A mailbox delivery wakes the sleep
//! early, so exit notifications and initctl commands are
//! handled at once; idle init burns no quanta. (Before
//! `sleep_until` this was try_recv + yield per pass — one
//! quantum per scheduler round while idle.)
//!
//! Function and UI map: `load_manifest` reads the service
//! list, `spawn_due` starts services whose dependencies are
//! ready (seat before compositor/terminal, so the UI comes up
//! in order), `on_exit` restarts or stops services per policy,
//! `on_initctl_text` answers operator commands from the shell,
//! and `next_wake` tells the supervisor loop how long it may
//! sleep. Init owns no pixels; it owns the lifetime of every
//! program that does.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustv_proto::{
    InitMsg, InitReply, MailboxMsg, Manifest, Restart, Service, ServiceStatus, CAP_INIT_CONTROL,
    EAGAIN, MAILBOX_MSG_MAX,
};
use rustv_rt as rt;

/// PID 1's own pid (the kernel's `INIT_PID`).
pub const INIT_PID: u32 = 3;
/// Restart backoff after a crash / failed spawn (ms).
pub const RESTART_BACKOFF_MS: u64 = 1000;
/// How long to wait for an `after` dependency's `ready`
/// message before starting anyway (ms).
pub const READY_TIMEOUT_MS: u64 = 5000;
/// Spawn failures before a service is marked `failed` and
/// stops being retried automatically.
pub const MAX_SPAWN_FAILURES: u32 = 5;
/// Longest init sleeps without a timer deadline (ms): the
/// heartbeat cap on `next_wake`. Messages wake init early,
/// so this only bounds timer-deadline latency if a wake is
/// ever missed.
pub const HEARTBEAT_MS: u64 = 1000;
/// The exit code the kernel reports for a terminated task
/// (128 + 9, the Unix killed-by-SIGKILL convention).
pub const EXIT_KILLED: i32 = 137;

/// The compiled manifest blob (written by `build.rs`; empty
/// when `manifest-gen` was not run).
pub static MANIFEST_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/services.bin"));

/// A service's runtime state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvcState {
    /// Not yet spawned (or waiting for `after` deps / backoff).
    Starting,
    /// Spawned and live.
    Running,
    /// Exited and not being restarted (clean exit under
    /// `never`/`on-failure`, or a manual stop).
    Stopped,
    /// Spawn failed too many times; needs an explicit `start`.
    Failed,
}

/// One supervised service: its manifest entry plus its
/// runtime state.
#[derive(Debug)]
pub struct ServiceEntry {
    pub svc: Service,
    pub state: SvcState,
    /// The live pid, or 0 when not running.
    pub pid: u32,
    /// Restarts since boot (a manual stop does not count).
    pub restarts: u32,
    /// The last exit code, or -1 when it never ran / never exited.
    pub last_exit: i32,
    /// Manually stopped (`initctl stop`): never respawned.
    pub stopped: bool,
    /// A restart was requested (`initctl restart`): the next
    /// exit respawns instead of stopping.
    pub restarting: bool,
    /// It sent its `ready` message (the `after` edge source).
    pub ready: bool,
    /// Earliest uptime (ms) to (re)spawn.
    pub spawn_at: u64,
    /// Consecutive spawn failures (reset on a successful spawn).
    pub spawn_failures: u32,
    /// The `after` wait deadline (0 = not waiting).
    pub wait_until: u64,
    /// The `after` timeout was logged once already.
    pub wait_logged: bool,
}

impl ServiceEntry {
    fn new(svc: Service) -> Self {
        Self {
            svc,
            state: SvcState::Starting,
            pid: 0,
            restarts: 0,
            last_exit: -1,
            stopped: false,
            restarting: false,
            ready: false,
            spawn_at: 0,
            spawn_failures: 0,
            wait_until: 0,
            wait_logged: false,
        }
    }

    fn status(&self) -> ServiceStatus {
        ServiceStatus {
            name: self.svc.name.clone(),
            state: match self.state {
                SvcState::Starting => "starting".into(),
                SvcState::Running => "running".into(),
                SvcState::Stopped => "stopped".into(),
                SvcState::Failed => "failed".into(),
            },
            pid: self.pid,
            restarts: self.restarts,
            last_exit: self.last_exit,
        }
    }
}

/// The supervisor: the manifest plus one entry per service.
pub struct Init {
    pub services: Vec<ServiceEntry>,
}

impl Init {
    /// Supervisor over `manifest`, nothing spawned yet.
    pub fn new(manifest: Manifest) -> Self {
        Self {
            services: manifest.services.into_iter().map(ServiceEntry::new).collect(),
        }
    }

    /// The entry named `name`, if the manifest declares it.
    pub fn entry(&mut self, name: &str) -> Option<&mut ServiceEntry> {
        self.services.iter_mut().find(|e| e.svc.name == name)
    }

    /// Spawn every service that is due: `Starting`, past its
    /// backoff, and whose `after` dependencies are ready (or
    /// timed out). A spawn failure backs off and counts; five
    /// in a row mark the service `failed`.
    pub fn spawn_due(&mut self) {
        let now = rt::uptime();
        for i in 0..self.services.len() {
            if self.services[i].state != SvcState::Starting || self.services[i].stopped {
                continue;
            }
            if now < self.services[i].spawn_at {
                continue;
            }
            // `after` edges: every dependency must have sent
            // `ready`, or the wait must have timed out.
            let mut deps_ready = true;
            for dep in self.services[i].svc.after.clone() {
                let ready = self
                    .services
                    .iter()
                    .find(|e| e.svc.name == dep)
                    .is_some_and(|e| e.ready || e.state == SvcState::Stopped || e.state == SvcState::Failed);
                if !ready {
                    deps_ready = false;
                    if self.services[i].wait_until == 0 {
                        self.services[i].wait_until = now + READY_TIMEOUT_MS;
                    }
                    if now >= self.services[i].wait_until && !self.services[i].wait_logged {
                        rt::print(&format!(
                            "init: after '{}' timed out for '{}'; starting anyway\n",
                            dep, self.services[i].svc.name
                        ));
                        self.services[i].wait_logged = true;
                        deps_ready = true;
                    }
                    break;
                }
            }
            if !deps_ready {
                continue;
            }
            let name = self.services[i].svc.name.clone();
            let exec = self.services[i].svc.exec.clone();
            let caps = self.services[i]
                .svc
                .capabilities
                .iter()
                .filter_map(|c| rustv_proto::cap_bit(c))
                .fold(0, |acc, b| acc | b);
            match rt::spawn_caps(&exec, caps) {
                r if r >= 0 => {
                    let pid = r as u32;
                    rt::print(&format!("init: starting {} (pid {})\n", name, pid));
                    self.services[i].pid = pid;
                    self.services[i].state = SvcState::Running;
                    self.services[i].spawn_failures = 0;
                    self.services[i].wait_until = 0;
                    self.services[i].wait_logged = false;
                }
                r => {
                    self.spawn_failed(i, r);
                }
            }
        }
    }

    fn spawn_failed(&mut self, i: usize, err: i64) {
        let e = &mut self.services[i];
        e.spawn_failures += 1;
        rt::print(&format!(
            "init: failed to spawn '{}' (errno {}), attempt {}/{}\n",
            e.svc.name, err, e.spawn_failures, MAX_SPAWN_FAILURES
        ));
        if e.spawn_failures >= MAX_SPAWN_FAILURES {
            e.state = SvcState::Failed;
            rt::print(&format!(
                "init: '{}' failed to spawn {} times; giving up (start it by hand)\n",
                e.svc.name, MAX_SPAWN_FAILURES
            ));
        } else {
            e.spawn_at = rt::uptime() + RESTART_BACKOFF_MS;
        }
    }

    /// Handle one stamped mailbox message (the raw buffer
    /// from `msg_recv_stamped`, `9 + len` bytes).
    pub fn handle_message(&mut self, buf: &[u8]) {
        let Some(env) = MailboxMsg::parse(buf) else {
            return;
        };
        // 1. Kernel-sent exit notification (sender 0).
        if env.sender_pid == 0 {
            if let Some((pid, code)) = parse_exit(&env.payload) {
                self.on_exit(pid, code);
            }
            return;
        }
        // 2. Postcard InitMsg (initctl / seat commands).
        if let Ok(msg) = postcard::from_bytes::<InitMsg>(&env.payload) {
            self.on_init_msg(env.sender_pid, env.sender_caps, msg);
            return;
        }
        // 3. Text messages: `ready <name>`, `initctl <cmd>`,
        // `net <cmd>`, `switched <gen>`.
        let Ok(text) = core::str::from_utf8(&env.payload) else {
            return;
        };
        if let Some(name) = text.strip_prefix("ready ") {
            self.on_ready(name.trim());
        } else if let Some(rest) = text.strip_prefix("initctl ") {
            self.on_initctl_text(env.sender_pid, rest);
        } else if let Some(rest) = text.strip_prefix("net ") {
            self.on_net_text(env.sender_pid, rest);
        } else if let Some(rest) = text.strip_prefix("switched ") {
            rt::print(&format!("init: seat: session switched ({})\n", rest.trim()));
        }
    }

    /// A service sent its `ready` message: its `after`
    /// dependents may start now.
    fn on_ready(&mut self, name: &str) {
        if let Some(e) = self.services.iter_mut().find(|e| e.svc.name == name) {
            if !e.ready {
                e.ready = true;
                rt::print(&format!("init: '{}' ready\n", name));
            }
        }
    }

    /// A task exited. Matched by PID, not by name: a stale
    /// exit from a previous instance must not kill a fresh
    /// one (the stop-then-start race).
    fn on_exit(&mut self, pid: u32, code: i32) {
        let Some(i) = self.services.iter().position(|e| e.pid == pid) else {
            // Not one of ours (a transient initctl, or a
            // stale exit for a pid we already forgot).
            return;
        };
        let e = &mut self.services[i];
        e.last_exit = code;
        e.pid = 0;
        e.ready = false;
        if e.stopped {
            // A manual stop: stay stopped, never respawn.
            e.state = SvcState::Stopped;
            rt::print(&format!(
                "init: '{}' stopped (code {})\n",
                e.svc.name, code
            ));
            return;
        }
        if e.restarting {
            e.restarting = false;
            e.restarts += 1;
            e.state = SvcState::Starting;
            e.spawn_at = rt::uptime() + RESTART_BACKOFF_MS;
            rt::print(&format!(
                "init: '{}' restarting (exit {})\n",
                e.svc.name, code
            ));
            return;
        }
        match e.svc.restart {
            Restart::Always => {
                e.restarts += 1;
                e.state = SvcState::Starting;
                e.spawn_at = rt::uptime() + RESTART_BACKOFF_MS;
                rt::print(&format!(
                    "init: '{}' exited (code {}); restarting\n",
                    e.svc.name, code
                ));
            }
            Restart::OnFailure if code != 0 => {
                e.restarts += 1;
                e.state = SvcState::Starting;
                e.spawn_at = rt::uptime() + RESTART_BACKOFF_MS;
                rt::print(&format!(
                    "init: '{}' failed (code {}); restarting\n",
                    e.svc.name, code
                ));
            }
            _ => {
                e.state = SvcState::Stopped;
                rt::print(&format!(
                    "init: '{}' exited (code {}); not restarting\n",
                    e.svc.name, code
                ));
            }
        }
    }

    /// A postcard `InitMsg` from `sender` (whose capability
    /// summary is the kernel-stamped `sender_caps`).
    fn on_init_msg(&mut self, sender: u32, sender_caps: u32, msg: InitMsg) {
        let has_control = sender_caps & CAP_INIT_CONTROL != 0;
        match msg {
            InitMsg::Status => {
                let all: Vec<ServiceStatus> =
                    self.services.iter().map(|e| e.status()).collect();
                self.reply(sender, InitReply::StatusAll(all));
            }
            InitMsg::StatusOne { name } => match self.entry(&name) {
                Some(e) => {
                    let s = e.status();
                    self.reply(sender, InitReply::StatusOne(s));
                }
                None => self.reply(
                    sender,
                    InitReply::Err(format!("no such service: {}", name)),
                ),
            },
            InitMsg::Start { name } => {
                if !has_control {
                    self.reply(
                        sender,
                        InitReply::Err("start needs the InitControl capability".into()),
                    );
                    return;
                }
                match self.entry(&name) {
                    Some(e) if e.state == SvcState::Running => {
                        self.reply(sender, InitReply::Err(format!("{} is already running", name)))
                    }
                    Some(e) => {
                        e.stopped = false;
                        e.restarting = false;
                        e.spawn_failures = 0;
                        e.state = SvcState::Starting;
                        e.spawn_at = rt::uptime();
                        self.reply(sender, InitReply::Ok);
                    }
                    None => self.reply(
                        sender,
                        InitReply::Err(format!("no such service: {}", name)),
                    ),
                }
            }
            InitMsg::Stop { name } => {
                if !has_control {
                    self.reply(
                        sender,
                        InitReply::Err("stop needs the InitControl capability".into()),
                    );
                    return;
                }
                match self.entry(&name) {
                    Some(e) if e.state != SvcState::Running => {
                        self.reply(sender, InitReply::Err(format!("{} is not running", name)))
                    }
                    Some(e) => {
                        let pid = e.pid;
                        e.stopped = true;
                        e.restarting = false;
                        e.state = SvcState::Stopped;
                        // The kill is async (the victim's own
                        // hart terminates it within one tick);
                        // the exit notification confirms it.
                        let r = rt::terminate(pid);
                        if r < 0 {
                            rt::print(&format!(
                                "init: terminate({}) failed (errno {})\n",
                                pid, r
                            ));
                            self.reply(
                                sender,
                                InitReply::Err(format!("terminate failed (errno {})", r)),
                            );
                        } else {
                            self.reply(sender, InitReply::Ok);
                        }
                    }
                    None => self.reply(
                        sender,
                        InitReply::Err(format!("no such service: {}", name)),
                    ),
                }
            }
            InitMsg::Restart { name } => {
                if !has_control {
                    self.reply(
                        sender,
                        InitReply::Err("restart needs the InitControl capability".into()),
                    );
                    return;
                }
                match self.entry(&name) {
                    Some(e) if e.state != SvcState::Running => {
                        self.reply(sender, InitReply::Err(format!("{} is not running", name)))
                    }
                    Some(e) => {
                        let pid = e.pid;
                        e.restarting = true;
                        let r = rt::terminate(pid);
                        if r < 0 {
                            e.restarting = false;
                            self.reply(
                                sender,
                                InitReply::Err(format!("terminate failed (errno {})", r)),
                            );
                        } else {
                            self.reply(sender, InitReply::Ok);
                        }
                    }
                    None => self.reply(
                        sender,
                        InitReply::Err(format!("no such service: {}", name)),
                    ),
                }
            }
            InitMsg::Shutdown => {
                if !has_control {
                    self.reply(
                        sender,
                        InitReply::Err("shutdown needs the InitControl capability".into()),
                    );
                    return;
                }
                rt::print("init: shutdown requested; halting\n");
                self.reply(sender, InitReply::Ok);
                // Park forever: there is no power-off syscall
                // in M6, so a halt is a park. Sleep to the
                // far future instead of yield-spinning a
                // quantum per scheduler round; a message
                // delivery wakes the sleep once and the loop
                // re-parks (queued mail does not re-wake it —
                // `sleep_until` wakes on delivery, not on a
                // non-empty mailbox). Errno (old kernel)
                // degrades to the old yield. The display
                // keeps its last frame.
                loop {
                    if rt::sleep_until(u64::MAX) < 0 {
                        rt::yield_now();
                    }
                }
            }
            InitMsg::SessionSwitch => {
                if !has_control {
                    self.reply(
                        sender,
                        InitReply::Err(
                            "session-switch needs the InitControl capability".into(),
                        ),
                    );
                    return;
                }
                // Forward to the seat by name; the seat does
                // the bump + re-grant and reports back with
                // `switched <gen>`. Fire-and-forget: the seat
                // is a service, so a missing seat is a
                // supervision problem, not a protocol error.
                let seat = rt::lookup_name("seat");
                if seat < 0 {
                    self.reply(sender, InitReply::Err("no seat service".into()));
                    return;
                }
                let r = rt::msg_send(seat as u32, b"session-switch");
                if r < 0 {
                    self.reply(
                        sender,
                        InitReply::Err(format!("seat unreachable (errno {})", r)),
                    );
                } else {
                    self.reply(sender, InitReply::Ok);
                }
            }
        }
    }

    /// The shell's `msg 3 initctl <cmd>`: init spawns a
    /// transient initctl and forwards the command text to it.
    /// The shell has no spawn-by-name path, so this is how
    /// `initctl` is run from the prompt. The forwarded
    /// command is the initctl program's first mailbox message.
    fn on_initctl_text(&mut self, _sender: u32, cmd: &str) {
        let cmd = cmd.trim();
        if cmd.is_empty() {
            return;
        }
        match rt::spawn_caps("initctl", 0) {
            r if r >= 0 => {
                let pid = r as u32;
                let r = rt::msg_send(pid, cmd.as_bytes());
                if r < 0 {
                    rt::print(&format!(
                        "init: could not forward '{}' to initctl (errno {})\n",
                        cmd, r
                    ));
                    let _ = rt::terminate(pid);
                }
            }
            r => {
                rt::print(&format!("init: could not spawn initctl (errno {})\n", r));
            }
        }
    }

    /// Forward `net <cmd>` text to the net service (M8),
    /// mirroring `on_initctl_text` — but the net service is a
    /// long-lived service, not a transient client, so the
    /// command goes to the registered `net` pid directly (no
    /// spawn). A missing net service is logged, not fatal.
    fn on_net_text(&mut self, _sender: u32, cmd: &str) {
        let cmd = cmd.trim();
        if cmd.is_empty() {
            return;
        }
        match rt::lookup_name("net") {
            r if r > 0 => {
                let r2 = rt::msg_send(r as u32, cmd.as_bytes());
                if r2 < 0 {
                    rt::print(&format!(
                        "init: could not forward '{}' to net (errno {})\n",
                        cmd, r2
                    ));
                }
            }
            r => {
                rt::print(&format!(
                    "init: no net service to forward '{}' to (errno {})\n",
                    cmd, r
                ));
            }
        }
    }

    /// Reply to `dst` with a postcard `InitReply`. A failure
    /// (full mailbox, dead pid) is logged, not retried — the
    /// requester can ask again.
    fn reply(&self, dst: u32, reply: InitReply) {
        let Ok(bytes) = postcard::to_allocvec(&reply) else {
            return;
        };
        if bytes.len() > MAILBOX_MSG_MAX {
            return;
        }
        let r = rt::msg_send(dst, &bytes);
        if r < 0 {
            rt::print(&format!("init: reply to {} failed (errno {})\n", dst, r));
        }
    }

    /// The next uptime-ms deadline init must wake for: the
    /// earliest future restart-backoff (`spawn_at`) or
    /// `after` ready-timeout (`wait_until`) among services
    /// still `Starting`, capped at `now + HEARTBEAT_MS` so a
    /// missed wake costs at most one heartbeat of delay.
    /// Pure over the entries + `now`, host-testable.
    pub fn next_wake(&self, now: u64) -> u64 {
        let mut wake = now + HEARTBEAT_MS;
        for e in &self.services {
            if e.state != SvcState::Starting || e.stopped {
                continue;
            }
            if e.spawn_at > now && e.spawn_at < wake {
                wake = e.spawn_at;
            }
            if e.wait_until > now && e.wait_until < wake {
                wake = e.wait_until;
            }
        }
        wake
    }

    /// The supervisor loop: drain the mailbox, spawn what's
    /// due, sleep until the next deadline (woken early by
    /// any message). Never returns.
    pub fn run(&mut self) -> ! {
        let mut buf = [0u8; 512];
        loop {
            // Drain the mailbox (non-blocking).
            loop {
                let n = rt::msg_try_recv_stamped(&mut buf);
                if n == -EAGAIN || n < 0 {
                    break;
                }
                self.handle_message(&buf[..n as usize]);
            }
            self.spawn_due();
            // Block instead of yield-polling. On a kernel
            // without the syscall this returns -ENOSYS at
            // once and the loop degrades to the old poll —
            // never a wedge.
            let _ = rt::sleep_until(self.next_wake(rt::uptime()));
        }
    }
}

/// Parse a kernel exit notification payload (`exit <pid>
/// <code>`) into `(pid, code)`. `None` when it is not one.
/// Strict arity, the same rule initctl/net `parse_command`
/// got 2026-12-30/31: the kernel sends exactly three words
/// (`exit {pid} {code}`), so a trailing word means this is
/// not a kernel notification and must not restart anything.
pub fn parse_exit(payload: &[u8]) -> Option<(u32, i32)> {
    let text = core::str::from_utf8(payload).ok()?;
    let mut parts = text.split_whitespace();
    if parts.next()? != "exit" {
        return None;
    }
    let pid: u32 = parts.next()?.parse().ok()?;
    let code: i32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((pid, code))
}

/// Load the manifest: the compiled blob when it is present
/// and valid, else the built-in fallback (the rescue). The
/// blob's validation is the same as `manifest-gen`'s, so a
/// hand-built blob cannot smuggle a bad service in.
pub fn load_manifest() -> (Manifest, bool) {
    if !MANIFEST_BLOB.is_empty() {
        match postcard::from_bytes::<Manifest>(MANIFEST_BLOB) {
            Ok(m) => match m.validate() {
                Ok(()) => return (m, true),
                Err(e) => {
                    rt::print(&format!("init: manifest invalid ({}); using built-in\n", e));
                }
            },
            Err(_) => {
                rt::print("init: manifest blob does not parse; using built-in\n");
            }
        }
    } else {
        rt::print("init: no manifest blob; using built-in service list\n");
    }
    (builtin_manifest(), false)
}

/// The built-in fallback manifest (the rescue): the same six
/// services `services.toml` declares, in the same order. The
/// shell is the rescue shell — it still starts, so the user
/// can type. (`net` was missing here from M8 until
/// 2026-12-26: the fallback silently diverged from
/// services.toml while the comment and test name claimed
/// they matched.)
pub fn builtin_manifest() -> Manifest {
    let mut m = Manifest::default();
    let seat = Service {
        name: "seat".into(),
        exec: "seat".into(),
        args: vec![],
        restart: Restart::Always,
        capabilities: vec![],
        after: vec![],
        wants: vec![],
    };
    let compositor = Service {
        name: "compositor".into(),
        exec: "compositor".into(),
        args: vec![],
        restart: Restart::Always,
        capabilities: vec![],
        after: vec!["seat".into()],
        wants: vec![],
    };
    let terminal = Service {
        name: "terminal".into(),
        exec: "terminal".into(),
        args: vec![],
        restart: Restart::Always,
        capabilities: vec![],
        after: vec!["seat".into()],
        wants: vec![],
    };
    let sh = Service {
        name: "sh".into(),
        exec: "sh".into(),
        args: vec![],
        restart: Restart::Always,
        capabilities: vec![],
        after: vec!["seat".into()],
        wants: vec![],
    };
    let hello = Service {
        name: "hello".into(),
        exec: "hello".into(),
        args: vec![],
        restart: Restart::OnFailure,
        capabilities: vec![],
        after: vec![],
        wants: vec![],
    };
    let net = Service {
        name: "net".into(),
        exec: "net".into(),
        args: vec![],
        restart: Restart::Always,
        capabilities: vec![],
        after: vec![],
        wants: vec![],
    };
    m.services = alloc::vec![seat, compositor, terminal, sh, hello, net];
    m
}

/// PID 1's main: load the manifest, print the service list,
/// supervise forever.
pub fn main() -> i32 {
    rt::print("init: RustV init (M6, manifest-driven)\n");
    let (manifest, from_blob) = load_manifest();
    rt::print(&format!(
        "init: manifest {} ({} services)\n",
        if from_blob { "services.toml" } else { "built-in" },
        manifest.services.len()
    ));
    for s in &manifest.services {
        rt::print(&format!(
            "init: service '{}' exec '{}' restart {:?}\n",
            s.name, s.exec, s.restart
        ));
    }
    let mut init = Init::new(manifest);
    init.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    fn manifest_with(names: &[&str]) -> Manifest {
        let mut m = Manifest::default();
        for n in names {
            m.services.push(Service {
                name: (*n).into(),
                exec: (*n).into(),
                args: vec![],
                restart: Restart::Always,
                capabilities: vec![],
                after: vec![],
                wants: vec![],
            });
        }
        m
    }

    #[test]
    fn next_wake_is_earliest_deadline_capped_at_heartbeat() {
        let mut init = Init::new(manifest_with(&["sh", "net"]));
        // Nothing pending: the heartbeat cap.
        assert_eq!(init.next_wake(10_000), 10_000 + HEARTBEAT_MS);
        // A restart backoff inside the heartbeat wins.
        init.services[0].spawn_at = 10_400;
        assert_eq!(init.next_wake(10_000), 10_400);
        // An earlier after-timeout wins over the backoff.
        init.services[1].wait_until = 10_200;
        assert_eq!(init.next_wake(10_000), 10_200);
        // Past deadlines do not pull the wake into the past
        // (spawn_due already handled them this pass).
        init.services[0].spawn_at = 9_000;
        init.services[1].wait_until = 9_500;
        assert_eq!(init.next_wake(10_000), 10_000 + HEARTBEAT_MS);
        // Running / stopped services impose no deadline.
        init.services[0].state = SvcState::Running;
        init.services[0].spawn_at = 10_100;
        init.services[1].stopped = true;
        init.services[1].wait_until = 10_050;
        assert_eq!(init.next_wake(10_000), 10_000 + HEARTBEAT_MS);
        // A deadline beyond the heartbeat is capped.
        init.services[0].state = SvcState::Starting;
        init.services[0].spawn_at = 99_000;
        assert_eq!(init.next_wake(10_000), 10_000 + HEARTBEAT_MS);
    }

    #[test]
    fn parse_exit_reads_kernel_notifications() {
        assert_eq!(parse_exit(b"exit 5 0"), Some((5, 0)));
        assert_eq!(parse_exit(b"exit 7 137"), Some((7, 137)));
        assert_eq!(parse_exit(b"exit 5"), None);
        assert_eq!(parse_exit(b"hello"), None);
        assert_eq!(parse_exit(b"exit x 0"), None);
        // Strict arity: a trailing word is not a kernel
        // notification, however plausible the head looks.
        assert_eq!(parse_exit(b"exit 5 0 extra"), None);
        assert_eq!(parse_exit(b"exit 5 0 0"), None);
        // Negative codes stay readable (signal-style exits
        // and the -1 "never exited" sentinel shape).
        assert_eq!(parse_exit(b"exit 5 -1"), Some((5, -1)));
    }

    #[test]
    fn builtin_manifest_matches_services_toml() {
        let m = builtin_manifest();
        assert!(m.validate().is_ok());
        // Same six services, same order, as services.toml.
        let names: Vec<&str> = m.services.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["seat", "compositor", "terminal", "sh", "hello", "net"]
        );
        assert_eq!(m.services[1].after, vec!["seat".to_string()]);
        assert_eq!(m.services[4].restart, Restart::OnFailure);
        assert_eq!(m.services[5].restart, Restart::Always);
    }

    #[test]
    fn on_exit_matches_by_pid_not_by_name() {
        let mut init = Init::new(manifest_with(&["sh"]));
        // Simulate a running sh at pid 4.
        init.services[0].state = SvcState::Running;
        init.services[0].pid = 4;
        // A stale exit for an old pid 9 is ignored.
        init.on_exit(9, 0);
        assert_eq!(init.services[0].state, SvcState::Running);
        // The real exit restarts it (Always).
        init.on_exit(4, 1);
        assert_eq!(init.services[0].state, SvcState::Starting);
        assert_eq!(init.services[0].restarts, 1);
        assert_eq!(init.services[0].last_exit, 1);
    }

    #[test]
    fn on_exit_clean_exit_under_on_failure_stays_stopped() {
        let mut m = manifest_with(&["hello"]);
        m.services[0].restart = Restart::OnFailure;
        let mut init = Init::new(m);
        init.services[0].state = SvcState::Running;
        init.services[0].pid = 5;
        init.on_exit(5, 0);
        assert_eq!(init.services[0].state, SvcState::Stopped);
        assert_eq!(init.services[0].restarts, 0);
    }

    #[test]
    fn on_exit_manual_stop_is_never_respawned() {
        let mut init = Init::new(manifest_with(&["sh"]));
        init.services[0].state = SvcState::Running;
        init.services[0].pid = 4;
        init.services[0].stopped = true;
        init.services[0].state = SvcState::Stopped;
        init.on_exit(4, EXIT_KILLED);
        assert_eq!(init.services[0].state, SvcState::Stopped);
        assert_eq!(init.services[0].restarts, 0, "a manual stop is not a restart");
    }

    #[test]
    fn on_exit_restart_flag_respawns_instead_of_stopping() {
        let mut init = Init::new(manifest_with(&["sh"]));
        init.services[0].state = SvcState::Running;
        init.services[0].pid = 4;
        init.services[0].restarting = true;
        init.on_exit(4, EXIT_KILLED);
        assert_eq!(init.services[0].state, SvcState::Starting);
        assert_eq!(init.services[0].restarts, 1);
        assert!(!init.services[0].restarting);
    }
}
