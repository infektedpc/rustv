//! Syscall dispatch (M3).
//!
//! Syscall numbers match the old tree (`rustv-syscall`) where
//! they exist, so the existing userspace programs keep working:
//! YIELD is 24, GETPID 39, SPAWN 57, EXIT 60, UPTIME 1000, and
//! the mailbox calls 1001–1003. The return convention is the
//! old tree's: `a0` holds the result, or a negative errno.
//!
//! The dispatcher runs in trap context with SIE off (rule 1),
//! so it can touch the scheduler and the mailboxes without
//! locking and without a timer preempting it mid-syscall. User
//! buffers are validated against the *calling* task's regions
//! before a single byte is touched (`Task::buffer_ok`), and the
//! kernel reads/writes them directly — `sstatus.SUM` is set at
//! boot and preserved in the user entry `sstatus`, so the
//! hardware allows it.
//!
//! Blocking: `msg_recv` on an empty mailbox marks the task
//! `BlockedRecv` and switches away. The sender only pushes the
//! message and unblocks the task; the receiver completes its
//! own `recv` from the mailbox when it resumes (it loops back
//! and delivers). The sender never writes the receiver's frame.
//! A message larger than the receiver's buffer is rejected with
//! `-EINVAL` and stays queued (the old tree's rule).

extern crate alloc;

use alloc::vec::Vec;

use crate::devices;
use crate::fs;
use crate::ipc::{self, DeliverErr};
use crate::netstack;
use crate::stack::{ip_from_user, ip_to_user, NetStatus, DNS_NAME_MAX};
use crate::surfaces;
use crate::tasks::{self, TaskState, MAILBOX_CAP, MAILBOX_MSG_MAX};
use crate::vinput::{self, INPUT_EVENT_LEN};
use crate::{input, timer};
use rustv_hal::trap::TrapFrame;

/// Syscall numbers (old tree: `rustv-syscall`).
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_YIELD: u64 = 24;
pub const SYS_GETPID: u64 = 39;
pub const SYS_SPAWN: u64 = 57;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAIT: u64 = 61;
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
/// M6 (R4): blocking recv returning the stamped `MailboxMsg`
/// envelope (sender pid + sender caps + payload).
pub const SYS_MSG_RECV_STAMPED: u64 = 1013;
/// M6 (R4): non-blocking stamped recv.
pub const SYS_MSG_TRY_RECV_STAMPED: u64 = 1014;
/// M6 (R2): register an alias for the caller's pid.
pub const SYS_REGISTER_NAME: u64 = 1015;
/// M6 (R2): resolve a name to a pid (alias registry, then the
/// global task directory).
pub const SYS_LOOKUP_NAME: u64 = 1016;
/// M6 (R3): spawn with initial capability bits.
pub const SYS_SPAWN_CAPS: u64 = 1017;
/// M6 (R3): grant a derived handle (by pid, or pending by
/// name when the pid is 0).
pub const SYS_HANDLE_GRANT: u64 = 1018;
/// M6 (R3): bump the session generation (revoke derived
/// handles of the old generation).
pub const SYS_SESSION_SWITCH: u64 = 1019;
/// M6: terminate another task (the `initctl stop` primitive).
/// The victim is marked dying and its own hart terminates it
/// at the next scheduling point (see `tasks::schedule`).
/// Only PID 1 and `InitControl` holders may call it.
pub const SYS_TERMINATE: u64 = 1020;
/// M8 (net): fill the caller's `NetStatus` (28 bytes).
pub const SYS_NET_STATUS: u64 = 1021;
/// M8 (net): start an ICMP echo to an IPv4 address.
pub const SYS_NET_PING: u64 = 1022;
/// M8 (net): poll the ping in flight.
pub const SYS_NET_PING_POLL: u64 = 1023;
/// Net (2026-12-27): start a DNS A-record query for a name
/// (name_ptr, name_len, timeout_ms) to the lease's DNS server.
pub const SYS_NET_DNS: u64 = 1024;
/// Net (2026-12-27): poll the DNS query in flight; a
/// resolved address returns in userspace order.
pub const SYS_NET_DNS_POLL: u64 = 1025;
/// Timed wait (2026-12-29): block until an uptime-ms
/// deadline (`SYS_UPTIME` clock), woken early by a mailbox
/// delivery or termination. The init poll loop's wait.
pub const SYS_SLEEP_UNTIL: u64 = 1026;
/// Input wait (2026-12-29): block until a deliverable input
/// event, an uptime-ms deadline, a mailbox delivery, or
/// termination — the compositor/terminal/shell idle wait
/// that replaces their yield-poll. Flag bit 0 also wakes on
/// pending UART stdin bytes (the shell).
pub const SYS_INPUT_WAIT: u64 = 1027;
/// `input_wait` flag: also wake on pending stdin bytes.
pub const INPUT_WAIT_STDIN: u64 = 1;

/// errno values returned as negative `a0` (old tree's numbers).
pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const ESRCH: i64 = 3;
pub const E2BIG: i64 = 7;
pub const EBADF: i64 = 9;
pub const ECHILD: i64 = 10;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EFAULT: i64 = 14;
pub const EBUSY: i64 = 16;
pub const EEXIST: i64 = 17;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const EFBIG: i64 = 27;
pub const ENOSPC: i64 = 28;
pub const ENOSYS: i64 = 38;
pub const EIO: i64 = 5;
/// M8 (net): no such device.
pub const ENODEV: i64 = 19;
/// M8 (net): cannot assign the requested address (no lease).
pub const EADDRNOTAVAIL: i64 = 99;
/// M8 (net): network is unreachable (off-link, no gateway).
pub const ENETUNREACH: i64 = 101;
/// M8 (net): connection timed out (ping reply).
pub const ETIMEDOUT: i64 = 110;
/// Net: connection refused (ICMP port unreachable quoting
/// our DNS query, 2026-12-30).
pub const ECONNREFUSED: i64 = 111;
/// M8 (net): no route to host (ARP resolution failed).
pub const EHOSTUNREACH: i64 = 113;

/// Maximum bytes one file `read`/`write` call moves. The fs
/// layer streams from the fd's offset, and the libc loops on
/// short reads/writes, so a cap bounds the time one syscall can
/// spend copying without changing any result.
pub const FS_IO_MAX: usize = 4096;

/// Init's pid: the first userspace task the boot loader creates
/// (see `userspace::load_init`). Exit notifications go here.
pub const INIT_PID: u32 = tasks::FIRST_USER_PID;

/// Maximum bytes one `write()` call emits. A longer write is a
/// short write — the libc loops (its `write_all` retries the
/// remainder). Capping the call bounds the time one syscall can
/// spin on the UART (115200 baud is ~87 µs a byte).
pub const WRITE_MAX: usize = 1024;

/// Set the syscall's return value (`a0`).
fn set_ret(frame: &mut TrapFrame, v: i64) {
    frame.regs[10] = v as u64;
}

/// Advance `sepc` past the `ecall` instruction (4 bytes).
fn advance(frame: &mut TrapFrame) {
    frame.sepc += 4;
}

/// The pid of the task that issued this syscall. A syscall with
/// no current task is a kernel bug (the idle loop never ecalls),
/// so this panics rather than guessing.
fn current_pid(hart: usize) -> u32 {
    tasks::scheduler(hart)
        .current
        .expect("syscall with no current task")
}

/// Dispatch one ecall from U-mode. Returns normally for
/// syscalls that complete in this trap (the trap handler then
/// `sret`s back into the task); never returns for YIELD when a
/// switch happens, for a blocking `msg_recv`, or for EXIT and
/// faults (those switch away via `schedule` / `exit_to`).
pub fn handle_ecall(frame: &mut TrapFrame, hart: usize) {
    let nr = frame.regs[17]; // a7
    let a0 = frame.regs[10];
    let a1 = frame.regs[11];
    let a2 = frame.regs[12];
    // M6 syscalls take up to five args (HANDLE_GRANT); the
    // old three-arg path is untouched.
    let a3 = frame.regs[13];
    let a4 = frame.regs[14];
    let _a5 = frame.regs[15];
    match nr {
        SYS_YIELD => {
            set_ret(frame, 0);
            advance(frame);
            tasks::yield_current(hart);
        }
        SYS_GETPID => {
            set_ret(frame, current_pid(hart) as i64);
            advance(frame);
        }
        SYS_UPTIME => {
            set_ret(frame, timer::ticks_to_ms(timer::ticks()) as i64);
            advance(frame);
        }
        SYS_EXIT => {
            // Never returns: the task is moved to the dead list,
            // init is notified, and the next task is entered.
            terminate_current(hart, a0 as i32);
        }
        SYS_READ => do_read(frame, hart, a0, a1 as usize, a2 as usize),
        SYS_WRITE => do_write(frame, hart, a0, a1 as usize, a2 as usize),
        SYS_OPEN => do_open(frame, hart, a0 as usize, a1 as u32),
        SYS_CLOSE => do_close(frame, hart, a0),
        SYS_INPUT_POLL => do_input_poll(frame, hart, a0 as usize, a1 as usize),
        SYS_FB_TAKEOVER => do_fb_takeover(frame, hart),
        SYS_FB_BLIT => do_fb_blit(frame, hart, a0 as usize, a1 as usize, a2),
        SYS_SURFACE_SUBMIT => do_surface_submit(frame, hart, a0 as u32, a1, a2 as usize),
        SYS_SURFACE_DESTROY => do_surface_destroy(frame, hart, a0 as u32),
        SYS_SURFACE_READ => do_surface_read(frame, hart, a0 as u32, a1 as usize, a2 as usize),
        SYS_FOCUS_SET => do_focus_set(frame, hart, a0 as u32),
        SYS_TASK_LIST => do_task_list(frame, hart, a0 as usize, a1 as usize),
        SYS_SPAWN => do_spawn(frame, hart, a0 as usize),
        SYS_MSG_SEND => do_msg_send(frame, hart, a0 as u32, a1 as usize, a2 as usize),
        // NB: msg_recv/try_recv take (buf, len) in a0/a1 — NOT
        // a1/a2. The libc calls raw(SYS_MSG_RECV, ptr, len, 0),
        // so a0 is the buffer and a1 its length. Passing (a1, a2)
        // here made every queued message "too big" for a
        // 0-length buffer and init spun on EINVAL (caught by
        // the M3 boot gate, 2026-12-08).
        SYS_MSG_RECV => do_msg_recv(frame, hart, a0 as usize, a1 as usize, true, false),
        SYS_MSG_TRY_RECV => do_msg_recv(frame, hart, a0 as usize, a1 as usize, false, false),
        SYS_MSG_RECV_STAMPED => {
            do_msg_recv(frame, hart, a0 as usize, a1 as usize, true, true)
        }
        SYS_MSG_TRY_RECV_STAMPED => {
            do_msg_recv(frame, hart, a0 as usize, a1 as usize, false, true)
        }
        SYS_REGISTER_NAME => {
            do_register_name(frame, hart, a0 as usize, a1 as usize)
        }
        SYS_LOOKUP_NAME => do_lookup_name(frame, hart, a0 as usize, a1 as usize),
        SYS_SPAWN_CAPS => do_spawn_caps(frame, hart, a0 as usize, a1 as u32),
        SYS_HANDLE_GRANT => do_handle_grant(
            frame,
            hart,
            a0 as u32,
            a1 as usize,
            a2 as usize,
            a3 as u8,
            a4 as u8,
        ),
        SYS_SESSION_SWITCH => do_session_switch(frame, hart),
        SYS_TERMINATE => do_terminate(frame, hart, a0 as u32),
        SYS_NET_STATUS => do_net_status(frame, hart, a0 as usize),
        SYS_NET_PING => do_net_ping(frame, a0 as u32, a1 as u32),
        SYS_NET_PING_POLL => do_net_ping_poll(frame),
        SYS_NET_DNS => do_net_dns(frame, hart, a0 as usize, a1 as usize, a2 as u32),
        SYS_NET_DNS_POLL => do_net_dns_poll(frame),
        SYS_SLEEP_UNTIL => do_sleep_until(frame, hart, a0),
        SYS_INPUT_WAIT => do_input_wait(frame, hart, a0, a1),
        SYS_PING => {
            set_ret(frame, 0);
            advance(frame);
        }
        SYS_WAIT => {
            // No child tracking in M3 (init does not use wait).
            set_ret(frame, -ECHILD);
            advance(frame);
        }
        _ => {
            set_ret(frame, -ENOSYS);
            advance(frame);
        }
    }
}

/// `read(fd, buf, len)`. Fd 0 is stdin (the UART input
/// queue); fds 3 and up are open files (the fs layer streams
/// from the fd's offset). Non-blocking: an empty queue is
/// `-EAGAIN` (the shell polls and yields). A file read moves at
/// most `FS_IO_MAX` bytes per call.
fn do_read(frame: &mut TrapFrame, hart: usize, fd: u64, buf: usize, len: usize) {
    if fd == 0 {
        do_read_stdin(frame, hart, buf, len);
        return;
    }
    if fd < 3 {
        set_ret(frame, -EBADF);
        advance(frame);
        return;
    }
    if len == 0 {
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    let n = len.min(FS_IO_MAX);
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, n),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+n) against this task's
    // regions, and SUM is set (see `rustv_hal::user`).
    let slice = rustv_hal::user::user_slice_mut(buf, n);
    let pid = current_pid(hart);
    let s = tasks::scheduler(hart);
    let Some(t) = s.task_mut(pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    let Some(file) = t.fds.get_mut(fd as usize).and_then(|f| f.as_mut()) else {
        set_ret(frame, -EBADF);
        advance(frame);
        return;
    };
    match fs::fs_read(file, slice) {
        Ok(read) => set_ret(frame, read as i64),
        Err(e) => set_ret(frame, e),
    }
    advance(frame);
}

/// `read(0, buf, len)`: the UART input queue, non-blocking.
fn do_read_stdin(frame: &mut TrapFrame, hart: usize, buf: usize, len: usize) {
    if len == 0 {
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let mut n = 0usize;
    while n < len {
        match input::pop_byte() {
            Some(b) => {
                // `buffer_ok` validated [buf, buf+len) against
                // this task's regions, and SUM is set.
                rustv_hal::user::write_user_byte(buf + n, b);
                n += 1;
            }
            None => break,
        }
    }
    if n == 0 {
        set_ret(frame, -EAGAIN);
    } else {
        set_ret(frame, n as i64);
    }
    advance(frame);
}

/// `write(fd, buf, len)`. Fds 1 and 2 are stdout/stderr (both
/// the UART); fds 3 and up are open files (the fs layer writes
/// at the fd's offset and flushes before returning). Writes at
/// most `WRITE_MAX` bytes to the UART, or `FS_IO_MAX` bytes to
/// a file, per call; a longer write is a short write and the
/// caller retries.
fn do_write(frame: &mut TrapFrame, hart: usize, fd: u64, buf: usize, len: usize) {
    if fd == 1 || fd == 2 {
        do_write_uart(frame, hart, buf, len);
        return;
    }
    if fd < 3 {
        set_ret(frame, -EBADF);
        advance(frame);
        return;
    }
    if len == 0 {
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    let n = len.min(FS_IO_MAX);
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, n),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+n); SUM is set (see
    // `rustv_hal::user`).
    let slice = rustv_hal::user::user_slice(buf, n);
    let pid = current_pid(hart);
    let s = tasks::scheduler(hart);
    let Some(t) = s.task_mut(pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    let Some(file) = t.fds.get_mut(fd as usize).and_then(|f| f.as_mut()) else {
        set_ret(frame, -EBADF);
        advance(frame);
        return;
    };
    match fs::fs_write(file, slice) {
        Ok(written) => set_ret(frame, written as i64),
        Err(e) => set_ret(frame, e),
    }
    advance(frame);
}

/// `write(1|2, buf, len)`: the UART, at most `WRITE_MAX` bytes.
fn do_write_uart(frame: &mut TrapFrame, hart: usize, buf: usize, len: usize) {
    if len == 0 {
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let n = len.min(WRITE_MAX);
    // `buffer_ok` validated [buf, buf+n); SUM is set (see
    // `rustv_hal::user`). The whole write goes out under the
    // print lock so two tasks on different harts cannot
    // interleave byte-by-byte.
    let bytes = rustv_hal::user::user_slice(buf, n);
    rustv_hal::uart::write_bytes(bytes);
    set_ret(frame, n as i64);
    advance(frame);
}

/// `open(path, flags)`: resolve the path through the fs layer
/// and put the open file in the lowest free fd slot (from 3 up).
/// Returns the fd, or a negative errno.
fn do_open(frame: &mut TrapFrame, hart: usize, path_ptr: usize, flags: u32) {
    // Read the path out of user memory (at most 255 bytes + NUL).
    let mut path = [0u8; 256];
    let mut plen = 0usize;
    loop {
        if plen >= 255 {
            set_ret(frame, -E2BIG);
            advance(frame);
            return;
        }
        let ok = {
            let s = tasks::scheduler(hart);
            match s.task(current_pid(hart)) {
                Some(t) => t.buffer_ok(path_ptr + plen, 1),
                None => false,
            }
        };
        if !ok {
            set_ret(frame, -EINVAL);
            advance(frame);
            return;
        }
        // The byte was validated above; SUM is set (see
        // `rustv_hal::user`).
        let b = rustv_hal::user::read_user_byte(path_ptr + plen);
        if b == 0 {
            break;
        }
        path[plen] = b;
        plen += 1;
    }
    let name = match core::str::from_utf8(&path[..plen]) {
        Ok(s) => s,
        Err(_) => {
            set_ret(frame, -EINVAL);
            advance(frame);
            return;
        }
    };
    let file = match fs::fs_open(name, flags) {
        Ok(f) => f,
        Err(e) => {
            set_ret(frame, e);
            advance(frame);
            return;
        }
    };
    let pid = current_pid(hart);
    let s = tasks::scheduler(hart);
    let Some(t) = s.task_mut(pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    // Lowest free slot from 3 up (0/1/2 are the stdio streams).
    match t.fds.iter().skip(3).position(|f| f.is_none()) {
        Some(i) => {
            let fd = i + 3;
            t.fds[fd] = Some(file);
            set_ret(frame, fd as i64);
        }
        None => set_ret(frame, -ENOMEM),
    }
    advance(frame);
}

/// `close(fd)`: free the fd slot. Fds 0/1/2 are never in the
/// table, so closing one is `-EBADF`, like an unopened fd.
fn do_close(frame: &mut TrapFrame, hart: usize, fd: u64) {
    if fd < 3 || fd as usize >= tasks::MAX_FDS {
        set_ret(frame, -EBADF);
        advance(frame);
        return;
    }
    let pid = current_pid(hart);
    let s = tasks::scheduler(hart);
    let Some(t) = s.task_mut(pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    match t.fds[fd as usize].take() {
        Some(file) => {
            fs::fs_close(file);
            set_ret(frame, 0);
        }
        None => set_ret(frame, -EBADF),
    }
    advance(frame);
}

/// `input_poll(buf, len)`: drain the input devices, then copy
/// one queued event (12 bytes) into `buf` and return 1, or
/// `-EAGAIN` when the queue is empty (or holds nothing this
/// caller may take — the routing in `vinput` never consumes
/// another task's input). A buffer shorter than one event is
/// `-EINVAL` (checked before the pointer is read, so a short
/// buffer never dereferences anything); a bad pointer is
/// `-EFAULT`.
fn do_input_poll(frame: &mut TrapFrame, hart: usize, buf: usize, len: usize) {
    if len < INPUT_EVENT_LEN {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    // M6 (R3): input events need a live INPUT READ handle.
    // A task without one — hello, or a compositor after a
    // session switch revoked it — gets -EPERM, not events.
    // The seat grants INPUT READ to the shell, the compositor
    // and the terminal at spawn.
    {
        use crate::handles::*;
        let handles = current_handles(hart);
        if !has_right(&handles, OBJ_INPUT, RIGHT_READ, session_generation()) {
            set_ret(frame, -EPERM);
            advance(frame);
            return;
        }
    }
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // Drain the devices first (a cheap, non-blocking drain
    // that covers a device whose IRQ was missed).
    devices::drain_input();
    let pid = current_pid(hart);
    match vinput::poll(pid) {
        Some(ev) => {
            // `buffer_ok` validated [buf, buf+len); SUM is set
            // (see `rustv_hal::user`); `len >= 12` was checked
            // above. Bytes 6..8 keep the caller's old contents
            // (the event has no field there), exactly as the
            // old per-field writes left them.
            rustv_hal::user::write_user_u16(buf, ev.kind);
            rustv_hal::user::write_user_u16(buf + 2, ev.ev_type);
            rustv_hal::user::write_user_u16(buf + 4, ev.code);
            rustv_hal::user::write_user_u32(buf + 8, ev.value as u32);
            set_ret(frame, 1);
        }
        None => set_ret(frame, -EAGAIN),
    }
    advance(frame);
}

/// `fb_takeover()`: register the caller as the compositor. 0 on
/// success (including an idempotent re-takeover), `-EBUSY` for
/// a second compositor, `-ENOSYS` with no display. M6 (R3):
/// also `-EPERM` without a live GPU READ|WRITE handle — the
/// seat hands that handle to the compositor at spawn, so a
/// stray task can never grab the display.
fn do_fb_takeover(frame: &mut TrapFrame, hart: usize) {
    {
        use crate::handles::*;
        let handles = current_handles(hart);
        if !has_right(
            &handles,
            OBJ_GPU,
            RIGHT_READ | RIGHT_WRITE,
            session_generation(),
        ) {
            set_ret(frame, -EPERM);
            advance(frame);
            return;
        }
    }
    let pid = current_pid(hart);
    match surfaces::fb_takeover(pid) {
        Ok(()) => set_ret(frame, 0),
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `fb_blit(buf, len, packed_rect)`: copy the rect into the
/// kernel framebuffer at (x, y) and flush it. The geometry cap
/// is checked before the pointer is read, so an oversize rect
/// never dereferences anything; a buffer shorter than `w*h*4`
/// is `-EINVAL`, a bad pointer `-EFAULT`, a non-compositor
/// `-EPERM`, no display `-ENOSYS`. The cap is the display's
/// pixel count (`devices::blit_max_pixels`, M7), not a magic
/// constant.
fn do_fb_blit(frame: &mut TrapFrame, hart: usize, buf: usize, len: usize, packed: u64) {
    let (_x, _y, w, h) = surfaces::unpack_blit_rect(packed);
    if w == 0 || h == 0 {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    if (w as u64) * (h as u64) > crate::devices::blit_max_pixels() {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let need = (w as usize) * (h as usize) * 4;
    if len < need {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+len); SUM is set (see
    // `rustv_hal::user`).
    let pixels = rustv_hal::user::user_slice(buf, need);
    let pid = current_pid(hart);
    match surfaces::fb_blit(pid, pixels, packed) {
        Ok(()) => set_ret(frame, 0),
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `surface_submit(id, packed_geom, buf)`: id 0 allocates a new
/// surface and returns its id; otherwise it updates the
/// caller's own surface. The geometry is checked before the
/// pointer is read, so an oversize submit never dereferences
/// anything; a bad pointer is `-EFAULT`.
fn do_surface_submit(
    frame: &mut TrapFrame,
    hart: usize,
    id: u32,
    packed_geom: u64,
    buf: usize,
) {
    let (_x, _y, w, h, _z) = surfaces::unpack_surface_geom(packed_geom);
    if w == 0 || h == 0 {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    if w > surfaces::MAX_SURFACE_W || h > surfaces::MAX_SURFACE_H {
        set_ret(frame, -EFBIG);
        advance(frame);
        return;
    }
    let need = (w as usize) * (h as usize) * 4;
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, need),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+need); SUM is set (see
    // `rustv_hal::user`).
    let pixels = rustv_hal::user::user_slice(buf, need);
    let pid = current_pid(hart);
    match surfaces::surface_submit(pid, id, packed_geom, pixels) {
        Ok(new_id) => set_ret(frame, new_id as i64),
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `surface_destroy(id)`: destroy the caller's own surface. 0,
/// or `-ESRCH` for an unknown id, `-EPERM` for another task's.
fn do_surface_destroy(frame: &mut TrapFrame, hart: usize, id: u32) {
    let pid = current_pid(hart);
    match surfaces::surface_destroy(pid, id) {
        Ok(()) => set_ret(frame, 0),
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `surface_read(id, buf, len)`: copy one surface's header plus
/// pixels into `buf` and return the bytes written — or, for a
/// zero-length buffer (the probe), the total bytes the surface
/// needs without copying. A buffer shorter than the surface is
/// `-EINVAL`, an unknown id `-ESRCH`, a non-compositor `-EPERM`.
fn do_surface_read(frame: &mut TrapFrame, hart: usize, id: u32, buf: usize, len: usize) {
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+len); SUM is set (see
    // `rustv_hal::user`).
    let slice = rustv_hal::user::user_slice_mut(buf, len);
    let pid = current_pid(hart);
    match surfaces::surface_read(pid, id, slice) {
        Ok(n) => set_ret(frame, n as i64),
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `focus_set(pid)`: 0 clears the focus (keyboard delivery goes
/// back to any poller); any other pid must be a live task on any
/// hart (`-ESRCH` otherwise — a focus that points at nothing is
/// never stored). M6 (R3): also `-EPERM` without a live INPUT
/// READ handle — only the seat's input holder (the
/// compositor) steers focus.
fn do_focus_set(frame: &mut TrapFrame, hart: usize, pid: u32) {
    {
        use crate::handles::*;
        let handles = current_handles(hart);
        if !has_right(&handles, OBJ_INPUT, RIGHT_READ, session_generation()) {
            set_ret(frame, -EPERM);
            advance(frame);
            return;
        }
    }
    let _ = hart;
    match surfaces::focus_set(pid) {
        Ok(()) => set_ret(frame, 0),
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `task_list(buf, len)`: fill `buf` with `TaskInfo` entries
/// (one per live userspace task, pid order) and return how many
/// bytes were written — a buffer holding no whole entry returns
/// 0, never an error. A bad pointer is `-EFAULT`.
fn do_task_list(frame: &mut TrapFrame, hart: usize, buf: usize, len: usize) {
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+len); SUM is set (see
    // `rustv_hal::user`).
    let slice = rustv_hal::user::user_slice_mut(buf, len);
    let n = surfaces::task_list(slice);
    set_ret(frame, n as i64);
    advance(frame);
}

/// `net_status(buf)`: fill the caller's `NetStatus` (28
/// bytes, M8). `-ENODEV` with no net device, `-EFAULT` for a
/// bad buffer.
fn do_net_status(frame: &mut TrapFrame, hart: usize, buf: usize) {
    use core::mem::size_of;
    let st = match netstack::status() {
        Ok(s) => s,
        Err(e) => {
            set_ret(frame, e);
            advance(frame);
            return;
        }
    };
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, size_of::<NetStatus>()),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EFAULT);
        advance(frame);
        return;
    }
    // `buffer_ok` validated [buf, buf+28); SUM is set (see
    // `rustv_hal::user`).
    let slice = rustv_hal::user::user_slice_mut(buf, size_of::<NetStatus>());
    slice.copy_from_slice(&st.to_bytes());
    set_ret(frame, 0);
    advance(frame);
}

/// `net_ping(ip, timeout_ms)`: start an ICMP echo (M8).
/// `ip` is userspace order (first octet high, as the shell's
/// `parse_ip` produces); converted to kernel order here, at
/// the seam (see `stack::ip_to_user`). Returns 0 when under
/// way, a negative errno otherwise (no device, no lease,
/// busy, off-link with no gateway — see `NetStack::ping_start`).
fn do_net_ping(frame: &mut TrapFrame, ip: u32, timeout_ms: u32) {
    set_ret(frame, netstack::ping_start(ip_from_user(ip), timeout_ms));
    advance(frame);
}

/// `net_ping_poll()`: the ping in flight (M8). `-EAGAIN`
/// while it runs, the round-trip in ms when the reply
/// arrived, a negative errno when it failed, `-EINVAL` when
/// no ping has ever started.
fn do_net_ping_poll(frame: &mut TrapFrame) {
    set_ret(frame, netstack::ping_poll());
    advance(frame);
}

/// `net_dns(name_ptr, name_len, timeout_ms)`: start a DNS
/// A-record query (2026-12-27). The name is copied in and
/// validated by the stack; `-EINVAL` for a bad buffer, bad
/// UTF-8, or a name we will not put on the wire.
fn do_net_dns(
    frame: &mut TrapFrame,
    hart: usize,
    name_ptr: usize,
    name_len: usize,
    timeout_ms: u32,
) {
    let Some(bytes) = read_user_bytes(hart, name_ptr, name_len, DNS_NAME_MAX + 1)
    else {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    };
    let Ok(name) = core::str::from_utf8(&bytes) else {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    };
    set_ret(frame, netstack::dns_start(name, timeout_ms));
    advance(frame);
}

/// `net_dns_poll()`: the DNS query in flight
/// (2026-12-27). `-EAGAIN` while it runs, the resolved
/// address in userspace order (first octet high) when the
/// reply arrived, a negative errno when it failed,
/// `-EINVAL` when no query has ever started.
fn do_net_dns_poll(frame: &mut TrapFrame) {
    let r = netstack::dns_poll();
    set_ret(
        frame,
        if r >= 0 {
            ip_to_user(r as u32) as i64
        } else {
            r
        },
    );
    advance(frame);
}

/// `spawn(path)`: load the named program and start it on the
/// least-loaded hart (M5 load balancing — placement happens
/// at spawn; tasks never migrate afterwards). `path` is a
/// NUL-terminated string in user memory (the old tree's v1
/// spawn ignores argv). Returns the new pid, or a negative
/// errno. The target hart gets an IPI so the new task is
/// scheduled promptly instead of waiting up to one tick.
/// With `caps` (the `SYS_SPAWN_CAPS` path) the child also
/// gets the initial capability handles for those bits, on top
/// of the spawn-table defaults for its program.
fn do_spawn(frame: &mut TrapFrame, hart: usize, path_ptr: usize) {
    do_spawn_inner(frame, hart, path_ptr, 0)
}

/// `spawn_caps(path, caps)`: like `spawn`, plus initial
/// capability bits for the child (M6, R3).
fn do_spawn_caps(frame: &mut TrapFrame, hart: usize, path_ptr: usize, caps: u32) {
    do_spawn_inner(frame, hart, path_ptr, caps)
}

fn do_spawn_inner(frame: &mut TrapFrame, hart: usize, path_ptr: usize, caps: u32) {
    // Read the path out of user memory (at most 255 bytes + NUL).
    let mut path = [0u8; 256];
    let mut plen = 0usize;
    loop {
        if plen >= 255 {
            set_ret(frame, -E2BIG);
            advance(frame);
            return;
        }
        let ok = {
            let s = tasks::scheduler(hart);
            match s.task(current_pid(hart)) {
                Some(t) => t.buffer_ok(path_ptr + plen, 1),
                None => false,
            }
        };
        if !ok {
            set_ret(frame, -EINVAL);
            advance(frame);
            return;
        }
        // The byte was validated above; SUM is set (see
        // `rustv_hal::user`).
        let b = rustv_hal::user::read_user_byte(path_ptr + plen);
        if b == 0 {
            break;
        }
        path[plen] = b;
        plen += 1;
    }
    let name = match core::str::from_utf8(&path[..plen]) {
        Ok(s) => s,
        Err(_) => {
            set_ret(frame, -EINVAL);
            advance(frame);
            return;
        }
    };
    let target = tasks::balance_hart(hart);
    match crate::userspace::spawn_with_caps(name, caps, target) {
        Ok(pid) => {
            set_ret(frame, pid as i64);
            // Wake the target hart when it is not this one:
            // the new task is Ready there and should run
            // without waiting for its next timer tick.
            if target != hart {
                crate::smp::send_ipi(target);
            }
        }
        Err(e) => set_ret(frame, -e),
    }
    advance(frame);
}

/// `msg_send(dst, buf, len)`: copy `len` bytes into `dst`'s
/// mailbox. A full mailbox is `-EAGAIN`; an unknown pid is
/// `-ESRCH`. A blocked receiver is woken (it completes its own
/// `recv` from the mailbox when it resumes). M5: the destination
/// may live on another hart — the directory says where, and
/// `ipc::deliver` queues + IPIs when it is remote. The room
/// check reads the destination's atomic mailbox counter (at
/// most one delivery stale); the delivery path re-checks, so a
/// stale read can only delay a message, never overflow the
/// mailbox.
fn do_msg_send(frame: &mut TrapFrame, hart: usize, dst: u32, buf: usize, len: usize) {
    if len == 0 || len > MAILBOX_MSG_MAX {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(buf, len),
            None => false,
        }
    };
    if !ok {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let mut payload = alloc::vec![0u8; len];
    // `buffer_ok` validated the range; SUM is set (see
    // `rustv_hal::user`).
    rustv_hal::user::copy_from_user(&mut payload, buf);
    // M6 (R4): the kernel stamps the envelope — the sender's
    // verified pid and its capability summary, computed from
    // the sender's handle table — onto the message at send
    // time. The sender never touches the stamp.
    let msg = tasks::QueuedMsg::stamped(
        current_pid(hart),
        current_caps(hart),
        payload,
    );
    let Some(dst_hart) = tasks::task_hart(dst) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    if tasks::mailbox_len(dst).unwrap_or(usize::MAX) >= MAILBOX_CAP {
        set_ret(frame, -EAGAIN);
        advance(frame);
        return;
    }
    match ipc::deliver(dst, msg, dst_hart, hart) {
        Ok(n) => set_ret(frame, n as i64),
        Err(DeliverErr::Full) => set_ret(frame, -EAGAIN),
        Err(DeliverErr::Dead) => set_ret(frame, -ESRCH),
    }
    advance(frame);
}

/// The stamped capability summary of the current task (R4):
/// the bits the kernel stamps on every message this task
/// sends. Computed from the task's handle table, never from
/// anything the task claims.
fn current_caps(hart: usize) -> u32 {
    let s = tasks::scheduler(hart);
    match s.task(current_pid(hart)) {
        Some(t) => crate::handles::caps_summary(&t.handles),
        None => 0,
    }
}

/// The current task's handle table (a copy — the caller
/// enforces against it without holding the scheduler).
fn current_handles(
    hart: usize,
) -> [Option<crate::handles::HandleEntry>; crate::handles::MAX_HANDLES] {
    let s = tasks::scheduler(hart);
    match s.task(current_pid(hart)) {
        Some(t) => t.handles,
        None => [None; crate::handles::MAX_HANDLES],
    }
}

/// `msg_recv(buf, len)` / `msg_try_recv(buf, len)`: deliver the
/// oldest queued message into `buf`. When `blocking` and the
/// mailbox is empty, the task blocks and switches away; on
/// resume it loops and delivers. A message larger than `len` is
/// `-EINVAL` and stays queued. A non-blocking empty mailbox is
/// `-EAGAIN`.
///
/// With `stamped` (the `SYS_MSG_RECV_STAMPED` path, M6 R4)
/// the buffer receives the `MailboxMsg` wire envelope instead
/// of the bare payload: `sender_pid` (4 bytes LE),
/// `sender_caps` (4 bytes LE), `len` (1 byte), then the
/// payload — `9 + len` bytes in all. A buffer too small for
/// the envelope is `-EINVAL` and the message stays queued.
/// The raw path is byte-identical to M3–M5 (old programs
/// keep working unchanged).
fn do_msg_recv(
    frame: &mut TrapFrame,
    hart: usize,
    buf: usize,
    len: usize,
    blocking: bool,
    stamped: bool,
) {
    let pid = current_pid(hart);
    loop {
        let blocked_now;
        {
            let s = tasks::scheduler(hart);
            let Some(t) = s.task_mut(pid) else {
                set_ret(frame, -ESRCH);
                advance(frame);
                return;
            };
            if !t.buffer_ok(buf, len) {
                set_ret(frame, -EINVAL);
                advance(frame);
                return;
            }
            match t.mailbox.pop_front() {
                Some(msg)
                    if msg.payload.len() <= len
                        && (!stamped
                            || msg.payload.len() + MAILBOX_MSG_HEADER_LEN <= len) =>
                {
                    let n = if stamped {
                        write_mailbox_envelope(buf, &msg)
                    } else {
                        // `buffer_ok` validated; SUM is set
                        // (see `rustv_hal::user`).
                        rustv_hal::user::copy_to_user(buf, &msg.payload);
                        msg.payload.len()
                    };
                    tasks::note_mailbox_pop(pid);
                    set_ret(frame, n as i64);
                    advance(frame);
                    return;
                }
                Some(msg) => {
                    // Too big for this buffer: keep it queued.
                    t.mailbox.push_front(msg);
                    set_ret(frame, -EINVAL);
                    advance(frame);
                    return;
                }
                None => {
                    if !blocking {
                        set_ret(frame, -EAGAIN);
                        advance(frame);
                        return;
                    }
                    t.state = TaskState::BlockedRecv;
                    blocked_now = true;
                }
            }
        } // scheduler borrow ends before the switch
        if blocked_now {
            tasks::schedule(hart);
            // Resumed: a sender unblocked us and queued a
            // message. Loop and deliver it.
        }
    }
}

/// `sleep_until(deadline_ms)`: block until the uptime-ms
/// deadline (the `SYS_UPTIME` clock), then return 0. A
/// deadline already past returns immediately without
/// blocking. The wait may end EARLY — a mailbox delivery
/// (`ipc::deliver_local`) or a termination wakes the sleeper
/// so it can handle the message / die promptly — so callers
/// loop and re-check their own conditions (init's supervisor
/// loop is the shape). No cap on the deadline: a far-future
/// sleeper is still reachable by message and `terminate`.
/// Wake precision is one timer tick (10 ms): the tick reaches
/// `schedule()` even on an idle hart, and `schedule` wakes
/// expired sleepers before deciding.
fn do_sleep_until(frame: &mut TrapFrame, hart: usize, deadline_ms: u64) {
    let now = timer::ticks_to_ms(timer::ticks());
    if deadline_ms <= now {
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    let pid = current_pid(hart);
    {
        let s = tasks::scheduler(hart);
        let Some(t) = s.task_mut(pid) else {
            set_ret(frame, -ESRCH);
            advance(frame);
            return;
        };
        t.state = TaskState::BlockedSleep;
        t.sleep_until_ms = deadline_ms;
    } // scheduler borrow ends before the switch
    set_ret(frame, 0);
    advance(frame);
    tasks::schedule(hart);
    // Resumed: deadline passed, a message arrived, or we are
    // dying (the next scheduling point terminates us). The
    // return value was set before blocking; nothing to redo.
}

/// `input_wait(deadline_ms, flags)`: block until an input
/// event deliverable to the caller is queued (returns 1,
/// event NOT consumed — `input_poll` takes it), or the
/// uptime-ms deadline passes / a message lands / stdin
/// bytes pend (flag `INPUT_WAIT_STDIN`) / termination
/// (returns 0; callers loop and re-check, the `sleep_until`
/// shape). Already-ready input, queued mail, pending
/// stdin (when flagged), or a past deadline return at once
/// without blocking, so a caller can never sleep through
/// work it already has. Same INPUT READ handle gate as
/// `input_poll` (`-EPERM`); unknown flags are `-EINVAL`.
/// Wake latency: an input IRQ on this hart reschedules
/// immediately (`trap::on_external`); on another hart it
/// only enqueues, and this hart's next timer tick (10 ms)
/// runs the wake check in `schedule` — another hart's
/// scheduler is never touched. Focus/takeover changes and
/// session revokes likewise take effect at the next wake
/// check or the deadline, whichever is first, so callers
/// pass a bounded deadline (their next periodic work, or a
/// heartbeat).
fn do_input_wait(frame: &mut TrapFrame, hart: usize, deadline_ms: u64, flags: u64) {
    if flags & !INPUT_WAIT_STDIN != 0 {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    {
        use crate::handles::*;
        let handles = current_handles(hart);
        if !has_right(&handles, OBJ_INPUT, RIGHT_READ, session_generation()) {
            set_ret(frame, -EPERM);
            advance(frame);
            return;
        }
    }
    // Drain first, like `input_poll`: covers a missed IRQ.
    devices::drain_input();
    let pid = current_pid(hart);
    let want_stdin = flags & INPUT_WAIT_STDIN != 0;
    let mail_queued = tasks::scheduler(hart)
        .task(pid)
        .is_some_and(|t| !t.mailbox.is_empty());
    if vinput::has_deliverable(pid) {
        set_ret(frame, 1);
        advance(frame);
        return;
    }
    if mail_queued
        || (want_stdin && input::pending() > 0)
        || deadline_ms <= timer::ticks_to_ms(timer::ticks())
    {
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    {
        let s = tasks::scheduler(hart);
        let Some(t) = s.task_mut(pid) else {
            set_ret(frame, -ESRCH);
            advance(frame);
            return;
        };
        t.state = TaskState::BlockedInput;
        t.sleep_until_ms = deadline_ms;
        t.input_wait_stdin = want_stdin;
    } // scheduler borrow ends before the switch
    set_ret(frame, 0);
    advance(frame);
    tasks::schedule(hart);
    // Resumed: input ready, deadline, message, stdin, or
    // dying (the next scheduling point terminates us).
    // `sepc` already advanced; only the return value is
    // still ours to set.
    if vinput::has_deliverable(pid) {
        set_ret(frame, 1);
    }
}

/// The `MailboxMsg` wire envelope (M6, R4): `sender_pid` u32
/// LE, `sender_caps` u32 LE, `len` u8, then the payload.
/// Nine header bytes, fixed layout, no padding — the
/// userspace `proto` crate parses the identical layout, and
/// both sides pin it with host tests.
pub const MAILBOX_MSG_HEADER_LEN: usize = 9;

/// Write `msg`'s envelope into the user buffer at `buf`
/// (already validated to hold `9 + payload.len()` bytes) and
/// return the bytes written. The caller checks the length.
fn write_mailbox_envelope(buf: usize, msg: &tasks::QueuedMsg) -> usize {
    let n = msg.payload.len();
    // The caller validated [buf, buf + 9 + n) against this
    // task's regions, and SUM is set (see `rustv_hal::user`).
    // Header is little-endian, byte-identical to the old
    // per-field writes.
    let mut header = [0u8; MAILBOX_MSG_HEADER_LEN];
    header[..4].copy_from_slice(&msg.sender_pid.to_le_bytes());
    header[4..8].copy_from_slice(&msg.sender_caps.to_le_bytes());
    header[8] = n as u8;
    rustv_hal::user::copy_to_user(buf, &header);
    rustv_hal::user::copy_to_user(buf + MAILBOX_MSG_HEADER_LEN, &msg.payload);
    MAILBOX_MSG_HEADER_LEN + n
}

/// Read `len` bytes from user memory at `ptr` (at most `max`
/// bytes; `None` when the range is invalid or too long). The
/// name arguments of the M6 syscalls share it.
fn read_user_bytes(hart: usize, ptr: usize, len: usize, max: usize) -> Option<Vec<u8>> {
    if len == 0 || len > max {
        return None;
    }
    let ok = {
        let s = tasks::scheduler(hart);
        match s.task(current_pid(hart)) {
            Some(t) => t.buffer_ok(ptr, len),
            None => false,
        }
    };
    if !ok {
        return None;
    }
    let mut out = alloc::vec![0u8; len];
    // `buffer_ok` validated the range; SUM is set (see
    // `rustv_hal::user`).
    rustv_hal::user::copy_from_user(&mut out, ptr);
    Some(out)
}

/// `register_name(name_ptr, name_len)`: register an alias for
/// the caller's pid (M6, R2). 0, or `-EINVAL` for a bad name,
/// `-EEXIST` when another pid holds it, `-ENOMEM` when the
/// registry is full.
fn do_register_name(frame: &mut TrapFrame, hart: usize, name_ptr: usize, name_len: usize) {
    let Some(name) = read_user_bytes(hart, name_ptr, name_len, crate::names::MAX_NAME_LEN)
    else {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    };
    let r = crate::names::register_name(&name, current_pid(hart));
    set_ret(frame, r);
    advance(frame);
}

/// `lookup_name(name_ptr, name_len)`: resolve a name to a pid
/// (M6, R2 — alias registry, then the global task directory).
/// The pid, or `-ESRCH`. Read-only: open to every task.
fn do_lookup_name(frame: &mut TrapFrame, hart: usize, name_ptr: usize, name_len: usize) {
    let Some(name) = read_user_bytes(hart, name_ptr, name_len, crate::names::MAX_NAME_LEN)
    else {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    };
    match crate::names::lookup_name(&name) {
        Some(pid) => set_ret(frame, pid as i64),
        None => set_ret(frame, -ESRCH),
    }
    advance(frame);
}

/// `handle_grant(target_pid, name_ptr, name_len, object,
/// rights)`: grant a derived handle (M6, R3). The caller must
/// hold `GRANT` on the object. `target_pid == 0` means a
/// pending grant by NAME (attached at every future spawn of
/// that name); otherwise the handle goes straight into the
/// live task's table (replacing its entry for the object).
/// Derived rights never carry `GRANT`/`REVOKE`. 0, or
/// `-EPERM` (no grant right), `-ESRCH` (no such live pid),
/// `-EINVAL` (bad object/name), `-ENOMEM` (table full),
/// `-EAGAIN` (cross-hart direct grant — use a pending
/// grant by name instead).
fn do_handle_grant(
    frame: &mut TrapFrame,
    hart: usize,
    target_pid: u32,
    name_ptr: usize,
    name_len: usize,
    object: u8,
    rights: u8,
) {
    use crate::handles::*;
    if object != OBJ_GPU && object != OBJ_INPUT && object != OBJ_INIT_CONTROL {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let handles = current_handles(hart);
    if !has_right(&handles, object, RIGHT_GRANT, session_generation()) {
        set_ret(frame, -EPERM);
        advance(frame);
        return;
    }
    let rights = rights & (RIGHT_READ | RIGHT_WRITE);
    if rights == 0 {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    if target_pid == 0 {
        // Pending grant by name.
        let Some(name) =
            read_user_bytes(hart, name_ptr, name_len, crate::names::MAX_NAME_LEN)
        else {
            set_ret(frame, -EINVAL);
            advance(frame);
            return;
        };
        if add_pending_grant(&name, object, rights) {
            set_ret(frame, 0);
        } else {
            set_ret(frame, -ENOMEM);
        }
        advance(frame);
        return;
    }
    // Direct grant to a live task: replace its entry for the
    // object (a re-grant after a session switch) or take a
    // free slot. The entry is minted under the CURRENT
    // generation, so it works immediately.
    let Some(target_hart) = tasks::task_hart(target_pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    let gen = session_generation();
    if target_hart == hart {
        let s = tasks::scheduler(hart);
        let Some(t) = s.task_mut(target_pid) else {
            set_ret(frame, -ESRCH);
            advance(frame);
            return;
        };
        grant_into_table(&mut t.handles, object, rights, gen);
        set_ret(frame, 0);
        advance(frame);
        return;
    }
    // Cross-hart direct grants are not wired in M6: the seat
    // and its targets share hart 0's runqueue in practice (the
    // grant plan runs at boot, before the balance spreads
    // tasks), and a cross-hart grant would need an IPI plus a
    // remote table write. The caller retries after the
    // target's next spawn, or grants by name (pending)
    // instead. -EAGAIN, not a silent drop.
    set_ret(frame, -EAGAIN);
    advance(frame);
}

/// Mint (or replace) the derived handle for `object` in
/// `table`, under `generation`. A full table drops the grant
/// — the caller (the seat) logs the failure.
fn grant_into_table(
    table: &mut [Option<crate::handles::HandleEntry>; crate::handles::MAX_HANDLES],
    object: u8,
    rights: u8,
    generation: u32,
) {
    use crate::handles::*;
    for slot in table.iter_mut().flatten() {
        if slot.object == object {
            slot.rights = rights & (RIGHT_READ | RIGHT_WRITE);
            slot.generation = generation;
            return;
        }
    }
    for slot in table.iter_mut() {
        if slot.is_none() {
            *slot = Some(crate::handles::HandleEntry::new(
                object,
                rights & (RIGHT_READ | RIGHT_WRITE),
                generation,
            ));
            return;
        }
    }
}

/// `terminate(pid)`: mark another task dying (M6 — the
/// `initctl stop` primitive). The victim's own hart
/// terminates it at its next scheduling point (`schedule()`
/// checks the flag first); the killer only sets the flag, so
/// a task is never freed while it is executing, and never
/// from another hart. Only PID 1 and `InitControl` holders
/// may call it (`-EPERM` otherwise); PID 1 itself cannot be
/// terminated (`-EPERM`); self-termination is `-EINVAL` (use
/// `exit`); an unknown pid is `-ESRCH`. A blocked victim is
/// woken so it reaches a scheduling point within one tick.
/// 0 on success — the victim dies asynchronously, within
/// ~10 ms (one timer tick), and init learns of it through the
/// normal `exit <pid> 137` notification.
fn do_terminate(frame: &mut TrapFrame, hart: usize, pid: u32) {
    use crate::handles::*;
    let me = current_pid(hart);
    let may = me == INIT_PID
        || {
            let handles = current_handles(hart);
            has_right(
                &handles,
                OBJ_INIT_CONTROL,
                RIGHT_READ,
                session_generation(),
            )
        };
    if !may || pid == INIT_PID {
        set_ret(frame, -EPERM);
        advance(frame);
        return;
    }
    if pid == me {
        set_ret(frame, -EINVAL);
        advance(frame);
        return;
    }
    let Some(victim_hart) = tasks::task_hart(pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    let s = tasks::scheduler(victim_hart);
    let Some(t) = s.task_mut(pid) else {
        set_ret(frame, -ESRCH);
        advance(frame);
        return;
    };
    t.dying = true;
    if t.state == TaskState::BlockedRecv
        || t.state == TaskState::BlockedSleep
        || t.state == TaskState::BlockedInput
    {
        t.state = TaskState::Ready;
        t.sleep_until_ms = 0;
        t.input_wait_stdin = false;
    }
    set_ret(frame, 0);
    advance(frame);
}

/// `session_switch()`: bump the session generation (M6, R3).
/// The caller must hold `REVOKE` on GPU or INPUT, or the
/// `InitControl` capability. Returns the new generation, or
/// `-EPERM`.
fn do_session_switch(frame: &mut TrapFrame, hart: usize) {
    use crate::handles::*;
    let handles = current_handles(hart);
    let gen = session_generation();
    let may = has_right(&handles, OBJ_GPU, RIGHT_REVOKE, gen)
        || has_right(&handles, OBJ_INPUT, RIGHT_REVOKE, gen)
        || has_right(&handles, OBJ_INIT_CONTROL, RIGHT_READ, gen);
    if !may {
        set_ret(frame, -EPERM);
        advance(frame);
        return;
    }
    set_ret(frame, bump_session_generation() as i64);
    advance(frame);
}

/// Terminate the current task with `code`: notify init
/// (`exit <pid> <code>`), move the task to the dead list, and
/// enter the next task (or idle). Never returns.
pub fn terminate_current(hart: usize, code: i32) -> ! {
    let s = tasks::scheduler(hart);
    let pid = s.current.expect("terminate with no current task");
    if pid != INIT_PID {
        notify_exit(hart, pid, code);
    }
    s.move_to_dead(pid);
    tasks::exit_to(hart);
}

/// Queue `exit <pid> <code>` in init's mailbox (and wake init
/// if it is blocked in `msg_recv` or `sleep_until`). Silently dropped when init
/// does not exist or its mailbox is full. M5: init may live on
/// another hart — a remote exit notification goes through the
/// cross-hart queue + an IPI instead of a direct push.
/// `pub(crate)` so the `schedule()` dying check (tasks.rs)
/// can notify init for a task it terminates.
pub(crate) fn notify_exit(hart: usize, pid: u32, code: i32) {
    // Kernel-sent: sender 0, no caps (M6, R4).
    let msg = tasks::QueuedMsg::kernel(alloc::format!("exit {pid} {code}").into_bytes());
    let Some(init_hart) = tasks::task_hart(INIT_PID) else {
        return;
    };
    if tasks::mailbox_len(INIT_PID).unwrap_or(usize::MAX) >= MAILBOX_CAP {
        return;
    }
    if init_hart == hart {
        // Through `deliver_local`, the one wake site: init
        // blocked in `msg_recv` OR asleep in `sleep_until`
        // both wake for an exit notification.
        let _ = ipc::deliver_local(INIT_PID, msg, hart);
    } else {
        // Fire-and-forget across harts: a failure (full
        // queue, dead init) drops the notification, exactly
        // like the local full-mailbox drop above.
        let _ = ipc::deliver(INIT_PID, msg, init_hart, hart);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_numbers_match_the_old_tree() {
        assert_eq!(SYS_READ, 0);
        assert_eq!(SYS_WRITE, 1);
        assert_eq!(SYS_YIELD, 24);
        assert_eq!(SYS_GETPID, 39);
        assert_eq!(SYS_SPAWN, 57);
        assert_eq!(SYS_EXIT, 60);
        assert_eq!(SYS_WAIT, 61);
        assert_eq!(SYS_UPTIME, 1000);
        assert_eq!(SYS_MSG_SEND, 1001);
        assert_eq!(SYS_MSG_RECV, 1002);
        assert_eq!(SYS_MSG_TRY_RECV, 1003);
        assert_eq!(SYS_INPUT_POLL, 1005);
        assert_eq!(SYS_FB_TAKEOVER, 1006);
        assert_eq!(SYS_FB_BLIT, 1007);
        assert_eq!(SYS_SURFACE_SUBMIT, 1008);
        assert_eq!(SYS_SURFACE_DESTROY, 1009);
        assert_eq!(SYS_SURFACE_READ, 1010);
        assert_eq!(SYS_FOCUS_SET, 1011);
        assert_eq!(SYS_TASK_LIST, 1012);
        assert_eq!(SYS_SLEEP_UNTIL, 1026);
        assert_eq!(SYS_INPUT_WAIT, 1027);
        assert_eq!(INPUT_WAIT_STDIN, 1);
    }

    #[test]
    fn advance_moves_sepc_past_the_ecall() {
        let mut frame = TrapFrame {
            regs: [0; 32],
            sepc: 0x8300_1000,
            sstatus: 0,
            scause: 8,
            stval: 0,
        };
        advance(&mut frame);
        assert_eq!(frame.sepc, 0x8300_1004);
    }

    #[test]
    fn set_ret_stores_a_negative_errno() {
        let mut frame = TrapFrame {
            regs: [0; 32],
            sepc: 0,
            sstatus: 0,
            scause: 8,
            stval: 0,
        };
        set_ret(&mut frame, -EAGAIN);
        assert_eq!(frame.regs[10], (-EAGAIN) as u64);
        set_ret(&mut frame, 42);
        assert_eq!(frame.regs[10], 42);
    }

    #[test]
    fn m6_syscall_numbers_are_pinned() {
        assert_eq!(SYS_MSG_RECV_STAMPED, 1013);
        assert_eq!(SYS_MSG_TRY_RECV_STAMPED, 1014);
        assert_eq!(SYS_REGISTER_NAME, 1015);
        assert_eq!(SYS_LOOKUP_NAME, 1016);
        assert_eq!(SYS_SPAWN_CAPS, 1017);
        assert_eq!(SYS_HANDLE_GRANT, 1018);
        assert_eq!(SYS_SESSION_SWITCH, 1019);
        assert_eq!(SYS_TERMINATE, 1020);
        assert_eq!(EEXIST, 17);
    }

    #[test]
    fn mailbox_envelope_layout_is_nine_plus_payload() {
        let msg = tasks::QueuedMsg::stamped(4, 0b101, alloc::vec![b'h', b'i']);
        // The header is 9 bytes; the payload follows it.
        assert_eq!(MAILBOX_MSG_HEADER_LEN, 9);
        assert_eq!(msg.sender_pid, 4);
        assert_eq!(msg.sender_caps, 0b101);
        assert_eq!(msg.payload.len(), 2);
    }
}
