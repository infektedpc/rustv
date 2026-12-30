//! Hello: the smallest RustV userspace proof program,
//! rewritten in the fresh tree (2026-12-20). The old-tree
//! source (`rustv-hello`) is not in this sandbox — only a
//! stale embedded copy of its ELF survived in a kernel
//! OUT_DIR — so this reproduces its observable boot contract
//! from PLAN.md and that ELF's strings:
//!
//!   hello from userspace (pid 5)
//!   hello: sent 16 bytes to pid 4
//!   (the shell prints `ipc: hello from pid 5`)
//!   init: hello exited (code 0)
//!
//! Two deliberate upgrades over the old program, both free:
//! the shell is found by NAME (`lookup_name("sh")` — the
//! kernel's task directory resolves it even though the old
//! sh never registers) instead of a hardcoded pid 4, and a
//! missing shell is not a failure: hello logs and exits 0,
//! so the manifest's `on-failure` restart policy does not
//! crash-loop it on a boot where sh itself is missing (the
//! current sandbox state). A failed SEND to a live shell
//! still exits 1 — that is a real IPC failure worth the
//! restart. No capabilities, no handles: hello gets nothing
//! (the seat's grant plan already says so).

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use rustv_rt as rt;

/// How many one-tick sleeps to wait for the shell to appear
/// before giving up (~1 s worst case). Init spawns sh before
/// hello in the manifest, so this is normally zero waits;
/// the bound only covers spawn-order changes.
pub const SH_LOOKUP_TRIES: usize = 100;

/// The boot-log greeting line.
pub fn greeting(pid: u32) -> String {
    format!("hello from userspace (pid {pid})\n")
}

/// The IPC payload sent to the shell. The shell prints it
/// behind an `ipc: ` prefix, giving `ipc: hello from pid 5`.
/// 16 bytes for a single-digit pid — the old program's
/// `hello: sent 16 bytes` line.
pub fn ipc_message(pid: u32) -> String {
    format!("hello from pid {pid}")
}

/// Hello's main: greet, IPC the shell, exit.
pub fn main() -> i32 {
    let pid = rt::getpid();
    rt::print(&greeting(pid));

    let mut sh = rt::lookup_name("sh");
    let mut tries = 0;
    while sh < 0 && tries < SH_LOOKUP_TRIES {
        rt::sleep_ms(rt::TICK_MS);
        sh = rt::lookup_name("sh");
        tries += 1;
    }
    if sh < 0 {
        rt::print("hello: sh not found; exiting (code 0)\n");
        return 0;
    }

    let msg = ipc_message(pid);
    let r = rt::msg_send(sh as u32, msg.as_bytes());
    if r < 0 {
        rt::print(&format!(
            "hello: ipc send to pid {sh} failed (errno {r})\n"
        ));
        return 1;
    }
    rt::print(&format!("hello: sent {} bytes to pid {sh}\n", msg.len()));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_matches_the_boot_log_contract() {
        assert_eq!(greeting(5), "hello from userspace (pid 5)\n");
    }

    #[test]
    fn ipc_message_is_16_bytes_for_a_single_digit_pid() {
        // PLAN.md's on-box proof: `hello: sent 16 bytes to
        // pid 4`, shell prints `ipc: hello from pid 5`.
        assert_eq!(ipc_message(5), "hello from pid 5");
        assert_eq!(ipc_message(5).len(), 16);
    }
}
