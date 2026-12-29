//! Cross-hart IPC (M5): delivering mailbox messages to a task
//! that lives on another hart.
//!
//! The per-hart schedulers are only safe to touch from their
//! owning hart (see `tasks.rs`), so a sender on hart A cannot
//! push a message straight into a task's mailbox on hart B —
//! the two harts could mutate the same `VecDeque` at once.
//! Instead a cross-hart send goes through a global queue and
//! an IPI:
//!
//! 1. The sender (trap context, SIE off on its own hart)
//!    looks the destination up in the global task directory,
//!    checks the destination mailbox has room (an atomic
//!    counter, at most one delivery stale), and queues the
//!    message in `REMOTE_MAIL` behind a spinlock.
//! 2. It sends an IPI to the destination hart (SBI IPI). The
//!    target takes it as a supervisor software interrupt.
//! 3. The target's IPI handler drains the queue (`drain_for`):
//!    it swaps the whole queue out under the lock, keeps the
//!    messages for its own tasks, re-queues the rest, and
//!    delivers its own — pushing into the mailbox and waking
//!    the task if it was blocked in `msg_recv`. Delivery
//!    happens on the owning hart, so the mailbox is only ever
//!    touched by its owner.
//! 4. A message whose destination mailbox is full at delivery
//!    time goes back to the front of the queue (order
//!    preserved) and delivery stops; the destination hart's
//!    next timer tick retries it. The queue is capped, so a
//!    sender that finds it full gets `-EAGAIN` instead of
//!    queueing without bound.
//! 5. A message for a pid that has died since it was queued
//!    is dropped at drain time.
//!
//! The handler also yields after draining, so a woken task is
//! scheduled promptly — the IPI doubles as the cross-hart
//! reschedule request (a plain `smp::send_ipi` with no mail
//! behind it is a reschedule nudge on its own).
//!
//! Lock discipline: `REMOTE_MAIL` is a LEAF lock — the
//! directory is never consulted while it is held (the drain
//! swaps the queue out first, then looks harts up), and
//! delivery happens after the lock is dropped. The sender's
//! order is directory lookup, then queue lock; the drain's
//! order is queue lock, then directory lookup — never nested
//! in either direction, so no ABBA deadlock is possible.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use rustv_hal::heap::SpinLock;
use crate::{smp, tasks};
use crate::tasks::QueuedMsg;

/// Maximum messages waiting in the cross-hart queue. A sender
/// that finds it full gets `-EAGAIN` (backpressure, not
/// unbounded growth). 64 is far above anything the five
/// userspace programs produce — they send one message at a
/// time and the receivers drain on every tick.
pub const REMOTE_MAIL_CAP: usize = 64;

/// One queued cross-hart message. The stamp travels with
/// the payload (M6, R4): it was made at send time on the
/// source hart, so the destination hart trusts it exactly
/// like a local delivery.
#[derive(Debug)]
pub struct RemoteMsg {
    pub dst: u32,
    pub msg: QueuedMsg,
}

/// The cross-hart queue, behind the kernel spinlock.
static REMOTE_MAIL: SpinLock<VecDeque<RemoteMsg>> = SpinLock::new(VecDeque::new());

/// Messages currently waiting in the cross-hart queue (a
/// diagnostic; the boot log does not print it).
pub fn pending_count() -> usize {
    REMOTE_MAIL.lock().len()
}

/// Why a local delivery failed. `Dead` means the destination
/// died between the directory lookup and the push; `Full`
/// means its mailbox filled in the meantime (the caller
/// re-queues instead of dropping).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverErr {
    Dead,
    Full,
}

/// Push `msg` into `dst`'s mailbox on this hart (the owning
/// hart — the caller must be running on `dst`'s home hart).
/// Wakes the task when it was blocked in `msg_recv`, asleep
/// in `sleep_until`, or waiting in `input_wait` (the wait
/// ends early so it can handle the message — the one wake
/// site for all three, so none can be forgotten).
pub fn deliver_local(dst: u32, msg: QueuedMsg, hart: usize) -> Result<usize, DeliverErr> {
    let len = msg.payload.len();
    let s = tasks::scheduler(hart);
    let Some(d) = s.task_mut(dst) else {
        return Err(DeliverErr::Dead);
    };
    if d.mailbox.len() >= tasks::MAILBOX_CAP {
        return Err(DeliverErr::Full);
    }
    let was_blocked = d.state == tasks::TaskState::BlockedRecv
        || d.state == tasks::TaskState::BlockedSleep
        || d.state == tasks::TaskState::BlockedInput;
    d.mailbox.push_back(msg);
    tasks::note_mailbox_push(dst);
    if was_blocked {
        d.state = tasks::TaskState::Ready;
        d.sleep_until_ms = 0;
        d.input_wait_stdin = false;
    }
    Ok(len)
}

/// Deliver `msg` to `dst` from `from_hart`: directly when the
/// destination lives here, via the queue + an IPI when it
/// lives on another hart. Returns the bytes queued, `Full`
/// when the destination mailbox is full (local case — the
/// remote case re-checks at delivery time), or `Dead` when
/// the destination died between lookup and delivery.
pub fn deliver(dst: u32, msg: QueuedMsg, dst_hart: usize, from_hart: usize) -> Result<usize, DeliverErr> {
    if dst_hart == from_hart {
        return deliver_local(dst, msg, from_hart);
    }
    let len = msg.payload.len();
    {
        let mut q = REMOTE_MAIL.lock();
        if q.len() >= REMOTE_MAIL_CAP {
            return Err(DeliverErr::Full);
        }
        q.push_back(RemoteMsg { dst, msg });
    }
    // The queue is updated; now wake the destination hart.
    // It drains on the IPI, and again on its next timer tick
    // (which covers an IPI lost to a hart that was already in
    // a trap when it arrived).
    smp::send_ipi(dst_hart);
    Ok(len)
}

/// Split `queue` into this hart's messages and the rest.
/// Messages for a dead pid are dropped; messages for other
/// harts are left in `rest`, in order. Pure over the queue
/// and the lookup, so the host tests can pin it without
/// touching the global queue.
fn partition_queue(
    queue: VecDeque<RemoteMsg>,
    hart: usize,
    hart_of: &dyn Fn(u32) -> Option<usize>,
) -> (Vec<RemoteMsg>, VecDeque<RemoteMsg>) {
    let mut mine = Vec::new();
    let mut rest = VecDeque::new();
    for m in queue {
        match hart_of(m.dst) {
            Some(h) if h == hart => mine.push(m),
            Some(_) => rest.push_back(m),
            None => {} // dead pid: drop it
        }
    }
    (mine, rest)
}

/// Drain the cross-hart queue for `hart`: deliver this
/// hart's queued messages into their mailboxes (on the
/// owning hart, so the mailboxes are only ever touched by
/// their owner). Called from the IPI handler and from the
/// timer handler (the retry path for a message deferred by
/// a full mailbox). A message that still finds a full
/// mailbox goes back to the front of the queue, in order,
/// and draining stops — the next tick retries.
pub fn drain_for(hart: usize) {
    // Swap the whole queue out under the lock; everything
    // after this runs without it, so the directory lookups
    // below never nest under the queue lock.
    let queued: VecDeque<RemoteMsg> = {
        let mut q = REMOTE_MAIL.lock();
        core::mem::take(&mut *q)
    };
    let (mine, rest) = partition_queue(queued, hart, &tasks::task_hart);
    // The other harts' messages go straight back, in order.
    if !rest.is_empty() {
        let mut q = REMOTE_MAIL.lock();
        for m in rest {
            q.push_back(m);
        }
    }
    // Deliver this hart's, in order. On the first full
    // mailbox, re-queue that message and everything after it
    // at the front, in order, and stop — the next tick
    // retries once the receiver has read a message.
    let mut mine: VecDeque<RemoteMsg> = mine.into();
    while let Some(m) = mine.pop_front() {
        let RemoteMsg { dst, msg } = m;
        // Room check BEFORE the message moves into
        // `deliver_local`: the counter is only ever mutated
        // by this hart, and this runs with SIE off, so the
        // check is exact — a full mailbox re-queues the
        // message instead of consuming it.
        if tasks::mailbox_len(dst).unwrap_or(usize::MAX) >= tasks::MAILBOX_CAP {
            let mut back: VecDeque<RemoteMsg> = VecDeque::new();
            back.push_back(RemoteMsg { dst, msg });
            back.append(&mut mine);
            let mut q = REMOTE_MAIL.lock();
            for m in back.into_iter().rev() {
                q.push_front(m);
            }
            return;
        }
        match deliver_local(dst, msg, hart) {
            Ok(_) => {}
            Err(DeliverErr::Dead) => {
                // The destination died while queued: drop it
                // and carry on with the rest.
                continue;
            }
            Err(DeliverErr::Full) => {
                // Unreachable from this path (the room check
                // above is exact on the owning hart), but if
                // it ever fires the message is already gone —
                // the sender was told success. Treat it as a
                // drop and carry on; the counter logic is
                // what makes this unreachable.
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(dst: u32, byte: u8) -> RemoteMsg {
        RemoteMsg {
            dst,
            msg: QueuedMsg::stamped(0, 0, alloc::vec![byte]),
        }
    }

    #[test]
    fn partition_keeps_mine_drops_dead_and_keeps_others_in_order() {
        let mut q = VecDeque::new();
        q.push_back(msg(3, 1)); // hart 0
        q.push_back(msg(4, 2)); // hart 1
        q.push_back(msg(5, 3)); // dead
        q.push_back(msg(6, 4)); // hart 0
        q.push_back(msg(7, 5)); // hart 2
        let hart_of = |pid: u32| match pid {
            3 => Some(0),
            4 => Some(1),
            6 => Some(0),
            7 => Some(2),
            _ => None,
        };
        let (mine, rest) = partition_queue(q, 0, &hart_of);
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[0].dst, 3);
        assert_eq!(mine[1].dst, 6);
        // The rest keeps its order: hart 1's message, then
        // hart 2's; the dead pid's message is gone.
        let rest: Vec<u32> = rest.iter().map(|m| m.dst).collect();
        assert_eq!(rest, alloc::vec![4, 7]);
    }

    #[test]
    fn partition_with_no_local_messages_returns_everything() {
        let mut q = VecDeque::new();
        q.push_back(msg(4, 2));
        let hart_of = |pid: u32| match pid {
            4 => Some(1),
            _ => None,
        };
        let (mine, rest) = partition_queue(q, 0, &hart_of);
        assert!(mine.is_empty());
        assert_eq!(rest.len(), 1);
    }

    #[test]
    fn deliver_err_variants_are_distinct() {
        assert_ne!(DeliverErr::Dead, DeliverErr::Full);
    }
}
