//! Bounded outbound frame queue (port of `agent/outbox.hpp`, issue #83).
//!
//! Shared by the agent's producer threads and its IO thread. The lock is held
//! only for queue operations, never across a ZeroMQ call, so a stalled socket
//! cannot block a producer.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

/// Which queue a frame joins. Urgent frames always leave first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePriority {
    /// Heartbeats, command acks and config requests.
    Urgent,
    /// Log matches: the oldest are dropped when the bulk queue is full, after
    /// every queued [`Snapshot`](Self::Snapshot).
    Bulk,
    /// Metrics snapshots: bulk frames, sent in order with the others, that a
    /// full bulk queue drops first. The next interval brings a new snapshot,
    /// while a dropped log match is never sent again.
    Snapshot,
}

#[derive(Debug, Default)]
struct Queues {
    urgent: VecDeque<Vec<u8>>,
    /// Each frame with whether it is a [`FramePriority::Snapshot`].
    bulk: VecDeque<(Vec<u8>, bool)>,
    dropped: usize,
}

/// Two bounded FIFO queues, popped urgent first.
#[derive(Debug)]
pub struct Outbox {
    queues: Mutex<Queues>,
    max_urgent: usize,
    max_bulk: usize,
}

impl Default for Outbox {
    fn default() -> Self {
        Self::new(64, 32)
    }
}

impl Outbox {
    /// A limit of zero makes that class drop every frame it is given.
    pub fn new(max_urgent: usize, max_bulk: usize) -> Self {
        Self {
            queues: Mutex::new(Queues::default()),
            max_urgent,
            max_bulk,
        }
    }

    // A producer that panicked mid-push leaves the queues consistent (each
    // operation is one deque call), so a poisoned lock is still safe to use.
    fn lock(&self) -> MutexGuard<'_, Queues> {
        self.queues.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queues `frame`. When its class is full a frame is dropped, so memory
    /// stays bounded while the server is unreachable: for an urgent frame the
    /// oldest urgent one; for a bulk frame the oldest queued snapshot, else
    /// the oldest log match, except that a snapshot never drops a log match
    /// and is dropped itself instead.
    pub fn push(&self, frame: Vec<u8>, priority: FramePriority) {
        let mut guard = self.lock();
        let Queues { urgent, bulk, dropped } = &mut *guard;
        let snapshot = match priority {
            FramePriority::Urgent => {
                if self.max_urgent == 0 {
                    *dropped += 1;
                    return;
                }
                if urgent.len() >= self.max_urgent {
                    urgent.pop_front();
                    *dropped += 1;
                }
                urgent.push_back(frame);
                return;
            }
            FramePriority::Bulk => false,
            FramePriority::Snapshot => true,
        };
        if self.max_bulk == 0 {
            *dropped += 1;
            return;
        }
        if bulk.len() >= self.max_bulk {
            *dropped += 1;
            if let Some(oldest_snapshot) = bulk.iter().position(|(_, is_snapshot)| *is_snapshot) {
                bulk.remove(oldest_snapshot);
            } else if snapshot {
                return;
            } else {
                bulk.pop_front();
            }
        }
        bulk.push_back((frame, snapshot));
    }

    /// Removes the next frame to send: urgent frames first, then bulk, each FIFO.
    pub fn pop(&self) -> Option<Vec<u8>> {
        let mut queues = self.lock();
        queues
            .urgent
            .pop_front()
            .or_else(|| queues.bulk.pop_front().map(|(frame, _)| frame))
    }

    /// Frames waiting in both classes.
    pub fn len(&self) -> usize {
        let queues = self.lock();
        queues.urgent.len() + queues.bulk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Frames discarded because their class was full, since creation.
    pub fn dropped(&self) -> usize {
        self.lock().dropped
    }
}
