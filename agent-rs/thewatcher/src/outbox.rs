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
    /// Metrics and log matches: the oldest are dropped when the queue is full.
    Bulk,
}

#[derive(Debug, Default)]
struct Queues {
    urgent: VecDeque<Vec<u8>>,
    bulk: VecDeque<Vec<u8>>,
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

    /// Queues `frame`. When its class is full the oldest frame of that class is
    /// dropped, so memory stays bounded while the server is unreachable.
    pub fn push(&self, frame: Vec<u8>, priority: FramePriority) {
        let mut guard = self.lock();
        let Queues { urgent, bulk, dropped } = &mut *guard;
        let (limit, queue) = match priority {
            FramePriority::Urgent => (self.max_urgent, urgent),
            FramePriority::Bulk => (self.max_bulk, bulk),
        };
        if limit == 0 {
            *dropped += 1;
            return;
        }
        if queue.len() >= limit {
            queue.pop_front();
            *dropped += 1;
        }
        queue.push_back(frame);
    }

    /// Removes the next frame to send: urgent frames first, then bulk, each FIFO.
    pub fn pop(&self) -> Option<Vec<u8>> {
        let mut queues = self.lock();
        queues.urgent.pop_front().or_else(|| queues.bulk.pop_front())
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
