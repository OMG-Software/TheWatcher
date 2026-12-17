//! Behaviour of the bounded, priority-aware outbound frame queue (port of
//! `agent_tests/outbox_test.cpp`, issue #83).

use std::sync::Arc;
use std::thread;

use thewatcher::outbox::{FramePriority, Outbox};

fn frame(tag: u8) -> Vec<u8> {
    vec![tag]
}

#[test]
fn given_metrics_queued_before_a_heartbeat_when_popped_then_the_urgent_frame_comes_first_and_each_class_stays_fifo() {
    // GIVEN an outbox holding metrics queued before a heartbeat
    let outbox = Outbox::default();
    outbox.push(frame(1), FramePriority::Bulk);
    outbox.push(frame(2), FramePriority::Bulk);
    outbox.push(frame(9), FramePriority::Urgent);

    // WHEN frames are popped
    let popped: Vec<Option<Vec<u8>>> = (0..4).map(|_| outbox.pop()).collect();

    // THEN the urgent frame comes first, each class is FIFO and the queue then runs dry
    assert_eq!(popped, vec![Some(frame(9)), Some(frame(1)), Some(frame(2)), None]);
}

#[test]
fn given_a_small_outbox_nobody_drains_when_far_more_frames_are_pushed_then_only_the_newest_of_each_class_are_kept() {
    // GIVEN a small outbox whose peer never drains it
    let outbox = Outbox::new(2, 3);

    // WHEN far more frames than the limits are queued
    for tag in 0..100 {
        outbox.push(frame(tag), FramePriority::Bulk);
    }
    for tag in [200, 201, 202] {
        outbox.push(frame(tag), FramePriority::Urgent);
    }

    // THEN the newest of each class are kept and the drops are counted
    assert_eq!(outbox.len(), 5);
    assert_eq!(outbox.dropped(), 97 + 1);
    assert_eq!(outbox.pop(), Some(frame(201)));
    assert_eq!(outbox.pop(), Some(frame(202)));
    // AND heartbeats were never starved by metrics: the newest three bulk frames follow
    assert_eq!(outbox.pop(), Some(frame(97)));
    assert_eq!(outbox.pop(), Some(frame(98)));
    assert_eq!(outbox.pop(), Some(frame(99)));
    assert_eq!(outbox.pop(), None);
    assert!(outbox.is_empty());
}

#[test]
fn given_a_full_bulk_queue_when_urgent_frames_arrive_then_no_bulk_frame_is_dropped_for_them() {
    // GIVEN a bulk queue at its limit
    let outbox = Outbox::new(4, 2);
    outbox.push(frame(1), FramePriority::Bulk);
    outbox.push(frame(2), FramePriority::Bulk);

    // WHEN urgent frames are queued
    outbox.push(frame(9), FramePriority::Urgent);
    outbox.push(frame(8), FramePriority::Urgent);

    // THEN the classes are bounded independently
    assert_eq!(outbox.dropped(), 0);
    assert_eq!(outbox.len(), 4);
}

#[test]
fn given_producers_on_many_threads_when_they_push_concurrently_then_the_queue_stays_bounded_and_every_push_is_accounted_for()
 {
    // GIVEN an outbox shared by several producer threads
    let outbox = Arc::new(Outbox::new(8, 8));
    let producers: Vec<_> = (0..4u8)
        .map(|id| {
            let outbox = Arc::clone(&outbox);
            thread::spawn(move || {
                for tag in 0..250u32 {
                    let priority = if tag % 2 == 0 {
                        FramePriority::Urgent
                    } else {
                        FramePriority::Bulk
                    };
                    outbox.push(vec![id], priority);
                }
            })
        })
        .collect();

    // WHEN they all finish
    for producer in producers {
        producer.join().expect("a producer panicked");
    }

    // THEN both classes sit at their limits and every frame is either queued or counted as dropped
    assert_eq!(outbox.len(), 16);
    assert_eq!(outbox.len() + outbox.dropped(), 1000);
}

#[test]
fn given_a_bulk_queue_full_of_log_matches_when_a_snapshot_arrives_then_the_snapshot_is_dropped_and_every_match_kept() {
    // GIVEN a bulk queue filled by log matches
    let outbox = Outbox::new(4, 3);
    for tag in 1..=3 {
        outbox.push(frame(tag), FramePriority::Bulk);
    }

    // WHEN a metrics snapshot is queued after them
    outbox.push(frame(50), FramePriority::Snapshot);

    // THEN the snapshot is the frame dropped
    assert_eq!(outbox.dropped(), 1);
    let popped: Vec<Option<Vec<u8>>> = (0..4).map(|_| outbox.pop()).collect();
    assert_eq!(popped, vec![Some(frame(1)), Some(frame(2)), Some(frame(3)), None]);
}

#[test]
fn given_a_full_bulk_queue_holding_snapshots_when_frames_arrive_then_the_oldest_snapshot_goes_first_and_order_is_kept()
{
    // GIVEN a full bulk queue: a match, two snapshots and another match
    let outbox = Outbox::new(4, 4);
    outbox.push(frame(1), FramePriority::Bulk);
    outbox.push(frame(50), FramePriority::Snapshot);
    outbox.push(frame(2), FramePriority::Bulk);
    outbox.push(frame(51), FramePriority::Snapshot);

    // WHEN a log match and then a new snapshot are queued
    outbox.push(frame(3), FramePriority::Bulk);
    outbox.push(frame(52), FramePriority::Snapshot);

    // THEN each push dropped the oldest snapshot then queued, and the rest keep their order
    assert_eq!(outbox.dropped(), 2);
    let popped: Vec<Option<Vec<u8>>> = (0..5).map(|_| outbox.pop()).collect();
    assert_eq!(
        popped,
        vec![Some(frame(1)), Some(frame(2)), Some(frame(3)), Some(frame(52)), None]
    );
}
