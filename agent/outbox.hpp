// Bounded outbound frame queue shared by the agent's producer threads and its
// IO thread. The lock is only ever held for queue operations, never across a
// ZeroMQ call, so a stalled socket cannot block producers (issue #83).
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <vector>

namespace thewatcher::agent
{

enum class FramePriority
{
    Urgent, // heartbeats, command acks, config requests: always sent first
    Bulk,   // log matches: oldest are dropped when the bulk queue is full, after every snapshot
    // Metrics snapshots: bulk frames, sent in order with the others, that a full
    // bulk queue drops first. The next interval brings a new snapshot, while a
    // dropped log match is never sent again.
    Snapshot,
};

class Outbox
{
public:
    using Bytes = std::vector<std::uint8_t>;

    explicit Outbox(std::size_t max_urgent = 64, std::size_t max_bulk = 32)
        : max_urgent_(max_urgent)
        , max_bulk_(max_bulk)
    {
    }

    // Queues `frame`. When its class is full a frame is dropped, so memory
    // stays bounded while the server is unreachable: for an urgent frame the
    // oldest urgent one; for a bulk frame the oldest queued snapshot, else the
    // oldest log match, except that a snapshot never drops a log match and is
    // dropped itself instead. A class with a limit of 0 holds nothing: its
    // frames are dropped as they arrive.
    void push(Bytes frame, FramePriority priority)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (priority == FramePriority::Urgent)
        {
            if (max_urgent_ == 0)
            {
                ++dropped_;
                return;
            }
            if (urgent_.size() >= max_urgent_)
            {
                urgent_.pop_front();
                ++dropped_;
            }
            urgent_.push_back(std::move(frame));
            return;
        }
        const bool snapshot = priority == FramePriority::Snapshot;
        if (max_bulk_ == 0)
        {
            ++dropped_;
            return;
        }
        if (bulk_.size() >= max_bulk_)
        {
            ++dropped_;
            const auto oldest_snapshot = std::find_if(bulk_.begin(), bulk_.end(), [](const BulkFrame& queued) {
                return queued.snapshot;
            });
            if (oldest_snapshot != bulk_.end())
                bulk_.erase(oldest_snapshot);
            else if (snapshot)
                return;
            else
                bulk_.pop_front();
        }
        bulk_.push_back(BulkFrame{std::move(frame), snapshot});
    }

    // Removes the next frame to send: urgent frames first, then bulk, each FIFO.
    std::optional<Bytes> pop()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!urgent_.empty())
        {
            Bytes frame = std::move(urgent_.front());
            urgent_.pop_front();
            return frame;
        }
        if (bulk_.empty())
            return std::nullopt;
        Bytes frame = std::move(bulk_.front().frame);
        bulk_.pop_front();
        return frame;
    }

    std::size_t size() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return urgent_.size() + bulk_.size();
    }

    std::size_t dropped() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return dropped_;
    }

private:
    struct BulkFrame
    {
        Bytes frame;
        bool snapshot;
    };

    mutable std::mutex mutex_;
    std::deque<Bytes> urgent_;
    std::deque<BulkFrame> bulk_;
    std::size_t max_urgent_;
    std::size_t max_bulk_;
    std::size_t dropped_ = 0;
};

} // namespace thewatcher::agent
