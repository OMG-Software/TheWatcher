#include "../agent/outbox.hpp"

#include <catch2/catch_test_macros.hpp>

using thewatcher::agent::FramePriority;
using thewatcher::agent::Outbox;

namespace
{
Outbox::Bytes frame(std::uint8_t tag)
{
    return Outbox::Bytes{tag};
}
} // namespace

SCENARIO("The outbox sends urgent frames before bulk frames")
{
    GIVEN("an outbox holding metrics queued before a heartbeat")
    {
        Outbox outbox;
        outbox.push(frame(1), FramePriority::Bulk);
        outbox.push(frame(2), FramePriority::Bulk);
        outbox.push(frame(9), FramePriority::Urgent);

        WHEN("frames are popped")
        {
            const auto first = outbox.pop();
            const auto second = outbox.pop();
            const auto third = outbox.pop();

            THEN("the urgent frame comes first and each class stays FIFO")
            {
                REQUIRE(first.has_value());
                REQUIRE((*first)[0] == 9);
                REQUIRE((*second)[0] == 1);
                REQUIRE((*third)[0] == 2);
                REQUIRE_FALSE(outbox.pop().has_value());
            }
        }
    }
}

SCENARIO("The outbox stays bounded while nothing is sent")
{
    GIVEN("a small outbox whose peer never drains it")
    {
        Outbox outbox(/*max_urgent=*/2, /*max_bulk=*/3);

        WHEN("far more frames than the limits are queued")
        {
            for (std::uint8_t i = 0; i < 100; ++i)
                outbox.push(frame(i), FramePriority::Bulk);
            outbox.push(frame(200), FramePriority::Urgent);
            outbox.push(frame(201), FramePriority::Urgent);
            outbox.push(frame(202), FramePriority::Urgent);

            THEN("only the newest frames of each class are kept and heartbeats are never starved by metrics")
            {
                REQUIRE(outbox.size() == 5);
                REQUIRE(outbox.dropped() == 97 + 1);
                REQUIRE((*outbox.pop())[0] == 201);
                REQUIRE((*outbox.pop())[0] == 202);
                REQUIRE((*outbox.pop())[0] == 97);
            }
        }
    }
}

SCENARIO("An outbox class with a limit of zero drops every frame it is given")
{
    GIVEN("an outbox that may hold no metrics")
    {
        Outbox outbox(/*max_urgent=*/64, /*max_bulk=*/0);

        WHEN("metrics and a heartbeat are queued")
        {
            outbox.push(frame(1), FramePriority::Bulk);
            outbox.push(frame(2), FramePriority::Bulk);
            outbox.push(frame(3), FramePriority::Bulk);
            outbox.push(frame(9), FramePriority::Urgent);

            THEN("each metric is dropped and counted, and the heartbeat is still sent")
            {
                REQUIRE(outbox.size() == 1);
                REQUIRE(outbox.dropped() == 3);
                const auto first = outbox.pop();
                REQUIRE(first.has_value());
                REQUIRE((*first)[0] == 9);
                REQUIRE_FALSE(outbox.pop().has_value());
            }
        }
    }
}

SCENARIO("A metrics snapshot never pushes a queued log match out of a full bulk queue")
{
    GIVEN("a bulk queue filled by log matches")
    {
        Outbox outbox(/*max_urgent=*/4, /*max_bulk=*/3);
        for (std::uint8_t tag = 1; tag <= 3; ++tag)
            outbox.push(frame(tag), FramePriority::Bulk);

        WHEN("a metrics snapshot is queued after them")
        {
            outbox.push(frame(50), FramePriority::Snapshot);

            THEN("the snapshot is the frame dropped and every match is still sent in order")
            {
                REQUIRE(outbox.dropped() == 1);
                REQUIRE((*outbox.pop())[0] == 1);
                REQUIRE((*outbox.pop())[0] == 2);
                REQUIRE((*outbox.pop())[0] == 3);
                REQUIRE_FALSE(outbox.pop().has_value());
            }
        }
    }

    GIVEN("a full bulk queue holding a match, two snapshots and another match")
    {
        Outbox outbox(/*max_urgent=*/4, /*max_bulk=*/4);
        outbox.push(frame(1), FramePriority::Bulk);
        outbox.push(frame(50), FramePriority::Snapshot);
        outbox.push(frame(2), FramePriority::Bulk);
        outbox.push(frame(51), FramePriority::Snapshot);

        WHEN("a log match and then a new snapshot are queued")
        {
            outbox.push(frame(3), FramePriority::Bulk);
            outbox.push(frame(52), FramePriority::Snapshot);

            THEN("each push dropped the oldest snapshot, and the rest keep their order")
            {
                REQUIRE(outbox.dropped() == 2);
                REQUIRE((*outbox.pop())[0] == 1);
                REQUIRE((*outbox.pop())[0] == 2);
                REQUIRE((*outbox.pop())[0] == 3);
                REQUIRE((*outbox.pop())[0] == 52);
                REQUIRE_FALSE(outbox.pop().has_value());
            }
        }
    }
}
