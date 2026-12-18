/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zge_internal.h"

#include <string.h>

static bool zge_array_size(size_t count, size_t item_size, size_t *out)
{
    if (count > SIZE_MAX / item_size)
        return false;
    *out = count * item_size;
    return true;
}

bool zge_overlap(const void *a, size_t a_bytes,
                 const void *b, size_t b_bytes)
{
    uintptr_t ai;
    uintptr_t bi;
    if (!a || !b || !a_bytes || !b_bytes)
        return false;
    ai = (uintptr_t)a;
    bi = (uintptr_t)b;
    return ai < bi ? bi - ai < a_bytes : ai - bi < b_bytes;
}

static bool zge_aligned(const void *memory, size_t alignment)
{
    return (uintptr_t)memory % alignment == 0;
}

static bool zge_valid_layout(struct zge_bus *bus,
                              struct zge_event *a, struct zge_event *b,
                              size_t event_bytes,
                              struct zge_subscription *subscriptions,
                              size_t subscription_bytes)
{
    if (!zge_aligned(a, _Alignof(struct zge_event)) ||
        !zge_aligned(b, _Alignof(struct zge_event)) ||
        !zge_aligned(subscriptions, _Alignof(struct zge_subscription)))
        return false;
    if (zge_overlap(bus, sizeof *bus, a, event_bytes) ||
        zge_overlap(bus, sizeof *bus, b, event_bytes) ||
        zge_overlap(bus, sizeof *bus, subscriptions, subscription_bytes))
        return false;
    if (zge_overlap(a, event_bytes, b, event_bytes) ||
        zge_overlap(a, event_bytes, subscriptions, subscription_bytes) ||
        zge_overlap(b, event_bytes, subscriptions, subscription_bytes))
        return false;
    return true;
}

bool zge_ready(const struct zge_bus *bus)
{
    if (!bus || bus->magic != ZGE_MAGIC)
        return false;
    if (!bus->queues[0] || !bus->queues[1] || !bus->subscriptions)
        return false;
    if (!bus->queue_capacity || !bus->subscription_capacity || bus->active > 1)
        return false;
    if (bus->queue_count[0] > bus->queue_capacity ||
        bus->queue_count[1] > bus->queue_capacity)
        return false;
    return bus->queue_count[0] <=
           bus->queue_capacity - bus->queue_count[1];
}

static enum zcontract_err zge_validate_storage(
    struct zge_bus *bus, struct zge_event *queue_a, struct zge_event *queue_b,
    size_t event_capacity, struct zge_subscription *subscriptions,
    size_t subscription_capacity, size_t *event_bytes, size_t *subscription_bytes)
{
    if (!bus || !queue_a || !queue_b || !subscriptions ||
        !event_capacity || !subscription_capacity)
        return ZCONTRACT_INVALID_ARG;
    if (subscription_capacity > (size_t)UINT32_MAX)
        return ZCONTRACT_OUT_OF_RANGE;
    if (bus->magic == ZGE_MAGIC && bus->dispatching)
        return ZCONTRACT_DENIED;
    if (!zge_array_size(event_capacity, sizeof *queue_a, event_bytes) ||
        !zge_array_size(subscription_capacity, sizeof *subscriptions,
                        subscription_bytes))
        return ZCONTRACT_OVERFLOW;
    if (!zge_valid_layout(bus, queue_a, queue_b, *event_bytes,
                           subscriptions, *subscription_bytes))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zge_init(struct zge_bus *bus,
                            struct zge_event *queue_a,
                            struct zge_event *queue_b,
                            size_t event_capacity,
                            struct zge_subscription *subscriptions,
                            size_t subscription_capacity,
                            uint32_t max_cascade_depth)
{
    size_t event_bytes;
    size_t subscription_bytes;
    enum zcontract_err err = zge_validate_storage(
        bus, queue_a, queue_b, event_capacity, subscriptions,
        subscription_capacity, &event_bytes, &subscription_bytes);
    if (err != ZCONTRACT_OK)
        return err;

    uint32_t generation = bus->magic == ZGE_MAGIC ? bus->subscription_generation : 0;
    *bus = (struct zge_bus){
        .queues = {queue_a, queue_b},
        .queue_capacity = event_capacity,
        .subscriptions = subscriptions,
        .subscription_capacity = subscription_capacity,
        .next_seq = 1,
        .subscription_generation = generation,
        .max_cascade_depth = max_cascade_depth,
        .magic = ZGE_MAGIC
    };
    memset(queue_a, 0, event_bytes);
    memset(queue_b, 0, event_bytes);
    memset(subscriptions, 0, subscription_bytes);
    zcontract_digest_init(&bus->replay);
    return ZCONTRACT_OK;
}

bool zge_bus_alias(const struct zge_bus *bus,
                   const void *memory, size_t bytes)
{
    size_t events = bus->queue_capacity * sizeof *bus->queues[0];
    size_t subscriptions = bus->subscription_capacity * sizeof *bus->subscriptions;
    return zge_overlap(memory, bytes, bus, sizeof *bus) ||
           zge_overlap(memory, bytes, bus->queues[0], events) ||
           zge_overlap(memory, bytes, bus->queues[1], events) ||
           zge_overlap(memory, bytes, bus->subscriptions, subscriptions);
}

uint64_t zge_tick(const struct zge_bus *bus)
{
    return zge_ready(bus) ? bus->tick : 0;
}

uint64_t zge_replay_digest(const struct zge_bus *bus)
{
    return zge_ready(bus) ? zcontract_digest_finish(&bus->replay) : 0;
}

uint64_t zge_dispatched_count(const struct zge_bus *bus)
{
    return zge_ready(bus) ? bus->dispatched_count : 0;
}

size_t zge_pending_count(const struct zge_bus *bus)
{
    return zge_ready(bus) ? bus->queue_count[0] + bus->queue_count[1] : 0;
}
