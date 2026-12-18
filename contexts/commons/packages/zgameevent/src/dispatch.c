/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zge_internal.h"

#include <string.h>

static bool zge_earlier(const struct zge_event *a, const struct zge_event *b)
{
    if (a->tick != b->tick)
        return a->tick < b->tick;
    if (a->priority != b->priority)
        return a->priority > b->priority;
    return a->seq < b->seq;
}

static size_t zge_best_due(const struct zge_bus *bus)
{
    const struct zge_event *queue = bus->queues[bus->active];
    size_t count = bus->queue_count[bus->active];
    size_t best = count;
    for (size_t i = 0; i < count; ++i) {
        if (queue[i].tick > bus->tick)
            continue;
        if (best == count || zge_earlier(&queue[i], &queue[best]))
            best = i;
    }
    return best;
}

static struct zge_event zge_take(struct zge_bus *bus, size_t at)
{
    struct zge_event *queue = bus->queues[bus->active];
    size_t count = bus->queue_count[bus->active];
    struct zge_event event = queue[at];
    size_t tail = count - at - 1;
    if (tail)
        memmove(&queue[at], &queue[at + 1], tail * sizeof *queue);
    --bus->queue_count[bus->active];
    memset(&queue[count - 1], 0, sizeof *queue);
    return event;
}

static bool zge_matches(const struct zge_subscription *subscription,
                        const struct zge_event *event)
{
    uint32_t bit = UINT32_C(1) << event->event_type;
    if (!(subscription->event_type_mask & bit))
        return false;
    if (subscription->source && subscription->source != event->source)
        return false;
    return !subscription->target || subscription->target == event->target;
}

static void zge_notify(struct zge_bus *bus, const struct zge_event *event)
{
    for (size_t i = 0; i < bus->subscription_capacity; ++i) {
        struct zge_subscription *slot = &bus->subscriptions[i];
        zge_handler handler;
        void *user;
        if (!slot->used || slot->pending_add || slot->pending_remove ||
            !zge_matches(slot, event))
            continue;
        handler = slot->handler;
        user = slot->user;
        handler(user, event);
    }
    zge_settle_subscriptions(bus);
}

static uint64_t zge_drain_phase(struct zge_bus *bus)
{
    uint64_t dispatched = 0;
    for (;;) {
        size_t best = zge_best_due(bus);
        struct zge_event event;
        if (best == bus->queue_count[bus->active])
            break;
        event = zge_take(bus, best);
        zge_digest_event(bus, &event);
        ++bus->dispatched_count;
        ++dispatched;
        zge_notify(bus, &event);
    }
    return dispatched;
}

static void zge_consolidate(struct zge_bus *bus)
{
    size_t source = 1u - bus->active;
    size_t target_count = bus->queue_count[bus->active];
    size_t source_count = bus->queue_count[source];
    size_t bytes = source_count * sizeof *bus->queues[source];
    if (source_count) {
        memcpy(&bus->queues[bus->active][target_count],
               bus->queues[source], bytes);
        memset(bus->queues[source], 0, bytes);
    }
    bus->queue_count[bus->active] += source_count;
    bus->queue_count[source] = 0;
}

enum zcontract_err zge_dispatch(struct zge_bus *bus, uint64_t current_tick,
                                uint64_t *out_dispatched)
{
    uint64_t dispatched = 0;
    if (!bus || !out_dispatched)
        return ZCONTRACT_INVALID_ARG;
    if (!zge_ready(bus))
        return ZCONTRACT_CORRUPT;
    if (bus->dispatching)
        return ZCONTRACT_DENIED;
    if (current_tick < bus->tick)
        return ZCONTRACT_OUT_OF_RANGE;
    if (zge_bus_alias(bus, out_dispatched, sizeof *out_dispatched))
        return ZCONTRACT_INVALID_ARG;

    bus->dispatching = true;
    bus->tick = current_tick;
    bus->cascade_depth = 0;
    for (;;) {
        dispatched += zge_drain_phase(bus);
        bus->active = 1u - bus->active;
        if (zge_best_due(bus) == bus->queue_count[bus->active])
            break;
        ++bus->cascade_depth;
    }
    zge_consolidate(bus);
    zge_settle_subscriptions(bus);
    bus->cascade_depth = 0;
    bus->dispatching = false;
    *out_dispatched = dispatched;
    return ZCONTRACT_OK;
}
