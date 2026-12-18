/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zge_internal.h"

#include <string.h>

static enum zcontract_err zge_event_valid(const struct zge_event *event)
{
    if (event->event_type > ZGE_EVENT_TYPE_MAX ||
        event->priority > ZGE_CRITICAL || event->payload_size > ZGE_PAYLOAD_MAX)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err zge_post(struct zge_bus *bus,
                                   const struct zge_event *event,
                                   uint64_t deliver_tick, bool explicit_tick)
{
    enum zcontract_err error;
    struct zge_event next = {0};
    size_t target;
    size_t at;
    if (!bus || !event)
        return ZCONTRACT_INVALID_ARG;
    if (!zge_ready(bus))
        return ZCONTRACT_CORRUPT;
    if (zge_bus_alias(bus, event, sizeof *event))
        return ZCONTRACT_INVALID_ARG;
    error = zge_event_valid(event);
    if (error != ZCONTRACT_OK)
        return error;
    if (explicit_tick && deliver_tick < bus->tick)
        return ZCONTRACT_OUT_OF_RANGE;
    if (bus->dispatching && bus->cascade_depth >= bus->max_cascade_depth)
        return ZCONTRACT_DENIED;
    if (zge_pending_count(bus) == bus->queue_capacity)
        return ZCONTRACT_CAPACITY;
    if (bus->next_seq == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;

    next.event_type = event->event_type;
    next.priority = event->priority;
    next.tick = explicit_tick ? deliver_tick : bus->tick;
    next.seq = bus->next_seq;
    next.source = event->source;
    next.target = event->target;
    next.payload_size = event->payload_size;
    memcpy(next.payload, event->payload, event->payload_size);
    target = bus->dispatching ? 1u - bus->active : bus->active;
    at = bus->queue_count[target];
    bus->queues[target][at] = next;
    ++bus->queue_count[target];
    ++bus->next_seq;
    return ZCONTRACT_OK;
}

enum zcontract_err zge_emit(struct zge_bus *bus,
                            const struct zge_event *event)
{
    return zge_post(bus, event, 0, false);
}

enum zcontract_err zge_emit_at(struct zge_bus *bus, uint64_t deliver_tick,
                               const struct zge_event *event)
{
    return zge_post(bus, event, deliver_tick, true);
}
