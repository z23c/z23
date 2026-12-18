/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zge_internal.h"

static void zge_digest_bytes(struct zge_bus *bus, const void *bytes, size_t size)
{
    (void)zcontract_digest_update(&bus->replay, bytes, size);
}

static void zge_digest_number(struct zge_bus *bus, uint64_t value, unsigned width)
{
    uint8_t encoded[8];
    for (unsigned i = 0; i < width; ++i)
        encoded[i] = (uint8_t)(value >> (i * 8));
    zge_digest_bytes(bus, encoded, width);
}

void zge_digest_event(struct zge_bus *bus, const struct zge_event *event)
{
    zge_digest_number(bus, event->event_type, 4);
    zge_digest_number(bus, event->priority, 1);
    zge_digest_number(bus, event->tick, 8);
    zge_digest_number(bus, event->seq, 8);
    zge_digest_number(bus, event->source, 8);
    zge_digest_number(bus, event->target, 8);
    zge_digest_number(bus, event->payload_size, 4);
    zge_digest_bytes(bus, event->payload, event->payload_size);
}
