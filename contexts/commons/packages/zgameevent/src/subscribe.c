/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zge_internal.h"

#include <string.h>

void zge_settle_subscriptions(struct zge_bus *bus)
{
    for (size_t i = 0; i < bus->subscription_capacity; ++i) {
        struct zge_subscription *slot = &bus->subscriptions[i];
        if (!slot->used)
            continue;
        if (slot->pending_remove)
            memset(slot, 0, sizeof *slot);
        else
            slot->pending_add = false;
    }
}

enum zcontract_err zge_subscribe(struct zge_bus *bus,
                                 uint32_t event_type_mask,
                                 zcontract_handle source,
                                 zcontract_handle target,
                                 zge_handler handler, void *user,
                                 zcontract_handle *out_handle)
{
    size_t index = 0;
    if (!bus || !handler || !out_handle || !event_type_mask)
        return ZCONTRACT_INVALID_ARG;
    if (!zge_ready(bus))
        return ZCONTRACT_CORRUPT;
    if (zge_bus_alias(bus, out_handle, sizeof *out_handle))
        return ZCONTRACT_INVALID_ARG;
    while (index < bus->subscription_capacity && bus->subscriptions[index].used)
        ++index;
    if (index == bus->subscription_capacity)
        return ZCONTRACT_CAPACITY;
    if (bus->subscription_generation == ZCONTRACT_GENERATION_MAX)
        return ZCONTRACT_OVERFLOW;

    struct zge_subscription *slot = &bus->subscriptions[index];
    slot->handle = zcontract_handle_pack((uint32_t)index,
                                        ++bus->subscription_generation,
                                        ZGE_HANDLE_TYPE);
    slot->source = source;
    slot->target = target;
    slot->handler = handler;
    slot->user = user;
    slot->event_type_mask = event_type_mask;
    slot->used = true;
    slot->pending_add = bus->dispatching;
    slot->pending_remove = false;
    *out_handle = slot->handle;
    return ZCONTRACT_OK;
}

static bool zge_handle_matches(const struct zge_bus *bus,
                               zcontract_handle handle, size_t *index)
{
    struct zcontract_parts parts;
    if (!zcontract_handle_is_valid(handle))
        return false;
    parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZGE_HANDLE_TYPE || parts.index >= bus->subscription_capacity)
        return false;
    *index = parts.index;
    return true;
}

enum zcontract_err zge_unsubscribe(struct zge_bus *bus,
                                   zcontract_handle handle)
{
    size_t index;
    struct zge_subscription *slot;
    if (!bus)
        return ZCONTRACT_INVALID_ARG;
    if (!zge_ready(bus))
        return ZCONTRACT_CORRUPT;
    if (!zge_handle_matches(bus, handle, &index))
        return ZCONTRACT_STALE_HANDLE;
    slot = &bus->subscriptions[index];
    if (!slot->used || slot->pending_remove || slot->handle != handle)
        return ZCONTRACT_STALE_HANDLE;
    slot->pending_remove = true;
    if (!bus->dispatching)
        zge_settle_subscriptions(bus);
    return ZCONTRACT_OK;
}
