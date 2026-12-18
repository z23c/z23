/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGAMEEVENT_H
#define ZGAMEEVENT_H

#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZGE_PAYLOAD_MAX = 64,
    ZGE_EVENT_TYPE_MAX = 31
};

enum zge_priority {
    ZGE_LOW = 0,
    ZGE_NORMAL = 1,
    ZGE_HIGH = 2,
    ZGE_CRITICAL = 3
};

struct zge_event {
    uint32_t event_type;
    uint8_t priority;
    uint64_t tick;
    uint64_t seq;
    zcontract_handle source;
    zcontract_handle target;
    uint32_t payload_size;
    uint8_t payload[ZGE_PAYLOAD_MAX];
};

typedef void (*zge_handler)(void *user, const struct zge_event *event);

struct zge_subscription {
    zcontract_handle handle;
    zcontract_handle source;
    zcontract_handle target;
    zge_handler handler;
    void *user;
    uint32_t event_type_mask;
    bool used;
    bool pending_add;
    bool pending_remove;
};

struct zge_bus {
    struct zge_event *queues[2];
    size_t queue_count[2];
    size_t queue_capacity;
    struct zge_subscription *subscriptions;
    size_t subscription_capacity;
    uint64_t tick;
    uint64_t next_seq;
    uint64_t dispatched_count;
    struct zcontract_digest replay;
    uint32_t subscription_generation;
    uint32_t max_cascade_depth;
    uint32_t cascade_depth;
    uint32_t active;
    uint32_t magic;
    bool dispatching;
};

/* Zero-initialize the bus before its first init. Re-init the live bus directly
 * to invalidate its subscription handles while preserving generation history.
 * The two queues share event_capacity live entries. All arrays are caller-owned
 * and must be disjoint from the bus and from each other. */
enum zcontract_err zge_init(struct zge_bus *bus,
                            struct zge_event *queue_a,
                            struct zge_event *queue_b,
                            size_t event_capacity,
                            struct zge_subscription *subscriptions,
                            size_t subscription_capacity,
                            uint32_t max_cascade_depth);

/* Input tick and seq are ignored. Event types are mask bit indices 0 through
 * 31. Immediate delivery uses the latest tick passed to zge_dispatch. */
enum zcontract_err zge_emit(struct zge_bus *bus,
                            const struct zge_event *event);
enum zcontract_err zge_emit_at(struct zge_bus *bus, uint64_t deliver_tick,
                               const struct zge_event *event);

/* Zero source or target handles are wildcard filters. For each canonically
 * dispatched event, callbacks run in ascending subscription slot index.
 * Pass subscription handles only to the issuing bus. Different buses may
 * issue the same value. Successful re-init invalidates all previously issued
 * subscription handles for that bus. Generation exhaustion returns
 * ZCONTRACT_OVERFLOW. */
enum zcontract_err zge_subscribe(struct zge_bus *bus,
                                 uint32_t event_type_mask,
                                 zcontract_handle source,
                                 zcontract_handle target,
                                 zge_handler handler, void *user,
                                 zcontract_handle *out_handle);
enum zcontract_err zge_unsubscribe(struct zge_bus *bus,
                                   zcontract_handle handle);

/* Each phase drains due events by tick ascending, priority descending and seq
 * ascending. Callback emissions form the next phase. A zero max depth disables
 * callback emissions; larger values allow that many phases after the first. */
enum zcontract_err zge_dispatch(struct zge_bus *bus, uint64_t current_tick,
                                uint64_t *out_dispatched);

uint64_t zge_tick(const struct zge_bus *bus);
uint64_t zge_replay_digest(const struct zge_bus *bus);
uint64_t zge_dispatched_count(const struct zge_bus *bus);
size_t zge_pending_count(const struct zge_bus *bus);

#ifdef __cplusplus
}
#endif

#endif
