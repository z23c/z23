/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Report coalesced host network and power changes.
 */
#ifndef ZCL_PORTS_NETWORK_CHANGE_PORT_H
#define ZCL_PORTS_NETWORK_CHANGE_PORT_H

#include <stdint.h>

enum zcl_network_change_event {
    ZCL_NET_CHANGE_INTERFACE = 1u << 0,
    ZCL_NET_CHANGE_ROUTE = 1u << 1,
    ZCL_NET_CHANGE_ADDRESS = 1u << 2,
    ZCL_NET_CHANGE_POWER_SUSPEND = 1u << 3,
    ZCL_NET_CHANGE_POWER_RESUME = 1u << 4,
};

struct network_change_snapshot {
    uint64_t generation;
    uint32_t events;
};

struct network_change_error {
    const char *operation;
    unsigned long native_code;
};

typedef void (*network_change_fn)(uint64_t generation, uint32_t events, void *ctx);

/*
 * The owner serializes open, subscribe and close. Open can install the
 * subscriber before any notifications start. Alternatively, subscribe
 * installs one callback and the worker replays the latest published batch
 * if there is one. Delivery runs on the worker in generation order, and can
 * begin before open or subscribe returns. The callback must return without
 * waiting for the owner or closing the port. Keep ctx live until close succeeds.
 * Poll returns the latest complete batch, starting at {0, 0}. It can run
 * concurrently with delivery while self is live.
 *
 * Close stops delivery and clears self on success. On cleanup failure self
 * retains native resources for a close retry. A failed open can also leave
 * self set if cleanup failed.
 */
struct network_change_port {
    void *self;
    bool (*open)(void **self, network_change_fn on_change, void *ctx,
                 struct network_change_error *error);
    bool (*close)(void **self, struct network_change_error *error);
    struct network_change_snapshot (*poll_generation)(void *self);
    bool (*subscribe)(void *self, network_change_fn on_change, void *ctx);
};

#endif
