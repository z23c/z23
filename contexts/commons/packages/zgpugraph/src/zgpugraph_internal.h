/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPUGRAPH_INTERNAL_H
#define ZGPUGRAPH_INTERNAL_H

#include "zgpugraph/zgpugraph.h"

struct zgpugraph_sync_pair {
    uint32_t id;
    uint32_t producer;
    uint32_t consumer;
    uint32_t resource;
    enum zgpugraph_queue signal_queue;
    enum zgpugraph_queue wait_queue;
};

struct zgpugraph_sync_build {
    uint32_t count;
    struct zgpugraph_sync_pair pairs[ZGPUGRAPH_MAX_SYNCS];
};

uint32_t zgpugraph_write_access_mask(void);
bool zgpugraph_pass_position(const struct zgpugraph_compiled *compiled,
    uint32_t pass, uint32_t *position);
enum zgpugraph_hazard zgpugraph_edge_hazard(enum zgpugraph_edge_type before,
    enum zgpugraph_edge_type after);
enum zgpugraph_status zgpugraph_schedule(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled);
enum zgpugraph_status zgpugraph_barriers(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled);
enum zgpugraph_status zgpugraph_alias(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled);
uint64_t zgpugraph_compiled_digest(const struct zgpugraph_compiled *compiled);

#endif
