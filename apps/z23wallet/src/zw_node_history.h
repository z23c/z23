/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZW_NODE_HISTORY_H
#define ZW_NODE_HISTORY_H

#include <stddef.h>
#include <stdint.h>

#define ZW_NODE_POINTS 36
struct zw_node_point { int64_t age_seconds; double solps; };
struct zw_node_history {
    int64_t tip;
    size_t count;
    size_t selected; /* one-based, zero when no sample is selected */
    struct zw_node_point points[ZW_NODE_POINTS]; /* oldest first */
};

#endif
