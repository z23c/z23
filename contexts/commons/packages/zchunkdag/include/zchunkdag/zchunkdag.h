/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCHUNKDAG_H
#define ZCHUNKDAG_H

#include <stddef.h>
#include <stdint.h>

enum { ZCD_NODES = 64, ZCD_DEPS = 8, ZCD_ROOT = 32, ZCD_LINES = 1500 };
enum zcd_class { ZCD_INFRA, ZCD_MATH, ZCD_SYSTEMS, ZCD_REVIEW, ZCD_OPT };
enum zcd_kind { ZCD_LEAF, ZCD_T3, ZCD_T4 };
enum zcd_state { ZCD_PENDING, ZCD_RUNNING, ZCD_ACCEPTED };

struct zcd_spec {
    enum zcd_kind kind;
    enum zcd_class task_class;
    uint32_t max_lines, duration_s, author_family;
    unsigned dep_count, deps[ZCD_DEPS];
};

struct zcd_node {
    struct zcd_spec spec;
    enum zcd_state state;
    uint32_t remaining_s, idle_s;
    uint8_t chunk_root[ZCD_ROOT];
};

struct zcd_dag {
    unsigned count;
    struct zcd_node nodes[ZCD_NODES];
};

/* One disjoint sample window per family. Zero is reserved for unknown IDs. */
struct zcd_family {
    uint32_t family_id;
    uint16_t accepted_count, failed_count, stalled_count;
    uint64_t total_elapsed_s, total_cost_microusd;
};

struct zcd_queue {
    unsigned count, ids[ZCD_NODES];
};

struct zcd_path {
    uint64_t remaining_s, blocked_mask, stalled_mask, critical_mask;
};

/* Distinct input/output storage. Failure clears outputs and preserves in/out DAGs. */
bool zcd_plan(const struct zcd_spec *specs, size_t count, struct zcd_dag *out);
bool zcd_ready_queue(const struct zcd_dag *dag, struct zcd_queue *out);
bool zcd_route_node(const struct zcd_dag *dag, unsigned id,
                    const struct zcd_family *families, size_t count, uint32_t *out);
bool zcd_progress(struct zcd_dag *dag, unsigned id, uint32_t remaining_s, uint32_t idle_s);
bool zcd_mark_accepted(struct zcd_dag *dag, unsigned id, const uint8_t root[ZCD_ROOT]);
bool zcd_critical_path(const struct zcd_dag *dag, uint32_t stall_s, struct zcd_path *out);

#endif
