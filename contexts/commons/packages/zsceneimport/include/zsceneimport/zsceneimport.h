/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSCENEIMPORT_H
#define ZSCENEIMPORT_H

#include "zassetgraph/zassetgraph.h"
#include "zassetpipe/zassetpipe.h"
#include "zcook/zcook.h"
#include "zhotload/zhotload.h"

enum { ZSI_MAX_NODES = ZAP_MAX_NODES, ZSI_MAX_EDGES = ZSI_MAX_NODES * 8 };

typedef enum zsi_dep {
    ZSI_DEP_SOURCE = 1, ZSI_DEP_PROCESS, ZSI_DEP_RUNTIME
} zsi_dep;

typedef enum zsi_status {
    ZSI_OK = 0, ZSI_MORE, ZSI_ERR_ARG, ZSI_ERR_STATE, ZSI_ERR_NOT_FOUND,
    ZSI_ERR_DUPLICATE, ZSI_ERR_FULL, ZSI_ERR_CYCLE, ZSI_ERR_COOK, ZSI_ERR_PUBLISH
} zsi_status;

typedef struct zsi_dependency {
    uint32_t id;
    zsi_dep tier;
    struct zcook_hash digest;
} zsi_dependency;

typedef struct zsi_job {
    uint32_t id;
    enum zap_kind kind;
    struct zcook_hash recipe;
    const zsi_dependency *dependencies; /* ascending dependency id */
    uint32_t dependency_count;
} zsi_job;

/* Resolve inputs by id and digest. Output bytes stay readable until the
 * next callback or the step returns. Live consumers must be able to resolve
 * the bytes by digest before validation. The pipeline retains metadata. */
typedef bool (*zsi_cook_fn)(const zsi_job *job, void *context,
                            const void **bytes, size_t *size);

typedef struct zsi_build_stats {
    uint32_t total_products, rebuilt, skipped;
    uint32_t restat_pruned; /* included in skipped */
    struct zcook_hash manifest_digest;
} zsi_build_stats;

struct zsi_node {
    zsi_dep tier;
    enum zap_kind kind;
    uint32_t priority;
    struct zcook_hash input, recipe;
    struct zcook_cooked cooked;
    bool built;
    bool runtime_edges_changed;
};

struct zsi_work {
    struct zcook_hash recipe;
    struct zcook_cooked cooked;
    bool pending, queued;
};

/* Keep initialized storage at the same address. Serialize calls and treat
 * fields as private. Callbacks must not reenter the pipeline. */
typedef struct zsi_pipeline {
    zag_dag graph;
    zag_node graph_nodes[ZSI_MAX_NODES];
    zag_arc arcs[ZSI_MAX_EDGES];
    uint32_t graph_work[3 * ZSI_MAX_NODES];
    struct zsi_node nodes[ZSI_MAX_NODES];
    struct zsi_work work[ZSI_MAX_NODES];
    struct zap queue;
    struct zap_node queue_nodes[ZSI_MAX_NODES];
    uint32_t job_products[ZSI_MAX_NODES], order[ZSI_MAX_NODES], order_count;
    zsi_cook_fn cook;
    void *context;
    zhotload *live;
    zhotload_validator validator;
    zsi_build_stats stats;
    bool active;
} zsi_pipeline;

/* The optional live manager reserves product ids as asset ids and the
 * publish fence as the revision id. The optional validator shares context. */
zsi_status zsi_init(zsi_pipeline *p, zsi_cook_fn cook, void *context,
                    zhotload *live, zhotload_validator validator);

/* Stable ids are in [0, ZSI_MAX_NODES). Register both ends before adding an
 * edge. Graph registration is permitted between builds. */
zsi_status zsi_add_input(zsi_pipeline *p, uint32_t id, zsi_dep tier,
                         const void *bytes, size_t size);
zsi_status zsi_add_product(zsi_pipeline *p, uint32_t id, enum zap_kind kind,
                           uint32_t priority);
zsi_status zsi_add_dependency(zsi_pipeline *p, uint32_t product, zsi_dep tier,
                              uint32_t dependency);

/* Changed inputs cancel unfinished work. Identical bytes preserve it. */
zsi_status zsi_set_input(zsi_pipeline *p, uint32_t id, const void *bytes, size_t size);

/* Starts a build. The candidate count is an optional upper bound. */
zsi_status zsi_recompute_dirty(zsi_pipeline *p, uint32_t *candidate_count);

/* Higher-priority ready jobs run first. A zero budget permits publication.
 * Only ZSI_OK writes stats (optional). Call at a frame boundary for live
 * publication and increase frame and fence for each swap. On a cook
 * failure, replan. On a publication failure, retry after resolving it. */
zsi_status zsi_step_background(zsi_pipeline *p, uint32_t max_jobs,
                               uint64_t frame, uint64_t fence, zsi_build_stats *stats);

/* Reads the last successful build, including during a later build. */
zsi_status zsi_get_product(const zsi_pipeline *p, uint32_t id, struct zcook_cooked *out);

#endif
