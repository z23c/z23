/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDISTCOOK_H
#define ZDISTCOOK_H

#include "zassetgraph/zassetgraph.h"
#include "zcompute/zcompute.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZDC_MAX_TASKS = 64,
    ZDC_MAX_WORKERS = 64,
    ZDC_MAX_EDGES = 4096,
    ZDC_GRAPH_WORK_WORDS = 130
};

#define ZDC_NO_WORKER SIZE_MAX

typedef enum zdc_stage_kind {
    ZDC_STAGE_LIGHTING = 0,
    ZDC_STAGE_GEOMETRY = 1,
    ZDC_STAGE_TEXTURE = 2,
    ZDC_STAGE_TERRAIN = 3,
    ZDC_STAGE_ANIMATION = 4,
    ZDC_STAGE_VISUAL_REGRESS = 5
} zdc_stage_kind;

typedef enum zdc_task_state {
    ZDC_TASK_PENDING = 0,
    ZDC_TASK_READY = 1,
    ZDC_TASK_INFLIGHT = 2,
    ZDC_TASK_CACHED = 3
} zdc_task_state;

typedef enum zdc_err {
    ZDC_OK = 0,
    ZDC_ERR_ARG = 1,
    ZDC_ERR_STATE = 2,
    ZDC_ERR_FULL = 3,
    ZDC_ERR_DUPLICATE = 4,
    ZDC_ERR_NOT_FOUND = 5,
    ZDC_ERR_MISSING_DEP = 6,
    ZDC_ERR_CYCLE = 7,
    ZDC_ERR_NO_CAPABLE_WORKER = 8,
    ZDC_ERR_KEY_MISMATCH = 9,
    ZDC_ERR_OVERFLOW = 10
} zdc_err;

typedef struct zdc_task {
    uint32_t task_id;
    zdc_stage_kind stage_kind;
    uint32_t required_caps, preferred_caps;
    uint32_t min_ram_mib, min_vram_mib;
    uint64_t input_bytes, output_bytes, est_local_us;
    uint64_t source_digest, recipe_digest, toolchain_digest;
    uint32_t dep_ids[ZDC_MAX_TASKS];
    size_t dep_count;
    zdc_task_state state;
    uint64_t artifact_key, output_digest, saved_us;
    size_t assigned_worker;
    uint32_t retry_count;
    uint64_t executions;
    bool accounted;
} zdc_task;

typedef struct zdc_worker {
    uint32_t worker_id;
    zcomp_worker machine;
    uint32_t max_inflight, inflight;
    bool online;
} zdc_worker;

typedef struct zdc_artifact {
    uint64_t artifact_key, output_digest, saved_us;
} zdc_artifact;

typedef struct zdc_cas {
    zcomp_cache cache;
    uint32_t state;
} zdc_cas;

typedef struct zdc_assignment {
    uint32_t task_id, worker_id;
    size_t worker_index;
    uint64_t artifact_key, transfer_us, exec_us;
} zdc_assignment;

typedef struct zdc_session {
    zag_dag graph;
    zag_node nodes[ZDC_MAX_TASKS];
    zag_arc arcs[ZDC_MAX_EDGES];
    uint32_t graph_work[ZDC_GRAPH_WORK_WORDS];
    zdc_task tasks[ZDC_MAX_TASKS];
    zdc_worker workers[ZDC_MAX_WORKERS];
    size_t task_count, worker_count;
    zdc_cas *cas;
    uint64_t cached_count, executed_count;
    uint32_t state;
} zdc_session;

zdc_err zdc_cas_init(zdc_cas *cas, zcomp_result *slots, size_t capacity);
zdc_err zdc_cas_put(zdc_cas *cas, const zdc_artifact *artifact);
zdc_err zdc_cas_get(zdc_cas *cas, uint64_t artifact_key, zdc_artifact *out);

zdc_err zdc_session_init(zdc_session *session, zdc_cas *cas);
/* Tasks enter without edges; add explicit edges after registering their endpoints. */
zdc_err zdc_add_task(zdc_session *session, const zdc_task *task);
zdc_err zdc_add_dependency(zdc_session *session, uint32_t task_id, uint32_t dependency_id);
zdc_err zdc_add_worker(zdc_session *session, const zdc_worker *worker);

const zdc_task *zdc_find_task(const zdc_session *session, uint32_t task_id);
const zdc_worker *zdc_find_worker(const zdc_session *session, uint32_t worker_id);
zdc_err zdc_task_key(const zdc_session *session, uint32_t task_id, uint64_t *out);
uint64_t zdc_reference_output(uint64_t artifact_key);

zdc_err zdc_plan_batch(zdc_session *session, zdc_assignment *out,
                       size_t capacity, size_t *count_out);
zdc_err zdc_complete_task(zdc_session *session, uint32_t task_id,
                          const zdc_artifact *artifact);
zdc_err zdc_worker_disconnect(zdc_session *session, uint32_t worker_id);
zdc_err zdc_mark_source_changed(zdc_session *session, uint32_t task_id,
                                uint64_t source_digest, size_t *dirtied_out);
zdc_err zdc_reset_stats(zdc_session *session);
const char *zdc_err_str(zdc_err error);

#ifdef __cplusplus
}
#endif

#endif
