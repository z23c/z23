/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE deterministic LPT multi-host workload planner for
 *          dev.fleet.fanout. Ranks heterogeneous machines using spare core
 *          capacity, protects public nodes via min_spare_pct, parses
 *          test_group_weights.tsv buffers, and falls back gracefully to
 *          local execution when offline or when offloading adds no speedup. */

#ifndef ZCL_TOOLS_DEV_FLEET_FANOUT_PLAN_H
#define ZCL_TOOLS_DEV_FLEET_FANOUT_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FLEET_FANOUT_MAX_MACHINES 32u
#define FLEET_FANOUT_MAX_TASKS 256u
#define FLEET_FANOUT_MAX_PATHS 16u
#define FLEET_FANOUT_MAX_PATH_BYTES 1024u
#define FLEET_FANOUT_DEFAULT_MIN_SPARE_PCT 20u
#define FLEET_FANOUT_MAX_MIN_SPARE_PCT 90u
#define FLEET_FANOUT_DEFAULT_TASK_WEIGHT_MS 1000u
#define FLEET_FANOUT_MAX_WEIGHT_SECONDS 86400u

struct fleet_fanout_machine {
    char id[65];
    char arch[32];
    uint32_t cpu_cores;
    uint32_t spare_pct; /* 0..100 */
    uint64_t ram_free_mb;
    bool has_c23;
    bool has_ai;
    bool paused;
    bool healthy;
    bool is_local;
    uint32_t max_concurrent_jobs;
    char os[32];          /* Lowercase platform token, empty if unknown. */
    char toolchain_fp[65]; /* Exact 64-hex fingerprint, empty if unknown. */
    /* Queue once per host, transfer estimates per job. Zero preserves legacy estimates. */
    uint32_t queue_delay_ms;
    uint32_t missing_input_transfer_ms;
    uint32_t result_transfer_ms;
    uint64_t disk_free_mb; /* MiB, zero if unknown. */
};

struct fleet_fanout_paths {
    const char *items[FLEET_FANOUT_MAX_PATHS]; /* Borrowed normalized repo paths. */
    size_t count;
};

struct fleet_fanout_task {
    char name[128];
    uint64_t weight_ms;
    /* Batch-local resource bits supplied by the caller. Shared reads are safe. */
    uint64_t read_mask;
    uint64_t write_mask;
    struct fleet_fanout_paths read_paths;
    struct fleet_fanout_paths write_paths;
    uint64_t critical_path_ms; /* Remaining chain duration, zero if unknown. */
    char required_arch[32];
    uint64_t min_ram_mb;
    bool requires_c23;
    bool requires_ai;
    char required_os[32];
    char required_toolchain_fp[65]; /* Set for exact toolchain compatibility. */
    uint64_t min_disk_free_mb;      /* MiB, zero for no floor. */
};

struct fleet_fanout_assignment {
    size_t task_index;
    size_t machine_index;
    uint64_t predicted_finish_ms;
};

struct fleet_fanout_skipped {
    size_t machine_index;
    char id[65];
    char reason[32];
};

struct fleet_fanout_plan {
    struct fleet_fanout_assignment assignments[FLEET_FANOUT_MAX_TASKS];
    size_t assignment_count;
    size_t unassigned_count;
    uint64_t machine_load_ms[FLEET_FANOUT_MAX_MACHINES];
    size_t machine_task_count[FLEET_FANOUT_MAX_MACHINES];
    bool machine_eligible[FLEET_FANOUT_MAX_MACHINES];
    size_t machine_count;
    uint64_t local_only_ms;
    uint64_t predicted_makespan_ms;
    uint32_t predicted_speedup_pct; /* 100 = 1.00x, 250 = 2.50x */
    size_t eligible_machines;
    size_t skipped_machines;
    struct fleet_fanout_skipped skipped[FLEET_FANOUT_MAX_MACHINES];
    bool fell_back_to_local;
};

struct fleet_fanout_weight_entry {
    char name[128];
    uint64_t weight_ms;
};

/* Reject duplicate task names and overlapping accesses involving a writer. */
bool fleet_fanout_tasks_conflict(const struct fleet_fanout_task *tasks, size_t count);

/* Build a deterministic fanout plan within machine eligibility, slot and RAM
 * limits. Prefer critical path then longest-first placement among tasks with the same number of
 * eligible machines.
 * Requires min_spare_pct in [0, 90]. Never performs I/O or heap allocation.
 * Returns false only on invalid arguments. */
bool fleet_fanout_plan_build(const struct fleet_fanout_machine *machines,
                             size_t machine_count,
                             const struct fleet_fanout_task *tasks,
                             size_t task_count,
                             uint32_t min_spare_pct,
                             struct fleet_fanout_plan *out);

/* Parse a test_group_weights.tsv text buffer ("<name>\t<seconds>\n", '#'
 * comments). Ignores blank, comment, malformed, and out-of-range rows.
 * Converts seconds to milliseconds. Repeated names keep their last value.
 * Returns the number of distinct valid rows stored in out[0..max_entries-1]. */
size_t fleet_fanout_parse_weights_buf(const char *buf, size_t buf_len,
                                      struct fleet_fanout_weight_entry *out,
                                      size_t max_entries);

/* Apply parsed weights to tasks[0..task_count-1]. Matches either exact name
 * or "test_" + name. Leaves non-zero task weights intact unless overwrite is
 * true. Returns the number of tasks updated. */
size_t fleet_fanout_apply_weights(struct fleet_fanout_task *tasks,
                                  size_t task_count,
                                  const struct fleet_fanout_weight_entry *weights,
                                  size_t weight_count,
                                  bool overwrite);

#ifdef __cplusplus
}
#endif

#endif /* ZCL_TOOLS_DEV_FLEET_FANOUT_PLAN_H */
