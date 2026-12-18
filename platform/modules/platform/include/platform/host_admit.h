/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Cross-platform, crash-safe unified host compute admission authority
 * shared across local build lanes, inbound distcc TU workers, and proof jobs. */
#ifndef ZCL_PLATFORM_HOST_ADMIT_H
#define ZCL_PLATFORM_HOST_ADMIT_H

#include "platform/process_lock.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum platform_host_admit_lane {
    PLATFORM_HOST_ADMIT_LOCAL_BUILD = 0,
    PLATFORM_HOST_ADMIT_DISTCC_TU = 1,
    PLATFORM_HOST_ADMIT_PROOF = 2,
    PLATFORM_HOST_ADMIT_LANE_COUNT = 3,
};

#define PLATFORM_HOST_ADMIT_MAX_SLOTS 64u
#define PLATFORM_HOST_ADMIT_TOKEN_MAX 64u

struct platform_host_admit_lease {
    struct platform_process_lock lock;
    enum platform_host_admit_lane lane;
    uint32_t slot_index;
    bool acquired;
    bool parent_inherited;
    char token[PLATFORM_HOST_ADMIT_TOKEN_MAX];
};

struct platform_host_admit_snapshot {
    uint32_t logical_cpus;
    uint32_t effective_cpus;
    uint64_t total_ram_bytes;
    int64_t cgroup_mem_headroom_bytes;
    uint32_t active_slots[PLATFORM_HOST_ADMIT_LANE_COUNT];
};

/* Return canonical lowercase lane tag ("local_build", "distcc_tu", "proof")
 * or NULL for an out-of-range lane. */
const char *platform_host_admit_lane_name(enum platform_host_admit_lane lane);

void platform_host_admit_lease_init(struct platform_host_admit_lease *lease);

/* Resolve and ensure the owner-private default admission directory
 * (<state_root>/admit). Returns false if state root cannot be resolved or
 * ensured privately. */
bool platform_host_admit_default_dir(char *out, size_t out_cap);

/* Non-blocking slot acquisition for `lane` under `admit_dir` capped at
 * `max_slots` (1..PLATFORM_HOST_ADMIT_MAX_SLOTS).
 *
 * When `allow_parent_inherit` is true and `ZCL_ADMIT_PARENT_TOKEN` names a
 * slot in `lane` whose lock file is actively held by a live process, the
 * lease succeeds with `parent_inherited = true` and consumes zero extra slots
 * (preventing nested build self-deadlock on max_slots == 1).
 *
 * When `est_mem_bytes > 0`, checks cgroup memory headroom via
 * `platform_memory_admit()` before taking a new slot. */
bool platform_host_admit_try_acquire(const char *admit_dir,
                                     enum platform_host_admit_lane lane,
                                     uint32_t max_slots,
                                     int64_t est_mem_bytes,
                                     int64_t reserve_mem_bytes,
                                     bool allow_parent_inherit,
                                     struct platform_host_admit_lease *lease);

void platform_host_admit_release(struct platform_host_admit_lease *lease);

struct platform_host_admit_scope {
    struct platform_host_admit_lease lease;
    bool had_prev;
    bool set_env;
    char prev_token[PLATFORM_HOST_ADMIT_TOKEN_MAX];
};

/* Acquire a best-effort scoped admission lease in the default admit dir and
 * publish its token in ZCL_ADMIT_PARENT_TOKEN (saving any prior value). Safe
 * on all platforms; failure to acquire leaves the scope unacquired without
 * modifying the environment. */
void platform_host_admit_scope_enter(struct platform_host_admit_scope *scope,
                                     enum platform_host_admit_lane lane,
                                     uint32_t max_slots);

void platform_host_admit_scope_leave(struct platform_host_admit_scope *scope);

/* Non-destructive host capacity and active-slot observation across all lanes
 * up to `probe_slots` (clamped to PLATFORM_HOST_ADMIT_MAX_SLOTS). */
bool platform_host_admit_snapshot(const char *admit_dir,
                                  uint32_t probe_slots,
                                  struct platform_host_admit_snapshot *out);

#endif
