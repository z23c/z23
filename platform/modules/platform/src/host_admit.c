/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Implementation of platform/host_admit.h reusing
 * platform_process_lock, platform_private_directory, platform_state_root,
 * platform_file_shape_read, platform_logical_cpu, and platform_system_memory. */

#include "platform/host_admit.h"

#include "platform/logical_cpu.h"
#include "platform/private_directory.h"
#include "platform/state_root.h"
#include "platform/system_memory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HA_PATH_MAX 1024u

const char *platform_host_admit_lane_name(enum platform_host_admit_lane lane)
{
    switch (lane) {
    case PLATFORM_HOST_ADMIT_LOCAL_BUILD:
        return "local_build";
    case PLATFORM_HOST_ADMIT_DISTCC_TU:
        return "distcc_tu";
    case PLATFORM_HOST_ADMIT_PROOF:
        return "proof";
    default:
        return NULL;
    }
}

void platform_host_admit_lease_init(struct platform_host_admit_lease *lease)
{
    if (!lease)
        return;
    memset(lease, 0, sizeof(*lease));
    platform_process_lock_init(&lease->lock);
}

bool platform_host_admit_default_dir(char *out, size_t out_cap)
{
    if (!out || out_cap == 0)
        return false;
    out[0] = '\0';
    char root[HA_PATH_MAX];
    if (!platform_state_root(root, sizeof(root)))
        return false;
    int n = snprintf(out, out_cap, "%s/admit", root);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return false;
    }
    if (!platform_private_directory_ensure(out)) {
        out[0] = '\0';
        return false;
    }
    return true;
}

static bool ha_slot_path(const char *admit_dir,
                         enum platform_host_admit_lane lane, uint32_t slot,
                         char out[HA_PATH_MAX])
{
    const char *tag = platform_host_admit_lane_name(lane);
    if (!tag || !admit_dir || !admit_dir[0] ||
        slot >= PLATFORM_HOST_ADMIT_MAX_SLOTS)
        return false;
    int n = snprintf(out, HA_PATH_MAX, "%s/%s.slot.%02u.lock",
                     admit_dir, tag, (unsigned)slot);
    return n > 0 && (size_t)n < HA_PATH_MAX;
}

static bool ha_slot_is_held(const char *slot_path)
{
    struct platform_private_file probe;
    platform_private_file_init(&probe);
    enum platform_observation_result r =
        platform_private_file_observe(slot_path, &probe);
    if (r == PLATFORM_OBSERVATION_OK)
        platform_private_file_close(&probe);
    return r == PLATFORM_OBSERVATION_BUSY;
}

static bool ha_parse_token(const char *token,
                           enum platform_host_admit_lane expected_lane,
                           uint32_t max_slots, uint32_t *slot_out)
{
    const char *tag = platform_host_admit_lane_name(expected_lane);
    if (!token || !tag || !slot_out)
        return false;
    size_t tlen = strlen(tag);
    if (strncmp(token, tag, tlen) != 0 || token[tlen] != ':')
        return false;
    const char *p = token + tlen + 1u;
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9' || p[2] != '\0')
        return false;
    uint32_t val = (uint32_t)(p[0] - '0') * 10u + (uint32_t)(p[1] - '0');
    if (val >= max_slots)
        return false;
    *slot_out = val;
    return true;
}

static bool ha_try_inherit_parent(const char *admit_dir,
                                  enum platform_host_admit_lane lane,
                                  uint32_t max_slots,
                                  struct platform_host_admit_lease *lease)
{
    const char *env = getenv("ZCL_ADMIT_PARENT_TOKEN");
    uint32_t slot = 0;
    if (!env || !ha_parse_token(env, lane, max_slots, &slot))
        return false;
    char path[HA_PATH_MAX];
    if (!ha_slot_path(admit_dir, lane, slot, path) || !ha_slot_is_held(path))
        return false;
    const char *tag = platform_host_admit_lane_name(lane);
    lease->lane = lane;
    lease->slot_index = slot;
    lease->acquired = true;
    lease->parent_inherited = true;
    (void)snprintf(lease->token, sizeof(lease->token),
                   "%s:%02u", tag, (unsigned)slot);
    return true;
}

static bool ha_acquire_args_ok(const char *admit_dir,
                               enum platform_host_admit_lane lane,
                               uint32_t max_slots,
                               const struct platform_host_admit_lease *lease)
{
    return admit_dir && admit_dir[0] && lease && !lease->acquired &&
           platform_host_admit_lane_name(lane) != NULL &&
           max_slots >= 1u && max_slots <= PLATFORM_HOST_ADMIT_MAX_SLOTS &&
           platform_private_directory_ensure(admit_dir);
}

bool platform_host_admit_try_acquire(const char *admit_dir,
                                     enum platform_host_admit_lane lane,
                                     uint32_t max_slots,
                                     int64_t est_mem_bytes,
                                     int64_t reserve_mem_bytes,
                                     bool allow_parent_inherit,
                                     struct platform_host_admit_lease *lease)
{
    if (!ha_acquire_args_ok(admit_dir, lane, max_slots, lease))
        return false;
    if (allow_parent_inherit &&
        ha_try_inherit_parent(admit_dir, lane, max_slots, lease))
        return true;
    if (est_mem_bytes > 0) {
        int64_t headroom = platform_cgroup_memory_headroom();
        if (!platform_memory_admit(headroom, est_mem_bytes, reserve_mem_bytes))
            return false;
    }
    const char *tag = platform_host_admit_lane_name(lane);
    for (uint32_t slot = 0; slot < max_slots; slot++) {
        char path[HA_PATH_MAX];
        if (!ha_slot_path(admit_dir, lane, slot, path))
            return false;
        if (platform_process_lock_try_acquire(&lease->lock, path, true)) {
            lease->lane = lane;
            lease->slot_index = slot;
            lease->acquired = true;
            lease->parent_inherited = false;
            (void)snprintf(lease->token, sizeof(lease->token),
                           "%s:%02u", tag, (unsigned)slot);
            return true;
        }
    }
    return false;
}

void platform_host_admit_release(struct platform_host_admit_lease *lease)
{
    if (!lease || !lease->acquired)
        return;
    if (!lease->parent_inherited)
        platform_process_lock_release(&lease->lock);
    lease->acquired = false;
    lease->parent_inherited = false;
    lease->token[0] = '\0';
}

bool platform_host_admit_snapshot(const char *admit_dir,
                                  uint32_t probe_slots,
                                  struct platform_host_admit_snapshot *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    out->logical_cpus = platform_logical_cpu_count();
    out->effective_cpus = platform_available_cpu_count();
    uint64_t ram = 0;
    if (platform_system_memory_bytes(&ram))
        out->total_ram_bytes = ram;
    out->cgroup_mem_headroom_bytes = platform_cgroup_memory_headroom();

    if (!admit_dir || !admit_dir[0])
        return true;
    uint32_t cap = probe_slots;
    if (cap > PLATFORM_HOST_ADMIT_MAX_SLOTS)
        cap = PLATFORM_HOST_ADMIT_MAX_SLOTS;
    for (uint32_t l = 0; l < PLATFORM_HOST_ADMIT_LANE_COUNT; l++) {
        uint32_t held = 0;
        for (uint32_t s = 0; s < cap; s++) {
            char path[HA_PATH_MAX];
            if (ha_slot_path(admit_dir, (enum platform_host_admit_lane)l, s,
                             path) &&
                ha_slot_is_held(path))
                held++;
        }
        out->active_slots[l] = held;
    }
    return true;
}

void platform_host_admit_scope_enter(struct platform_host_admit_scope *scope,
                                     enum platform_host_admit_lane lane,
                                     uint32_t max_slots)
{
    if (!scope)
        return;
    memset(scope, 0, sizeof(*scope));
    platform_host_admit_lease_init(&scope->lease);
#if !defined(_WIN32)
    const char *prev = getenv("ZCL_ADMIT_PARENT_TOKEN");
    if (prev && prev[0] != '\0') {
        scope->had_prev = true;
        (void)snprintf(scope->prev_token, sizeof(scope->prev_token), "%s",
                       prev);
    }
#endif
    char dir[HA_PATH_MAX];
    if (!platform_host_admit_default_dir(dir, sizeof(dir)))
        return;
    if (!platform_host_admit_try_acquire(dir, lane, max_slots, 0, 0, true,
                                         &scope->lease))
        return;
#if !defined(_WIN32)
    if (scope->lease.token[0] != '\0' &&
        setenv("ZCL_ADMIT_PARENT_TOKEN", scope->lease.token, 1) == 0)
        scope->set_env = true;
#endif
}

void platform_host_admit_scope_leave(struct platform_host_admit_scope *scope)
{
    if (!scope)
        return;
#if !defined(_WIN32)
    if (scope->set_env) {
        if (scope->had_prev)
            (void)setenv("ZCL_ADMIT_PARENT_TOKEN", scope->prev_token, 1);
        else
            (void)unsetenv("ZCL_ADMIT_PARENT_TOKEN");
        scope->set_env = false;
    }
#endif
    platform_host_admit_release(&scope->lease);
}
