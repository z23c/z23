/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Lifecycle and borrowing contract for the node-owned mesh budget. */
#ifndef ZCL_CONFIG_BOOT_MESH_BUFFER_BUDGET_H
#define ZCL_CONFIG_BOOT_MESH_BUFFER_BUDGET_H

#include <stdbool.h>
#include <stdint.h>

struct mesh_buffer_budget;
struct boot_mesh_buffer_budget_ref;
struct vcs_swarm_engine;
struct directlink_recovery_config;

/* Acquire the published epoch, or NULL when none is active. Keep the pin
 * through every use of its budget pointer, including final lease release.
 * Each successful acquire requires one release. Release clears the pin
 * unless it is the last reference and still has outstanding leases. */
struct boot_mesh_buffer_budget_ref *boot_mesh_buffer_budget_acquire(void);
struct mesh_buffer_budget *boot_mesh_buffer_budget_ptr(struct boot_mesh_buffer_budget_ref *ref);
void boot_mesh_buffer_budget_release(struct boot_mesh_buffer_budget_ref **ref);

void boot_mesh_buffer_budget_start(void);
/* On success the caller holds the returned pin until after engine teardown. */
struct boot_mesh_buffer_budget_ref *boot_mesh_buffer_budget_attach_swarm(
    struct vcs_swarm_engine *engine);
/* Bind a node-owned directlink recovery config. Opening the channel pins the
 * live epoch and fails closed if unavailable. peer_id identifies the paired
 * peer across sessions and must come from the node's trusted pairing state. */
void boot_mesh_buffer_budget_bind_gamelink(struct directlink_recovery_config *config,
                                           uint64_t peer_id);
/* Unpublish and refuse further grants. Returns true if no leases were
 * outstanding when drain began. Existing pins keep the epoch live. */
bool boot_mesh_buffer_budget_stop(void);

#endif
