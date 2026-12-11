/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Own the node mesh budget and adapt swarm WANT admission to bulk leases. */
#include "config/boot_mesh_buffer_budget.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "gamelink/directlink_channel.h"
#include "services/mesh_buffer_budget.h"
#include "vcs/package_swarm_node.h"

struct boot_mesh_buffer_budget_ref {
    struct mesh_buffer_budget budget;
    size_t refs;
};

/* The slot lock serializes publication and reference changes. When both
 * locks are needed, take the slot lock before the budget lock. */
static zcl_once_t s_budget_once = ZCL_ONCE_INIT;
static zcl_mutex_t s_budget_lock;
static struct boot_mesh_buffer_budget_ref *s_active;

static void boot_mesh_buffer_budget_init_lock(void)
{
    zcl_mutex_init(&s_budget_lock);
}

struct boot_mesh_buffer_budget_ref *boot_mesh_buffer_budget_acquire(void)
{
    if (!zcl_once_call(&s_budget_once, boot_mesh_buffer_budget_init_lock))
        return NULL;
    zcl_mutex_lock(&s_budget_lock);
    struct boot_mesh_buffer_budget_ref *ref = s_active;
    if (ref && ref->refs < SIZE_MAX)
        ref->refs++;
    else
        ref = NULL;
    zcl_mutex_unlock(&s_budget_lock);
    return ref;
}

struct mesh_buffer_budget *boot_mesh_buffer_budget_ptr(struct boot_mesh_buffer_budget_ref *ref)
{
    return ref ? &ref->budget : NULL;
}

void boot_mesh_buffer_budget_release(struct boot_mesh_buffer_budget_ref **pin)
{
    struct boot_mesh_buffer_budget_ref *ref = *pin;
    if (!ref)
        return;

    zcl_mutex_lock(&s_budget_lock);
    struct mesh_buffer_budget_stats stats = {0};
    if (ref->refs == 1 &&
        (!mesh_buffer_budget_stats(&ref->budget, &stats).ok || stats.active_leases)) {
        zcl_mutex_unlock(&s_budget_lock);
        LOG_ERROR("mesh_buffer_budget", "last reference still owns active leases");
        return;
    }
    bool destroy = --ref->refs == 0;
    *pin = NULL;
    zcl_mutex_unlock(&s_budget_lock);
    if (destroy) {
        mesh_buffer_budget_destroy(&ref->budget);
        free(ref);
    }
}

static struct boot_mesh_buffer_budget_ref *boot_mesh_buffer_budget_create(void)
{
    struct boot_mesh_buffer_budget_ref *ref = zcl_calloc(1, sizeof(*ref), "mesh_buffer_budget_epoch");
    if (!ref)
        return NULL;
    if (!mesh_buffer_budget_init(&ref->budget, NULL).ok) {
        free(ref);
        LOG_NULL("mesh_buffer_budget", "epoch initialization failed");
    }
    ref->refs = 1;
    return ref;
}

void boot_mesh_buffer_budget_start(void)
{
    if (!zcl_once_call(&s_budget_once, boot_mesh_buffer_budget_init_lock)) {
        LOG_ERROR("mesh_buffer_budget", "slot lock initialization failed");
        return;
    }
    zcl_mutex_lock(&s_budget_lock);
    if (!s_active)
        s_active = boot_mesh_buffer_budget_create();
    zcl_mutex_unlock(&s_budget_lock);
}

#define SWARM_DATA_OVERHEAD (VCS_PACKAGE_SWARM_MAX_WIRE_BYTES - VCS_PACKAGE_CHUNK_BYTES)
static_assert(VCS_PACKAGE_CHUNK_BYTES + SWARM_DATA_OVERHEAD <= MESH_BUFFER_BUDGET_SWARM_PEER_MAX &&
              VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES + SWARM_DATA_OVERHEAD <= MESH_BUFFER_BUDGET_SWARM_PEER_MAX,
              "swarm budget must admit one maximum wire response per peer");

/* Called under the engine lock. The budget never calls back into composition
 * or Commons. A playback deadline does not grant interactive capacity. */
static bool boot_zcode_swarm_reserve(void *ctx, uint64_t peer, uint64_t bytes,
                                    bool timed, void **lease_out)
{
    (void)timed;
    *lease_out = NULL;
    if (bytes > MESH_BUFFER_BUDGET_SWARM_PEER_MAX - SWARM_DATA_OVERHEAD)
        return false;
    size_t charge = (size_t)bytes + SWARM_DATA_OVERHEAD;
    struct mesh_buffer_lease *lease = zcl_calloc(1, sizeof(*lease), "swarm_buffer_lease");
    if (!lease)
        return false;
    size_t granted = 0;
    struct zcl_result result = mesh_buffer_budget_reserve(ctx, lease, peer,
        MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_SWARM, charge, charge, &granted);
    if (!result.ok) {
        free(lease);
        return false;
    }
    *lease_out = lease;
    return true;
}

static void boot_zcode_swarm_release(void *ctx, void *handle)
{
    struct mesh_buffer_lease *lease = handle;
    if (!mesh_buffer_budget_release_all(ctx, lease).ok)
        LOG_ERROR("net.zcode_swarm", "could not release swarm buffer lease");
    free(lease);
}

static const struct package_swarm_budget_ops s_swarm_budget_ops = {
    .reserve = boot_zcode_swarm_reserve,
    .release = boot_zcode_swarm_release,
};

struct boot_mesh_buffer_budget_ref *boot_mesh_buffer_budget_attach_swarm(
    struct vcs_swarm_engine *engine)
{
    struct boot_mesh_buffer_budget_ref *ref = boot_mesh_buffer_budget_acquire();
    if (ref && !vcs_swarm_engine_set_budget(engine, &s_swarm_budget_ops, &ref->budget))
        boot_mesh_buffer_budget_release(&ref);
    return ref;
}

struct boot_gamelink_budget {
    struct boot_mesh_buffer_budget_ref *ref;
    struct mesh_buffer_lease leases[2];
    uint64_t peer_id;
};

static bool boot_gamelink_budget_open(uint64_t peer_id, void **out)
{
    struct boot_mesh_buffer_budget_ref *ref = boot_mesh_buffer_budget_acquire();
    if (!ref)
        return false;
    struct boot_gamelink_budget *binding = zcl_calloc(1, sizeof *binding, "gamelink budget");
    if (!binding) {
        boot_mesh_buffer_budget_release(&ref);
        return false;
    }
    binding->ref = ref;
    binding->peer_id = peer_id;
    *out = binding;
    return true;
}

static bool boot_gamelink_budget_reserve(void *ctx, bool interactive, size_t bytes)
{
    struct boot_gamelink_budget *binding = ctx;
    enum mesh_buffer_class class_id = interactive ? MESH_BUFFER_CLASS_INTERACTIVE
                                                 : MESH_BUFFER_CLASS_BULK;
    size_t granted;
    return mesh_buffer_budget_reserve(&binding->ref->budget, &binding->leases[class_id],
        binding->peer_id, class_id, MESH_BUFFER_TIER_PAIRED, bytes, bytes, &granted).ok;
}

static void boot_gamelink_budget_release(void *ctx, bool interactive, size_t bytes)
{
    struct boot_gamelink_budget *binding = ctx;
    enum mesh_buffer_class class_id = interactive ? MESH_BUFFER_CLASS_INTERACTIVE
                                                 : MESH_BUFFER_CLASS_BULK;
    if (!mesh_buffer_budget_release(&binding->ref->budget, &binding->leases[class_id], bytes).ok)
        LOG_ERROR("mesh_buffer_budget", "could not release %zu gamelink bytes", bytes);
}

static void boot_gamelink_budget_close(void *ctx)
{
    struct boot_gamelink_budget *binding = ctx;
    for (size_t i = 0; i < sizeof binding->leases / sizeof binding->leases[0]; i++) {
        if (binding->leases[i].active) {
            LOG_ERROR("mesh_buffer_budget", "gamelink closed with %zu reserved bytes",
                      binding->leases[i].reserved_bytes);
            (void)mesh_buffer_budget_release_all(&binding->ref->budget, &binding->leases[i]);
        }
    }
    boot_mesh_buffer_budget_release(&binding->ref);
    free(binding);
}

void boot_mesh_buffer_budget_bind_gamelink(struct directlink_recovery_config *config,
                                           uint64_t peer_id)
{
    static const struct gamelink_buffer_ops ops = {
        .open = boot_gamelink_budget_open,
        .reserve = boot_gamelink_budget_reserve,
        .release = boot_gamelink_budget_release,
        .close = boot_gamelink_budget_close,
    };
    config->budget_ops = &ops;
    config->budget_peer_id = peer_id;
}

bool boot_mesh_buffer_budget_stop(void)
{
    if (!zcl_once_call(&s_budget_once, boot_mesh_buffer_budget_init_lock))
        LOG_FAIL("mesh_buffer_budget", "could not lock active epoch for shutdown");
    zcl_mutex_lock(&s_budget_lock);
    struct boot_mesh_buffer_budget_ref *ref = s_active;
    if (!ref) {
        zcl_mutex_unlock(&s_budget_lock);
        return true;
    }
    size_t active_leases = mesh_buffer_budget_begin_drain(&ref->budget);
    s_active = NULL;
    zcl_mutex_unlock(&s_budget_lock);

    boot_mesh_buffer_budget_release(&ref);
    if (active_leases)
        LOG_WARN("mesh_buffer_budget", "shutdown began draining with %zu active leases",
                 active_leases);
    return active_leases == 0;
}
