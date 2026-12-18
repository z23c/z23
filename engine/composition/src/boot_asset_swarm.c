/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Optional node maintenance service for the Z23A asset vault seeder.
 */

#include "config/boot_asset_swarm.h"

#include "command/ops_storage_assets_swarm.h"
#include "config/boot.h"
#include "kernel/service_kernel.h"
#include "net/netaddr.h"
#include "supervisors/domains.h"
#include "util/log_macros.h"
#include "util/parse_num.h"
#include "util/supervisor.h"
#include "util/thread_registry.h"
#include "util/util.h"

#include <pthread.h>
#include <string.h>

#define ASSET_SWARM "asset_swarm"

static pthread_mutex_t g_lifecycle = PTHREAD_MUTEX_INITIALIZER;
static struct av_sw_embedded_config g_config;
static struct av_sw_embedded_handle *g_seeder;
static pthread_t g_thread;
static bool g_thread_joinable;
static _Atomic bool g_stop;
static _Atomic uint16_t g_port;
static struct liveness_contract g_contract;
static supervisor_child_id g_supervisor = SUPERVISOR_INVALID_ID;

static bool asset_swarm_loopback(const char *bind)
{
    struct net_service addr;
    return boot_p2p_parse_bind_address(bind, &addr) &&
           net_addr_is_operator_local(&addr.addr);
}

bool boot_asset_swarm_enabled(const struct app_context *ctx,
                              enum boot_asset_swarm_mode mode,
                              bool listening, bool has_vault)
{
    if (mode != BOOT_ASSET_SWARM_AUTO)
        return mode == BOOT_ASSET_SWARM_ON;
    if (!ctx)
        return false;
    return listening && has_vault && !ctx->private_listeners &&
           !ctx->onlynet_onion && !asset_swarm_loopback(ctx->p2p_bind_address) &&
           !ctx->testnet && !ctx->regtest && !ctx->testnet_profile &&
           !app_operator_lane_is_automated_noncanonical(ctx->operator_lane);
}

static void asset_swarm_stall(struct liveness_contract *contract)
{
    (void)contract;
    LOG_WARN(ASSET_SWARM, "Asset swarm seeder stopped reporting progress");
}

static bool asset_swarm_monitor_start(void)
{
    if (!supervisor_start())
        return false;
    supervisor_domains_init();
    liveness_contract_init(&g_contract, "op.asset_swarm");
    atomic_store(&g_contract.deadline_secs, 600);
    g_contract.on_stall = asset_swarm_stall;
    g_supervisor = supervisor_register_in_domain(g_op_sup, &g_contract);
    if (g_supervisor == SUPERVISOR_INVALID_ID)
        return false;
    supervisor_set_progress_exempt(g_supervisor,
        "Client requests are demand-driven; completed poll cycles provide the heartbeat");
    return true;
}

static void asset_swarm_tick(void)
{
    supervisor_tick(g_supervisor);
}

static void asset_swarm_release(void)
{
    if (g_supervisor != SUPERVISOR_INVALID_ID) {
        supervisor_unregister(g_supervisor);
        g_supervisor = SUPERVISOR_INVALID_ID;
    }
    av_sw_embedded_destroy(g_seeder);
    g_seeder = NULL;
    g_thread_joinable = false;
    atomic_store(&g_port, 0);
}

static void *asset_swarm_worker(void *arg)
{
    if (!av_sw_embedded_run(arg, &g_stop))
        LOG_WARN(ASSET_SWARM, "Asset swarm seeder exited after a socket or telemetry failure");
    supervisor_child_complete(g_supervisor);
    return NULL;
}

static bool asset_swarm_start_locked(const struct av_sw_embedded_config *in)
{
    if (!in || g_seeder || g_thread_joinable)
        return false;
    struct av_sw_embedded_config cfg = *in;
    cfg.heartbeat = asset_swarm_tick;
    struct av_sw_embedded_info info;
    struct zcl_result result = av_sw_embedded_open(&cfg, &g_seeder, &info);
    if (!result.ok) {
        LOG_WARN(ASSET_SWARM, "Asset swarm seeder unavailable: %s", result.message);
        return false;
    }
    if (!asset_swarm_monitor_start()) {
        LOG_WARN(ASSET_SWARM, "Could not register the asset swarm seeder with the supervisor");
        asset_swarm_release();
        return false;
    }
    atomic_store(&g_stop, false);
    asset_swarm_tick();
    int rc = thread_registry_spawn("asset_swarm", asset_swarm_worker, g_seeder, &g_thread);
    if (rc != 0) {
        LOG_WARN(ASSET_SWARM, "Could not start the asset swarm seeder thread: %s", strerror(rc));
        asset_swarm_release();
        return false;
    }
    g_thread_joinable = true;
    atomic_store(&g_port, info.port);
    LOG_INFO(ASSET_SWARM, "Asset swarm seeder started on %s:%u (%u collections, %u blobs, vault=%s)",
             cfg.bind ? cfg.bind : "0.0.0.0", (unsigned)info.port,
             (unsigned)info.collections, (unsigned)info.blobs, info.vault);
    return true;
}

static bool asset_swarm_start(void *ctx)
{
    pthread_mutex_lock(&g_lifecycle);
    bool ok = asset_swarm_start_locked(ctx);
    pthread_mutex_unlock(&g_lifecycle);
    return ok;
}

static void asset_swarm_stop_locked(void)
{
    if (!g_thread_joinable) {
        if (g_seeder)
            asset_swarm_release();
        return;
    }
    if (g_supervisor != SUPERVISOR_INVALID_ID)
        supervisor_set_deadline(g_supervisor, 0);
    atomic_store(&g_stop, true);
    int rc = pthread_join(g_thread, NULL);
    if (rc != 0) {
        LOG_WARN(ASSET_SWARM, "Could not join the asset swarm seeder thread: %s", strerror(rc));
        return;
    }
    asset_swarm_release();
    LOG_INFO(ASSET_SWARM, "Asset swarm seeder stopped");
}

static void asset_swarm_stop(void *ctx)
{
    (void)ctx;
    pthread_mutex_lock(&g_lifecycle);
    asset_swarm_stop_locked();
    pthread_mutex_unlock(&g_lifecycle);
}

bool boot_asset_swarm_register_service(struct zcl_service_kernel *kernel,
                                       const struct av_sw_embedded_config *cfg)
{
    if (!kernel || !cfg)
        return false;
    const struct zcl_service_spec spec = {
        .name = ASSET_SWARM,
        .start = asset_swarm_start,
        .stop = asset_swarm_stop,
        .ctx = (void *)cfg,
        .flags = ZCL_SERVICE_OPTIONAL,
    };
    return zcl_service_kernel_register(kernel, &spec);
}

uint16_t boot_asset_swarm_port(void)
{
    return atomic_load(&g_port);
}

static enum boot_asset_swarm_mode asset_swarm_mode(void)
{
    if (!GetArg("-assetswarm", NULL))
        return BOOT_ASSET_SWARM_AUTO;
    return GetBoolArg("-assetswarm", false) ? BOOT_ASSET_SWARM_ON : BOOT_ASSET_SWARM_OFF;
}

static bool asset_swarm_read_config(const struct app_context *ctx, const char *vault)
{
    bool private_bind = ctx->private_listeners || ctx->onlynet_onion ||
                        asset_swarm_loopback(ctx->p2p_bind_address);
    const char *bind = GetArg("-assetswarmbind", private_bind ? "127.0.0.1" : "0.0.0.0");
    if (!*bind) {
        LOG_WARN(ASSET_SWARM, "Asset swarm seeder requires a nonempty -assetswarmbind");
        return false;
    }
    if (private_bind && !asset_swarm_loopback(bind)) {
        LOG_WARN(ASSET_SWARM, "Asset swarm seeder requires a loopback bind on a private node");
        return false;
    }
    const char *port_arg = GetArg("-assetswarmport", NULL);
    int64_t port = AV_SW_DEFAULT_PORT;
    if (port_arg && (!zcl_parse_i64(port_arg, &port) || port < 0 || port > UINT16_MAX)) {
        LOG_WARN(ASSET_SWARM, "Asset swarm seeder requires -assetswarmport in 0..65535");
        return false;
    }
    g_config = (struct av_sw_embedded_config){
        .vault = vault, .bind = bind, .port = (uint16_t)port,
    };
    return true;
}

bool boot_asset_swarm_register_node(struct zcl_service_kernel *kernel,
                                    const struct app_context *ctx)
{
    if (!ctx)
        return true;
    enum boot_asset_swarm_mode mode = asset_swarm_mode();
    bool listening = GetBoolArg("-listen", true) && ctx->listen;
    if (!boot_asset_swarm_enabled(ctx, mode, listening, true))
        return true;
    const char *vault = GetArg("-assetswarmvault", NULL);
    if (mode == BOOT_ASSET_SWARM_AUTO && !av_sw_embedded_vault_present(vault))
        return true;
    /* Both strict seccomp profiles omit the file lock used by telemetry. */
    if (ctx->confine) {
        LOG_WARN(ASSET_SWARM, "Asset swarm seeder is unavailable with -confine");
        return true;
    }
    if (!asset_swarm_read_config(ctx, vault))
        return true;
    return boot_asset_swarm_register_service(kernel, &g_config);
}
