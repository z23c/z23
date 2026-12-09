/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: live daemon AF_UNIX distcc.sock startup and peer-selecting
 * IPC dispatcher across paired MESH_PAIRING_CAP_COMPILE Noise peers. */

#include "mesh_distcc_internal.h"
#include "boot_mesh_status_internal.h"

#include "base/safe_alloc.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/un.h>
#endif

#define DISTCC_IPC_TAG "mesh.distcc"
#define DISTCC_IPC_MAX_PEERS 64u
#define DISTCC_IPC_REMOTE_TIMEOUT_MS 15000u
#define DISTCC_IPC_SUN_PATH_LIMIT 104u

static _Atomic uint32_t g_ipc_rr_cursor = 0;

static bool distcc_ipc_svc_ready(const struct boot_svc_ctx *svc)
{
    return svc && svc->msg_processor && svc->msg_processor->net_mgr &&
           svc->msg_processor->net_mgr->noise_enabled;
}

static bool distcc_ipc_fp_is_zero(const uint8_t fp[32])
{
    for (size_t i = 0; i < 32; i++) {
        if (fp[i] != 0)
            return false;
    }
    return true;
}

static bool distcc_ipc_has_peer(const uint8_t peers[][32], size_t count,
                                const uint8_t pk[32])
{
    for (size_t i = 0; i < count; i++) {
        if (memcmp(peers[i], pk, 32) == 0)
            return true;
    }
    return false;
}

static struct node_db *distcc_ipc_node_db(struct boot_svc_ctx *svc)
{
    struct node_db *ndb = svc ? boot_node_db(svc) : NULL;
    if (!ndb)
        ndb = app_runtime_node_db();
    return (ndb && ndb->open) ? ndb : NULL;
}

static bool distcc_ipc_peer_eligible(struct net_manager *nm,
                                     const struct db_mesh_pairing *row,
                                     int64_t now,
                                     const uint8_t toolchain_fp[32],
                                     const uint8_t seen[][32], size_t seen_n)
{
    const uint8_t *pk = row->peer_noise_pubkey;
    if (!mesh_pairing_allows(row, MESH_PAIRING_CAP_COMPILE, now))
        return false;
    if (distcc_ipc_has_peer(seen, seen_n, pk))
        return false;
    if (mesh_distcc_peer_is_quarantined(pk, toolchain_fp))
        return false;
    return boot_mesh_observe_session_peer(nm, pk) == BOOT_MESH_SESSION_LIVE;
}

static size_t distcc_ipc_collect_peers(struct boot_svc_ctx *svc,
                                       const uint8_t toolchain_fp[32],
                                       uint8_t out_peers[][32], size_t cap)
{
    struct node_db *ndb = distcc_ipc_node_db(svc);
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!ndb || !distcc_ipc_svc_ready(svc) || now <= 0 || cap == 0)
        return 0;

    struct db_mesh_pairing *rows =
        zcl_calloc(DISTCC_IPC_MAX_PEERS, sizeof(*rows), "distcc_ipc_pairings");
    if (!rows)
        return 0;

    struct net_manager *nm = svc->msg_processor->net_mgr;
    int count = db_mesh_pairing_list(ndb, rows, DISTCC_IPC_MAX_PEERS);
    size_t found = 0;
    for (int i = 0; i < count && found < cap; i++) {
        if (!distcc_ipc_peer_eligible(nm, &rows[i], now, toolchain_fp,
                                      out_peers, found))
            continue;
        memcpy(out_peers[found], rows[i].peer_noise_pubkey, 32);
        found++;
    }
    free(rows);
    return found;
}

static bool distcc_ipc_encode_ok(const struct mesh_distcc_remote_result *res,
                                 uint8_t **wire_out, size_t *wire_len_out)
{
    if (!res || !wire_out || !wire_len_out ||
        res->status != VCS_DIST_STATUS_OK || res->exit_code != 0 ||
        res->obj_len == 0)
        return false;

    struct vcs_dist_wire_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.version = VCS_DIST_WIRE_VERSION;
    resp.status = (uint32_t)res->status;
    resp.exit_code = res->exit_code;
    resp.elapsed_ms = res->elapsed_ms;
    resp.confinement_mask = res->confinement_mask;
    resp.obj_len = (uint32_t)res->obj_len;
    resp.stderr_len = (uint32_t)res->stderr_len;
    memcpy(resp.object_sha3, res->object_sha3, 32);
    memcpy(resp.stderr_sha3, res->stderr_sha3, 32);
    resp.obj_bytes = res->obj_bytes;
    resp.stderr_bytes = res->stderr_len ? res->stderr_bytes : NULL;

    size_t need = vcs_dist_wire_resp_encoded_size(resp.obj_len,
                                                  resp.stderr_len);
    uint8_t *buf = need ? zcl_malloc(need, "mesh_distcc_ipc_resp") : NULL;
    size_t encoded = 0;
    if (!buf || !vcs_dist_wire_resp_encode(&resp, buf, need, &encoded)) {
        free(buf);
        return false;
    }
    *wire_out = buf;
    *wire_len_out = encoded;
    return true;
}

static bool distcc_ipc_try_peer(const uint8_t peer_pk[32],
                                const struct vcs_dist_wire_req *req,
                                uint8_t **resp_wire_out,
                                size_t *resp_wire_len_out)
{
    if (mesh_distcc_peer_is_quarantined(peer_pk, req->toolchain_fp))
        return false;
    struct mesh_distcc_remote_result res;
    bool ok = mesh_distcc_compile_remote(peer_pk, req,
                                         DISTCC_IPC_REMOTE_TIMEOUT_MS, &res);
    bool done = false;
    if (ok && res.status == VCS_DIST_STATUS_OK && res.exit_code == 0 &&
        res.obj_len > 0) {
        done = distcc_ipc_encode_ok(&res, resp_wire_out, resp_wire_len_out);
    } else if (res.status == VCS_DIST_STATUS_TOOLCHAIN_MISMATCH) {
        mesh_distcc_record_quarantine(peer_pk, req->toolchain_fp);
    }
    mesh_distcc_remote_result_free(&res);
    return done;
}

bool mesh_distcc_daemon_ipc_handler(const struct vcs_dist_wire_req *req,
                                    uint8_t **resp_wire_out,
                                    size_t *resp_wire_len_out,
                                    void *ctx)
{
    struct boot_svc_ctx *svc =
        ctx ? (struct boot_svc_ctx *)ctx : mesh_distcc_service_ctx();
    if (!req || !resp_wire_out || !resp_wire_len_out ||
        !distcc_ipc_svc_ready(svc) || distcc_ipc_fp_is_zero(req->toolchain_fp))
        return false;

    uint8_t peers[DISTCC_IPC_MAX_PEERS][32];
    size_t count = distcc_ipc_collect_peers(svc, req->toolchain_fp,
                                            peers, DISTCC_IPC_MAX_PEERS);
    if (count == 0)
        return false;

    uint32_t ticket = atomic_fetch_add(&g_ipc_rr_cursor, 1u);
    size_t start = (size_t)(ticket % (uint32_t)count);
    for (size_t step = 0; step < count; step++) {
        if (distcc_ipc_try_peer(peers[(start + step) % count], req,
                                resp_wire_out, resp_wire_len_out))
            return true;
    }
    return false;
}

#if !defined(_WIN32)
static const char *distcc_ipc_datadir(const struct boot_svc_ctx *svc)
{
    if (svc->datadir && svc->datadir[0])
        return svc->datadir;
    if (svc->app_ctx && svc->app_ctx->datadir && svc->app_ctx->datadir[0])
        return svc->app_ctx->datadir;
    return NULL;
}
#endif

void mesh_distcc_ipc_daemon_start(struct boot_svc_ctx *svc)
{
#if defined(_WIN32)
    (void)svc;
#else
    if (!distcc_ipc_svc_ready(svc))
        return;
    const char *datadir = distcc_ipc_datadir(svc);
    if (!datadir)
        return;

    struct sockaddr_un probe;
    size_t limit = sizeof(probe.sun_path);
    if (limit > DISTCC_IPC_SUN_PATH_LIMIT)
        limit = DISTCC_IPC_SUN_PATH_LIMIT;
    char sock_path[DISTCC_IPC_SUN_PATH_LIMIT];
    int n = snprintf(sock_path, limit, "%s/distcc.sock", datadir);
    if (n <= 0 || (size_t)n >= limit) {
        LOG_WARN(DISTCC_IPC_TAG,
                 "skipping distcc IPC socket: path under %s exceeds %zu-byte sun_path limit",
                 datadir, limit - 1u);
        return;
    }
    if (!mesh_distcc_ipc_start(sock_path, mesh_distcc_daemon_ipc_handler,
                               svc)) {
        LOG_WARN(DISTCC_IPC_TAG,
                 "distcc IPC bridge failed to start on %s; remote compile offload disabled",
                 sock_path);
        return;
    }
    LOG_INFO(DISTCC_IPC_TAG, "distcc IPC bridge listening on %s", sock_path);
#endif
}
