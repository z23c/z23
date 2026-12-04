/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Read-only dumpstate snapshot of the node-global swarm engine. */

#include "vcs/package_swarm_status.h"

#include "vcs/package_swarm_node.h"

#include "base/hex.h"
#include "json/json.h"
#include "util/log_macros.h"

static bool push_download_traffic(struct json_value *obj,
                                  const struct vcs_swarm_download_status *st)
{
    return json_push_kv_int(obj, "fetched_bytes", (int64_t)st->fetched_bytes) &&
        json_push_kv_int(obj, "requested_bytes", (int64_t)st->requested_bytes) &&
        json_push_kv_int(obj, "transferred_bytes", (int64_t)st->transferred_bytes) &&
        json_push_kv_int(obj, "reused_bytes", (int64_t)st->reused_bytes) &&
        json_push_kv_int(obj, "requested_objects", (int64_t)st->requested_objects) &&
        json_push_kv_int(obj, "transferred_objects", (int64_t)st->transferred_objects) &&
        json_push_kv_int(obj, "reused_objects", (int64_t)st->reused_objects) &&
        json_push_kv_int(obj, "maximum_package_bytes", (int64_t)st->maximum_package_bytes);
}

static bool push_download_progress(struct json_value *obj,
                                   const struct vcs_swarm_download_status *st)
{
    return json_push_kv_str(obj, "state", vcs_swarm_download_state_string(st->state)) &&
        (!st->rule || json_push_kv_str(obj, "rule", st->rule)) &&
        json_push_kv_int(obj, "advertisers", (int64_t)st->advertisers) &&
        json_push_kv_int(obj, "inflight", (int64_t)st->inflight) &&
        json_push_kv_int(obj, "present_chunks", (int64_t)st->present_chunks) &&
        json_push_kv_int(obj, "total_chunks", (int64_t)st->total_chunks) &&
        json_push_kv_int(obj, "present_bytes", (int64_t)st->present_bytes) &&
        json_push_kv_int(obj, "total_bytes", (int64_t)st->total_bytes) &&
        push_download_traffic(obj, st);
}

static int64_t chunk_count(uint64_t count)
{
    return count > INT64_MAX ? INT64_MAX : (int64_t)count;
}

bool vcs_swarm_download_push_json(struct json_value *out,
                                  const struct vcs_swarm_download_status *st)
{
    struct json_value obj = {0};
    json_set_object(&obj);
    bool ok = push_download_progress(&obj, st) &&
        json_push_kv_int(&obj, "chunk_timeouts", chunk_count(st->chunk_timeouts)) &&
        json_push_kv_int(&obj, "chunk_invalid", chunk_count(st->chunk_invalid)) &&
        json_push_kv_bool(&obj, "chunk_counts_clamped",
                          st->chunk_timeouts > INT64_MAX || st->chunk_invalid > INT64_MAX) &&
        json_push_kv_bool(&obj, "exhausted_chunk_known", st->exhausted_chunk_known);
    if (ok && st->exhausted_chunk_known)
        ok = json_push_kv_int(&obj, "exhausted_chunk", st->exhausted_chunk) &&
             json_push_kv_int(&obj, "exhausted_attempts", st->exhausted_attempts);
    ok = ok && json_push_kv(out, "download", &obj);
    json_free(&obj);
    return ok;
}

static void push_advertised(struct json_value *out,
                            struct vcs_swarm_engine *engine)
{
    /* One extra unique root tells remote consumers that their 64-row public
     * catalog is incomplete. advertised_count is bounded to this lookahead,
     * not the total number of roots held across all peers. */
    struct vcs_swarm_advertised rows[VCS_SWARM_MAX_LOCAL_ANNOUNCES + 1u];
    size_t n = 0;
    if (engine)
        n = vcs_swarm_engine_advertised(engine, rows,
                                        VCS_SWARM_MAX_LOCAL_ANNOUNCES + 1u);
    json_push_kv_int(out, "advertised_count", (int64_t)n);
    struct json_value advertised = {0};
    json_set_array(&advertised);
    for (size_t i = 0; i < n; i++) {
        char hex[65];
        zcl_hex_encode(rows[i].root, 32, hex);
        struct json_value row = {0};
        json_set_object(&row);
        json_push_kv_str(&row, "root", hex);
        json_push_kv_int(&row, "advertisers",
                         (int64_t)rows[i].advertisers);
        json_push_back(&advertised, &row);
        json_free(&row);
    }
    json_push_kv(out, "advertised", &advertised);
    json_free(&advertised);
}

bool vcs_package_swarm_status_dump_state_json(struct json_value *out,
                                              const char *key)
{
    (void)key;
    if (!out)
        LOG_FAIL("zcode_swarm", "Package download status could not be prepared because its output is missing. Please include this message when reporting the problem.");
    json_set_object(out);

    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    if (!engine) {
        json_push_kv_bool(out, "enabled", false);
        json_push_kv_bool(out, "present", false);
        json_push_kv_int(out, "peer_count", 0);
        json_push_kv_int(out, "active_downloads", 0);
        struct json_value peers = {0};
        json_set_array(&peers);
        json_push_kv(out, "peers", &peers);
        json_free(&peers);
        push_advertised(out, NULL);
        return true;
    }

    uint64_t ids[VCS_SWARM_MAX_PEERS];
    size_t peer_count = vcs_swarm_engine_peer_ids(
        engine, ids, VCS_SWARM_MAX_PEERS);
    size_t active = vcs_swarm_engine_active_downloads(engine);

    json_push_kv_bool(out, "enabled", true);
    json_push_kv_bool(out, "present", true);
    json_push_kv_int(out, "peer_count", (int64_t)peer_count);
    json_push_kv_int(out, "active_downloads", (int64_t)active);

    struct json_value peers = {0};
    json_set_array(&peers);
    for (size_t i = 0; i < peer_count; i++) {
        struct vcs_swarm_transfer xfer;
        uint64_t served = 0;
        uint64_t fetched = 0;
        if (vcs_swarm_engine_transfer_snapshot(engine, ids[i], &xfer)) {
            served = xfer.served;
            fetched = xfer.fetched;
        }
        struct json_value row = {0};
        json_set_object(&row);
        json_push_kv_int(&row, "peer_id", (int64_t)ids[i]);
        json_push_kv_int(&row, "served_bytes", (int64_t)served);
        json_push_kv_int(&row, "fetched_bytes", (int64_t)fetched);
        json_push_back(&peers, &row);
        json_free(&row);
    }
    json_push_kv(out, "peers", &peers);
    json_free(&peers);
    push_advertised(out, engine);
    return true;
}
