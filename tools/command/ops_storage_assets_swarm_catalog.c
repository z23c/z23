/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: discover seeders, probe their health, and merge live catalog rows.
 */

#include "command/ops_storage_assets_priv.h"
#include "command/ops_storage_assets_swarm.h"

#include "platform/clock.h"

#include <stdlib.h>

static bool av_sw_add_peer(struct av_sw_peer *peers, size_t *count,
                           const char *spec, size_t len)
{
    char host[AV_SW_ENDPOINT_CAP];
    uint16_t port;
    if (!av_sw_split_endpoint(spec, len, host, &port))
        return false;
    for (size_t i = 0; i < *count; i++)
        if (strlen(peers[i].spec) == len && memcmp(peers[i].spec, spec, len) == 0)
            return true;
    if (*count == AV_SW_PEERS)
        return false;
    struct av_sw_peer *peer = &peers[(*count)++];
    memcpy(peer->spec, spec, len);
    peer->spec[len] = '\0';
    peer->rtt = -1;
    (void)av_sw_resolve(host, port, &peer->endpoint);
    return true;
}

static bool av_sw_peer_list(struct av_sw_peer *peers, size_t *count,
                            const char *list, bool strict)
{
    for (const char *p = list; p;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (!av_sw_add_peer(peers, count, p, len) && strict)
            return false;
        if (!strict && *count == AV_SW_PEERS)
            break;
        p = comma ? comma + 1 : NULL;
    }
    return true;
}

bool av_sw_discover(struct zcl_command_reply *reply, const char *vault,
                    const struct json_value *input, struct av_sw_peer *peers,
                    size_t *count)
{
    const struct json_value *given = json_get(input, "peers");
    if (given && given->type != JSON_NULL && given->type != JSON_STR)
        return false;
    const char *list = json_get_str(given);
    if (list && *list)
        return av_sw_peer_list(peers, count, list, true);

    const char *env = getenv("ZCL_ASSET_SWARM_PEERS");
    if (env && *env)
        (void)av_sw_peer_list(peers, count, env, false);
    if (*count)
        return true;

    char endpoints[AV_SW_PEERS][AV_SW_ENDPOINT_CAP];
    size_t n = av_load_peer_endpoints(reply, vault, endpoints, AV_SW_PEERS);
    for (size_t i = 0; i < n; i++)
        (void)av_sw_add_peer(peers, count, endpoints[i], strlen(endpoints[i]));
    static const char bootstrap[] = "z23.sh:22330";
    return *count || av_sw_add_peer(peers, count, bootstrap, sizeof(bootstrap) - 1);
}

struct av_sw_probe {
    struct av_sw_rpc rpc;
    uint8_t pong[AV_SW_PONG];
    int64_t start_ns;
};

static size_t av_sw_probe_fds(size_t count, struct av_sw_probe *probe,
                               platform_socket_pollfd fds[], size_t indexes[])
{
    size_t n = 0;
    for (size_t i = 0; i < count; i++) {
        struct av_sw_rpc *rpc = &probe[i].rpc;
        if (rpc->fd == PLATFORM_SOCKET_INVALID)
            continue;
        fds[n] = (platform_socket_pollfd){ .fd = rpc->fd, .events = av_sw_rpc_events(rpc) };
        indexes[n++] = i;
    }
    return n;
}

static void av_sw_probe_result(struct av_sw_peer *peer, struct av_sw_probe *probe,
                               short events, int64_t now)
{
    enum av_sw_result result = av_sw_rpc_step(&probe->rpc, events, now);
    if (result == AV_SW_PENDING)
        return;
    peer->healthy = result == AV_SW_DONE && av_sw_pong(&probe->rpc, &peer->collections, &peer->blobs);
    if (peer->healthy)
        peer->rtt = clock_now_monotonic_ns() - probe->start_ns;
    av_sw_close(&probe->rpc.fd);
}

size_t av_sw_probe_peers(struct av_sw_peer *peers, size_t count)
{
    struct av_sw_probe probes[AV_SW_PEERS] = {0};
    for (size_t i = 0; i < count; i++) {
        struct av_sw_probe *p = &probes[i];
        const struct av_sw_endpoint *ep = &peers[i].endpoint;
        p->rpc.fd = PLATFORM_SOCKET_INVALID;
        if (ep->len) {
            p->start_ns = clock_now_monotonic_ns();
            av_sw_rpc_start(&p->rpc, ep, AV_SW_PING, NULL, 0, p->pong, sizeof(p->pong));
        }
    }
    for (;;) {
        platform_socket_pollfd fds[AV_SW_PEERS];
        size_t indexes[AV_SW_PEERS];
        size_t n = av_sw_probe_fds(count, probes, fds, indexes);
        if (!n || av_sw_poll(fds, n, 50) < 0)
            break;
        int64_t now = av_sw_now_ms();
        for (size_t i = 0; i < n; i++)
            av_sw_probe_result(&peers[indexes[i]], &probes[indexes[i]],
                               fds[i].revents, now);
    }
    size_t healthy = 0;
    for (size_t i = 0; i < count; i++) {
        av_sw_close(&probes[i].rpc.fd);
        healthy += peers[i].healthy;
    }
    return healthy;
}

static bool av_sw_append_peer(struct json_value *rows, const struct av_sw_peer *peer,
                              bool inventory)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    int64_t rtt_ms = peer->rtt < 0 ? -1 : peer->rtt / 1000000;
    bool ok = json_push_kv_str(&row, "endpoint", peer->spec) &&
              json_push_kv_bool(&row, "healthy", peer->healthy) &&
              json_push_kv_int(&row, "rtt_ms", rtt_ms);
    if (ok && inventory)
        ok = json_push_kv_int(&row, "collections", peer->collections) &&
             json_push_kv_int(&row, "blobs", peer->blobs);
    ok = ok && json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

bool av_sw_append_peer_rows(struct json_value *out, const struct av_sw_peer *peers,
                            size_t count, bool inventory)
{
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++)
        ok = av_sw_append_peer(&rows, &peers[i], inventory);
    ok = ok && json_push_kv(out, "peers", &rows);
    json_free(&rows);
    return ok;
}

struct av_sw_advertisement {
    char name[AV_NAME_MAX + 1];
    char root[65];
    int64_t files, bytes;
    uint32_t holder;
};

static bool av_sw_read_advertisement(const struct json_value *row,
                                     struct av_sw_advertisement *ad,
                                     size_t peer_index)
{
    const char *name = av_opt_str(row, "collection");
    const char *root = av_opt_str(row, "merkle_root");
    uint8_t digest[32];
    int64_t files = json_get_int_or(row, "file_count", -1);
    int64_t bytes = json_get_int_or(row, "total_bytes", -1);
    if (!av_valid_ident(name) || !root || !av_parse_sha3_hex(root, digest) ||
        files < 0 || files > AV_MAX_FILES || bytes < 0)
        return false;
    snprintf(ad->name, sizeof(ad->name), "%s", name);
    snprintf(ad->root, sizeof(ad->root), "%s", root);
    ad->files = files;
    ad->bytes = bytes;
    ad->holder = UINT32_C(1) << peer_index;
    return true;
}

static bool av_sw_fetch_catalog(const struct av_sw_peer *peer, uint8_t *buf,
                                struct av_sw_advertisement *ads, size_t *count,
                                size_t peer_index)
{
    struct av_sw_rpc rpc;
    av_sw_rpc_start(&rpc, &peer->endpoint, AV_SW_CATALOG, NULL, 0, buf, AV_SW_CHUNK);
    if (!av_sw_rpc_wait(&rpc))
        return false;
    struct json_value rows;
    json_init(&rows);
    bool ok = json_read(&rows, (const char *)buf, rpc.len) && rows.type == JSON_ARR;
    size_t n = ok ? json_size(&rows) : 0;
    ok = ok && n <= AV_MAX_COLLECTIONS;
    for (size_t i = 0; ok && i < n; i++)
        ok = av_sw_read_advertisement(json_at(&rows, i), &ads[*count + i], peer_index);
    if (ok)
        *count += n;
    json_free(&rows);
    return ok;
}

static int av_sw_advertisement_cmp(const void *a, const void *b)
{
    const struct av_sw_advertisement *left = a, *right = b;
    int name = strcmp(left->name, right->name);
    if (name)
        return name;
    int root = strcmp(left->root, right->root);
    if (root)
        return root;
    return (left->holder > right->holder) - (left->holder < right->holder);
}

static bool av_sw_catalog_row(struct json_value *rows,
                              const struct av_sw_advertisement *ad,
                              uint32_t holders, bool conflict)
{
    int64_t peers_hosting = 0;
    for (; holders; holders &= holders - 1)
        peers_hosting++;
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "collection", ad->name) &&
              json_push_kv_str(&row, "merkle_root", ad->root) &&
              json_push_kv_int(&row, "file_count", ad->files) &&
              json_push_kv_int(&row, "total_bytes", ad->bytes) &&
              json_push_kv_int(&row, "peers_hosting", peers_hosting) &&
              json_push_kv_bool(&row, "conflict", conflict) &&
              json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

static bool av_sw_catalog_group(struct json_value *rows,
                                const struct av_sw_advertisement *ads,
                                size_t n, bool conflict)
{
    for (size_t i = 0; i < n;) {
        size_t first = i++;
        uint32_t holders = ads[first].holder;
        while (i < n && strcmp(ads[i].root, ads[first].root) == 0)
            holders |= ads[i++].holder;
        if (!av_sw_catalog_row(rows, &ads[first], holders, conflict))
            return false;
    }
    return true;
}

static bool av_sw_catalog_page(struct json_value *out, const struct json_value *rows,
                                const struct zcl_command_request *request, size_t offset)
{
    size_t total = json_size(rows);
    size_t limit = request->max_items ? request->max_items : total;
    size_t budget = request->success_data_budget_provided ?
        request->success_data_budget : ZCL_COMMAND_LARGE_LIST_BUDGET - 1024;
    /* Reserve room for the array key, separators, and the continuation cursor. */
    size_t used = json_write(out, NULL, 0) + 80;
    struct json_value page;
    json_init(&page);
    json_set_array(&page);
    size_t i = offset;
    bool ok = true;
    for (; ok && i < total && i - offset < limit; i++) {
        const struct json_value *row = json_at(rows, i);
        size_t cost = json_write(row, NULL, 0) + 1;
        if (used + cost > budget)
            break;
        ok = json_push_back(&page, row);
        used += cost;
    }
    ok = ok && (i > offset || i >= total) && json_push_kv(out, "collections", &page);
    if (ok && i < total) {
        char cursor[32];
        snprintf(cursor, sizeof(cursor), "%zu", i);
        ok = json_push_kv_str(out, "next_cursor", cursor);
    }
    json_free(&page);
    return ok;
}

static bool av_sw_merge_catalog(struct json_value *out, struct av_sw_advertisement *ads,
                                size_t n, const struct zcl_command_request *request,
                                size_t offset)
{
    qsort(ads, n, sizeof(*ads), av_sw_advertisement_cmp);
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    size_t conflicts = 0;
    bool ok = true;
    for (size_t i = 0; ok && i < n;) {
        size_t first = i++;
        while (i < n && strcmp(ads[i].name, ads[first].name) == 0)
            i++;
        bool conflict = strcmp(ads[first].root, ads[i - 1].root) != 0;
        conflicts += conflict;
        ok = av_sw_catalog_group(&rows, ads + first, i - first, conflict);
    }
    ok = ok && json_push_kv_int(out, "collection_count", (int64_t)json_size(&rows)) &&
         json_push_kv_int(out, "conflict_count", (int64_t)conflicts) &&
         av_sw_catalog_page(out, &rows, request, offset);
    json_free(&rows);
    return ok;
}

static bool av_sw_collect_catalog(struct zcl_command_reply *reply,
                                  struct av_sw_peer *peers, size_t count,
                                  const struct zcl_command_request *request, size_t offset)
{
    uint8_t *buf = zcl_reply_alloc(reply, AV_SW_CHUNK, "av.sw.catalog.wire");
    struct av_sw_advertisement *ads = zcl_reply_alloc(
        reply, count * AV_MAX_COLLECTIONS * sizeof(*ads), "av.sw.catalog.ads");
    if (!buf || !ads)
        return false;
    (void)av_sw_probe_peers(peers, count);
    size_t n = 0, healthy = 0;
    for (size_t i = 0; i < count; i++) {
        if (peers[i].healthy)
            peers[i].healthy = av_sw_fetch_catalog(&peers[i], buf, ads, &n, i);
        healthy += peers[i].healthy;
    }
    return av_sw_append_peer_rows(&reply->data, peers, count, true) &&
           json_push_kv_int(&reply->data, "peers_healthy", (int64_t)healthy) &&
           av_sw_merge_catalog(&reply->data, ads, n, request, offset);
}

static bool av_sw_catalog_offset(const char *cursor, size_t *offset)
{
    if (!cursor || !*cursor)
        return true;
    size_t digits = strspn(cursor, "0123456789");
    if (digits > 4 || cursor[digits])
        return false;
    *offset = (size_t)strtoul(cursor, NULL, 10);
    return *offset <= AV_SW_PEERS * AV_MAX_COLLECTIONS;
}

void zcl_native_handle_ops_storage_assets_catalog(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    char vault[AV_PATH_CAP];
    struct av_sw_peer peers[AV_SW_PEERS] = {0};
    size_t count = 0, offset = 0;
    if (!av_sw_catalog_offset(request->cursor, &offset) ||
        !av_resolve_vault(request->input, vault, sizeof(vault), NULL) ||
        !av_sw_discover(reply, vault, request->input, peers, &count)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_SWARM_BAD_INPUT",
                       "validate", "Invalid catalog vault, peer list, or cursor",
                       "ops.storage.assets.catalog");
        return;
    }
    if (!av_sw_collect_catalog(reply, peers, count, request, offset)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_SWARM_ALLOC_FAILED",
                       "catalog", "Cannot allocate or serialize catalog", vault);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}
