/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: serve vault assets and verify, fetch, and publish peer collections.
 */

#include "command/ops_storage_assets_priv.h"
#include "command/ops_storage_assets_swarm.h"

#include "base/hex.h"
#include "base/serialize_le.h"
#include "platform/clock.h"
#include "platform/directory_compat.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "util/path_util.h"
#include "util/signal_handler.h"

#include <stdlib.h>
#include <signal.h>
#include <stdatomic.h>

enum av_sw_metric {
    SERVED_CHUNKS, SERVED_BYTES, SERVED_MANIFESTS, SERVE_ERRORS,
    PULLS_TOTAL, PULLS_FAILED, FETCHED_BLOBS, FETCHED_BYTES, DEDUP_SKIPPED,
    FAILOVERS, CORRUPT_REJECTIONS, PULL_MBPS, PULL_P95, LAST_PULL, LAST_SERVE,
    AV_SW_METRICS
};

struct av_sw_metrics {
    uint64_t value[AV_SW_METRICS];
};

static const char *const av_sw_metric_keys[AV_SW_METRICS] = {
    "served_chunks", "served_bytes", "served_manifests", "serve_errors",
    "pulls_total", "pulls_failed", "fetched_blobs", "fetched_bytes",
    "dedup_skipped_blobs", "failovers", "corrupt_rejections",
    "last_pull_mbps_x100", "last_pull_p95_chunk_ms", "last_pull_at", "last_serve_at"
};

static uint64_t av_sw_metric_merge(const struct json_value *old,
                                   const struct av_sw_metrics *delta, size_t i)
{
    int64_t previous = json_get_int_or(old, av_sw_metric_keys[i], 0);
    uint64_t value = previous > 0 ? (uint64_t)previous : 0;
    if (i < PULL_MBPS) {
        uint64_t add = delta->value[i];
        return add > (uint64_t)INT64_MAX - value ? (uint64_t)INT64_MAX : value + add;
    }
    bool update = i == LAST_SERVE ? delta->value[LAST_SERVE] != 0 :
                                    delta->value[PULLS_TOTAL] != 0;
    return update ? delta->value[i] : value;
}

static bool av_sw_telemetry_write(struct zcl_command_reply *reply, const char *vault,
                                  const char *path, const struct av_sw_metrics *delta)
{
    struct json_value old, doc;
    json_init(&old);
    json_init(&doc);
    json_set_object(&doc);
    (void)av_read_json_file(reply, path, &old);
    bool ok = json_push_kv_str(&doc, "schema", "z23.asset_vault.telemetry.v1") &&
              json_push_kv_int(&doc, "updated_at", clock_now_wall_ms() / 1000);
    for (size_t i = 0; ok && i < AV_SW_METRICS; i++)
        ok = json_push_kv_int(&doc, av_sw_metric_keys[i],
                              (int64_t)av_sw_metric_merge(&old, delta, i));
    ok = ok && av_write_atomic_json(reply, vault, path, &doc);
    json_free(&doc);
    json_free(&old);
    return ok;
}

static bool av_sw_telemetry(struct zcl_command_reply *reply, const char *vault,
                            const struct av_sw_metrics *delta)
{
    char path[AV_PATH_CAP], lock_path[AV_PATH_CAP];
    if (!zcl_path_join(path, sizeof(path), vault, "telemetry.json") ||
        !zcl_path_join(lock_path, sizeof(lock_path), vault, ".telemetry.lock"))
        return false;
    struct platform_private_file lock;
    platform_private_file_init(&lock);
    if (!platform_private_file_open_locked_create(lock_path, &lock))
        return false;
    bool ok = av_sw_telemetry_write(reply, vault, path, delta);
    platform_private_file_close(&lock);
    return ok;
}

static bool av_sw_flush_metrics(struct zcl_command_reply *reply, const char *vault,
                               const struct av_sw_metrics *delta)
{
    for (int attempt = 0; attempt < 20; attempt++) {
        if (av_sw_telemetry(reply, vault, delta))
            return true;
        platform_sleep_ms(10);
    }
    return false;
}

static bool av_sw_int(const struct json_value *in, const char *key, int64_t fallback,
                      int64_t min, int64_t max, int64_t *out)
{
    const struct json_value *v = json_get(in, key);
    if (v && v->type != JSON_INT)
        return false;
    *out = v ? json_get_int(v) : fallback;
    return *out >= min && *out <= max;
}

static bool av_sw_manifest_path(const char *vault, const char *collection,
                                char dir[AV_PATH_CAP], char path[AV_PATH_CAP])
{
    char leaf[AV_NAME_MAX + 6];
    snprintf(leaf, sizeof(leaf), "%s.json", collection);
    return zcl_path_join(dir, AV_PATH_CAP, vault, "manifests") &&
           zcl_path_join(path, AV_PATH_CAP, dir, leaf);
}

enum av_sw_server_phase { AV_SRV_HEADER, AV_SRV_REQUEST, AV_SRV_RESPONSE };

struct av_sw_client {
    platform_socket_t fd;
    struct platform_private_file manifest;
    enum av_sw_server_phase phase;
    uint8_t header[AV_SW_HEADER];
    uint8_t request[AV_SW_REQ_MAX];
    uint8_t op;
    uint8_t response;
    uint8_t *buf;
    size_t len, pos;
    uint64_t file_size, file_offset;
    int64_t deadline;
    bool close_after;
};

struct av_sw_embedded_handle {
    struct zcl_command_reply reply;
    char vault[AV_PATH_CAP];
    platform_socket_t listener;
    void (*heartbeat)(void);
    struct av_sw_client *clients;
    char *catalog;
    uint32_t catalog_size;
    uint32_t collections, blobs;
    struct av_sw_metrics metrics;
    uint64_t accepted_requests;
    int64_t limit, idle_ms, activity, next_telemetry, reload_ms, next_reload;
};

static bool av_sw_catalog_row(struct json_value *rows, const struct av_col_summary *col)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "collection", col->name) &&
              json_push_kv_str(&row, "merkle_root", col->merkle_hex) &&
              json_push_kv_int(&row, "file_count", (int64_t)col->file_count) &&
              json_push_kv_int(&row, "total_bytes", (int64_t)col->total_bytes) &&
              json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

static bool av_sw_server_catalog(struct av_sw_embedded_handle *server,
                                  const volatile _Atomic bool *stop_requested)
{
    struct av_col_summary *cols = zcl_reply_alloc(
        &server->reply, AV_MAX_COLLECTIONS * sizeof(*cols), "av.sw.collections");
    if (!cols)
        return false;
    struct av_verify_counts counts = {0};
    bool scanned;
    size_t n = av_scan_local_manifests(&server->reply, server->vault, false, NULL, 0,
                                      cols, AV_MAX_COLLECTIONS, &counts, NULL, &scanned,
                                      stop_requested);
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    bool ok = scanned;
    uint32_t collections = 0;
    for (size_t i = 0; ok && i < n; i++) {
        if (cols[i].valid) {
            ok = av_sw_catalog_row(&rows, &cols[i]);
            collections++;
        }
    }
    size_t len = ok ? json_write(&rows, NULL, 0) : 0;
    ok = len && len <= AV_SW_CHUNK &&
         json_write(&rows, server->catalog, AV_SW_CHUNK + 1) == len;
    json_free(&rows);
    if (!ok)
        return false;
    uint64_t blobs = 0;
    (void)av_measure_blob_store(server->vault, &blobs, stop_requested);
    server->blobs = blobs > UINT32_MAX ? UINT32_MAX : (uint32_t)blobs;
    server->collections = collections;
    server->catalog_size = (uint32_t)len;
    return true;
}

static bool av_sw_reload_catalog(struct av_sw_embedded_handle *server,
                                  const volatile _Atomic bool *stop_requested)
{
    struct zcl_frame_mark mark = zcl_frame_mark(&server->reply.scratch);
    bool ok = av_sw_server_catalog(server, stop_requested);
    zcl_frame_release_to(&server->reply.scratch, mark);
    server->next_reload = av_sw_now_ms() + server->reload_ms;
    return ok;
}

static uint32_t av_sw_server_pong(const struct av_sw_embedded_handle *server, uint8_t *body)
{
    zcl_write_u32_le(body, server->collections);
    zcl_write_u32_le(body + 4, server->blobs);
    zcl_write_u32_le(body + 8, AV_SW_VERSION);
    return AV_SW_PONG;
}

static bool av_sw_serve_manifest(struct av_sw_embedded_handle *server, struct av_sw_client *c)
{
    char name[AV_NAME_MAX + 1], dir[AV_PATH_CAP], path[AV_PATH_CAP];
    if (memchr(c->request, 0, c->len))
        return false;
    memcpy(name, c->request, c->len);
    name[c->len] = '\0';
    return av_valid_ident(name) && av_sw_manifest_path(server->vault, name, dir, path) &&
           platform_directory_probe_real(dir) == PLATFORM_DIRECTORY_PROBE_OK &&
           platform_private_file_open_observation(path, &c->manifest) &&
           platform_private_file_size(&c->manifest, &c->file_size) &&
           c->file_size > 0 && c->file_size <= AV_SW_MAX_PAYLOAD;
}

static uint32_t av_sw_serve_blob(const char *vault, const uint8_t *request,
                                 uint8_t *body)
{
    char hex[65], dir[AV_PATH_CAP], path[AV_PATH_CAP], blobs[AV_PATH_CAP];
    zcl_hex_encode(request, 32, hex);
    uint64_t offset = zcl_read_u64_le(request + 32);
    uint32_t len = zcl_read_u32_le(request + 40);
    uint64_t size = 0;
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = len > 0 && len <= AV_SW_CHUNK &&
              zcl_path_join(blobs, sizeof(blobs), vault, "blobs") &&
              av_blob_path(vault, hex, dir, sizeof(dir), path, sizeof(path)) &&
              platform_directory_probe_real(blobs) == PLATFORM_DIRECTORY_PROBE_OK &&
              platform_directory_probe_real(dir) == PLATFORM_DIRECTORY_PROBE_OK &&
              platform_private_file_open_observation(path, &file) &&
              platform_private_file_size(&file, &size) && offset <= size;
    if (ok && size - offset < len)
        len = (uint32_t)(size - offset);
    if (ok && len)
        ok = platform_private_file_read_at(&file, body + AV_SW_BLOB_META, len, offset);
    platform_private_file_close(&file);
    body[0] = ok ? 0 : 1;
    zcl_write_u64_le(body + 1, size);
    return AV_SW_BLOB_META + (ok ? len : 0);
}

static void av_sw_server_frame(struct av_sw_client *c, uint8_t op,
                               uint32_t payload, uint32_t buffered)
{
    c->response = op;
    c->phase = AV_SRV_RESPONSE;
    c->pos = 0;
    c->len = AV_SW_HEADER + buffered;
    c->deadline = av_sw_now_ms() + AV_SW_TIMEOUT_MS;
    av_sw_header_write(c->buf, op, payload);
}

static void av_sw_server_error(struct av_sw_client *c, uint8_t code, const char *why)
{
    size_t len = strlen(why);
    c->buf[AV_SW_HEADER] = code;
    memcpy(c->buf + AV_SW_HEADER + 1, why, len);
    av_sw_server_frame(c, AV_SW_ERR, (uint32_t)len + 1, (uint32_t)len + 1);
}

static void av_sw_server_dispatch(struct av_sw_embedded_handle *server, struct av_sw_client *c)
{
    uint8_t *body = c->buf + AV_SW_HEADER;
    uint32_t len;
    switch (c->op) {
    case AV_SW_PING:
        len = av_sw_server_pong(server, body);
        break;
    case AV_SW_CATALOG:
        len = server->catalog_size;
        memcpy(body, server->catalog, len);
        break;
    case AV_SW_MANIFEST:
        if (!av_sw_serve_manifest(server, c)) {
            platform_private_file_close(&c->manifest);
            c->file_size = 0;
            av_sw_server_error(c, 2, "Manifest unavailable");
            return;
        }
        av_sw_server_frame(c, AV_SW_REPLY | c->op, (uint32_t)c->file_size, 0);
        return;
    case AV_SW_BLOB:
        len = av_sw_serve_blob(server->vault, c->request, body);
        break;
    default:
        av_sw_server_error(c, 1, "Unknown request");
        return;
    }
    av_sw_server_frame(c, AV_SW_REPLY | c->op, len, len);
}

static bool av_sw_request_valid(uint8_t op, uint32_t size)
{
    switch (op) {
    case AV_SW_PING:
    case AV_SW_CATALOG: return size == 0;
    case AV_SW_MANIFEST: return size > 0 && size <= AV_NAME_MAX;
    case AV_SW_BLOB: return size == AV_SW_BLOB_REQ;
    default: return false;
    }
}

static enum av_sw_result av_sw_server_read(struct av_sw_embedded_handle *server,
                                            struct av_sw_client *c)
{
    if (c->phase == AV_SRV_HEADER) {
        enum av_sw_result result = av_sw_recv(c->fd, c->header, AV_SW_HEADER, &c->pos);
        if (result != AV_SW_DONE)
            return result;
        uint32_t len;
        if (!av_sw_header_read(c->header, &c->op, &len) ||
            !av_sw_request_valid(c->op, len)) {
            c->close_after = true;
            av_sw_server_error(c, 1, "Invalid request header");
            return AV_SW_DONE;
        }
        c->phase = AV_SRV_REQUEST;
        c->len = len;
        c->pos = 0;
    }
    enum av_sw_result result = av_sw_recv(c->fd, c->request, c->len, &c->pos);
    if (result == AV_SW_DONE)
        av_sw_server_dispatch(server, c);
    return result;
}

static enum av_sw_result av_sw_server_write(struct av_sw_client *c)
{
    enum av_sw_result result = av_sw_send(c->fd, c->buf, c->len, &c->pos);
    if (result != AV_SW_DONE || c->file_offset == c->file_size)
        return result;
    uint64_t remaining = c->file_size - c->file_offset;
    c->len = remaining > AV_SW_CHUNK ? AV_SW_CHUNK : (size_t)remaining;
    c->pos = 0;
    if (!platform_private_file_read_at(&c->manifest, c->buf, c->len, c->file_offset))
        return AV_SW_FAILED;
    c->file_offset += c->len;
    return AV_SW_PENDING;
}

static void av_sw_client_reset(struct av_sw_client *c, int64_t now)
{
    platform_private_file_close(&c->manifest);
    c->file_offset = 0;
    c->file_size = 0;
    c->phase = AV_SRV_HEADER;
    c->pos = 0;
    c->deadline = now + AV_SW_TIMEOUT_MS;
    c->close_after = false;
}

static void av_sw_server_served(struct av_sw_embedded_handle *s, struct av_sw_client *c)
{
    uint64_t *v = s->metrics.value;
    if (c->response == (AV_SW_REPLY | AV_SW_MANIFEST)) {
        v[SERVED_MANIFESTS]++;
    } else if (c->response == (AV_SW_REPLY | AV_SW_BLOB) && c->buf[AV_SW_HEADER] == 0) {
        v[SERVED_CHUNKS]++;
        v[SERVED_BYTES] += c->len - AV_SW_HEADER - AV_SW_BLOB_META;
    } else if (c->response == AV_SW_ERR || c->response == (AV_SW_REPLY | AV_SW_BLOB)) {
        v[SERVE_ERRORS]++;
    }
    v[LAST_SERVE] = (uint64_t)(clock_now_wall_ms() / 1000);
}

static bool av_sw_server_at_limit(const struct av_sw_embedded_handle *s)
{
    return s->limit > 0 && s->accepted_requests >= (uint64_t)s->limit;
}

static void av_sw_server_drop(struct av_sw_client *c)
{
    platform_private_file_close(&c->manifest);
    av_sw_close(&c->fd);
}

static void av_sw_server_finish(struct av_sw_embedded_handle *s, struct av_sw_client *c,
                                 bool writing, int64_t now)
{
    s->activity = now;
    if (!writing) {
        s->accepted_requests++;
        return;
    }
    av_sw_server_served(s, c);
    if (c->close_after || av_sw_server_at_limit(s))
        av_sw_server_drop(c);
    else
        av_sw_client_reset(c, now);
}

static void av_sw_server_client(struct av_sw_embedded_handle *s, struct av_sw_client *c,
                                 short events, int64_t now)
{
    bool writing = c->phase == AV_SRV_RESPONSE;
    if (now >= c->deadline || (!writing && av_sw_server_at_limit(s))) {
        if (writing || c->pos)
            s->metrics.value[SERVE_ERRORS]++;
        av_sw_server_drop(c);
        return;
    }
    short ready = writing ? PLATFORM_SOCKET_POLL_WRITE : PLATFORM_SOCKET_POLL_READ;
    if (!(events & ready)) {
        if (events)
            av_sw_server_drop(c);
        return;
    }
    enum av_sw_result result = writing ? av_sw_server_write(c) : av_sw_server_read(s, c);
    if (result == AV_SW_FAILED) {
        if (writing || c->pos)
            s->metrics.value[SERVE_ERRORS]++;
        av_sw_server_drop(c);
    } else if (result == AV_SW_DONE)
        av_sw_server_finish(s, c, writing, now);
}

static void av_sw_server_accept(platform_socket_t listener, struct av_sw_client *c,
                                 int64_t now)
{
    struct sockaddr_storage addr;
    size_t size = sizeof(addr);
    c->fd = platform_socket_accept(listener, (struct sockaddr *)&addr, &size);
    if (c->fd == PLATFORM_SOCKET_INVALID)
        return;
    if (!platform_socket_set_nonblocking(c->fd, true)) {
        av_sw_close(&c->fd);
        return;
    }
    (void)platform_socket_set_no_delay(c->fd, true);
    av_sw_client_reset(c, now);
}

static size_t av_sw_server_fds(struct av_sw_embedded_handle *s, platform_socket_t listener,
                                platform_socket_pollfd fds[], size_t indexes[])
{
    size_t n = 0;
    bool room = false;
    for (size_t i = 0; i < AV_SW_CLIENTS; i++) {
        const struct av_sw_client *c = &s->clients[i];
        if (c->fd == PLATFORM_SOCKET_INVALID) {
            room = true;
            continue;
        }
        short events = c->phase == AV_SRV_RESPONSE ? PLATFORM_SOCKET_POLL_WRITE :
                                                     PLATFORM_SOCKET_POLL_READ;
        fds[n] = (platform_socket_pollfd){ .fd = c->fd, .events = events };
        indexes[n++] = i;
    }
    if (room && !av_sw_server_at_limit(s)) {
        fds[n] = (platform_socket_pollfd){ .fd = listener, .events = PLATFORM_SOCKET_POLL_READ };
        indexes[n++] = AV_SW_CLIENTS;
    }
    return n;
}

static void av_sw_server_ready(struct av_sw_embedded_handle *s, size_t index,
                                const platform_socket_pollfd *fd, int64_t now)
{
    if (index != AV_SW_CLIENTS) {
        av_sw_server_client(s, &s->clients[index], fd->revents, now);
        return;
    }
    if (!(fd->revents & PLATFORM_SOCKET_POLL_READ) || av_sw_server_at_limit(s))
        return;
    for (size_t i = 0; i < AV_SW_CLIENTS; i++) {
        if (s->clients[i].fd == PLATFORM_SOCKET_INVALID) {
            av_sw_server_accept(fd->fd, &s->clients[i], now);
            return;
        }
    }
}

static bool av_sw_serve_idle(const struct av_sw_embedded_handle *s, int64_t now)
{
    if (!s->idle_ms || now - s->activity < s->idle_ms)
        return false;
    for (size_t i = 0; i < AV_SW_CLIENTS; i++) {
        if (s->clients[i].fd != PLATFORM_SOCKET_INVALID &&
            s->clients[i].phase == AV_SRV_RESPONSE)
            return false;
    }
    return true;
}

/* Standalone serve commands share process signal dispositions until the last
 * command exits. The embedded lifecycle only observes its caller's flag. */
static volatile _Atomic bool g_av_sw_stop;
static atomic_flag av_sw_signal_lock = ATOMIC_FLAG_INIT;
static unsigned av_sw_signal_users;
static void (*av_sw_previous_int)(int);
static struct signal_handler_termination_guard av_sw_term_guard;

static void av_sw_signal_stop(int sig)
{
    (void)sig;
    g_av_sw_stop = true;
}

static bool av_sw_install_signals(void)
{
    if (!atomic_is_lock_free(&g_av_sw_stop))
        return false;
    g_av_sw_stop = false;
    av_sw_previous_int = signal(SIGINT, av_sw_signal_stop);
    if (av_sw_previous_int == SIG_ERR)
        return false;
    if (signal_handler_termination_enter(av_sw_signal_stop, &av_sw_term_guard) == 0)
        return true;
    (void)signal(SIGINT, av_sw_previous_int);
    return false;
}

static bool av_sw_signals_enter(void)
{
    while (atomic_flag_test_and_set(&av_sw_signal_lock))
        platform_sleep_ms(1);
    bool ok = av_sw_signal_users != 0 || av_sw_install_signals();
    if (ok)
        av_sw_signal_users++;
    atomic_flag_clear(&av_sw_signal_lock);
    return ok;
}

static void av_sw_signals_leave(void)
{
    while (atomic_flag_test_and_set(&av_sw_signal_lock))
        platform_sleep_ms(1);
    if (--av_sw_signal_users == 0) {
        signal_handler_termination_leave(&av_sw_term_guard);
        (void)signal(SIGINT, av_sw_previous_int);
    }
    atomic_flag_clear(&av_sw_signal_lock);
}

static void av_sw_server_tick(struct av_sw_embedded_handle *s, int64_t now,
                               const volatile _Atomic bool *stop_requested)
{
    if (now >= s->next_reload)
        (void)av_sw_reload_catalog(s, stop_requested);
    if (!atomic_load(stop_requested) && now >= s->next_telemetry &&
        (s->metrics.value[LAST_SERVE] || s->metrics.value[SERVE_ERRORS])) {
        if (av_sw_telemetry(&s->reply, s->vault, &s->metrics))
            s->metrics = (struct av_sw_metrics){0};
        s->next_telemetry = now + 250;
    }
}

static bool av_sw_server_loop(struct av_sw_embedded_handle *s,
                               const volatile _Atomic bool *stop_requested)
{
    s->activity = av_sw_now_ms();
    while (!atomic_load(stop_requested)) {
        platform_socket_pollfd fds[AV_SW_CLIENTS + 1];
        size_t indexes[AV_SW_CLIENTS + 1];
        size_t n = av_sw_server_fds(s, s->listener, fds, indexes);
        if (!n || av_sw_serve_idle(s, av_sw_now_ms()))
            return true;
        if (av_sw_poll(fds, n, 100) < 0)
            return atomic_load(stop_requested);
        if (atomic_load(stop_requested))
            break;
        int64_t now = av_sw_now_ms();
        av_sw_server_tick(s, now, stop_requested);
        for (size_t i = 0; i < n && !atomic_load(stop_requested); i++)
            av_sw_server_ready(s, indexes[i], &fds[i], now);
        if (s->heartbeat)
            s->heartbeat();
    }
    return true;
}

static bool av_sw_port_file(const char *path, uint16_t port)
{
    if (!path)
        return true;
    char dest[AV_PATH_CAP], dir[AV_PATH_CAP], text[16];
    int len = snprintf(text, sizeof(text), "%u\n", (unsigned)port);
    return platform_private_path_resolve(path, dest, sizeof(dest), dir, sizeof(dir)) &&
           av_write_atomic_bytes(dir, dest, text, (size_t)len);
}

static bool av_sw_prepare_server(struct av_sw_embedded_handle *s)
{
    if (platform_directory_probe_real(s->vault) != PLATFORM_DIRECTORY_PROBE_OK)
        return false;
    const size_t stride = AV_SW_HEADER + AV_SW_BLOB_META + AV_SW_CHUNK;
    struct av_sw_client *clients = zcl_reply_alloc(
        &s->reply, AV_SW_CLIENTS * sizeof(*clients), "av.sw.clients");
    uint8_t *buffers = zcl_reply_alloc(&s->reply, AV_SW_CLIENTS * stride, "av.sw.send");
    if (!clients || !buffers)
        return false;
    s->clients = clients;
    for (size_t i = 0; i < AV_SW_CLIENTS; i++) {
        struct av_sw_client *c = &s->clients[i];
        c->fd = PLATFORM_SOCKET_INVALID;
        c->buf = buffers + i * stride;
        platform_private_file_init(&c->manifest);
    }
    s->catalog = zcl_reply_alloc(&s->reply, AV_SW_CHUNK + 1, "av.sw.catalog");
    return s->catalog && av_sw_reload_catalog(s, NULL);
}

bool av_sw_embedded_vault_present(const char *override)
{
    char vault[AV_PATH_CAP], manifests[AV_PATH_CAP];
    return av_resolve_vault_path(override, vault, sizeof(vault), NULL) &&
           platform_directory_probe_real(vault) == PLATFORM_DIRECTORY_PROBE_OK &&
           zcl_path_join(manifests, sizeof(manifests), vault, "manifests") &&
           platform_directory_probe_real(manifests) == PLATFORM_DIRECTORY_PROBE_OK;
}

static void av_sw_close_server(struct av_sw_embedded_handle *s)
{
    av_sw_close(&s->listener);
    if (s->clients) {
        for (size_t i = 0; i < AV_SW_CLIENTS; i++)
            av_sw_server_drop(&s->clients[i]);
    }
}

void av_sw_embedded_destroy(struct av_sw_embedded_handle *s)
{
    if (!s)
        return;
    av_sw_close_server(s);
    /* The reply owns the arena containing the handle itself. Move it to
     * the stack before destroying the arena. There are no open marks. */
    struct zcl_command_reply owner = s->reply;
    zcl_command_reply_free(&owner);
}

static struct zcl_result av_sw_open_server(struct av_sw_embedded_handle *s,
                                            const struct av_sw_embedded_config *cfg,
                                            struct av_sw_embedded_info *info)
{
    if (!av_resolve_vault_path(cfg->vault, s->vault, sizeof(s->vault), NULL))
        return ZCL_ERR(1, "Cannot resolve asset vault (expected an absolute path)");
    s->reload_ms = (cfg->reload_s > 0 ? cfg->reload_s : AV_SW_DEFAULT_RELOAD_S) * 1000;
    if (!av_sw_prepare_server(s))
        return ZCL_ERR(2, "Cannot load initial asset catalog from %s", s->vault);
    const char *bind = cfg->bind ? cfg->bind : "0.0.0.0";
    uint16_t port = cfg->port;
    s->listener = av_sw_listen(bind, &port);
    if (s->listener == PLATFORM_SOCKET_INVALID)
        return ZCL_ERR(3, "Cannot bind or listen on %s:%u (vault=%s)",
                       bind, (unsigned)cfg->port, s->vault);
    s->heartbeat = cfg->heartbeat;
    *info = (struct av_sw_embedded_info){
        .vault = s->vault, .port = port, .collections = s->collections, .blobs = s->blobs,
    };
    return ZCL_OK;
}

struct zcl_result av_sw_embedded_open(const struct av_sw_embedded_config *cfg,
                                      struct av_sw_embedded_handle **out,
                                      struct av_sw_embedded_info *info)
{
    if (out)
        *out = NULL;
    if (info)
        *info = (struct av_sw_embedded_info){0};
    if (!cfg || !out || !info)
        return ZCL_ERR(1, "Invalid embedded asset swarm arguments");
    if (cfg->reload_s > INT_MAX)
        return ZCL_ERR(4, "Asset catalog reload interval exceeds %d seconds", INT_MAX);
    struct zcl_command_reply owner;
    zcl_command_reply_init(&owner, NULL);
    struct av_sw_embedded_handle *s = zcl_reply_alloc(&owner, sizeof(*s), "av.sw.server");
    if (!s) {
        zcl_command_reply_free(&owner);
        return ZCL_ERR(5, "Cannot allocate asset swarm seeder");
    }
    s->reply = owner;
    s->listener = PLATFORM_SOCKET_INVALID;
    struct zcl_result result = av_sw_open_server(s, cfg, info);
    if (result.ok)
        *out = s;
    else
        av_sw_embedded_destroy(s);
    return result;
}

bool av_sw_embedded_run(struct av_sw_embedded_handle *s,
                        const volatile _Atomic bool *stop_requested)
{
    if (!s || !stop_requested || s->listener == PLATFORM_SOCKET_INVALID)
        return false;
    bool ok = av_sw_server_loop(s, stop_requested);
    av_sw_close_server(s);
    return av_sw_flush_metrics(&s->reply, s->vault, &s->metrics) && ok;
}

static bool av_sw_serve_options(const struct json_value *in,
                                 struct av_sw_embedded_config *cfg,
                                 char vault[AV_PATH_CAP], int64_t *limit,
                                 int64_t *idle)
{
    cfg->vault = vault;
    cfg->bind = av_opt_str(in, "bind");
    const char *port_file = av_opt_str(in, "port_file");
    int64_t port;
    if ((cfg->bind && !*cfg->bind) ||
        !av_resolve_vault(in, vault, AV_PATH_CAP, NULL) ||
        !av_sw_int(in, "port", AV_SW_DEFAULT_PORT, 0, UINT16_MAX, &port) ||
        !av_sw_int(in, "max_requests", 0, 0, INT64_MAX, limit) ||
        !av_sw_int(in, "idle_timeout_s", 0, 0, INT_MAX, idle) ||
        !av_sw_int(in, "reload_interval_s", AV_SW_DEFAULT_RELOAD_S, 1, 3600,
                    &cfg->reload_s) ||
        (port_file && !platform_path_is_absolute(port_file)))
        return false;
    cfg->bind = cfg->bind ? cfg->bind : "127.0.0.1";
    cfg->port = (uint16_t)port;
    return true;
}

static bool av_sw_cli_run(struct av_sw_embedded_handle *server, const char *port_file,
                           uint16_t port, bool *ran)
{
    if (!av_sw_signals_enter())
        return false;
    *ran = av_sw_port_file(port_file, port);
    bool ok = *ran && av_sw_embedded_run(server, &g_av_sw_stop);
    av_sw_signals_leave();
    return ok;
}

void zcl_native_handle_ops_storage_assets_serve(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    char vault[AV_PATH_CAP];
    struct av_sw_embedded_config cfg = {0};
    int64_t limit, idle;
    if (!av_sw_serve_options(in, &cfg, vault, &limit, &idle)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_SWARM_BAD_INPUT",
                       "validate", "Invalid serve options", "ops.storage.assets.serve");
        return;
    }
    struct av_sw_embedded_handle *server;
    struct av_sw_embedded_info info;
    struct zcl_result opened = av_sw_embedded_open(&cfg, &server, &info);
    bool ran = false, ok = false;
    uint64_t requests = 0;
    if (opened.ok) {
        server->limit = limit;
        server->idle_ms = idle * 1000;
        ok = av_sw_cli_run(server, av_opt_str(in, "port_file"), info.port, &ran);
        requests = server->accepted_requests;
        av_sw_embedded_destroy(server);
    }
    if (!ran) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_SWARM_LISTEN_FAILED",
                       "listen", opened.ok ? "Cannot install signals or publish port" :
                                             opened.message,
                       vault);
        return;
    }
    if (!ok) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_SWARM_SERVE_FAILED",
                       "serve", "Socket polling or telemetry update failed", vault);
        return;
    }
    (void)json_push_kv_int(&reply->data, "port", info.port);
    (void)json_push_kv_int(&reply->data, "requests", (int64_t)requests);
    (void)json_push_kv_str(&reply->data, "vault", vault);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

struct av_sw_blob {
    uint8_t sha[32];
    uint64_t size;
    size_t first_row;
    uint32_t attempted;
    bool complete, active;
};

struct av_sw_pull {
    struct zcl_command_reply *reply;
    const char *vault, *collection, *out;
    uint8_t pin[32];
    bool pinned;
    struct av_sw_peer peers[AV_SW_PEERS];
    size_t peer_count, blob_count, next_peer, workers;
    struct av_sw_blob *blobs;
    struct av_col_summary summary;
    struct av_sw_metrics metrics;
    uint64_t latency[AV_SW_TIMEOUT_MS + 1];
    uint64_t chunk_count;
    int64_t elapsed;
    bool materialized;
};

struct av_sw_worker {
    struct av_sw_rpc rpc;
    struct platform_private_file file;
    struct sha3_256_ctx hash;
    struct av_sw_blob *blob;
    uint8_t *body;
    char tmp[AV_PATH_CAP], dest[AV_PATH_CAP];
    size_t peer;
    uint64_t offset;
    uint32_t want;
};

static size_t av_sw_healthy(const struct av_sw_pull *pull)
{
    size_t healthy = 0;
    for (size_t i = 0; i < pull->peer_count; i++)
        healthy += pull->peers[i].healthy;
    return healthy;
}

static size_t av_sw_fastest(const struct av_sw_pull *pull, uint32_t tried)
{
    size_t best = AV_SW_PEERS;
    for (size_t i = 0; i < pull->peer_count; i++) {
        const struct av_sw_peer *peer = &pull->peers[i];
        if (peer->healthy && !(tried & (UINT32_C(1) << i)) &&
            (best == AV_SW_PEERS || peer->rtt < pull->peers[best].rtt))
            best = i;
    }
    return best;
}

static bool av_sw_manifest_valid(struct av_sw_pull *pull, const struct json_value *doc)
{
    struct av_verify_counts counts = {0};
    uint8_t root[32];
    return av_verify_manifest_doc(pull->reply, NULL, pull->collection, doc, false,
                                  NULL, 0, &pull->summary, &counts) &&
           (!pull->pinned || (av_parse_sha3_hex(pull->summary.merkle_hex, root) &&
                               memcmp(pull->pin, root, sizeof(root)) == 0));
}

static int av_sw_blob_digest_cmp(const void *a, const void *b)
{
    const struct av_sw_blob *left = a, *right = b;
    int cmp = memcmp(left->sha, right->sha, sizeof(left->sha));
    if (cmp)
        return cmp;
    return (left->first_row > right->first_row) - (left->first_row < right->first_row);
}

static int av_sw_blob_order_cmp(const void *a, const void *b)
{
    const struct av_sw_blob *left = a, *right = b;
    return (left->first_row > right->first_row) - (left->first_row < right->first_row);
}

static bool av_sw_collect_blobs(struct av_sw_pull *pull, const struct json_value *doc)
{
    const struct json_value *files = json_get(doc, "files");
    size_t n = json_size(files);
    if (!n)
        return true;
    struct av_sw_blob *blobs = zcl_reply_alloc(pull->reply, n * sizeof(*blobs), "av.sw.blobs");
    if (!blobs)
        return false;
    for (size_t i = 0; i < n; i++) {
        const struct json_value *row = json_at(files, i);
        if (!av_parse_sha3_hex(av_opt_str(row, "sha3"), blobs[i].sha))
            return false;
        blobs[i].first_row = i;
        blobs[i].size = (uint64_t)json_get_int_or(row, "bytes", 0);
    }
    qsort(blobs, n, sizeof(*blobs), av_sw_blob_digest_cmp);
    size_t unique = 0;
    for (size_t i = 0; i < n; i++) {
        if (unique && memcmp(blobs[i].sha, blobs[unique - 1].sha, 32) == 0) {
            if (blobs[i].size != blobs[unique - 1].size)
                return false;
        } else {
            blobs[unique++] = blobs[i];
        }
    }
    qsort(blobs, unique, sizeof(*blobs), av_sw_blob_order_cmp);
    pull->blobs = blobs;
    pull->blob_count = unique;
    return true;
}

static size_t av_sw_fetch_manifest(struct av_sw_pull *pull, struct json_value *doc,
                                   size_t index, uint8_t *raw)
{
    struct av_sw_rpc rpc;
    av_sw_rpc_start(&rpc, &pull->peers[index].endpoint, AV_SW_MANIFEST,
                    pull->collection, strlen(pull->collection), raw, AV_SW_MAX_PAYLOAD);
    if (!av_sw_rpc_wait(&rpc))
        return 0;
    if (!json_read(doc, (const char *)raw, rpc.len) ||
        !av_sw_manifest_valid(pull, doc) || !av_sw_collect_blobs(pull, doc)) {
        pull->peers[index].healthy = false;
        pull->metrics.value[CORRUPT_REJECTIONS]++;
        return 0;
    }
    return rpc.len;
}

static int av_sw_catalog_find_root(const struct json_value *rows,
                                   const char *collection, char root_out[65])
{
    if (rows->type != JSON_ARR)
        return -1;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const char *name = av_opt_str(row, "collection");
        if (!name || strcmp(name, collection) != 0)
            continue;
        const char *root = av_opt_str(row, "merkle_root");
        uint8_t digest[32];
        if (!root || !av_parse_sha3_hex(root, digest))
            return -1;
        memcpy(root_out, root, 65);
        return 1;
    }
    return 0;
}

static bool av_sw_peer_agrees(struct av_sw_pull *pull, size_t index, uint8_t *cat_buf)
{
    struct av_sw_rpc rpc;
    av_sw_rpc_start(&rpc, &pull->peers[index].endpoint, AV_SW_CATALOG,
                    NULL, 0, cat_buf, AV_SW_CHUNK);
    if (!av_sw_rpc_wait(&rpc))
        return true;
    struct json_value rows;
    char peer_root[65];
    json_init(&rows);
    int found = json_read(&rows, (const char *)cat_buf, rpc.len)
                    ? av_sw_catalog_find_root(&rows, pull->collection, peer_root)
                    : -1;
    json_free(&rows);
    if (found < 0) {
        pull->peers[index].healthy = false;
        pull->metrics.value[CORRUPT_REJECTIONS]++;
        return true;
    }
    return found == 0 || strcmp(peer_root, pull->summary.merkle_hex) == 0;
}

static bool av_sw_manifest_consensus(struct av_sw_pull *pull, size_t source)
{
    if (pull->pinned)
        return true;
    struct zcl_frame_mark mark = zcl_frame_mark(&pull->reply->scratch);
    uint8_t *cat_buf = zcl_reply_alloc(pull->reply, AV_SW_CHUNK, "av.sw.catalog");
    bool ok = cat_buf != NULL;
    for (size_t i = 0; ok && i < pull->peer_count; i++)
        if (i != source && pull->peers[i].healthy)
            ok = av_sw_peer_agrees(pull, i, cat_buf);
    zcl_frame_release_to(&pull->reply->scratch, mark);
    return ok;
}

static bool av_sw_blob_paths(const char *vault, const struct av_sw_blob *blob,
                              char dir[AV_PATH_CAP], char dest[AV_PATH_CAP])
{
    char hex[65];
    zcl_hex_encode(blob->sha, sizeof(blob->sha), hex);
    return av_blob_path(vault, hex, dir, AV_PATH_CAP, dest, AV_PATH_CAP);
}

static bool av_sw_existing(struct av_sw_pull *pull, struct av_sw_blob *blob, uint8_t *buf)
{
    char dir[AV_PATH_CAP], dest[AV_PATH_CAP];
    if (!av_sw_blob_paths(pull->vault, blob, dir, dest))
        return false;
    struct platform_file_metadata meta;
    if (platform_file_metadata_read(dest, &meta) == PLATFORM_FILE_METADATA_MISSING)
        return true;
    if (!av_verify_existing_blob(dest, buf, AV_CHUNK_BYTES, blob->sha, blob->size))
        return false;
    blob->complete = true;
    pull->metrics.value[DEDUP_SKIPPED]++;
    return true;
}

static size_t av_sw_choose_peer(const struct av_sw_pull *pull, uint32_t attempted)
{
    size_t best = AV_SW_PEERS;
    for (size_t step = 0; step < pull->peer_count; step++) {
        size_t i = (pull->next_peer + step) % pull->peer_count;
        const struct av_sw_peer *peer = &pull->peers[i];
        if (!peer->healthy || (attempted & (UINT32_C(1) << i)))
            continue;
        const struct av_sw_peer *current = &pull->peers[best == AV_SW_PEERS ? i : best];
        if (best == AV_SW_PEERS || peer->active < current->active ||
            (peer->active == current->active && peer->rtt < current->rtt))
            best = i;
    }
    return best;
}

static bool av_sw_stage_worker(const struct av_sw_pull *pull, struct av_sw_worker *w,
                                const struct av_sw_blob *blob)
{
    char dir[AV_PATH_CAP], tmp_dir[AV_PATH_CAP];
    return av_sw_blob_paths(pull->vault, blob, dir, w->dest) &&
           platform_directory_ensure(dir, 0700) &&
           zcl_path_join(tmp_dir, sizeof(tmp_dir), pull->vault, "blobs/.tmp") &&
           av_make_tmp_path(tmp_dir, "swarm", w->tmp, sizeof(w->tmp)) &&
           platform_private_file_create(w->tmp, &w->file);
}

static void av_sw_chunk_start(struct av_sw_pull *pull, struct av_sw_worker *w)
{
    uint8_t request[AV_SW_BLOB_REQ];
    uint64_t left = w->blob->size - w->offset;
    w->want = left > AV_SW_CHUNK ? AV_SW_CHUNK : (uint32_t)left;
    memcpy(request, w->blob->sha, 32);
    zcl_write_u64_le(request + 32, w->offset);
    zcl_write_u32_le(request + 40, w->want ? w->want : 1);
    av_sw_rpc_start(&w->rpc, &pull->peers[w->peer].endpoint, AV_SW_BLOB,
                    request, sizeof(request), w->body, AV_SW_BLOB_META + AV_SW_CHUNK);
}

static bool av_sw_worker_assign(struct av_sw_pull *pull, struct av_sw_worker *w,
                                struct av_sw_blob *blob)
{
    size_t peer = av_sw_choose_peer(pull, blob->attempted);
    if (peer == AV_SW_PEERS || !av_sw_stage_worker(pull, w, blob))
        return false;
    if (blob->attempted)
        pull->metrics.value[FAILOVERS]++;
    blob->active = true;
    blob->attempted |= UINT32_C(1) << peer;
    pull->peers[peer].active++;
    pull->next_peer = (peer + 1) % pull->peer_count;
    w->blob = blob;
    w->peer = peer;
    w->offset = 0;
    sha3_256_init(&w->hash);
    av_sw_chunk_start(pull, w);
    return true;
}

static void av_sw_worker_release(struct av_sw_pull *pull, struct av_sw_worker *w, bool retire)
{
    av_sw_close(&w->rpc.fd);
    if (retire)
        (void)platform_private_file_retire(&w->file, w->tmp);
    platform_private_file_close(&w->file);
    w->blob->active = false;
    pull->peers[w->peer].active--;
    w->blob = NULL;
}

static bool av_sw_publish(struct av_sw_pull *pull, struct av_sw_worker *w)
{
    bool exists = false;
    if (!platform_private_file_flush(&w->file) ||
        !platform_private_file_publish_no_clobber(&w->file, w->tmp, w->dest, &exists))
        return false;
    if (exists && !av_verify_existing_blob(w->dest, w->body, AV_SW_CHUNK,
                                            w->blob->sha, w->blob->size))
        return false;
    if (exists) {
        pull->metrics.value[DEDUP_SKIPPED]++;
    } else {
        pull->metrics.value[FETCHED_BLOBS]++;
        pull->metrics.value[FETCHED_BYTES] += w->blob->size;
    }
    w->blob->complete = true;
    av_sw_worker_release(pull, w, exists);
    return true;
}

static void av_sw_demote(struct av_sw_pull *pull, struct av_sw_worker *w)
{
    pull->peers[w->peer].healthy = false;
    av_sw_worker_release(pull, w, true);
}

static bool av_sw_finish_blob(struct av_sw_pull *pull, struct av_sw_worker *w)
{
    uint8_t sha[32];
    sha3_256_finalize(&w->hash, sha);
    if (memcmp(sha, w->blob->sha, sizeof(sha)) != 0) {
        pull->metrics.value[CORRUPT_REJECTIONS]++;
        av_sw_demote(pull, w);
        return true;
    }
    return av_sw_publish(pull, w);
}

static bool av_sw_receive_chunk(struct av_sw_pull *pull, struct av_sw_worker *w, int64_t now)
{
    if (w->rpc.len < AV_SW_BLOB_META || w->body[0] != 0 ||
        w->rpc.len != AV_SW_BLOB_META + w->want ||
        zcl_read_u64_le(w->body + 1) != w->blob->size) {
        av_sw_worker_release(pull, w, true);
        return true;
    }
    const uint8_t *data = w->body + AV_SW_BLOB_META;
    if (w->want && !platform_private_file_write_at(&w->file, data, w->want, w->offset))
        return false;
    sha3_256_write(&w->hash, data, w->want);
    w->offset += w->want;
    pull->latency[now - w->rpc.started]++;
    pull->chunk_count++;
    if (w->offset == w->blob->size)
        return av_sw_finish_blob(pull, w);
    av_sw_chunk_start(pull, w);
    return true;
}

static bool av_sw_worker_ready(struct av_sw_pull *pull, struct av_sw_worker *w,
                               short events, int64_t now)
{
    if (!pull->peers[w->peer].healthy) {
        av_sw_worker_release(pull, w, true);
        return true;
    }
    switch (av_sw_rpc_step(&w->rpc, events, now)) {
    case AV_SW_PENDING:
        return true;
    case AV_SW_DONE:
        av_sw_close(&w->rpc.fd);
        return av_sw_receive_chunk(pull, w, now);
    case AV_SW_FAILED:
        av_sw_demote(pull, w);
        return true;
    }
    return false;
}

static struct av_sw_blob *av_sw_pending_blob(struct av_sw_pull *pull, size_t *first)
{
    while (*first < pull->blob_count && pull->blobs[*first].complete)
        (*first)++;
    for (size_t i = *first; i < pull->blob_count; i++) {
        struct av_sw_blob *blob = &pull->blobs[i];
        if (!blob->complete && !blob->active)
            return blob;
    }
    return NULL;
}

static bool av_sw_assign_workers(struct av_sw_pull *pull, struct av_sw_worker *workers,
                                  size_t *first)
{
    for (size_t i = 0; i < pull->workers; i++) {
        if (workers[i].blob)
            continue;
        struct av_sw_blob *blob = av_sw_pending_blob(pull, first);
        if (!blob)
            break;
        if (!av_sw_worker_assign(pull, &workers[i], blob))
            return false;
    }
    return true;
}

static bool av_sw_poll_workers(struct av_sw_pull *pull, struct av_sw_worker *workers,
                                bool *drained)
{
    platform_socket_pollfd fds[AV_SW_PEERS];
    size_t map[AV_SW_PEERS];
    size_t n = 0;
    bool invalid = false;
    for (size_t i = 0; i < pull->workers; i++) {
        const struct av_sw_worker *w = &workers[i];
        if (!w->blob)
            continue;
        if (w->rpc.fd == PLATFORM_SOCKET_INVALID) {
            invalid = true;
            continue;
        }
        fds[n] = (platform_socket_pollfd){ .fd = w->rpc.fd, .events = av_sw_rpc_events(&w->rpc) };
        map[n++] = i;
    }
    *drained = !n && !invalid;
    if (n && av_sw_poll(fds, n, invalid ? 0 : 50) < 0)
        return false;
    int64_t now = av_sw_now_ms();
    for (size_t i = 0; i < n; i++)
        if (!av_sw_worker_ready(pull, &workers[map[i]], fds[i].revents, now))
            return false;
    for (size_t i = 0; i < pull->workers; i++)
        if (workers[i].blob && workers[i].rpc.fd == PLATFORM_SOCKET_INVALID)
            av_sw_demote(pull, &workers[i]);
    return true;
}

static bool av_sw_download(struct av_sw_pull *pull, uint8_t *scratch)
{
    for (size_t i = 0; i < pull->blob_count; i++)
        if (!av_sw_existing(pull, &pull->blobs[i], scratch))
            return false;
    struct av_sw_worker *workers = zcl_reply_alloc(
        pull->reply, pull->workers * sizeof(*workers), "av.sw.workers");
    const size_t stride = AV_SW_BLOB_META + AV_SW_CHUNK;
    uint8_t *buf = zcl_reply_alloc(pull->reply, pull->workers * stride, "av.sw.recv");
    if (!workers || !buf)
        return false;
    for (size_t i = 0; i < pull->workers; i++) {
        workers[i].body = buf + i * stride;
        platform_private_file_init(&workers[i].file);
    }
    size_t first = 0;
    bool drained = false;
    bool ok = true;
    while (ok && !drained)
        ok = av_sw_assign_workers(pull, workers, &first) &&
             av_sw_poll_workers(pull, workers, &drained);
    for (size_t i = 0; i < pull->workers; i++)
        if (workers[i].blob)
            av_sw_worker_release(pull, &workers[i], true);
    return ok;
}

static bool av_sw_materialize(struct av_sw_pull *pull, const struct json_value *doc,
                               uint8_t *buf)
{
    if (!pull->out)
        return true;
    if (!platform_directory_ensure(pull->out, 0700))
        return false;
    uint64_t bytes = 0;
    const struct json_value *files = json_get(doc, "files");
    for (size_t i = 0; i < json_size(files); i++)
        if (!av_materialize_one_row(pull->vault, pull->out, json_at(files, i),
                                    buf, AV_CHUNK_BYTES, &bytes))
            return false;
    pull->materialized = true;
    return true;
}

static const char *av_sw_install_manifest(struct av_sw_pull *pull,
                                          const struct json_value *doc,
                                          const uint8_t *raw, size_t len, uint8_t *buf)
{
    char dir[AV_PATH_CAP], path[AV_PATH_CAP];
    if (!av_sw_manifest_path(pull->vault, pull->collection, dir, path) ||
        !av_write_atomic_bytes(dir, path, raw, len))
        return "ASSET_SWARM_MANIFEST_WRITE_FAILED";
    if (!av_sw_materialize(pull, doc, buf))
        return "ASSET_SWARM_MATERIALIZE_FAILED";
    return NULL;
}

static const char *av_sw_try_manifests(struct av_sw_pull *pull, uint8_t *buf, uint8_t *raw)
{
    const char *error = "ASSET_SWARM_MANIFEST_FAILED";
    uint32_t tried = 0;
    for (;;) {
        size_t index = av_sw_fastest(pull, tried);
        if (index == AV_SW_PEERS)
            return error;
        if (tried)
            pull->metrics.value[FAILOVERS]++;
        tried |= UINT32_C(1) << index;
        struct zcl_frame_mark mark = zcl_frame_mark(&pull->reply->scratch);
        struct json_value doc;
        json_init(&doc);
        pull->blobs = NULL;
        pull->blob_count = 0;
        size_t len = av_sw_fetch_manifest(pull, &doc, index, raw);
        if (len && !av_sw_manifest_consensus(pull, index)) {
            json_free(&doc);
            zcl_frame_release_to(&pull->reply->scratch, mark);
            return "ASSET_SWARM_SPLIT_BRAIN";
        }
        if (len && av_sw_download(pull, buf)) {
            error = av_sw_install_manifest(pull, &doc, raw, len, buf);
            json_free(&doc);
            return error;
        }
        if (len)
            error = "ASSET_SWARM_BLOB_FAILED";
        pull->metrics.value[DEDUP_SKIPPED] = 0;
        json_free(&doc);
        zcl_frame_release_to(&pull->reply->scratch, mark);
    }
}

static const char *av_sw_pull_collection(struct av_sw_pull *pull)
{
    if (!av_ensure_dirs(pull->vault))
        return "ASSET_SWARM_VAULT_FAILED";
    if (!av_sw_probe_peers(pull->peers, pull->peer_count))
        return "ASSET_SWARM_NO_PEERS";
    uint8_t *buf = zcl_reply_alloc(pull->reply, AV_CHUNK_BYTES, "av.sw.verify");
    uint8_t *raw = zcl_reply_alloc(pull->reply, AV_SW_MAX_PAYLOAD, "av.sw.manifest");
    if (!buf || !raw)
        return "ASSET_SWARM_ALLOC_FAILED";
    return av_sw_try_manifests(pull, buf, raw);
}

static uint64_t av_sw_percentile(const struct av_sw_pull *pull)
{
    uint64_t remaining = pull->chunk_count - pull->chunk_count / 20;
    for (size_t i = 0; i <= AV_SW_TIMEOUT_MS; i++) {
        if (pull->latency[i] >= remaining)
            return i;
        remaining -= pull->latency[i];
    }
    return 0;
}

static void av_sw_pull_metrics(struct av_sw_pull *pull, int64_t start, bool failed)
{
    uint64_t *m = pull->metrics.value;
    pull->elapsed = av_sw_now_ms() - start;
    m[PULLS_TOTAL] = 1;
    m[PULLS_FAILED] = failed;
    m[LAST_PULL] = (uint64_t)(clock_now_wall_ms() / 1000);
    m[PULL_P95] = av_sw_percentile(pull);
    double mbps_x100 = (double)m[FETCHED_BYTES] * 0.8 /
                       (double)(pull->elapsed > 0 ? pull->elapsed : 1);
    m[PULL_MBPS] = (uint64_t)mbps_x100;
}

static void av_sw_pull_reply(struct av_sw_pull *pull)
{
    struct json_value *out = &pull->reply->data;
    const uint64_t *m = pull->metrics.value;
    size_t healthy = av_sw_healthy(pull);
    (void)json_push_kv_str(out, "vault", pull->vault);
    (void)json_push_kv_str(out, "collection", pull->collection);
    (void)json_push_kv_str(out, "merkle_root", pull->summary.merkle_hex);
    (void)json_push_kv_int(out, "peers_healthy", (int64_t)healthy);
    (void)json_push_kv_int(out, "peers_failed", (int64_t)(pull->peer_count - healthy));
    (void)json_push_kv_int(out, "blobs_total", (int64_t)pull->blob_count);
    (void)json_push_kv_int(out, "blobs_fetched", (int64_t)m[FETCHED_BLOBS]);
    (void)json_push_kv_int(out, "dedup_skipped_blobs", (int64_t)m[DEDUP_SKIPPED]);
    (void)json_push_kv_int(out, "bytes_fetched", (int64_t)m[FETCHED_BYTES]);
    (void)json_push_kv_int(out, "failovers", (int64_t)m[FAILOVERS]);
    (void)json_push_kv_int(out, "corrupt_rejections", (int64_t)m[CORRUPT_REJECTIONS]);
    (void)json_push_kv_int(out, "elapsed_ms", pull->elapsed);
    (void)json_push_kv_int(out, "mbps_x100", (int64_t)m[PULL_MBPS]);
    (void)json_push_kv_int(out, "p95_chunk_ms", (int64_t)m[PULL_P95]);
    (void)json_push_kv_bool(out, "materialized", pull->materialized);
    pull->reply->status = ZCL_COMMAND_STATUS_PASSED;
}

static bool av_sw_pull_options(struct av_sw_pull *pull, const struct json_value *in,
                               char vault[AV_PATH_CAP])
{
    const char *pin = av_opt_str(in, "merkle_root");
    pull->vault = vault;
    pull->collection = av_opt_str(in, "collection");
    pull->out = av_opt_str(in, "out");
    pull->pinned = pin != NULL;
    int64_t workers;
    if (!av_resolve_vault(in, vault, AV_PATH_CAP, NULL) ||
        !av_valid_ident(pull->collection) ||
        (pull->out && !platform_path_is_absolute(pull->out)) ||
        (pin && !zcl_hex_decode(pin, pull->pin, sizeof(pull->pin))) ||
        !av_sw_int(in, "workers", 4, 1, AV_SW_PEERS, &workers))
        return false;
    pull->workers = (size_t)workers;
    return av_sw_discover(pull->reply, vault, in, pull->peers, &pull->peer_count);
}

static void av_sw_pull_failure_peers(struct av_sw_pull *pull)
{
    struct json_value facts;
    json_init(&facts);
    json_set_object(&facts);
    if (av_sw_append_peer_rows(&facts, pull->peers, pull->peer_count, false))
        (void)json_push_kv(&pull->reply->data, "failure_facts", &facts);
    json_free(&facts);
}

void zcl_native_handle_ops_storage_assets_pull(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct av_sw_pull *pull = zcl_reply_alloc(reply, sizeof(*pull), "av.sw.pull");
    char vault[AV_PATH_CAP];
    if (!pull) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_SWARM_ALLOC_FAILED",
                       "prepare", "Cannot allocate pull state", "ops.storage.assets.pull");
        return;
    }
    pull->reply = reply;
    if (!av_sw_pull_options(pull, request->input, vault)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_SWARM_BAD_INPUT",
                       "validate", "Invalid pull options", "ops.storage.assets.pull");
        return;
    }
    int64_t start = av_sw_now_ms();
    const char *error = av_sw_pull_collection(pull);
    av_sw_pull_metrics(pull, start, error != NULL);
    if (!av_sw_flush_metrics(reply, vault, &pull->metrics) && !error)
        error = "ASSET_SWARM_TELEMETRY_FAILED";
    if (error) {
        const char *msg = strcmp(error, "ASSET_SWARM_SPLIT_BRAIN") == 0
            ? "Peers advertise conflicting merkle roots; pass --merkle_root to pin"
            : "Could not complete verified asset pull";
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, error, "pull",
                       msg, pull->collection);
        av_sw_pull_failure_peers(pull);
        return;
    }
    if (!av_sw_append_peer_rows(&reply->data, pull->peers, pull->peer_count, false)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_SWARM_ALLOC_FAILED",
                       "reply", "Cannot serialize swarm peer observations", pull->collection);
        return;
    }
    av_sw_pull_reply(pull);
}
