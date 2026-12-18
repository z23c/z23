/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Native Windows PSK + FJ_SVC transport for zcl_fj_svc_tunnel_rpc
 * and zcl_fj_svc_tunnel_wait_rpc. The follow-on slice wires up
 * zcl_fleet_job_tunnel_route in native_dev_fleet_job_tunnel.c after #7643
 * (native_pair_state / native_dev_fleet_job_tunnel) lands. */
#if defined(_WIN32)
#include "platform/socket_compat.h"
#endif
#include "native_dev_job_adapter.h"

#if defined(_WIN32)
#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "platform/clock.h"
#include "platform/positioned_file.h"
#include "platform/windows_path.h"
#include "services/device_host_psk.h"
#include "services/device_host_runtime_entry.h"
#include "services/device_identity.h"
#include "session/mesh_terminal_hub.h"
#include "util/log_macros.h"

struct fj_win_route {
    struct sockaddr_in address;
    struct device_host_psk_spec psk;
    uint32_t connect_ms, handshake_ms, session_ms, idle_ms;
};

struct fj_win_stream {
    platform_socket_t socket;
    struct device_host_psk_session psk;
    uint8_t wire[8192];
    size_t wire_pos, wire_len;
    int64_t idle_deadline;
    uint32_t idle_ms;
    bool expired;
};

static bool fj_win_drive_path(const char *path)
{
    char drive = path[0];
    bool letter = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
    return letter && path[1] == ':' && zcl_windows_path_separator(path[2]) &&
           zcl_windows_path_utf8_valid(path);
}

static bool fj_win_relative_path(const char *path, char *leaf, size_t cap)
{
    size_t component = 0;
    for (size_t i = 0; i < cap; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (!c || zcl_windows_path_separator((char)c)) {
            if (i == component || leaf[i - 1] == '.' || leaf[i - 1] == ' ')
                return false;
            leaf[i] = c ? '/' : '\0';
            if (!c) return true;
            component = i + 1;
        } else {
            if (c < 32 || c == 127 || strchr(":*?\"<>|", c)) return false;
            if (c == 0xc2 && (unsigned char)path[i + 1] >= 0x80 &&
                (unsigned char)path[i + 1] <= 0x9f) return false;
            leaf[i] = (char)c;
        }
    }
    return false;
}

static size_t fj_win_read_private_file(const char *path, void *bytes,
                                       size_t min_size, size_t max_size)
{
    char leaf[32768];
    if (!fj_win_drive_path(path) || !fj_win_relative_path(path + 3, leaf, sizeof leaf))
        return 0;
    char root[] = {path[0], ':', '\\', '\0'};
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    bool ok = platform_positioned_file_open_beneath(&file, root, leaf) &&
              platform_positioned_file_is_current_user_only(&file) &&
              platform_positioned_file_snapshot(&file, &before) &&
              before.size >= min_size && before.size <= max_size &&
              platform_positioned_file_read(&file, bytes, (size_t)before.size, 0) == (int64_t)before.size &&
              platform_positioned_file_snapshot(&file, &after) &&
              platform_positioned_file_snapshot_equal(&before, &after) &&
              platform_positioned_file_is_current_user_only(&file);
    platform_positioned_file_close(&file);
    return ok ? (size_t)before.size : 0;
}

static bool fj_win_load_key(const char *path, uint8_t key[FJ_SVC_KEY_BYTES])
{
    /* mesh_terminal_hub_key_load uses a fixed-size raw binary key. */
    static_assert(FJ_SVC_KEY_BYTES == MESH_TERMINAL_HUB_KEY_BYTES,
                  "job and mesh terminal key files must have the same size");
    uint8_t raw[FJ_SVC_KEY_BYTES];
    bool ok = fj_win_read_private_file(path, raw, sizeof raw, sizeof raw) == sizeof raw &&
              zcl_bytes_any_set(raw, sizeof raw);
    if (ok) memcpy(key, raw, sizeof raw);
    memory_cleanse(raw, sizeof raw);
    return ok;
}

static bool fj_win_route_address(const char *text, struct in_addr *address)
{
    if (platform_socket_parse_address(AF_INET, text, address) != 1) return false;
    uint32_t host = ntohl(address->s_addr);
    uint32_t first = host >> 24;
    return first >= 1 && first <= 223;
}

static bool fj_win_route_key(const struct json_value *json, const char *field,
                             uint8_t out[32])
{
    return zcl_hex_decode(json_get_str(json_get(json, field)), out, 32) &&
           zcl_bytes_any_set(out, 32);
}

static bool fj_win_route_fields(const struct json_value *json, struct fj_win_route *route)
{
    if (!json_get_bool(json_get(json, "confirm")) ||
        !fj_win_route_key(json, "peer_key", route->psk.peer) ||
        !fj_win_route_key(json, "expected_root", route->psk.approved_root) ||
        !fj_win_route_address(json_get_str(json_get(json, "route_address")),
                               &route->address.sin_addr)) return false;
    route->address.sin_family = AF_INET;
    route->address.sin_port = htons((uint16_t)json_get_int(json_get(json, "route_port")));
    route->psk.direction = DEVICE_PAIRING_HOST_OUTBOUND;
    route->psk.port = (uint16_t)json_get_int(json_get(json, "target_port"));
    route->connect_ms = (uint32_t)json_get_int(json_get(json, "connect_ms"));
    route->handshake_ms = (uint32_t)json_get_int(json_get(json, "handshake_ms"));
    route->session_ms = (uint32_t)json_get_int(json_get(json, "session_ms"));
    route->idle_ms = (uint32_t)json_get_int(json_get(json, "idle_ms"));
    return true;
}

static bool fj_win_load_route(const char *path, struct fj_win_route *route,
                               struct device_identity *identity)
{
    char text[4096];
    size_t len = fj_win_read_private_file(path, text, 1, sizeof text);
    struct json_value json;
    struct device_identity_publication_report report;
    json_init(&json);
    bool ok = len && !memchr(text, '\0', len) &&
              device_host_runtime_entry_parse(&json, text, len, false).ok &&
              fj_win_route_fields(&json, route) &&
              device_identity_open(identity, json_get_str(json_get(&json, "directory")),
                                   false, &report).ok &&
              device_identity_pair_store(identity, route->psk.peer, route->psk.store).ok;
    json_free(&json);
    return ok;
}

static int64_t fj_win_limit(int64_t now, uint32_t ms, int64_t ceiling)
{
    int64_t budget = (int64_t)ms * 1000000;
    return now <= 0 || ceiling - now <= budget ? ceiling : now + budget;
}

static short fj_win_wait(platform_socket_t socket, short events, int64_t deadline)
{
    /* An empty WSAPoll can precede the monotonic deadline. Wait again for
     * the remaining budget, rounded up so a sub-millisecond tail blocks. */
    for (;;) {
        int64_t now = clock_now_monotonic_ns();
        if (now <= 0 || now >= deadline) return 0;
        int remaining_ms = (int)((deadline - now + 999999) / 1000000);
        platform_socket_pollfd fd = {.fd = socket, .events = events};
        int ready = platform_socket_poll(&fd, 1, remaining_ms);
        if (ready < 0) return 0;
        if (ready > 0) return fd.revents & (events | POLLHUP | POLLERR);
    }
}

static bool fj_win_connected(platform_socket_t socket, const struct sockaddr_in *address)
{
    int error = 0;
    struct sockaddr_in peer = {0};
    int size = sizeof peer;
    return platform_socket_pending_error(socket, &error) == 0 && error == 0 &&
           getpeername(socket, (struct sockaddr *)&peer, &size) == 0 &&
           size == sizeof peer && peer.sin_family == AF_INET &&
           peer.sin_port == address->sin_port && peer.sin_addr.s_addr == address->sin_addr.s_addr;
}

static bool fj_win_connect(platform_socket_t socket, const struct sockaddr_in *address,
                            int64_t deadline)
{
    int64_t now = clock_now_monotonic_ns();
    if (now <= 0 || now >= deadline || platform_socket_set_no_delay(socket, true) != 0)
        return false;
    platform_socket_connect_fail_fast(socket);
    if (platform_socket_connect(socket, (const struct sockaddr *)address, sizeof *address) != 0 &&
        (!platform_socket_error_in_progress(platform_socket_last_error()) ||
         !fj_win_wait(socket, POLLWRNORM, deadline))) return false;
    return fj_win_connected(socket, address);
}

static int64_t fj_win_io_deadline(const struct fj_win_stream *stream)
{
    int64_t hard = stream->psk.spec.deadline_ns;
    return stream->idle_deadline < hard ? stream->idle_deadline : hard;
}

static bool fj_win_live(struct fj_win_stream *stream)
{
    int64_t now = clock_now_monotonic_ns();
    stream->expired = now > 0 && now >= fj_win_io_deadline(stream);
    return now > 0 && !stream->expired;
}

static void fj_win_activity(struct fj_win_stream *stream)
{
    int64_t now = clock_now_monotonic_ns();
    if (now > 0) stream->idle_deadline = fj_win_limit(now, stream->idle_ms, INT64_MAX);
}

static short fj_win_ready(struct fj_win_stream *stream, short events)
{
    short ready = fj_win_wait(stream->socket, events, fj_win_io_deadline(stream));
    return fj_win_live(stream) ? ready : 0;
}

static int fj_win_send(struct fj_win_stream *stream)
{
    struct device_pairing_guard guard = {0};
    enum device_host_psk_result status;
    const uint8_t *bytes;
    size_t len;
    if (!device_host_psk_pending_acquire(&stream->psk, &guard, &bytes, &len, &status).ok || !len)
        return -1;
    int n = send(stream->socket, (const char *)bytes, (int)len, 0);
    int error = n < 0 ? platform_socket_last_error() : 0;
    if (!device_host_psk_pending_written(&stream->psk, &guard, n > 0 ? (size_t)n : 0, &status).ok)
        return -1;
    if (n < 0 && platform_socket_error_would_block(error)) return 0;
    if (n <= 0) return -1;
    fj_win_activity(stream);
    return n;
}

static int fj_win_recv(struct fj_win_stream *stream)
{
    int n = recv(stream->socket, (char *)stream->wire, sizeof stream->wire, 0);
    if (n < 0 && platform_socket_error_would_block(platform_socket_last_error())) return 0;
    enum device_host_psk_result status;
    if (!n) (void)device_host_psk_transport_eof(&stream->psk, &status);
    if (n <= 0) return -1;
    stream->wire_pos = 0;
    stream->wire_len = (size_t)n;
    fj_win_activity(stream);
    return n;
}

static bool fj_win_socket_step(struct fj_win_stream *stream, short events)
{
    /* Preserve ciphertext already read until the PSK state can consume it. */
    if (stream->wire_pos == stream->wire_len) events |= POLLRDNORM;
    short ready = fj_win_ready(stream, events);
    if (!ready) return false;
    if (ready & POLLWRNORM) {
        int written = fj_win_send(stream);
        if (written) return written > 0;
    }
    if (!(ready & (POLLRDNORM | POLLHUP | POLLERR))) return true;
    if (!(events & POLLRDNORM)) return false;
    int n = fj_win_recv(stream);
    return n > 0 || (n == 0 && !(ready & (POLLHUP | POLLERR)));
}

static bool fj_win_flush(struct fj_win_stream *stream)
{
    while (stream->psk.pending_used)
        if (!fj_win_socket_step(stream, POLLWRNORM)) return false;
    return true;
}

static bool fj_win_feed(struct fj_win_stream *stream)
{
    if (!fj_win_live(stream)) return false;
    while (stream->wire_pos == stream->wire_len)
        if (!fj_win_socket_step(stream, 0)) return false;
    size_t used = 0;
    enum device_host_psk_result status;
    bool ok = device_host_psk_receive_bytes(&stream->psk, stream->wire + stream->wire_pos,
        stream->wire_len - stream->wire_pos, &used, &status).ok;
    stream->wire_pos += used;
    return ok && used > 0;
}

static bool fj_win_handshake(struct fj_win_stream *stream, struct fj_win_route *route,
                             int64_t deadline)
{
    int64_t now = clock_now_monotonic_ns();
    route->psk.deadline_ns = fj_win_limit(now, route->handshake_ms, deadline);
    fj_win_activity(stream);
    enum device_host_psk_result status;
    if (!device_host_psk_start(&stream->psk, &route->psk, &status).ok) return false;
    while (stream->psk.phase != DEVICE_HOST_PSK_ESTABLISHED) {
        if (!fj_win_flush(stream) || !fj_win_feed(stream)) return false;
    }
    if (!fj_win_live(stream)) return false;
    stream->psk.spec.deadline_ns = deadline;
    return true;
}

static bool fj_win_take_plain(struct fj_win_stream *stream, uint8_t *out,
                              size_t limit, size_t *taken)
{
    struct device_pairing_guard guard = {0};
    enum device_host_psk_result status;
    const uint8_t *bytes;
    size_t len;
    if (!device_host_psk_plaintext_acquire(&stream->psk, &guard, &bytes, &len, &status).ok || !len)
        return false;
    *taken = len < limit ? len : limit;
    memcpy(out, bytes, *taken);
    return device_host_psk_plaintext_released(&stream->psk, &guard, *taken, &status).ok;
}

static bool fj_win_read_exact(struct fj_win_stream *stream, uint8_t *out, size_t len)
{
    while (len) {
        if (!fj_win_live(stream)) return false;
        if (!stream->psk.plaintext_used) {
            if (stream->psk.receive_fin || !fj_win_feed(stream)) return false;
            continue;
        }
        size_t taken;
        if (!fj_win_take_plain(stream, out, len, &taken)) return false;
        out += taken;
        len -= taken;
    }
    return true;
}

static size_t fj_win_read_frame(struct fj_win_stream *stream, uint8_t type,
                                uint8_t *out, size_t cap)
{
    uint8_t hdr[FJ_SVC_HDR_BYTES];
    if (!fj_win_read_exact(stream, hdr, sizeof hdr) || hdr[0] != type) return 0;
    size_t len = zcl_fj_svc_frame_length(hdr);
    if (!len || len > FJ_SVC_FRAME_MAX || len > cap) return 0;
    return fj_win_read_exact(stream, out, len) ? len : 0;
}

static bool fj_win_send_request(struct fj_win_stream *stream, const uint8_t *key,
                                const char *json, size_t len)
{
    uint8_t nonce[FJ_SVC_NONCE_BYTES];
    if (fj_win_read_frame(stream, FJ_SVC_FRAME_CHALLENGE, nonce, sizeof nonce) != sizeof nonce)
        return false;
    uint8_t frame[FJ_SVC_HDR_BYTES + FJ_SVC_REQUEST_MAX];
    zcl_fj_svc_frame_header(frame, FJ_SVC_FRAME_REQUEST, (uint32_t)(FJ_SVC_MAC_BYTES + len));
    uint8_t *mac = frame + FJ_SVC_HDR_BYTES;
    zcl_fj_svc_sign_request(mac, key, nonce, json, len);
    size_t total = FJ_SVC_HDR_BYTES + FJ_SVC_MAC_BYTES + len;
    size_t limit = device_host_psk_record_limit(&stream->psk);
    for (size_t pos = 0; pos < total;) {
        size_t chunk = total - pos < limit ? total - pos : limit;
        enum device_host_psk_result status;
        bool queued = device_host_psk_queue_data(&stream->psk, frame + pos, chunk, &status).ok;
        if (!pos) memory_cleanse(mac, FJ_SVC_MAC_BYTES);
        if (!queued || !fj_win_flush(stream)) return false;
        pos += chunk;
    }
    return true;
}

static void fj_win_finish(struct fj_win_stream *stream)
{
    stream->psk.spec.deadline_ns = fj_win_limit(clock_now_monotonic_ns(), 100,
                                                fj_win_io_deadline(stream));
    enum device_host_psk_result status;
    if (device_host_psk_queue_fin(&stream->psk, &status).ok) (void)fj_win_flush(stream);
}

static int fj_win_exchange(struct fj_win_stream *stream, const uint8_t *key,
                            const char *json, size_t len, char *response, size_t cap,
                            bool *timed_out)
{
    if (!fj_win_send_request(stream, key, json, len))
        LOG_RETURN(-1, "fleet_job_rpc", "job service challenge or request failed");
    size_t received = fj_win_read_frame(stream, FJ_SVC_FRAME_RESPONSE, (uint8_t *)response, cap - 1);
    if (!received) {
        response[0] = '\0';
        if (timed_out) *timed_out = stream->expired || stream->psk.terminal == DEVICE_HOST_PSK_DEADLINE;
        LOG_RETURN(-1, "fleet_job_rpc", "job service response failed");
    }
    response[received] = '\0';
    fj_win_finish(stream);
    return zcl_fj_svc_resp_is_ok(response, received) ? 0 : 1;
}

static int fj_win_session(struct fj_win_stream *stream, struct fj_win_route *route,
                           int64_t deadline, const uint8_t *key, const char *json,
                           size_t len, char *response, size_t cap, bool *timed_out)
{
    stream->socket = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    int64_t connect_deadline = fj_win_limit(clock_now_monotonic_ns(), route->connect_ms, deadline);
    if (stream->socket == PLATFORM_SOCKET_INVALID ||
        !fj_win_connect(stream->socket, &route->address, connect_deadline))
        LOG_RETURN(-1, "fleet_job_rpc", "job service route connect failed");
    stream->idle_ms = route->idle_ms;
    int64_t session_deadline = fj_win_limit(clock_now_monotonic_ns(), route->session_ms, deadline);
    if (!fj_win_handshake(stream, route, session_deadline))
        LOG_RETURN(-1, "fleet_job_rpc", "device-host PSK handshake refused or expired");
    return fj_win_exchange(stream, key, json, len, response, cap, timed_out);
}

int zcl_fj_svc_windows_rpc(const char *route_file, const char *key_file,
                           const char *req_json, char *resp_buf, size_t resp_cap,
                           int timeout_ms, bool *timed_out)
{
    if (!route_file || !key_file || !req_json || !resp_buf || resp_cap < 2 || timeout_ms <= 0)
        return -1;
    size_t len = strlen(req_json);
    if (!len || len > FJ_SVC_REQUEST_MAX - FJ_SVC_MAC_BYTES) return -1;
    int64_t now = clock_now_monotonic_ns();
    if (now <= 0) return -1;
    int64_t deadline = fj_win_limit(now, (uint32_t)timeout_ms, INT64_MAX);
    uint8_t key[FJ_SVC_KEY_BYTES];
    struct device_identity identity = {0};
    struct device_pairing_store store;
    struct fj_win_route route = {.psk.store = &store};
    struct fj_win_stream stream = {.socket = PLATFORM_SOCKET_INVALID};
    device_host_psk_init(&stream.psk);
    int rc = -1;
    if (!fj_win_load_key(key_file, key))
        LOG_ERROR("fleet_job_rpc", "private job service key file or key bytes refused");
    else if (!platform_socket_runtime_init() || !fj_win_load_route(route_file, &route, &identity))
        LOG_ERROR("fleet_job_rpc", "private device-host job route refused");
    else rc = fj_win_session(&stream, &route, deadline, key, req_json, len,
                             resp_buf, resp_cap, timed_out);
    device_host_psk_destroy(&stream.psk);
    if (stream.socket != PLATFORM_SOCKET_INVALID) platform_socket_close(stream.socket);
    device_identity_close(&identity);
    memory_cleanse(key, sizeof key);
    return rc;
}
#endif
