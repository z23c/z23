/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The TCP tunnel service on the mesh stream primitive: the local
 * listeners, the loopback-only acceptor, the explicit allow table, and the
 * byte copy that spends nothing but the stream's own credit. The stream
 * owns the framing, the table, the window and the per-stream tick (see
 * config/mesh_tunnel.h).
 *
 * LOCK ORDER. `g_tun_lock` is strictly INNER to the stream lane lock: a
 * stream callback already holds the lane lock and may take this one; a
 * path that holds this one never calls mesh_stream_open, _visit or any
 * other verb that takes the lane lock. Every such path drops this lock
 * first, which is why the accept path snapshots its work before opening a
 * stream and the close path marks before it visits; deny marks under the
 * tunnel lock and visits after dropping it, like close. */

// one-result-type-ok:closed-security-verdict — every entry point returns a
// bounded named verdict the caller must branch on; no diagnostic text
// crosses the wire.

#include "config/mesh_tunnel.h"
#include "config/mesh_stream.h"
#include "mesh_tunnel_internal.h"
#include "boot_mesh_status_internal.h"

#include "config/boot_internal.h"
#include "config/runtime.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "supervisors/domains.h"
#include "util/file_io.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TUN_TAG "net.mesh_tunnel"

/* The ONLY address this service ever dials. Not a parameter, not a row
 * field, not a name to resolve: a constant, so no allow row and no peer
 * payload can move the acceptor off this machine's own loopback. */
#define MESH_TUNNEL_TARGET_HOST_V4 INADDR_LOOPBACK

static zcl_mutex_t g_tun_lock;
static _Atomic int g_tun_lock_state;
static struct boot_svc_ctx *g_tun_svc; /* borrowed; set by wire() */
static supervisor_child_id g_tun_child = SUPERVISOR_INVALID_ID;
static struct liveness_contract g_tun_contract;
static bool g_tun_registered;

/* One local listener the operator opened. Initiator side only. */
struct mesh_tunnel_listener {
    bool used;
    uint64_t id;
    uint8_t peer_static[32];
    char peer[65];
    uint16_t remote_port;
    uint16_t local_port;
    platform_socket_t sock;
    uint64_t streams_total;
    uint64_t bytes_to_peer;   /* retired: live streams add their own */
    uint64_t bytes_from_peer;
    int64_t opened_unix;
    int64_t last_activity_unix; /* retired streams' last byte */
    char last_end_reason[MESH_TUNNEL_END_NAME_MAX];
    int64_t last_end_unix;
    uint64_t streams_failed_total;
};
static struct mesh_tunnel_listener g_listeners[MESH_TUNNEL_LISTENERS_MAX];
static uint64_t g_next_tunnel_id = 1;

static struct mesh_tunnel_allow_row g_allow[MESH_TUNNEL_ALLOW_MAX];
static size_t g_allow_count;
static bool g_allow_loaded;

/* One tunnelled TCP connection's own state, hung off its stream. The
 * stream owns the identity, the peer binding, the credit and the
 * lifetime; this is only the socket and the one chunk in flight. */
struct mesh_tunnel_session {
    platform_socket_t sock;
    bool connecting; /* acceptor: the loopback dial has not completed */
    bool local_eof;  /* our socket returned EOF; nothing more to read */
    uint64_t listener_id; /* initiator: the local listener that made it */
    char peer[65];        /* acceptor: the admitted peer's pairing id */
    uint16_t target_port; /* acceptor: the loopback port this stream dialled */
    int64_t next_pairing_check_unix; /* acceptor: next pairing re-read */
    uint32_t pending_len;
    uint32_t pending_off;
    uint32_t prefix_len;
    uint32_t prefix_off;
    uint64_t bytes_to_peer;
    uint64_t bytes_from_peer;
    uint8_t prefix[32];
    uint8_t pending[MESH_TUNNEL_WINDOW];
    int64_t last_byte_unix; /* wall time of the last byte either way */
};

static _Atomic uint64_t g_tun_opens_refused;
static _Atomic uint64_t g_tun_streams_opened;
static _Atomic uint64_t g_tun_dials_failed;

static void tunnel_lock(void)
{
    if (atomic_load_explicit(&g_tun_lock_state, memory_order_acquire) != 2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_tun_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_tun_lock);
            atomic_store_explicit(&g_tun_lock_state, 2, memory_order_release);
        } else {
            while (atomic_load_explicit(&g_tun_lock_state,
                                        memory_order_acquire) != 2)
                ;
        }
    }
    zcl_mutex_lock(&g_tun_lock);
}

static void tunnel_unlock(void) { zcl_mutex_unlock(&g_tun_lock); }

/* The stamp every health timestamp uses. A test pins it to a fixed value so
 * the stamps are asserted exactly; zero means the real wall clock. */
static _Atomic int64_t g_tun_test_now;

static int64_t tunnel_now_unix(void)
{
    int64_t pinned = atomic_load_explicit(&g_tun_test_now,
                                          memory_order_relaxed);
    return pinned ? pinned : (int64_t)platform_time_wall_time_t();
}

const char *mesh_tunnel_refusal_string(enum mesh_tunnel_refusal reason)
{
    switch (reason) {
    case MESH_TUNNEL_OK: return "tunnel_ok";
    case MESH_TUNNEL_REFUSED_MALFORMED: return "tunnel_malformed";
    case MESH_TUNNEL_REFUSED_TARGET_NOT_ALLOWED:
        return "tunnel_target_not_allowed";
    case MESH_TUNNEL_REFUSED_DIAL_FAILED: return "tunnel_dial_failed";
    case MESH_TUNNEL_REFUSED_CAP: return "tunnel_cap";
    case MESH_TUNNEL_REFUSED_UNAVAILABLE: return "tunnel_unavailable";
    case MESH_TUNNEL_REFUSED_LOCAL_BIND_FAILED:
        return "tunnel_local_bind_failed";
    case MESH_TUNNEL_REFUSED_PEER_UNPAIRED: return "tunnel_peer_unpaired";
    case MESH_TUNNEL_REFUSED_NO_SUCH_TUNNEL: return "tunnel_no_such_tunnel";
    case MESH_TUNNEL_ENDED_LOCAL_CLOSE: return "tunnel_local_closed";
    case MESH_TUNNEL_ENDED_TARGET_DENIED: return "tunnel_target_denied";
    case MESH_TUNNEL_REFUSED_CAPABILITY_NOT_GRANTED:
        return "tunnel_capability_not_granted";
    case MESH_TUNNEL_REFUSED_PEER_IDENTITY_MISMATCH:
        return "tunnel_peer_identity_mismatch";
    }
    return "tunnel_unavailable";
}

const char *mesh_tunnel_peer_session_string(enum mesh_tunnel_peer_session s)
{
    switch (s) {
    case MESH_TUNNEL_PEER_SESSION_LIVE: return "live";
    case MESH_TUNNEL_PEER_SESSION_ABSENT: return "absent";
    case MESH_TUNNEL_PEER_SESSION_UNKNOWN: break;
    }
    return "unknown";
}

/* ── The OPEN header ─────────────────────────────────────────────────── */

/* "ZTUN", version, reserved, port. Fixed width, so a peer can never make
 * the acceptor read a length it chose. */
static size_t tunnel_open_encode(uint16_t port, uint8_t out[8])
{
    memcpy(out, "ZTUN", 4);
    out[4] = 1;
    out[5] = 0;
    out[6] = (uint8_t)(port >> 8);
    out[7] = (uint8_t)(port & 0xffu);
    return MESH_TUNNEL_OPEN_BYTES;
}

bool mesh_tunnel_decode_open_hdr(const uint8_t *in, size_t len, uint16_t *port)
{
    if (!in || len != MESH_TUNNEL_OPEN_BYTES || memcmp(in, "ZTUN", 4) != 0 ||
        in[4] != 1 || in[5] != 0)
        return false;
    *port = (uint16_t)(((uint16_t)in[6] << 8) | (uint16_t)in[7]);
    return *port != 0;
}

/* ── Peer naming ─────────────────────────────────────────────────────── */

static bool tunnel_peer_matches(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static enum mesh_tunnel_refusal tunnel_inbound_pairing(
    const uint8_t peer_static[32], int64_t now, struct db_mesh_pairing *row)
{
    if (!db_mesh_pairing_find_live_noise(app_runtime_node_db(), peer_static, now, row) ||
        !mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now))
        return MESH_TUNNEL_REFUSED_PEER_UNPAIRED;
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
        !mesh_pairing_allows(row, MESH_PAIRING_CAP_TUNNEL, now))
        return MESH_TUNNEL_REFUSED_CAPABILITY_NOT_GRANTED;
    return MESH_TUNNEL_OK;
}

/* The reverse: the Noise static one pairing id names. */
static bool tunnel_peer_static(const char *pairing_id, int64_t now,
                               uint8_t out[32])
{
    struct node_db *ndb = app_runtime_node_db();
    struct db_mesh_pairing row;
    if (!ndb || !pairing_id || strlen(pairing_id) != 64 ||
        !db_mesh_pairing_find(ndb, pairing_id, &row) ||
        !mesh_pairing_allows(&row, MESH_PAIRING_CAP_STATUS_READ, now))
        return false;
    memcpy(out, row.peer_noise_pubkey, 32);
    return true;
}

/* Re-read the pairing and bind the result to the existing peer identity. */
#ifdef ZCL_TESTING
static thread_local bool g_tun_test_replace_pairing_key;
#endif

static enum mesh_tunnel_refusal tunnel_pairing_check(
    const char *pairing_id, const uint8_t peer_static[32])
{
    uint8_t current_static[32];
    if (!tunnel_peer_static(pairing_id,
                            (int64_t)platform_time_wall_time_t(),
                            current_static))
        return MESH_TUNNEL_REFUSED_PEER_UNPAIRED;
#ifdef ZCL_TESTING
    if (g_tun_test_replace_pairing_key)
        current_static[0] ^= 1u;
#endif
    return tunnel_peer_matches(current_static, peer_static)
               ? MESH_TUNNEL_OK
               : MESH_TUNNEL_REFUSED_PEER_IDENTITY_MISMATCH;
}

/* ── The allow table ─────────────────────────────────────────────────── */

static bool tunnel_allow_path(char *out, size_t cap)
{
    struct boot_svc_ctx *svc = g_tun_svc;
    if (!svc || !svc->datadir || !svc->datadir[0])
        return false;
    return snprintf(out, cap, "%s/%s", svc->datadir,
                    MESH_TUNNEL_ALLOW_FILE) < (int)cap;
}

/* One row: `<64 hex pairing id> <port> <why...>`. Anything else is not a
 * row — a malformed line grants nothing and is skipped by name. */
static bool tunnel_allow_parse(char *line, struct mesh_tunnel_allow_row *out)
{
    while (*line == ' ' || *line == '\t')
        line++;
    if (*line == '#' || *line == '\0')
        return false;
    char *sp = strchr(line, ' ');
    if (!sp)
        return false;
    *sp = '\0';
    uint8_t raw[32];
    if (strlen(line) != 64 || !zcl_hex_decode_lower(line, raw, 32))
        return false;
    snprintf(out->peer, sizeof(out->peer), "%s", line);
    char *port_text = sp + 1;
    while (*port_text == ' ')
        port_text++;
    char *end = NULL;
    unsigned long port = strtoul(port_text, &end, 10);
    if (end == port_text || port == 0 || port > 65535u)
        return false;
    out->port = (uint16_t)port;
    while (*end == ' ')
        end++;
    snprintf(out->why, sizeof(out->why), "%s", end);
    return true;
}

/* Every row needs the port/why delimiter, even when why is empty.
 * A complete final row does not need a terminating LF. */
static bool tunnel_allow_complete(const char *line)
{
    line += strspn(line, " \t");
    const char *port = strchr(line, ' ');
    if (!port)
        return false;
    port += strspn(port, " ");
    size_t digits = strspn(port, "0123456789");
    return digits != 0 && port[digits] == ' ';
}

/* Read the allow file into the table. Called with the tunnel lock held.
 * No file is not an error: it is the honest answer that nothing is
 * allowed, which is also what an unreadable or over-long file means. */
static void tunnel_allow_load_locked(void)
{
    g_allow_count = 0;
    g_allow_loaded = true;
    memset(g_allow, 0, sizeof(g_allow));
    char path[1024];
    char *text = NULL;
    size_t len = 0;
    if (!tunnel_allow_path(path, sizeof(path)))
        return;
    /* No file is not a failure. It is the honest answer that this node
     * allows nothing, and it is the answer on every node until an operator
     * writes a row — so it is not logged as an error either. */
    FILE *probe = fopen(path, "rb");
    if (!probe)
        return;
    (void)fclose(probe);
    if (!zcl_read_whole_file_text(path, MESH_TUNNEL_ALLOW_FILE_MAX, &text,
                                  &len, TUN_TAG))
        return;
    char *cursor = text;
    char *limit = text + len;
    while (cursor < limit && g_allow_count < MESH_TUNNEL_ALLOW_MAX) {
        char *nl = memchr(cursor, '\n', (size_t)(limit - cursor));
        /* Skip a NUL-bearing record by its counted boundary so later
         * complete rows remain usable, including a final row at EOF. */
        char *end_record = nl ? nl : limit;
        if (memchr(cursor, '\0', (size_t)(end_record - cursor))) {
            cursor = nl ? nl + 1 : limit;
            continue;
        }
        *end_record = '\0';
        if (!tunnel_allow_complete(cursor)) {
            cursor = nl ? nl + 1 : limit;
            continue;
        }
        struct mesh_tunnel_allow_row row;
        memset(&row, 0, sizeof(row));
        if (tunnel_allow_parse(cursor, &row))
            g_allow[g_allow_count++] = row;
        cursor = nl ? nl + 1 : limit;
    }
    free(text);
}

/* The whole admission decision on the acceptor side: an exact
 * (pairing id, port) match, and nothing else. No wildcard, no range, no
 * default. Called with the tunnel lock held. */
static bool tunnel_allowed_locked(const char *peer, uint16_t port)
{
    if (!g_allow_loaded)
        tunnel_allow_load_locked();
    for (size_t i = 0; i < g_allow_count; i++)
        if (g_allow[i].port == port &&
            strncmp(g_allow[i].peer, peer, 64) == 0)
            return true;
    return false;
}

/* Rewrite the file from the table, then reload it, so what a caller reads
 * back is exactly what the next OPEN will read. Tunnel lock held. */
static bool tunnel_allow_persist_locked(void)
{
    char path[1024], tmp[1088];
    if (!tunnel_allow_path(path, sizeof(path)) ||
        snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return false;
    FILE *f = fopen(tmp, "w");
    if (!f)
        return false;
    bool ok = fprintf(f, "# <pairing id> <port> <why> — nothing is allowed "
                         "without a row here\n") > 0;
    for (size_t i = 0; i < g_allow_count && ok; i++)
        ok = fprintf(f, "%s %u %s\n", g_allow[i].peer,
                     (unsigned)g_allow[i].port, g_allow[i].why) > 0;
    if (fclose(f) != 0)
        ok = false;
    if (!ok || rename(tmp, path) != 0) {
        remove(tmp);
        return false;
    }
    tunnel_allow_load_locked();
    return true;
}

/* ── Sockets ─────────────────────────────────────────────────────────── */

static void tunnel_socket_drop(platform_socket_t *sock)
{
    if (*sock == PLATFORM_SOCKET_INVALID)
        return;
    (void)platform_socket_shutdown_both(*sock);
    (void)platform_socket_close(*sock);
    *sock = PLATFORM_SOCKET_INVALID;
}

static void tunnel_loopback_v4(struct sockaddr_in *addr, uint16_t port)
{
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    addr->sin_addr.s_addr = htonl(MESH_TUNNEL_TARGET_HOST_V4);
}

/* Bind one listener on 127.0.0.1 only. A tunnel entrance that answered on
 * any other interface would hand the whole LAN the peer's port. */
static platform_socket_t tunnel_bind_loopback(uint16_t port, uint16_t *bound)
{
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in addr;
    tunnel_loopback_v4(&addr, port);
    if (platform_socket_bind(sock, (struct sockaddr *)&addr, sizeof(addr)) !=
            0 ||
        platform_socket_listen(sock, (int)MESH_TUNNEL_LISTENERS_MAX) != 0) {
        tunnel_socket_drop(&sock);
        return PLATFORM_SOCKET_INVALID;
    }
    struct sockaddr_in got;
    size_t got_len = sizeof(got);
    memset(&got, 0, sizeof(got));
    if (platform_socket_local_address(sock, (struct sockaddr *)&got,
                                      &got_len) != 0) {
        tunnel_socket_drop(&sock);
        return PLATFORM_SOCKET_INVALID;
    }
    *bound = ntohs(got.sin_port);
    return sock;
}

/* ── The stream service ──────────────────────────────────────────────── */

static void tunnel_end(struct mesh_stream *st, enum mesh_tunnel_refusal why)
{
    const char *token = mesh_tunnel_refusal_string(why);
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE,
                      (const uint8_t *)token, strlen(token));
}

/* A socket call that moved nothing and did not fail: the copy stops for
 * this beat and picks up on the next one. A signal or a full buffer is a
 * pause, never a reason to end somebody's connection. */
static bool tunnel_retry_later(void)
{
    int error = platform_socket_last_error();
    return platform_socket_error_would_block(error) ||
           platform_socket_error_interrupted(error);
}

/* Move what the peer sent into the socket, and grant credit back ONLY for
 * bytes that actually left. A socket nobody reads therefore stalls its own
 * tunnel at one chunk and never grows this node's memory. */
static bool tunnel_flush_prefix(struct mesh_stream *st,
                                struct mesh_tunnel_session *s)
{
    while (s->prefix_off < s->prefix_len) {
        int n = platform_socket_send_nonblocking(
            s->sock, s->prefix + s->prefix_off,
            (size_t)(s->prefix_len - s->prefix_off));
        if (n > 0) {
            memory_cleanse(s->prefix + s->prefix_off, (size_t)n);
            s->prefix_off += (uint32_t)n;
            continue;
        }
        if (n < 0 && tunnel_retry_later())
            return false;
        tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        return false;
    }
    s->prefix_off = 0;
    s->prefix_len = 0;
    return true;
}

static void tunnel_flush(struct mesh_stream *st,
                         struct mesh_tunnel_session *s)
{
    if (!tunnel_flush_prefix(st, s))
        return;
    while (s->pending_off < s->pending_len) {
        int n = platform_socket_send_nonblocking(
            s->sock, s->pending + s->pending_off,
            (size_t)(s->pending_len - s->pending_off));
        if (n > 0) {
            memory_cleanse(s->pending + s->pending_off, (size_t)n);
            s->pending_off += (uint32_t)n;
            s->bytes_from_peer += (uint64_t)n;
            s->last_byte_unix = tunnel_now_unix();
            (void)mesh_stream_grant(st, (uint32_t)n);
            continue;
        }
        if (n < 0 && tunnel_retry_later())
            return;
        tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        return;
    }
    s->pending_off = 0;
    s->pending_len = 0;
}

/* Move socket bytes toward the peer, never reading more than the credit
 * this side holds. Socket EOF is the tunnel's end, named. */
static void tunnel_drain_socket(struct mesh_stream *st,
                                struct mesh_tunnel_session *s)
{
    while (!s->local_eof && st->send_credit > 0) {
        uint32_t take = st->send_credit < MESH_TUNNEL_CHUNK
                            ? st->send_credit
                            : MESH_TUNNEL_CHUNK;
        uint8_t buf[MESH_TUNNEL_CHUNK];
        int n = platform_socket_receive_nonblocking(s->sock, buf, take);
        if (n > 0) {
            bool sent = mesh_stream_send(st, buf, (size_t)n);
            memory_cleanse(buf, (size_t)n);
            if (!sent) {
                /* The credit and the bound were both checked above, so a
                 * refusal here means the link is gone — and these bytes
                 * have already left the socket. End the tunnel by name
                 * rather than let a caller believe they arrived. */
                tunnel_end(st, MESH_TUNNEL_REFUSED_UNAVAILABLE);
                return;
            }
            s->bytes_to_peer += (uint64_t)n;
            s->last_byte_unix = tunnel_now_unix();
            continue;
        }
        if (n < 0 && tunnel_retry_later())
            return;
        s->local_eof = true;
        tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        return;
    }
    if (!s->local_eof && st->send_credit == 0)
        mesh_stream_arm_credit_wake(st, 1u);
}

/* A service-level refusal, with its token written into the reply the CLOSE
 * carries, so the far side reads the name of the thing that was protected
 * rather than a bare verdict. */
static enum mesh_stream_refusal tunnel_refuse(enum mesh_tunnel_refusal why,
                                              uint8_t *reply, size_t reply_cap,
                                              size_t *reply_len)
{
    const char *token = mesh_tunnel_refusal_string(why);
    size_t len = strlen(token);
    *reply_len = len <= reply_cap ? len : 0;
    if (*reply_len)
        memcpy(reply, token, len);
    atomic_fetch_add(&g_tun_opens_refused, 1);
    return MESH_STREAM_CLOSED_BY_SERVICE;
}

enum mesh_tunnel_refusal mesh_tunnel_admit_inbound(
    const uint8_t peer_static[32], uint16_t port, char peer_id_out[65])
{
    peer_id_out[0] = '\0';
    int64_t now = (int64_t)platform_time_wall_time_t();
    struct db_mesh_pairing row;
    enum mesh_tunnel_refusal pairing = tunnel_inbound_pairing(peer_static, now, &row);
    if (pairing != MESH_TUNNEL_OK) return pairing;
    tunnel_lock();
    bool allowed = tunnel_allowed_locked(row.pairing_id, port);
    tunnel_unlock();
    if (!allowed) return MESH_TUNNEL_REFUSED_TARGET_NOT_ALLOWED;
    snprintf(peer_id_out, 65, "%s", row.pairing_id);
    return MESH_TUNNEL_OK;
}

bool mesh_tunnel_recheck_inbound(const uint8_t peer_static[32],
                                 const char *peer_id, uint16_t port)
{
    char check[65];
    return tunnel_pairing_check(peer_id, peer_static) == MESH_TUNNEL_OK &&
           mesh_tunnel_admit_inbound(peer_static, port, check) == MESH_TUNNEL_OK;
}

void mesh_tunnel_note_stream_opened(void) { atomic_fetch_add(&g_tun_streams_opened, 1); }

/* The acceptor's answer to an inbound OPEN. Two gates, both fail-closed:
 * the peer must hold a live pairing row this node can name it by, and an
 * allow row must admit that exact name and that exact port. Only then is
 * a loopback dial attempted, and only ever to loopback. */
static enum mesh_stream_refusal tunnel_service_open(
    struct mesh_stream *st, const uint8_t *payload, size_t payload_len,
    uint8_t *reply, size_t reply_cap, size_t *reply_len, void *ctx)
{
    (void)ctx;
    *reply_len = 0;
    uint16_t port = 0;
    if (!mesh_tunnel_decode_open_hdr(payload, payload_len, &port)) {
        atomic_fetch_add(&g_tun_opens_refused, 1);
        return MESH_STREAM_REFUSED_MALFORMED;
    }
    char peer[65];
    enum mesh_tunnel_refusal admit =
        mesh_tunnel_admit_inbound(st->peer_static, port, peer);
    if (admit != MESH_TUNNEL_OK) {
        if (admit == MESH_TUNNEL_REFUSED_TARGET_NOT_ALLOWED)
            LOG_WARN(TUN_TAG, "%s: no allow row admits port %u for this peer",
                     mesh_tunnel_refusal_string(admit), (unsigned)port);
        return tunnel_refuse(admit, reply, reply_cap, reply_len);
    }
    struct mesh_tunnel_session *s =
        zcl_calloc(1, sizeof(*s), "mesh_tunnel_session");
    if (!s)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    s->sock = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (s->sock == PLATFORM_SOCKET_INVALID) {
        free(s);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    (void)platform_socket_set_no_delay(s->sock, true);
    struct sockaddr_in addr;
    tunnel_loopback_v4(&addr, port);
    if (platform_socket_connect(s->sock, (struct sockaddr *)&addr,
                                sizeof(addr)) != 0) {
        if (!platform_socket_error_in_progress(platform_socket_last_error())) {
            atomic_fetch_add(&g_tun_dials_failed, 1);
            tunnel_socket_drop(&s->sock);
            free(s);
            return tunnel_refuse(MESH_TUNNEL_REFUSED_DIAL_FAILED, reply,
                                 reply_cap, reply_len);
        }
        s->connecting = true;
    }
    snprintf(s->peer, sizeof(s->peer), "%s", peer);
    s->target_port = port;
    st->service_state = s;
    atomic_fetch_add(&g_tun_streams_opened, 1);
    LOG_INFO(TUN_TAG, "tunnel accepted: stream %llu to loopback port %u",
             (unsigned long long)st->id, (unsigned)port);
    return MESH_STREAM_OK;
}

static void tunnel_service_data(struct mesh_stream *st,
                                const uint8_t *payload, size_t payload_len,
                                void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s)
        return;
    if (!payload || payload_len == 0) {
        tunnel_end(st, MESH_TUNNEL_REFUSED_MALFORMED);
        return;
    }
    /* Slide what is still unwritten to the front first: the bytes already
     * gone are the credit already granted back, and what is left is what
     * the peer's remaining credit is measured against. */
    if (s->pending_off) {
        uint32_t unwritten = s->pending_len - s->pending_off;
        memmove(s->pending, s->pending + s->pending_off, unwritten);
        memory_cleanse(s->pending + unwritten, s->pending_off);
        s->pending_len = unwritten;
        s->pending_off = 0;
    }
    /* The stream layer never delivers more than the credit this side
     * granted, and this side grants only what has left for the socket, so
     * after that slide the chunk always fits. A payload that does not is
     * the primitive behaving unlike its contract: end the tunnel by name
     * rather than grow past the window. */
    if (payload_len > MESH_TUNNEL_WINDOW - s->pending_len) {
        tunnel_end(st, MESH_TUNNEL_REFUSED_CAP);
        return;
    }
    memcpy(s->pending + s->pending_len, payload, payload_len);
    s->pending_len += (uint32_t)payload_len;
    /* A dial still in flight has no socket to write to yet; the tick
     * finishes it and flushes what is waiting. */
    if (!s->connecting)
        tunnel_flush(st, s);
}

/* One live tunnel, once per stream tick: finish the dial if it is still
 * in flight, push what the peer sent, then pull what the socket has. */
static void tunnel_stream_tick(struct mesh_stream *st, int64_t now)
{
    struct mesh_tunnel_session *s = st->service_state;
    if (!s)
        return;
    if (s->listener_id == 0 && s->peer[0] &&
        now >= s->next_pairing_check_unix) {
        s->next_pairing_check_unix = now + MESH_TUNNEL_PAIRING_RECHECK_SECONDS;
        enum mesh_tunnel_refusal pairing =
            tunnel_pairing_check(s->peer, st->peer_static);
        struct db_mesh_pairing row;
        if (pairing == MESH_TUNNEL_OK)
            pairing = tunnel_inbound_pairing(st->peer_static, now, &row);
        if (pairing != MESH_TUNNEL_OK) {
            LOG_WARN(TUN_TAG, "%s: pairing no longer grants stream %llu",
                     mesh_tunnel_refusal_string(pairing),
                     (unsigned long long)st->id);
            tunnel_end(st, pairing);
            return;
        }
    }
    if (s->connecting) {
        if (platform_socket_wait_writable(s->sock, 0) <= 0)
            return;
        int pending = 0;
        if (platform_socket_pending_error(s->sock, &pending) != 0 ||
            pending != 0) {
            atomic_fetch_add(&g_tun_dials_failed, 1);
            tunnel_end(st, MESH_TUNNEL_REFUSED_DIAL_FAILED);
            return;
        }
        s->connecting = false;
    }
    tunnel_flush(st, s);
    /* A flush that failed ended the stream, and this service releases its
     * slot from on_close — so `s` is gone and `st` is a free slot. `used`
     * is the only field that still says so after the release memset. */
    if (st->used && !st->ended)
        tunnel_drain_socket(st, s);
}

static void tunnel_service_tick(struct mesh_stream *st, int64_t now,
                                void *ctx)
{
    (void)ctx;
    tunnel_stream_tick(st, now);
}

/* The closed set of names a stream end can carry. A service CLOSE whose
 * payload is one of this service's own tokens yields that static token; the
 * peer's bytes are matched, never copied. Anything else is the stream
 * layer's own token or the unrecognised marker. Only a local close is
 * clean: a remote refusal, an idle reap and a lost session all count as
 * failed. */
static const char *tunnel_end_name(enum mesh_stream_refusal reason,
                                   const uint8_t *payload, size_t len,
                                   bool *clean)
{
    *clean = false;
    if (reason != MESH_STREAM_CLOSED_BY_SERVICE)
        return mesh_stream_refusal_string(reason);
    for (int v = MESH_TUNNEL_REFUSED_MALFORMED;
         v <= MESH_TUNNEL_REFUSED_CAPABILITY_NOT_GRANTED; v++) {
        const char *token = mesh_tunnel_refusal_string(
            (enum mesh_tunnel_refusal)v);
        if (payload && len == strlen(token) && memcmp(payload, token, len) == 0) {
            *clean = (v == MESH_TUNNEL_ENDED_LOCAL_CLOSE);
            return token;
        }
    }
    return "tunnel_peer_close_unrecognised";
}

/* Record how the newest stream of one entrance ended. A listener closed in
 * the meantime is not an error. Safe with or without the lane lock held. */
static void tunnel_note_end(uint64_t listener_id, const char *name, bool clean,
                            int64_t now)
{
    tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        struct mesh_tunnel_listener *l = &g_listeners[i];
        if (!l->used || l->id != listener_id)
            continue;
        snprintf(l->last_end_reason, sizeof(l->last_end_reason), "%s", name);
        l->last_end_unix = now;
        if (!clean)
            l->streams_failed_total++;
    }
    tunnel_unlock();
}

static void tunnel_service_close(struct mesh_stream *st,
                                 enum mesh_stream_refusal reason,
                                 const uint8_t *payload, size_t payload_len,
                                 void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (s && s->listener_id) {
        bool clean = false;
        const char *name = tunnel_end_name(reason, payload, payload_len, &clean);
        tunnel_note_end(s->listener_id, name, clean,
                        tunnel_now_unix());
    }
    /* The peer said the far end is done: stop the local socket both ways
     * so the local program sees the same end this stream did. */
    if (s && s->sock != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_shutdown_both(s->sock);
    /* The tunnel keeps no verdict a caller reads after the end: the slot
     * goes back now instead of lingering. */
    mesh_stream_release(st);
}

static void tunnel_service_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    st->service_state = NULL;
    if (!s)
        return;
    tunnel_socket_drop(&s->sock);
    if (s->listener_id) {
        tunnel_lock();
        for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
            if (g_listeners[i].used && g_listeners[i].id == s->listener_id) {
                g_listeners[i].bytes_to_peer += s->bytes_to_peer;
                g_listeners[i].bytes_from_peer += s->bytes_from_peer;
                if (s->last_byte_unix > g_listeners[i].last_activity_unix)
                    g_listeners[i].last_activity_unix = s->last_byte_unix;
            }
        tunnel_unlock();
    }
    memory_cleanse(s->pending, sizeof(s->pending));
    free(s);
}

static bool tunnel_register_service(void)
{
    struct mesh_stream_service service;
    memset(&service, 0, sizeof(service));
    service.name = MESH_TUNNEL_SERVICE_NAME;
    /* The service checks the owner grant and the exact loopback port. */
    service.required_pairing_capability = MESH_PAIRING_CAP_STATUS_READ;
    service.on_open = tunnel_service_open;
    service.on_data = tunnel_service_data;
    service.on_close = tunnel_service_close;
    service.on_tick = tunnel_service_tick;
    service.on_release = tunnel_service_release;
    return mesh_stream_service_register(&service);
}

/* ── The listener beat ───────────────────────────────────────────────── */

static enum mesh_stream_refusal tunnel_open_stream(
    const uint8_t peer_static[32], const uint8_t *header, size_t header_len,
    struct mesh_tunnel_session *s, uint64_t *stream_id_out)
{
    struct boot_svc_ctx *svc = g_tun_svc;
    struct noise_transport_snapshot snap;
    bool direct = false;
    if (!svc || !svc->msg_processor ||
        !boot_mesh_select_preferred_session(svc->msg_processor->net_mgr,
                                            peer_static, &snap, &direct))
        return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
    enum mesh_stream_refusal r = mesh_stream_open_bound(
        MESH_TUNNEL_SERVICE_NAME, peer_static, &snap, MESH_TUNNEL_WINDOW,
        header, header_len, s, stream_id_out);
    if (direct && !netbase_onlynet_onion() &&
        (r == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
         r == MESH_STREAM_REFUSED_UNAVAILABLE) &&
        boot_mesh_select_tor_session(svc->msg_processor->net_mgr, peer_static,
                                     &snap))
        r = mesh_stream_open_bound(MESH_TUNNEL_SERVICE_NAME, peer_static, &snap,
                                   MESH_TUNNEL_WINDOW, header, header_len, s,
                                   stream_id_out);
    return r;
}

static enum mesh_stream_refusal tunnel_open_or_relay(
    const uint8_t peer_static[32], const uint8_t *header, size_t header_len,
    struct mesh_tunnel_session *s, uint64_t *stream_id_out, bool *relayed_out)
{
    *relayed_out = false;
    enum mesh_stream_refusal r =
        tunnel_open_stream(peer_static, header, header_len, s, stream_id_out);
    if (r == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
        r == MESH_STREAM_REFUSED_UNAVAILABLE) {
        enum mesh_stream_refusal r_rel =
            mesh_tunnel_relay_open(peer_static, header, header_len, s->sock,
                                   s->prefix, s->prefix_len, s->listener_id,
                                   stream_id_out);
        if (r_rel == MESH_STREAM_OK) {
            r = MESH_STREAM_OK;
            *relayed_out = true;
        }
    }
    return r;
}

/* One accept, turned into one stream. Runs with NO lock held, because
 * mesh_stream_open takes the lane lock (see the lock-order note). */
static void tunnel_accept_one(const char *peer, const uint8_t peer_static[32],
                              uint16_t remote_port, uint64_t listener_id,
                              platform_socket_t accepted)
{
    enum mesh_tunnel_refusal pairing = tunnel_pairing_check(peer, peer_static);
    if (pairing != MESH_TUNNEL_OK) {
        tunnel_note_end(listener_id, mesh_tunnel_refusal_string(pairing),
                        false, tunnel_now_unix());
        tunnel_socket_drop(&accepted);
        return;
    }
    struct mesh_tunnel_session *s =
        zcl_calloc(1, sizeof(*s), "mesh_tunnel_session");
    if (!s) {
        platform_socket_t drop = accepted;
        tunnel_socket_drop(&drop);
        return;
    }
    s->sock = accepted;
    s->listener_id = listener_id;
    (void)platform_socket_set_no_delay(s->sock, true);
    uint8_t header[MESH_TUNNEL_OPEN_BYTES];
    size_t header_len = tunnel_open_encode(remote_port, header);
    uint64_t stream_id = 0;
    bool relayed = false;
    enum mesh_stream_refusal r = tunnel_open_or_relay(
        peer_static, header, header_len, s, &stream_id, &relayed);
    if (r != MESH_STREAM_OK) {
        LOG_WARN(TUN_TAG, "tunnel connection refused by the stream layer: %s",
                 mesh_stream_refusal_string(r));
        tunnel_note_end(listener_id, mesh_stream_refusal_string(r), false,
                        tunnel_now_unix());
        tunnel_socket_drop(&s->sock);
        free(s);
        return;
    }
    if (relayed)
        free(s);
    atomic_fetch_add(&g_tun_streams_opened, 1);
    tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used && g_listeners[i].id == listener_id)
            g_listeners[i].streams_total++;
    tunnel_unlock();
}

/* Every listener, once per beat: drain a bounded number of accepts, and
 * open one stream for each. */
static void tunnel_listener_beat(void)
{
    for (int round = 0; round < MESH_TUNNEL_ACCEPTS_PER_TICK; round++) {
        char peer[65];
        uint8_t peer_static[32];
        uint16_t remote_port = 0;
        uint64_t listener_id = 0;
        platform_socket_t accepted = PLATFORM_SOCKET_INVALID;
        tunnel_lock();
        for (size_t i = 0;
             i < MESH_TUNNEL_LISTENERS_MAX && accepted == PLATFORM_SOCKET_INVALID;
             i++) {
            struct mesh_tunnel_listener *l = &g_listeners[i];
            if (!l->used || l->sock == PLATFORM_SOCKET_INVALID)
                continue;
            struct sockaddr_in from;
            size_t from_len = sizeof(from);
            memset(&from, 0, sizeof(from));
            platform_socket_t got = platform_socket_accept(
                l->sock, (struct sockaddr *)&from, &from_len);
            if (got == PLATFORM_SOCKET_INVALID)
                continue;
            /* The listener is bound to loopback, so this can only be a
             * local connection; check it anyway, because a tunnel
             * entrance is exactly where an assumption must not be one. */
            if (from.sin_family != AF_INET ||
                ntohl(from.sin_addr.s_addr) != MESH_TUNNEL_TARGET_HOST_V4) {
                tunnel_socket_drop(&got);
                continue;
            }
            (void)platform_socket_set_nonblocking(got, true);
            memcpy(peer, l->peer, sizeof(peer));
            memcpy(peer_static, l->peer_static, 32);
            remote_port = l->remote_port;
            listener_id = l->id;
            accepted = got;
        }
        tunnel_unlock();
        if (accepted == PLATFORM_SOCKET_INVALID)
            return;
        tunnel_accept_one(peer, peer_static, remote_port, listener_id, accepted);
    }
}

static void tunnel_listener_tick(struct liveness_contract *contract)
{
    (void)contract;
    if (!g_tun_svc)
        return;
    tunnel_listener_beat();
    mesh_tunnel_relay_step();
    supervisor_progress_idle(g_tun_child);
}

/* ── Operator verbs ──────────────────────────────────────────────────── */

enum mesh_tunnel_refusal mesh_tunnel_listen(const char *peer_pairing_id,
                                            uint16_t remote_port,
                                            uint16_t local_port,
                                            uint64_t *tunnel_id_out,
                                            uint16_t *bound_port_out)
{
    if (!peer_pairing_id || remote_port == 0 || !tunnel_id_out ||
        !bound_port_out)
        return MESH_TUNNEL_REFUSED_MALFORMED;
    int64_t now = (int64_t)platform_time_wall_time_t();
    uint8_t peer_static[32];
    if (!tunnel_peer_static(peer_pairing_id, now, peer_static))
        return MESH_TUNNEL_REFUSED_PEER_UNPAIRED;
    tunnel_lock();
    struct mesh_tunnel_listener *slot = NULL;
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (!g_listeners[i].used) {
            slot = &g_listeners[i];
            break;
        }
    if (!slot) {
        tunnel_unlock();
        return MESH_TUNNEL_REFUSED_CAP;
    }
    uint16_t bound = 0;
    platform_socket_t sock = tunnel_bind_loopback(local_port, &bound);
    if (sock == PLATFORM_SOCKET_INVALID) {
        tunnel_unlock();
        return MESH_TUNNEL_REFUSED_LOCAL_BIND_FAILED;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->id = g_next_tunnel_id++;
    memcpy(slot->peer_static, peer_static, 32);
    snprintf(slot->peer, sizeof(slot->peer), "%s", peer_pairing_id);
    slot->remote_port = remote_port;
    slot->local_port = bound;
    slot->sock = sock;
    slot->opened_unix = now;
    *tunnel_id_out = slot->id;
    *bound_port_out = bound;
    tunnel_unlock();
    LOG_INFO(TUN_TAG, "tunnel listening on loopback port %u for peer port %u",
             (unsigned)bound, (unsigned)remote_port);
    return MESH_TUNNEL_OK;
}

struct tunnel_close_visit {
    uint64_t listener_id;
    size_t closed;
};

static bool tunnel_close_visit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_close_visit *v = ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (s && s->listener_id == v->listener_id && !st->ended) {
        tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        v->closed++;
    }
    return true;
}

bool mesh_tunnel_close(uint64_t tunnel_id)
{
    platform_socket_t sock = PLATFORM_SOCKET_INVALID;
    bool found = false;
    tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used && g_listeners[i].id == tunnel_id) {
            sock = g_listeners[i].sock;
            memset(&g_listeners[i], 0, sizeof(g_listeners[i]));
            found = true;
        }
    tunnel_unlock();
    if (!found)
        return false;
    tunnel_socket_drop(&sock);
    /* Outside the tunnel lock: the visit takes the stream lane lock. */
    struct tunnel_close_visit v = {tunnel_id, 0};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_close_visit, &v);
    return true;
}

struct tunnel_live_sum {
    uint64_t listener_id;
    uint64_t open;
    uint64_t to_peer;
    uint64_t from_peer;
    int64_t last_byte; /* newest byte across the live streams */
};

struct tunnel_list_visit {
    struct tunnel_live_sum sums[MESH_TUNNEL_LISTENERS_MAX];
    size_t count;
};

static bool tunnel_list_visit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_list_visit *v = ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s || !s->listener_id || st->ended)
        return true;
    for (size_t i = 0; i < v->count; i++)
        if (v->sums[i].listener_id == s->listener_id) {
            v->sums[i].open++;
            v->sums[i].to_peer += s->bytes_to_peer;
            v->sums[i].from_peer += s->bytes_from_peer;
            if (s->last_byte_unix > v->sums[i].last_byte)
                v->sums[i].last_byte = s->last_byte_unix;
            return true;
        }
    if (v->count < MESH_TUNNEL_LISTENERS_MAX)
        v->sums[v->count++] = (struct tunnel_live_sum){
            s->listener_id, 1, s->bytes_to_peer, s->bytes_from_peer,
            s->last_byte_unix};
    return true;
}

/* Whether the peer's established session was held when read. Membership of
 * the node table is fixed once, when its lock is held to capture every ready
 * node; each captured node's session is read afterwards under its own
 * transport lock, so this is not an atomic view of all sessions, and a peer
 * that connects after the capture is not seen until the next list call.
 * "absent" means every ready node in the captured membership was read under
 * its transport lock and none held an established session naming this peer
 * when read. "unknown" means more ready nodes than the capture bound, a node
 * had lost its transport when read, or there is no context. It dials nothing
 * and opens nothing. Missing context is unknown, never live. */
static enum mesh_tunnel_peer_session tunnel_peer_session(
    const uint8_t peer_static[32])
{
    struct boot_svc_ctx *svc = g_tun_svc;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return MESH_TUNNEL_PEER_SESSION_UNKNOWN;
    switch (boot_mesh_observe_session_peer(svc->msg_processor->net_mgr,
                                           peer_static)) {
    case BOOT_MESH_SESSION_LIVE: return MESH_TUNNEL_PEER_SESSION_LIVE;
    case BOOT_MESH_SESSION_ABSENT: return MESH_TUNNEL_PEER_SESSION_ABSENT;
    case BOOT_MESH_SESSION_INCOMPLETE: break;
    }
    return MESH_TUNNEL_PEER_SESSION_UNKNOWN;
}

/* One listener's row, under the tunnel lock, folded with its live streams. */
static void tunnel_fill_row_locked(struct mesh_tunnel_row *row,
                                   const struct mesh_tunnel_listener *l,
                                   const struct tunnel_list_visit *live)
{
    memset(row, 0, sizeof(*row));
    row->tunnel_id = l->id;
    snprintf(row->peer, sizeof(row->peer), "%s", l->peer);
    row->remote_port = l->remote_port;
    row->local_port = l->local_port;
    row->streams_total = l->streams_total;
    row->bytes_to_peer = l->bytes_to_peer;
    row->bytes_from_peer = l->bytes_from_peer;
    row->opened_unix = l->opened_unix;
    row->last_activity_unix = l->last_activity_unix;
    snprintf(row->last_stream_end_reason, sizeof(row->last_stream_end_reason),
             "%s", l->last_end_reason);
    row->last_stream_end_unix = l->last_end_unix;
    row->streams_failed_total = l->streams_failed_total;
    for (size_t j = 0; j < live->count; j++)
        if (live->sums[j].listener_id == l->id) {
            row->streams_open = live->sums[j].open;
            row->bytes_to_peer += live->sums[j].to_peer;
            row->bytes_from_peer += live->sums[j].from_peer;
            if (live->sums[j].last_byte > row->last_activity_unix)
                row->last_activity_unix = live->sums[j].last_byte;
        }
}

size_t mesh_tunnel_list(struct mesh_tunnel_row *out, size_t cap,
                        size_t *total)
{
    struct tunnel_list_visit live;
    memset(&live, 0, sizeof(live));
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_list_visit, &live);
    size_t written = 0, seen = 0;
    uint8_t statics[MESH_TUNNEL_LISTENERS_MAX][32];
    tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        struct mesh_tunnel_listener *l = &g_listeners[i];
        if (!l->used)
            continue;
        seen++;
        if (!out || written >= cap)
            continue;
        memcpy(statics[written], l->peer_static, 32);
        tunnel_fill_row_locked(&out[written++], l, &live);
    }
    tunnel_unlock();
    /* The session lookup takes the net manager's node lock, so it runs
     * after the tunnel lock is dropped. */
    for (size_t i = 0; i < written; i++)
        out[i].peer_session = tunnel_peer_session(statics[i]);
    if (total)
        *total = seen;
    return written;
}

static bool tunnel_allow_store_locked(struct mesh_tunnel_allow_row *slot,
                                      const char *peer_pairing_id,
                                      uint16_t port, const char *why)
{
    size_t previous_count = g_allow_count;
    size_t slot_index = slot ? (size_t)(slot - g_allow) : previous_count;
    struct mesh_tunnel_allow_row previous_row;
    bool had_row = slot != NULL;
    if (had_row)
        previous_row = *slot;
    else
        slot = &g_allow[g_allow_count++];
    memset(slot, 0, sizeof(*slot));
    snprintf(slot->peer, sizeof(slot->peer), "%s", peer_pairing_id);
    slot->port = port;
    snprintf(slot->why, sizeof(slot->why), "%s", why ? why : "");
    for (char *c = slot->why; *c; c++)
        if (*c == '\n' || *c == '\r')
            *c = ' ';
    bool ok = tunnel_allow_persist_locked();
    if (!ok) {
        g_allow_count = previous_count;
        if (had_row)
            g_allow[slot_index] = previous_row;
        else
            memset(&g_allow[slot_index], 0, sizeof(g_allow[slot_index]));
    }
    return ok;
}

enum mesh_tunnel_refusal mesh_tunnel_allow(const char *peer_pairing_id,
                                           uint16_t port, const char *why)
{
    uint8_t raw[32];
    if (!peer_pairing_id || strlen(peer_pairing_id) != 64 ||
        !zcl_hex_decode_lower(peer_pairing_id, raw, 32) || port == 0)
        return MESH_TUNNEL_REFUSED_MALFORMED;
    tunnel_lock();
    if (!g_allow_loaded)
        tunnel_allow_load_locked();
    struct mesh_tunnel_allow_row *slot = NULL;
    for (size_t i = 0; i < g_allow_count; i++)
        if (g_allow[i].port == port &&
            strncmp(g_allow[i].peer, peer_pairing_id, 64) == 0)
            slot = &g_allow[i];
    if (!slot && g_allow_count >= MESH_TUNNEL_ALLOW_MAX) {
        tunnel_unlock();
        return MESH_TUNNEL_REFUSED_CAP;
    }
    bool ok = tunnel_allow_store_locked(slot, peer_pairing_id, port, why);
    tunnel_unlock();
    return ok ? MESH_TUNNEL_OK : MESH_TUNNEL_REFUSED_UNAVAILABLE;
}

struct tunnel_deny_visit {
    const char *peer;
    uint16_t port;
    size_t closed;
};

/* End every acceptor stream the removed row admitted: same peer, same
 * port. Initiator streams carry no peer and no port, so they never match. */
static bool tunnel_deny_visit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_deny_visit *v = ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s || s->listener_id != 0 || st->ended ||
        s->target_port != v->port || strncmp(s->peer, v->peer, 64) != 0)
        return true;
    tunnel_end(st, MESH_TUNNEL_ENDED_TARGET_DENIED);
    v->closed++;
    return true;
}

bool mesh_tunnel_deny(const char *peer_pairing_id, uint16_t port)
{
    if (!peer_pairing_id || strlen(peer_pairing_id) != 64)
        return false;
    tunnel_lock();
    if (!g_allow_loaded)
        tunnel_allow_load_locked();
    bool removed = false;
    for (size_t i = 0; i < g_allow_count;) {
        if (g_allow[i].port == port &&
            strncmp(g_allow[i].peer, peer_pairing_id, 64) == 0) {
            g_allow[i] = g_allow[--g_allow_count];
            memset(&g_allow[g_allow_count], 0, sizeof(g_allow[0]));
            removed = true;
            continue;
        }
        i++;
    }
    bool ok = removed && tunnel_allow_persist_locked();
    tunnel_unlock();
    if (!removed)
        return false;
    /* The table edit happens-before the visit. An OPEN that already passed
     * the allow check is inside on_open under the lane lock, so the visit
     * (which needs that lock) runs after its state is set and closes it; an
     * OPEN arriving later is refused by the allow check. */
    struct tunnel_deny_visit v = {peer_pairing_id, port, 0};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_deny_visit, &v);
    LOG_INFO(TUN_TAG, "deny: closed %zu live stream(s) for port %u",
             v.closed, (unsigned)port);
    if (!ok)
        LOG_ERROR(TUN_TAG, "deny: allow file rewrite failed; the row is gone "
                           "from the live table but still in the file");
    return ok;
}

size_t mesh_tunnel_allow_list(struct mesh_tunnel_allow_row *out, size_t cap,
                              size_t *total)
{
    tunnel_lock();
    if (!g_allow_loaded)
        tunnel_allow_load_locked();
    size_t written = 0;
    for (size_t i = 0; i < g_allow_count; i++) {
        if (!out || written >= cap)
            break;
        out[written++] = g_allow[i];
    }
    if (total)
        *total = g_allow_count;
    tunnel_unlock();
    return written;
}

/* ── Lifecycle ───────────────────────────────────────────────────────── */

enum mesh_tunnel_refusal mesh_tunnel_attach_socket(
    const uint8_t peer_static[32], uint16_t remote_port,
    platform_socket_t sock, const uint8_t *prefix, size_t prefix_len,
    uint64_t *stream_id_out)
{
    if (stream_id_out)
        *stream_id_out = 0;
    if (!peer_static || remote_port == 0 || sock == PLATFORM_SOCKET_INVALID ||
        (prefix_len > 0 && !prefix) || prefix_len > 32u)
        return MESH_TUNNEL_REFUSED_MALFORMED;
    struct mesh_tunnel_session *s =
        zcl_calloc(1, sizeof(*s), "mesh_tunnel_session");
    if (!s)
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    s->sock = sock;
    if (prefix_len > 0) {
        memcpy(s->prefix, prefix, prefix_len);
        s->prefix_len = (uint32_t)prefix_len;
    }
    (void)platform_socket_set_nonblocking(s->sock, true);
    (void)platform_socket_set_no_delay(s->sock, true);
    uint8_t header[MESH_TUNNEL_OPEN_BYTES];
    size_t header_len = tunnel_open_encode(remote_port, header);
    uint64_t stream_id = 0;
    bool relayed = false;
    enum mesh_stream_refusal r = tunnel_open_or_relay(
        peer_static, header, header_len, s, &stream_id, &relayed);
    if (r != MESH_STREAM_OK) {
        memory_cleanse(s->prefix, sizeof(s->prefix));
        free(s);
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    }
    if (relayed) {
        memory_cleanse(s->prefix, sizeof(s->prefix));
        free(s);
    }
    atomic_fetch_add(&g_tun_streams_opened, 1);
    if (stream_id_out)
        *stream_id_out = stream_id;
    return MESH_TUNNEL_OK;
}

void mesh_tunnel_wire(struct boot_svc_ctx *svc)
{
    if (g_tun_svc) {
        LOG_ERROR(TUN_TAG, "wire: already wired");
        return;
    }
    g_tun_svc = svc;
    tunnel_lock();
    memset(g_listeners, 0, sizeof(g_listeners));
    tunnel_allow_load_locked();
    size_t rows = g_allow_count;
    tunnel_unlock();
    LOG_INFO(TUN_TAG,
             "tunnel service armed; the allow table admits only what it "
             "names (rows read: %zu)", rows);

    g_tun_registered = tunnel_register_service();
    if (!g_tun_registered) {
        LOG_ERROR(TUN_TAG, "tunnel stream service refused");
        return;
    }
    mesh_tunnel_relay_wire(svc);
    liveness_contract_init(&g_tun_contract, "net.mesh_tunnel_listeners");
    g_tun_contract.on_tick = tunnel_listener_tick;
    supervisor_domains_init();
    g_tun_child = supervisor_register_in_domain(g_net_sup, &g_tun_contract);
    if (g_tun_child == SUPERVISOR_INVALID_ID) {
        LOG_ERROR(TUN_TAG, "listener supervisor register failed");
        return;
    }
    supervisor_set_period(g_tun_child, 1);
    /* The same cadence the stream pump runs at: a local connect is
     * answered inside one beat, and the beat does nothing when the
     * operator has opened no listener. */
    g_tun_contract.period_us = 100000;
    supervisor_request_min_tick_ms(100);
    supervisor_set_deadline(g_tun_child, 30);
    supervisor_set_progress_exempt(g_tun_child,
                                   "an operator may never open a tunnel");
}

void mesh_tunnel_shutdown(void)
{
    supervisor_child_id child = g_tun_child;
    g_tun_child = SUPERVISOR_INVALID_ID;
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_unregister(child);
    if (g_tun_registered)
        mesh_stream_service_unregister(MESH_TUNNEL_SERVICE_NAME);
    mesh_tunnel_relay_shutdown();
    g_tun_registered = false;
    tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used)
            tunnel_socket_drop(&g_listeners[i].sock);
    memset(g_listeners, 0, sizeof(g_listeners));
    memset(g_allow, 0, sizeof(g_allow));
    g_allow_count = 0;
    g_allow_loaded = false;
    tunnel_unlock();
    g_tun_svc = NULL;
}

#ifdef ZCL_TESTING
void mesh_tunnel_test_bind(struct boot_svc_ctx *svc)
{
    if (!svc) {
        if (g_tun_registered)
            mesh_stream_service_unregister(MESH_TUNNEL_SERVICE_NAME);
        g_tun_registered = false;
        g_tun_svc = NULL;
        return;
    }
    g_tun_svc = svc;
    tunnel_lock();
    tunnel_allow_load_locked();
    tunnel_unlock();
    if (!g_tun_registered)
        g_tun_registered = tunnel_register_service();
}

void mesh_tunnel_test_reset(void)
{
    tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used)
            tunnel_socket_drop(&g_listeners[i].sock);
    memset(g_listeners, 0, sizeof(g_listeners));
    memset(g_allow, 0, sizeof(g_allow));
    g_allow_count = 0;
    g_allow_loaded = false;
    g_next_tunnel_id = 1;
    tunnel_unlock();
    atomic_store_explicit(&g_tun_test_now, 0, memory_order_relaxed);
}

void mesh_tunnel_test_set_now(int64_t now_unix)
{
    atomic_store_explicit(&g_tun_test_now, now_unix, memory_order_relaxed);
}

struct tunnel_tick_visit {
    int64_t now;
};

static bool tunnel_tick_visit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_tick_visit *v = ctx;
    if (!st->ended)
        tunnel_stream_tick(st, v->now);
    return true;
}

void mesh_tunnel_test_tick(int64_t now_unix)
{
    tunnel_listener_beat();
    struct tunnel_tick_visit v = {now_unix};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_tick_visit, &v);
}

void mesh_tunnel_test_tick_with_changed_pairing_key(int64_t now_unix)
{
    struct tunnel_tick_visit v = {now_unix};
    g_tun_test_replace_pairing_key = true;
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_tick_visit, &v);
    g_tun_test_replace_pairing_key = false;
}
#endif
