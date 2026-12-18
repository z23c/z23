/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The TCP tunnel service on the mesh stream primitive: the local
 * listeners, the loopback-only acceptor, the explicit allow table, and the
 * byte copy that spends nothing but the stream's own credit. The stream
 * owns framing, the table and credit. The registered I/O worker owns
 * readiness dispatch. The stream tick rechecks pairing and flushes credit.
 *
 * LOCK ORDER. `g_tun_lock` is strictly INNER to the stream lane lock: a
 * stream callback already holds the lane lock and may take this one; a
 * path that holds this one never calls mesh_stream_open, _visit or any
 * other verb that takes the lane lock. Every such path drops this lock
 * first, which is why the accept path snapshots its work before opening a
 * stream and the close path marks before it visits; deny marks under the
 * tunnel lock and visits after dropping it, like close. The budget and
 * poll mutexes may be acquired under the tunnel lock. Published descriptors
 * stay pinned through readiness dispatch. */

// one-result-type-ok:closed-security-verdict — every entry point returns a
// bounded named verdict the caller must branch on; no diagnostic text
// crosses the wire.

#include "config/mesh_tunnel.h"
#include "config/mesh_stream.h"
#include "mesh_tunnel_internal.h"
#include "mesh_stream_internal.h"
#include "mesh_tcp_poll.h"
#include "boot_mesh_status_internal.h"

#include "config/boot_internal.h"
#include "config/runtime.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "util/file_io.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TUN_TAG "net.mesh_tunnel"

static zcl_mutex_t g_tun_lock;
static _Atomic int g_tun_lock_state;
static _Atomic(struct boot_svc_ctx *) g_tun_svc; /* borrowed; set by wire() */
static bool g_tun_registered;
static _Atomic int g_tun_credit_service = -1;
static size_t g_tun_accept_cursor;
#ifdef ZCL_TESTING
static bool g_tun_manual_io;
#endif

/* One local listener the operator opened. Initiator side only. */
struct mesh_tunnel_listener {
    bool used;
    uint64_t id;
    uint8_t peer_static[32];
    char peer[65];
    uint16_t remote_port;
    uint16_t local_port;
    platform_socket_t sock;
    size_t poll_index;
    uint64_t streams_total;
    uint64_t streams_rejected_total;
    size_t direct_live;
    size_t direct_sockets; /* includes detached drains until retirement */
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
static size_t g_allow_count, g_allow_revoking;
static bool g_allow_writing, g_allow_persist_dirty;
static uint64_t g_allow_generation;
static struct mesh_tunnel_allow_row g_allow_pending;
static zcl_cond_t g_allow_idle;

static _Atomic uint64_t g_tun_opens_refused;
static _Atomic uint64_t g_tun_streams_opened;
static _Atomic uint64_t g_tun_dials_failed;

void mesh_tunnel_lock(void)
{
    if (atomic_load_explicit(&g_tun_lock_state, memory_order_acquire) != 2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_tun_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_tun_lock);
            zcl_cond_init(&g_allow_idle);
            atomic_store_explicit(&g_tun_lock_state, 2, memory_order_release);
        } else {
            while (atomic_load_explicit(&g_tun_lock_state,
                                        memory_order_acquire) != 2)
                ;
        }
    }
    zcl_mutex_lock(&g_tun_lock);
}

void mesh_tunnel_unlock(void) { zcl_mutex_unlock(&g_tun_lock); }

static void tunnel_discard_session(struct mesh_tunnel_session *s)
{
    mesh_tunnel_lock();
    mesh_tunnel_session_free(s);
    mesh_tunnel_unlock();
}

static _Atomic int64_t g_tun_test_now;

int64_t mesh_tunnel_now_unix(void)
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
    if (!port || !in || len != MESH_TUNNEL_OPEN_BYTES || memcmp(in, "ZTUN", 4) != 0 ||
        in[4] != 1 || in[5] != 0)
        return false;
    *port = (uint16_t)(((uint16_t)in[6] << 8) | (uint16_t)in[7]);
    return *port != 0;
}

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

static bool tunnel_allow_parse(char *line, struct mesh_tunnel_allow_row *out)
{
    line += strspn(line, " \t");
    char *sp = strchr(line, ' ');
    if (!sp || sp - line != 64)
        return false;
    *sp = '\0';
    uint8_t raw[32];
    if (!zcl_hex_decode_lower(line, raw, 32))
        return false;
    memcpy(out->peer, line, sizeof(out->peer));
    const char *digits = sp + 1 + strspn(sp + 1, " ");
    size_t n = strspn(digits, "0123456789");
    if (!n || digits[n] != ' ') /* delimiter required even for empty why */
        return false;
    unsigned long port = strtoul(digits, NULL, 10);
    if (!port || port > UINT16_MAX)
        return false;
    out->port = (uint16_t)port;
    const char *why = digits + n;
    snprintf(out->why, sizeof(out->why), "%s", why + strspn(why, " "));
    return true;
}

/* Parse into private storage. No tunnel mutex during filesystem I/O. */
static size_t tunnel_allow_read(const char *path, struct mesh_tunnel_allow_row *rows)
{
    size_t count = 0;
    char *text = NULL;
    size_t len = 0;
    FILE *probe = fopen(path, "rb");
    if (!probe)
        return 0;
    (void)fclose(probe);
    if (!zcl_read_whole_file_text(path, MESH_TUNNEL_ALLOW_FILE_MAX, &text,
                                  &len, TUN_TAG))
        return 0;
    char *cursor = text;
    char *limit = text + len;
    while (cursor < limit && count < MESH_TUNNEL_ALLOW_MAX) {
        char *nl = memchr(cursor, '\n', (size_t)(limit - cursor));
        /* Skip a NUL-bearing record by its counted boundary so later
         * complete rows remain usable, including a final row at EOF. */
        char *end_record = nl ? nl : limit;
        if (memchr(cursor, '\0', (size_t)(end_record - cursor))) {
            cursor = nl ? nl + 1 : limit;
            continue;
        }
        *end_record = '\0';
        struct mesh_tunnel_allow_row row = {0};
        if (tunnel_allow_parse(cursor, &row))
            rows[count++] = row;
        cursor = nl ? nl + 1 : limit;
    }
    free(text);
    return count;
}

static void tunnel_allow_wait_locked(void)
{
    while (g_allow_writing || g_allow_revoking)
        zcl_cond_wait(&g_allow_idle, &g_tun_lock);
}

/* Called during service setup before accepting operator edits. */
static void tunnel_allow_load_locked(void)
{
    struct mesh_tunnel_allow_row rows[MESH_TUNNEL_ALLOW_MAX] = {0};
    char path[1024];
    bool found = tunnel_allow_path(path, sizeof(path));
    tunnel_allow_wait_locked();
    uint64_t generation = g_allow_generation;
    g_allow_writing = true;
    mesh_tunnel_unlock();
    size_t count = found ? tunnel_allow_read(path, rows) : 0;
    mesh_tunnel_lock();
    if (generation == g_allow_generation) {
        memcpy(g_allow, rows, sizeof(rows));
        g_allow_count = count;
        g_allow_persist_dirty = false;
    }
    g_allow_writing = false;
    zcl_cond_broadcast(&g_allow_idle);
}

/* Exact pairing id and port only. Caller holds the tunnel lock. */
static struct mesh_tunnel_allow_row *tunnel_grant_locked(const char *peer, uint16_t port)
{
    for (size_t i = 0; i < g_allow_count; i++)
        if (g_allow[i].port == port &&
            strncmp(g_allow[i].peer, peer, 64) == 0)
            return &g_allow[i];
    return NULL;
}

#ifdef ZCL_TESTING
static thread_local size_t *g_fail_write;
void mesh_tunnel_test_fail_write(size_t *live) { g_fail_write = live; }
#endif
static bool tunnel_allow_write(const char *path,
                               const struct mesh_tunnel_allow_row *rows, size_t count)
{
#ifdef ZCL_TESTING
    if (g_fail_write) {
        *g_fail_write = mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME);
        g_fail_write = NULL;
        return false;
    }
#endif
    char tmp[1088];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return false;
    FILE *f = fopen(tmp, "w");
    if (!f)
        return false;
    bool ok = fprintf(f, "# <pairing id> <port> <why> — nothing is allowed "
                         "without a row here\n") > 0;
    for (size_t i = 0; i < count && ok; i++)
        ok = fprintf(f, "%s %u %s\n", rows[i].peer,
                     (unsigned)rows[i].port, rows[i].why) > 0;
    if (fclose(f) != 0)
        ok = false;
    if (!ok || rename(tmp, path) != 0) {
        remove(tmp);
        return false;
    }
    return true;
}

/* Snapshot only after acquiring the writer. Denies may still edit g_allow. */
static bool tunnel_allow_commit_locked(size_t index)
{
    uint64_t generation = g_allow_generation;
    struct mesh_tunnel_allow_row rows[MESH_TUNNEL_ALLOW_MAX];
    memcpy(rows, g_allow, sizeof(rows));
    size_t count = g_allow_count;
    if (g_allow_pending.port) {
        rows[index] = g_allow_pending;
        if (index == count)
            count++;
    }
    char path[1024];
    bool found = tunnel_allow_path(path, sizeof(path));
    g_allow_writing = true;
    mesh_tunnel_unlock();
    bool ok = found && tunnel_allow_write(path, rows, count);
    mesh_tunnel_lock();
    g_allow_writing = false;
    zcl_cond_broadcast(&g_allow_idle);
    if (ok && generation == g_allow_generation)
        g_allow_persist_dirty = false;
    return ok;
}

void mesh_tunnel_credit_ready_locked(const struct mesh_stream *st)
{
    if ((int)st->service == atomic_load_explicit(&g_tun_credit_service,
                                                 memory_order_relaxed))
        mesh_tcp_poll_wake();
}

void mesh_tunnel_end(struct mesh_stream *st, enum mesh_tunnel_refusal why)
{
    const char *token = mesh_tunnel_refusal_string(why);
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE,
                      (const uint8_t *)token, strlen(token));
}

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
    mesh_tunnel_lock();
    bool allowed = tunnel_grant_locked(row.pairing_id, port) != NULL;
    mesh_tunnel_unlock();
    if (!allowed) return MESH_TUNNEL_REFUSED_TARGET_NOT_ALLOWED;
    snprintf(peer_id_out, 65, "%s", row.pairing_id);
    return MESH_TUNNEL_OK;
}

bool mesh_tunnel_recheck_inbound(const uint8_t peer_static[32],
                                 const char *peer_id, uint16_t port)
{
    char check[65];
    return tunnel_pairing_check(peer_id, peer_static) == MESH_TUNNEL_OK &&
           mesh_tunnel_admit_inbound(peer_static, port, check) == MESH_TUNNEL_OK &&
           strcmp(peer_id, check) == 0;
}

void mesh_tunnel_note_stream_opened(void) { atomic_fetch_add(&g_tun_streams_opened, 1); }

static bool tunnel_io_available(void)
{
#ifdef ZCL_TESTING
    if (g_tun_manual_io)
        return true;
#endif
    return mesh_tcp_poll_running();
}

/* Inbound OPEN requires a live pairing, an allow row for that peer and port,
 * and a readiness worker before dialing loopback. */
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
    if (!tunnel_io_available())
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    struct mesh_tunnel_session *s = mesh_tunnel_session_alloc();
    if (!s)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    uint32_t initial = st->recv_credit > MESH_TUNNEL_WINDOW
        ? st->recv_credit : MESH_TUNNEL_WINDOW;
    if (!mesh_tunnel_reserve_initial(s, st->peer_static, MESH_BUFFER_TIER_PAIRED,
                                     initial)) {
        tunnel_discard_session(s);
        return tunnel_refuse(MESH_TUNNEL_REFUSED_CAP, reply, reply_cap, reply_len);
    }
    s->target_bytes = st->recv_credit;
    enum mesh_tunnel_refusal dial = mesh_tcp_connect_loopback(port, &s->sock,
                                                             &s->connecting);
    if (dial != MESH_TUNNEL_OK) {
        tunnel_discard_session(s);
        if (dial == MESH_TUNNEL_REFUSED_UNAVAILABLE)
            return MESH_STREAM_REFUSED_UNAVAILABLE;
        atomic_fetch_add(&g_tun_dials_failed, 1);
        return tunnel_refuse(dial, reply, reply_cap, reply_len);
    }
    snprintf(s->peer, sizeof(s->peer), "%s", peer);
    s->target_port = port;
    st->service_state = s;
    mesh_tcp_poll_wake();
    atomic_fetch_add(&g_tun_streams_opened, 1);
    LOG_INFO(TUN_TAG, "tunnel accepted: stream %llu to loopback port %u",
             (unsigned long long)st->id, (unsigned)port);
    return MESH_STREAM_OK;
}

/* Pairing checks retain their existing stream-supervisor cadence. */
static void tunnel_service_tick(struct mesh_stream *st, int64_t now, void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s)
        return;
    if (st->local_initiator || now < s->next_pairing_check_unix) {
        mesh_tunnel_flush_credit(st, s, true);
        return;
    }
    s->next_pairing_check_unix = now + MESH_TUNNEL_PAIRING_RECHECK_SECONDS;
    enum mesh_tunnel_refusal pairing = tunnel_pairing_check(s->peer, st->peer_static);
    struct db_mesh_pairing row;
    if (pairing == MESH_TUNNEL_OK)
        pairing = tunnel_inbound_pairing(st->peer_static, now, &row);
    if (pairing == MESH_TUNNEL_OK && strcmp(row.pairing_id, s->peer) != 0)
        pairing = MESH_TUNNEL_REFUSED_PEER_IDENTITY_MISMATCH;
    if (pairing != MESH_TUNNEL_OK) {
        LOG_WARN(TUN_TAG, "%s: pairing no longer grants stream %llu",
                 mesh_tunnel_refusal_string(pairing), (unsigned long long)st->id);
        mesh_tunnel_end(st, pairing);
        return;
    }
    mesh_tunnel_flush_credit(st, s, true);
}

static bool tunnel_finish_connect(struct mesh_stream *st,
                                  struct mesh_tunnel_session *s, short ready)
{
    if (!mesh_tcp_connect_ready(s->sock, ready)) {
        atomic_fetch_add(&g_tun_dials_failed, 1);
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_DIAL_FAILED);
        return false;
    }
    s->connecting = false;
    return true;
}

static void tunnel_dispatch_socket(struct mesh_stream *st,
                                   struct mesh_tunnel_session *s, short ready)
{
    if (ready & POLLNVAL)
        s->sock = PLATFORM_SOCKET_INVALID;
    else if (s->connecting && !tunnel_finish_connect(st, s, ready))
        return;
    if (ready & (POLLERR | POLLNVAL)) {
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        return;
    }
    if (ready & POLLHUP) {
        s->read_hangup = true;
        if (st->send_credit)
            mesh_stream_mark_send_ready(st);
        return;
    }
    if (ready & PLATFORM_SOCKET_POLL_WRITE)
        mesh_tunnel_write_ready(st, s);
    if (st->used && !st->ended && st->send_credit && (ready & PLATFORM_SOCKET_POLL_READ))
        mesh_stream_mark_send_ready(st);
}

/* Match known tokens only. Never echo peer bytes into diagnostics. */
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

static struct mesh_tunnel_listener *tunnel_listener_locked(uint64_t id)
{
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used && g_listeners[i].id == id)
            return &g_listeners[i];
    return NULL;
}

static void tunnel_note_end(uint64_t listener_id, const char *name, bool clean,
                            bool rejected, int64_t now)
{
    mesh_tunnel_lock();
    struct mesh_tunnel_listener *l = tunnel_listener_locked(listener_id);
    if (l) {
        snprintf(l->last_end_reason, sizeof(l->last_end_reason), "%s", name);
        l->last_end_unix = now;
        if (!clean)
            l->streams_failed_total++;
        if (rejected)
            l->streams_rejected_total++;
        else if (l->direct_live)
            l->direct_live--;
    }
    mesh_tunnel_unlock();
}

/* Transfer the counters out of the live stream as soon as it detaches.
 * Later writes are added when the drain retires. The tunnel mutex is held. */
static void tunnel_account_session_locked(struct mesh_tunnel_session *s)
{
    struct mesh_tunnel_listener *l = tunnel_listener_locked(s->listener_id);
    if (!l)
        return;
    l->bytes_to_peer += s->bytes_to_peer;
    l->bytes_from_peer += s->bytes_from_peer;
    if (s->last_byte_unix > l->last_activity_unix)
        l->last_activity_unix = s->last_byte_unix;
    s->bytes_to_peer = s->bytes_from_peer = 0;
}

static const struct mesh_stream_service g_tunnel_service;

static void tunnel_service_close(struct mesh_stream *st,
                                 enum mesh_stream_refusal reason,
                                 const uint8_t *payload, size_t payload_len,
                                 void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (s) {
        bool clean = false;
        const char *name = tunnel_end_name(reason, payload, payload_len, &clean);
        if (s->listener_id)
            tunnel_note_end(s->listener_id, name, clean, false, mesh_tunnel_now_unix());
        if (st->remote_closed && clean) {
            if (st->negotiated_features) {
                mesh_stream_build_data_authority(st, &g_tunnel_service, &s->drain_authority);
                s->drain_authority.ended = NULL; /* the drain owns no stream slot */
                s->has_drain_authority = true;
            }
            mesh_tunnel_lock();
            /* A pinned write can finish after close or deny swept drains. */
            bool live = s->listener_id ? tunnel_listener_locked(s->listener_id) != NULL
                : !s->target_port || tunnel_grant_locked(s->peer, s->target_port);
            if (live && mesh_tunnel_defer_close(s)) {
                tunnel_account_session_locked(s);
                st->service_state = NULL;
            }
            mesh_tunnel_unlock();
        }
    }
    mesh_stream_release(st);
}

/* Publish before the first reply or inspection under the stream lock. */
static void tunnel_local_open(struct mesh_stream *st)
{
    struct mesh_tunnel_session *s = st->service_state;
    if (!s || !s->listener_id)
        return;
    mesh_tunnel_lock();
    struct mesh_tunnel_listener *l = tunnel_listener_locked(s->listener_id);
    if (l) {
        l->streams_total++;
        l->direct_live++;
        l->direct_sockets++;
    }
    mesh_tunnel_unlock();
}

void mesh_tunnel_session_retire(struct mesh_tunnel_session *s)
{
    struct mesh_tunnel_listener *l = tunnel_listener_locked(s->listener_id);
    if (l && l->direct_sockets)
        l->direct_sockets--;
    mesh_tcp_poll_retire(&s->sock, s->poll_index);
    tunnel_account_session_locked(s);
    mesh_tunnel_session_free(s);
}

static void tunnel_service_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    st->service_state = NULL;
    if (s) {
        mesh_tunnel_lock();
        mesh_tunnel_session_retire(s);
        mesh_tunnel_unlock();
    }
}

static const struct mesh_stream_service g_tunnel_service = {
    .name = MESH_TUNNEL_SERVICE_NAME,
    /* The service checks the owner grant and the exact loopback port. */
    .required_pairing_capability = MESH_PAIRING_CAP_STATUS_READ,
    .allow_extended_window = true,
    .on_paired_window = mesh_tunnel_paired_window,
    .on_open = tunnel_service_open,
    .on_local_open = tunnel_local_open,
    .on_data = mesh_tunnel_service_data,
    .on_close = tunnel_service_close,
    .on_tick = tunnel_service_tick,
    .on_release = tunnel_service_release,
    .on_send_ready = mesh_tunnel_drain_socket,
};

static bool tunnel_register_service(void)
{
    struct mesh_stream_service service = g_tunnel_service;
    service.ctx = g_tun_svc;
    if (!mesh_stream_service_register(&service))
        return false;
    mesh_pairing_register_change_hook(mesh_tunnel_pairing_changed);
    return true;
}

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
    struct db_mesh_pairing pairing;
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool paired = db_mesh_pairing_find_live_noise(app_runtime_node_db(),
                                                  peer_static, now, &pairing) &&
                  mesh_pairing_allows(&pairing, MESH_PAIRING_CAP_STATUS_READ, now);
    enum mesh_buffer_tier tier = paired ? MESH_BUFFER_TIER_PAIRED
                                        : MESH_BUFFER_TIER_UNPAIRED;
    if (!mesh_tunnel_reserve_initial(s, peer_static, tier, MESH_TUNNEL_WINDOW))
        return MESH_STREAM_REFUSED_CAP;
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
                        false, true, mesh_tunnel_now_unix());
        mesh_tcp_socket_close(&accepted);
        return;
    }
    struct mesh_tunnel_session *s = mesh_tunnel_session_alloc();
    if (!s) {
        tunnel_note_end(listener_id, mesh_tunnel_refusal_string(MESH_TUNNEL_REFUSED_CAP),
                        false, true, mesh_tunnel_now_unix());
        mesh_tcp_socket_close(&accepted);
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
        tunnel_note_end(listener_id, mesh_stream_refusal_string(r), false, true,
                        mesh_tunnel_now_unix());
        mesh_tcp_socket_close(&s->sock);
        tunnel_discard_session(s);
        return;
    }
    if (relayed) {
        tunnel_discard_session(s);
        mesh_tunnel_lock();
        struct mesh_tunnel_listener *l = tunnel_listener_locked(listener_id);
        if (l)
            l->streams_total++;
        mesh_tunnel_unlock();
    }
    atomic_fetch_add(&g_tun_streams_opened, 1);
}

static bool tunnel_close_visit(struct mesh_stream *st, void *ctx)
{
    const uint64_t *listener_id = ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (s && s->listener_id == *listener_id && !st->ended)
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    return true;
}

static void tunnel_close_streams(uint64_t listener_id)
{
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_close_visit, &listener_id);
    mesh_tunnel_lock();
    mesh_tunnel_cancel_drains(listener_id, NULL, 0);
    mesh_tunnel_unlock();
}

static void tunnel_retire_broken_listeners(const struct mesh_tcp_poll_set *set)
{
    uint64_t ids[MESH_TUNNEL_LISTENERS_MAX];
    size_t count = 0;
    mesh_tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        struct mesh_tunnel_listener *l = &g_listeners[i];
        if (!l->used)
            continue;
        short events = mesh_tcp_poll_events(set, l->sock, l->poll_index);
        if (!(events & (POLLERR | POLLHUP | POLLNVAL)))
            continue;
        LOG_WARN(TUN_TAG, "retiring tunnel listener on port %u after poll events %#x",
                 (unsigned)l->local_port, (unsigned)events);
        /* POLLNVAL reports an invalid handle. Its number may be reused. */
        if (!(events & POLLNVAL))
            mesh_tcp_poll_retire(&l->sock, l->poll_index);
        ids[count++] = l->id;
        memset(l, 0, sizeof(*l));
    }
    mesh_tunnel_unlock();
    for (size_t i = 0; i < count; i++)
        tunnel_close_streams(ids[i]);
}

/* A ready listener contributes at most the remaining accept budget. The
 * cursor advances after every attempt, including a listener drained by a
 * previous accept in this turn. */
static bool tunnel_take_connection(struct mesh_tcp_poll_set *set,
                                   struct mesh_tunnel_listener *listener,
                                   platform_socket_t *accepted)
{
    mesh_tunnel_lock();
    for (size_t n = 0; n < MESH_TUNNEL_LISTENERS_MAX; n++) {
        size_t i = g_tun_accept_cursor;
        g_tun_accept_cursor = (i + 1) % MESH_TUNNEL_LISTENERS_MAX;
        struct mesh_tunnel_listener *l = &g_listeners[i];
        if (!l->used || !(mesh_tcp_poll_events(set, l->sock, l->poll_index) &
                          PLATFORM_SOCKET_POLL_READ))
            continue;
        platform_socket_t got = mesh_tcp_accept_loopback(l->sock);
        if (got == PLATFORM_SOCKET_INVALID) {
            set->fds[l->poll_index].revents = 0;
            continue;
        }
        *listener = *l;
        *accepted = got;
        mesh_tunnel_unlock();
        return true;
    }
    mesh_tunnel_unlock();
    return false;
}

static void tunnel_accept_ready(struct mesh_tcp_poll_set *set)
{
    for (int n = 0; n < MESH_TUNNEL_ACCEPTS_PER_TICK; n++) {
        struct mesh_tunnel_listener listener;
        platform_socket_t accepted;
        if (!tunnel_take_connection(set, &listener, &accepted))
            return;
        /* Only this worker accepts. A drain still owns an FD. */
        if (listener.direct_sockets >= MESH_STREAM_PAIRED_PER_PEER_MAX) {
            mesh_tcp_socket_close(&accepted);
            tunnel_note_end(listener.id, mesh_tunnel_refusal_string(MESH_TUNNEL_REFUSED_CAP),
                            false, true, mesh_tunnel_now_unix());
            continue;
        }
        tunnel_accept_one(listener.peer, listener.peer_static,
                          listener.remote_port, listener.id, accepted);
        /* An operator close may have raced the OPEN after accept dropped
         * the tunnel mutex. Sweep the just-opened direct stream as well. */
        mesh_tunnel_lock();
        bool still_open = tunnel_listener_locked(listener.id) != NULL;
        mesh_tunnel_unlock();
        if (!still_open)
            tunnel_close_streams(listener.id);
    }
}

/* The tunnel mutex serializes publishing fd/index pairs with retirement.
 * The stream visitor serializes interests with DATA, WINDOW and close. */
struct tunnel_poll_visit {
    struct mesh_tcp_poll_set *set;
    int64_t now_ms;
    int64_t deadline_ms;
};

static bool tunnel_poll_read_allowed(const struct mesh_tunnel_session *s,
                                     struct tunnel_poll_visit *visit)
{
    if (s->send_retry_ms <= visit->now_ms)
        return true;
    if (visit->deadline_ms < 0 || s->send_retry_ms < visit->deadline_ms)
        visit->deadline_ms = s->send_retry_ms;
    return false;
}

static bool tunnel_poll_stream(struct mesh_stream *st, void *ctx)
{
    struct tunnel_poll_visit *visit = ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s || st->ended)
        return true;
    s->poll_index = 0;
    short events = 0;
    if (!s->write_busy && !s->read_hangup && (s->connecting || s->prefix_off < s->prefix_len ||
                           s->pending_len > 0))
        events |= PLATFORM_SOCKET_POLL_WRITE;
    if (!s->connecting && st->send_credit && tunnel_poll_read_allowed(s, visit))
        events |= PLATFORM_SOCKET_POLL_READ;
    if (st->send_credit == 0)
        mesh_stream_arm_credit_wake(st, 1u);
    atomic_store_explicit(&g_tun_credit_service, st->service, memory_order_relaxed);
    /* Omit fully backpressured sockets to suppress repeated HUP readiness. */
    if (events)
        s->poll_index = mesh_tcp_poll_add(visit->set, s->sock, events);
    return true;
}

static int64_t tunnel_poll_snapshot(struct mesh_tcp_poll_set *set)
{
    mesh_tunnel_lock();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        struct mesh_tunnel_listener *l = &g_listeners[i];
        if (l->used)
            l->poll_index = mesh_tcp_poll_add(set, l->sock, PLATFORM_SOCKET_POLL_READ);
    }
    /* Snapshot detached sockets first so a concurrent CLOSE cannot publish
     * the same socket through both the live and detached paths. */
    int64_t deadline_ms = mesh_tunnel_snapshot_drains(set);
    mesh_tunnel_unlock();
    struct tunnel_poll_visit visit = {set, platform_time_monotonic_ms(), deadline_ms};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_poll_stream, &visit);
    return visit.deadline_ms;
}

static bool tunnel_dispatch_stream(struct mesh_stream *st, void *ctx)
{
    const struct mesh_tcp_poll_set *set = ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s || st->ended || s->poll_index == 0)
        return true;
    const platform_socket_pollfd *fd = &set->fds[s->poll_index];
    if (fd->revents)
        tunnel_dispatch_socket(st, s, fd->revents);
    return true;
}

static void tunnel_dispatch_ready(struct mesh_tcp_poll_set *set)
{
    mesh_tunnel_lock();
    mesh_tunnel_dispatch_drains(set);
    mesh_tunnel_unlock();
    tunnel_retire_broken_listeners(set);
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_dispatch_stream, set);
    for (unsigned turn = 0; turn < 16u; turn++) {
        if (!mesh_stream_dispatch_send())
            break;
        if (turn == 15u)
            mesh_tcp_poll_wake();
    }
    tunnel_accept_ready(set);
}

static const struct mesh_tcp_poll_ops g_tun_poll_ops = {
    .snapshot = tunnel_poll_snapshot,
    .dispatch = tunnel_dispatch_ready,
};

/* ── Operator verbs ──────────────────────────────────────────────────── */

static enum mesh_tunnel_refusal tunnel_find_slot_locked(
    uint16_t port, struct mesh_tunnel_listener **slot)
{
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        if (!g_listeners[i].used) {
            if (!*slot)
                *slot = &g_listeners[i];
        } else if (g_listeners[i].local_port == port) {
            return MESH_TUNNEL_REFUSED_LOCAL_BIND_FAILED;
        }
    }
    return *slot ? MESH_TUNNEL_OK : MESH_TUNNEL_REFUSED_CAP;
}

enum mesh_tunnel_refusal mesh_tunnel_listen(const char *peer_pairing_id,
                                            uint16_t remote_port,
                                            uint16_t local_port,
                                            uint64_t *tunnel_id_out,
                                            uint16_t *bound_port_out)
{
    uint8_t raw[32];
    if (!peer_pairing_id || strlen(peer_pairing_id) != 64 ||
        !zcl_hex_decode_lower(peer_pairing_id, raw, sizeof(raw)) ||
        remote_port == 0 || !tunnel_id_out || !bound_port_out)
        return MESH_TUNNEL_REFUSED_MALFORMED;
    int64_t now = (int64_t)platform_time_wall_time_t();
    uint8_t peer_static[32];
    if (!tunnel_peer_static(peer_pairing_id, now, peer_static))
        return MESH_TUNNEL_REFUSED_PEER_UNPAIRED;
    mesh_tunnel_lock();
    if (!tunnel_io_available()) {
        mesh_tunnel_unlock();
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    }
    struct mesh_tunnel_listener *slot = NULL;
    enum mesh_tunnel_refusal space = tunnel_find_slot_locked(local_port, &slot);
    if (space != MESH_TUNNEL_OK) {
        mesh_tunnel_unlock();
        return space;
    }
    uint16_t bound = 0;
    platform_socket_t sock = mesh_tcp_bind_loopback(local_port, &bound);
    if (sock == PLATFORM_SOCKET_INVALID) {
        mesh_tunnel_unlock();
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
    mesh_tcp_poll_wake();
    mesh_tunnel_unlock();
    LOG_INFO(TUN_TAG, "tunnel listening on loopback port %u for peer port %u",
             (unsigned)bound, (unsigned)remote_port);
    return MESH_TUNNEL_OK;
}

bool mesh_tunnel_close(uint64_t tunnel_id)
{
    mesh_tunnel_lock();
    struct mesh_tunnel_listener *l = tunnel_listener_locked(tunnel_id);
    if (l) {
        mesh_tcp_poll_retire(&l->sock, l->poll_index);
        memset(l, 0, sizeof(*l));
    }
    mesh_tunnel_unlock();
    if (l)
        tunnel_close_streams(tunnel_id);
    return l != NULL;
}

struct tunnel_list_visit {
    struct mesh_tunnel_listener listeners[MESH_TUNNEL_LISTENERS_MAX];
    bool captured;
};

static void tunnel_capture_listeners(struct tunnel_list_visit *v)
{
    mesh_tunnel_lock();
    memcpy(v->listeners, g_listeners, sizeof(v->listeners));
    mesh_tunnel_unlock();
    v->captured = true;
}

/* Retired bytes and live bytes share the first visitor's stream lock.
 * No session can transfer its counters mid-snapshot. */
static bool tunnel_list_visit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_list_visit *v = ctx;
    if (!v->captured)
        tunnel_capture_listeners(v);
    struct mesh_tunnel_session *s = st->service_state;
    if (!s || !s->listener_id)
        return true;
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        struct mesh_tunnel_listener *l = &v->listeners[i];
        if (!l->used || l->id != s->listener_id)
            continue;
        if (st->ended && l->direct_live) /* close callback waits for pinned I/O */
            l->direct_live--;
        l->bytes_to_peer += s->bytes_to_peer;
        l->bytes_from_peer += s->bytes_from_peer;
        if (s->last_byte_unix > l->last_activity_unix)
            l->last_activity_unix = s->last_byte_unix;
        break;
    }
    return true;
}

/* Sample transport state after both locks are dropped. See mesh_tunnel.h. */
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

static void tunnel_fill_row(struct mesh_tunnel_row *row,
                            const struct mesh_tunnel_listener *l)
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
    row->streams_rejected_total = l->streams_rejected_total;
    row->streams_open = l->direct_live;
    row->peer_session = tunnel_peer_session(l->peer_static);
}

size_t mesh_tunnel_list(struct mesh_tunnel_row *out, size_t cap,
                        size_t *total)
{
    struct tunnel_list_visit live = {0};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_list_visit, &live);
    if (!live.captured)
        tunnel_capture_listeners(&live);
    size_t written = 0, seen = 0;
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++) {
        const struct mesh_tunnel_listener *l = &live.listeners[i];
        if (!l->used)
            continue;
        seen++;
        if (out && written < cap)
            tunnel_fill_row(&out[written++], l);
    }
    if (total)
        *total = seen;
    return written;
}

enum mesh_tunnel_refusal mesh_tunnel_allow(const char *peer_pairing_id,
                                           uint16_t port, const char *why)
{
    uint8_t raw[32];
    if (!peer_pairing_id || strlen(peer_pairing_id) != 64 ||
        !zcl_hex_decode_lower(peer_pairing_id, raw, 32) || port == 0)
        return MESH_TUNNEL_REFUSED_MALFORMED;
    mesh_tunnel_lock();
    tunnel_allow_wait_locked();
    struct mesh_tunnel_allow_row *slot = tunnel_grant_locked(peer_pairing_id, port);
    if (!slot && g_allow_count >= MESH_TUNNEL_ALLOW_MAX) {
        mesh_tunnel_unlock();
        return MESH_TUNNEL_REFUSED_CAP;
    }
    struct mesh_tunnel_allow_row *row = &g_allow_pending;
    row->port = port;
    snprintf(row->peer, sizeof(row->peer), "%s", peer_pairing_id);
    snprintf(row->why, sizeof(row->why), "%s", why ? why + strspn(why, " ") : "");
    for (char *c = row->why; (c = strpbrk(c, "\n\r")) != NULL; c++)
        *c = ' ';
    bool ok = tunnel_allow_commit_locked(slot ? (size_t)(slot - g_allow) : g_allow_count);
    /* A deny may have cancelled this row or moved another into its slot. */
    if (ok && row->port) {
        slot = tunnel_grant_locked(peer_pairing_id, port);
        if (!slot)
            slot = &g_allow[g_allow_count++];
        *slot = *row;
    }
    *row = (struct mesh_tunnel_allow_row){0};
    mesh_tunnel_unlock();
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
    mesh_tunnel_end(st, MESH_TUNNEL_ENDED_TARGET_DENIED);
    v->closed++;
    return true;
}

bool mesh_tunnel_deny(const char *peer_pairing_id, uint16_t port)
{
    if (!peer_pairing_id || strlen(peer_pairing_id) != 64)
        return false;
    mesh_tunnel_lock();
    if (port && g_allow_pending.port == port &&
        !strcmp(g_allow_pending.peer, peer_pairing_id)) {
        g_allow_pending.port = 0;
        g_allow_persist_dirty = true;
    }
    struct mesh_tunnel_allow_row *slot;
    while ((slot = tunnel_grant_locked(peer_pairing_id, port)) != NULL) {
        *slot = g_allow[--g_allow_count];
        g_allow[g_allow_count] = (struct mesh_tunnel_allow_row){0};
        g_allow_persist_dirty = true;
    }
    if (!g_allow_persist_dirty) {
        mesh_tunnel_unlock();
        return false;
    }
    g_allow_generation++;
    g_allow_revoking++;
    mesh_tunnel_unlock();
    struct tunnel_deny_visit v = {peer_pairing_id, port, 0};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_deny_visit, &v);
    mesh_tunnel_lock();
    mesh_tunnel_cancel_drains(0, peer_pairing_id, port);
    g_allow_revoking--;
    tunnel_allow_wait_locked();
    bool ok = tunnel_allow_commit_locked(0);
    mesh_tunnel_unlock();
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
    mesh_tunnel_lock();
    size_t written = !out ? 0 : cap < g_allow_count ? cap : g_allow_count;
    if (written)
        memcpy(out, g_allow, written * sizeof(*out));
    if (total)
        *total = g_allow_count;
    mesh_tunnel_unlock();
    return written;
}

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
    if (!tunnel_io_available() || !platform_socket_set_nonblocking(sock, true))
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    struct mesh_tunnel_session *s = mesh_tunnel_session_alloc();
    if (!s)
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    s->sock = sock;
    if (prefix_len > 0) {
        memcpy(s->prefix, prefix, prefix_len);
        s->prefix_len = (uint32_t)prefix_len;
    }
    (void)platform_socket_set_no_delay(s->sock, true);
    uint8_t header[MESH_TUNNEL_OPEN_BYTES];
    size_t header_len = tunnel_open_encode(remote_port, header);
    uint64_t stream_id = 0;
    bool relayed = false;
    enum mesh_stream_refusal r = tunnel_open_or_relay(
        peer_static, header, header_len, s, &stream_id, &relayed);
    if (r != MESH_STREAM_OK) {
        tunnel_discard_session(s);
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    }
    if (relayed) {
        tunnel_discard_session(s);
    } else
        mesh_tcp_poll_wake();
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
    mesh_tunnel_lock();
    bool budget_ready = mesh_tunnel_budget_start_locked(NULL);
    memset(g_listeners, 0, sizeof(g_listeners));
    tunnel_allow_load_locked();
    size_t rows = g_allow_count;
    mesh_tunnel_unlock();
    if (!budget_ready) {
        LOG_ERROR(TUN_TAG, "receive buffer budget could not be started");
        return;
    }
    LOG_INFO(TUN_TAG,
             "tunnel service armed; the allow table admits only what it "
             "names (rows read: %zu)", rows);

    if (!mesh_tcp_poll_start(&g_tun_poll_ops))
        return;
    g_tun_registered = tunnel_register_service();
    if (!g_tun_registered) {
        LOG_ERROR(TUN_TAG, "tunnel stream service refused");
        (void)mesh_tcp_poll_stop();
        return;
    }
    mesh_tunnel_relay_wire(svc);
}

void mesh_tunnel_shutdown(void)
{
    if (!mesh_tcp_poll_stop())
        return;
    mesh_pairing_register_change_hook(NULL);
    atomic_store(&g_tun_credit_service, -1);
    if (g_tun_registered)
        mesh_stream_service_unregister(MESH_TUNNEL_SERVICE_NAME);
    mesh_tunnel_relay_shutdown();
    g_tun_registered = false;
    mesh_tunnel_lock();
    mesh_tunnel_cancel_drains(0, NULL, 0);
    mesh_tunnel_budget_stop_locked();
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used)
            mesh_tcp_socket_close(&g_listeners[i].sock);
    memset(g_listeners, 0, sizeof(g_listeners));
    tunnel_allow_wait_locked();
    memset(g_allow, 0, sizeof(g_allow));
    g_allow_count = 0;
    g_tun_svc = NULL;
    mesh_tunnel_unlock();
}

#ifdef ZCL_TESTING
bool mesh_tunnel_test_io_start(void);
void mesh_tunnel_test_listener_event(short events);

bool mesh_tunnel_test_io_start(void) { return mesh_tcp_poll_start(&g_tun_poll_ops); }

size_t mesh_tunnel_test_draining_count(void)
{
    mesh_tunnel_lock();
    size_t count = mesh_tunnel_count_drains_locked();
    mesh_tunnel_unlock();
    return count;
}

void mesh_tunnel_test_listener_event(short events)
{
    mesh_tcp_poll_test_first_event(&g_tun_poll_ops, events);
}

void mesh_tunnel_test_bind(struct boot_svc_ctx *svc)
{
    g_tun_manual_io = svc != NULL;
    if (!svc) {
        mesh_pairing_register_change_hook(NULL);
        if (g_tun_registered)
            mesh_stream_service_unregister(MESH_TUNNEL_SERVICE_NAME);
        g_tun_registered = false;
        g_tun_svc = NULL;
        mesh_tunnel_lock();
        mesh_tunnel_cancel_drains(0, NULL, 0);
        mesh_tunnel_budget_stop_locked();
        mesh_tunnel_unlock();
        return;
    }
    g_tun_svc = svc;
    mesh_tunnel_lock();
    bool budget_ready = mesh_tunnel_budget_start_locked(NULL);
    tunnel_allow_load_locked();
    mesh_tunnel_unlock();
    if (budget_ready && !g_tun_registered)
        g_tun_registered = tunnel_register_service();
}

void mesh_tunnel_test_reset(void)
{
    mesh_tunnel_lock();
    mesh_tunnel_cancel_drains(0, NULL, 0);
    for (size_t i = 0; i < MESH_TUNNEL_LISTENERS_MAX; i++)
        if (g_listeners[i].used)
            mesh_tcp_socket_close(&g_listeners[i].sock);
    memset(g_listeners, 0, sizeof(g_listeners));
    tunnel_allow_load_locked();
    g_next_tunnel_id = 1;
    g_tun_accept_cursor = 0;
    mesh_tunnel_unlock();
    atomic_store_explicit(&g_tun_test_now, 0, memory_order_relaxed);
}

void mesh_tunnel_test_set_now(int64_t now_unix)
{
    atomic_store_explicit(&g_tun_test_now, now_unix, memory_order_relaxed);
}

static bool tunnel_tick_visit(struct mesh_stream *st, void *ctx)
{
    const int64_t *now = ctx;
    if (!st->ended)
        tunnel_service_tick(st, *now, NULL);
    return true;
}

void mesh_tunnel_test_tick(int64_t now_unix)
{
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_tick_visit, &now_unix);
    mesh_tcp_poll_test_turn(&g_tun_poll_ops);
}

void mesh_tunnel_test_tick_with_changed_pairing_key(int64_t now_unix)
{
    g_tun_test_replace_pairing_key = true;
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_tick_visit, &now_unix);
    g_tun_test_replace_pairing_key = false;
}
#endif
