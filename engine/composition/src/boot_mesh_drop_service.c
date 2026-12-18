/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Live private-object stream service and verified drop completion. */
#include "boot_mesh_drop_internal.h"
#include "boot_mesh_status_internal.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "config/boot_internal.h"
#include "config/boot_zcode_dht.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/v2_identity.h"
#include "platform/time_compat.h"
#include "services/mesh_pairing_service.h"
#include "session/mesh_private_object_crypto.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "vcs/zcode_dht_delegation.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DROP_TAG "net.mesh_drop"

static struct boot_svc_ctx *g_drop_svc;
static bool g_drop_registered;

static struct mesh_drop_reassembly *drop_pending(struct mesh_drop_session *s);
static void drop_pending_pop(struct mesh_drop_session *s);

struct boot_svc_ctx *mesh_drop_service_context(void)
{
    return g_drop_svc;
}

static void drop_refuse(struct mesh_stream *st, const char *reason)
{
    LOG_ERROR(DROP_TAG, "stream refused: %s", reason);
    struct mesh_drop_session *s = st->service_state;
    if (s) {
        s->code = MESH_DROP_RESULT_REFUSED;
        snprintf(s->refusal, sizeof(s->refusal), "%s", reason);
    }
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE,
                      (const uint8_t *)reason, strlen(reason));
}

static uint64_t drop_peer_token(const struct mesh_stream *st)
{
    return st->connection_generation ? st->connection_generation : 1u;
}

static bool drop_pairing_row(const struct mesh_drop_session *s,
                             struct node_db **ndb, struct db_mesh_pairing *row)
{
    struct boot_svc_ctx *svc = g_drop_svc;
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    zcl_hex_encode(s->open.offer.pairing_id, 32, pairing_id);
    *ndb = svc ? boot_node_db(svc) : NULL;
    return *ndb && (*ndb)->open &&
        db_mesh_pairing_find(*ndb, pairing_id, row);
}

static bool drop_receiver_identity(struct mesh_drop_session *s,
                                   const struct db_mesh_pairing *row)
{
    struct boot_svc_ctx *svc = g_drop_svc;
    char error[160];
    uint8_t public_key[32];
    if (!svc || !svc->datadir || !svc->msg_processor ||
        !svc->msg_processor->net_mgr ||
        !v2_identity_load_or_create(svc->datadir, s->target_secret, public_key,
                                    error, sizeof(error)) ||
        memcmp(public_key, svc->msg_processor->net_mgr->identity_pub, 32) != 0)
        return false;
    memcpy(s->target_noise, public_key, 32);
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY) {
        memcpy(s->target_master, row->peer_master_pubkey, 32);
        return true;
    }
    uint8_t online_pub[32], online_seed[32];
    bool ok = boot_mesh_local_identity(boot_node_db(svc), svc->datadir,
        s->target_master, online_pub, online_seed);
    memory_cleanse(online_seed, sizeof(online_seed));
    return ok;
}

static bool drop_receiver_initialize(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    struct node_db *ndb;
    struct db_mesh_pairing row;
    struct boot_svc_ctx *svc = g_drop_svc;
    if (!s || s->initialized) return false;
    if (!drop_pairing_row(s, &ndb, &row)) {
        LOG_ERROR(DROP_TAG, "receiver pairing lookup failed");
        return false;
    }
    if (!drop_receiver_identity(s, &row)) {
        LOG_ERROR(DROP_TAG, "receiver identity unavailable");
        return false;
    }
    if (!mesh_drop_store_prepare(svc->datadir) ||
        !mesh_drop_store_has_room(svc->datadir, &s->open)) {
        LOG_ERROR(DROP_TAG, "receiver inbox capacity or policy failed");
        return false;
    }
    char stage[4096];
    int wrote = snprintf(stage, sizeof(stage), "%s/mesh_drops/stage", svc->datadir);
    if (wrote <= 0 || (size_t)wrote >= sizeof(stage)) return false;
    struct zcl_result created = mesh_private_object_receiver_create(
        stage, s->target_secret, &s->receiver);
    if (!created.ok) {
        LOG_ERROR(DROP_TAG, "receiver create failed: %s", created.message);
        return false;
    }
    s->initialized = true;
    return true;
}

static bool drop_session_snapshot(const struct mesh_stream *st,
                                  struct noise_transport_snapshot *session)
{
    memset(session, 0, sizeof(*session));
    session->established = true;
    memcpy(session->remote_static, st->peer_static, 32);
    memcpy(session->transcript_hash, st->transcript_hash, 32);
    session->connection_generation = st->connection_generation;
    return session->connection_generation != 0;
}

struct drop_authority {
    struct node_db *ndb;
    struct db_mesh_pairing row;
    struct noise_transport_snapshot session;
    struct vcs_zcode_dht_delegation delegation;
    const struct vcs_zcode_dht_delegation *source;
    const uint8_t *genesis;
};

static bool drop_authority_context(struct mesh_stream *st,
                                   struct drop_authority *authority)
{
    struct mesh_drop_session *s = st->service_state;
    memset(authority, 0, sizeof(*authority));
    if (!drop_pairing_row(s, &authority->ndb, &authority->row) ||
        !drop_session_snapshot(st, &authority->session))
        return false;
    authority->genesis = s->open.offer.network_genesis;
    if (authority->row.auth_mode == MESH_PAIR_AUTH_OWNER_KEY) return true;
    uint8_t local_genesis[32];
    if (!boot_mesh_peer_delegation(&authority->row, &authority->delegation) ||
        !boot_zcode_dht_network_genesis(local_genesis) ||
        memcmp(local_genesis, authority->genesis, 32) != 0)
        return false;
    authority->source = &authority->delegation;
    return true;
}

static bool drop_admission(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    struct drop_authority authority;
    if (!drop_authority_context(st, &authority)) return false;
    uint64_t now = (uint64_t)platform_time_wall_time_t();
    struct zcl_result admitted = mesh_private_object_admit_offer(
        authority.ndb, authority.genesis, &s->open.offer, &authority.session,
        authority.source, s->target_master, s->target_noise, now, &s->admission);
    return admitted.ok &&
        (s->admission.reason == MESH_PRIVATE_OBJECT_ADMISSION_NEW ||
         s->admission.reason == MESH_PRIVATE_OBJECT_ADMISSION_RESUME);
}

static bool drop_preauthorize(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    struct drop_authority authority;
    if (!drop_authority_context(st, &authority)) return false;
    uint64_t now = (uint64_t)platform_time_wall_time_t();
    bool allowed = false;
    struct zcl_result checked = mesh_private_object_authorize_offer(
        authority.ndb, authority.genesis, &s->open.offer, &authority.session,
        authority.source, s->target_master, s->target_noise, now, &allowed);
    return checked.ok && allowed;
}

static bool drop_grant_save(struct mesh_drop_session *s)
{
    if (s->grant_saved) return true;
    char grant_id[MESH_CAPABILITY_GRANT_ID_HEX + 1];
    zcl_hex_encode(s->open.offer.grant_id, 32, grant_id);
    struct db_mesh_capability_grant existing;
    struct node_db *ndb = g_drop_svc ? boot_node_db(g_drop_svc) : NULL;
    if (!ndb) return false;
    if (db_mesh_capability_grant_find(ndb, grant_id, &existing)) {
        s->grant_saved = true;
        return true;
    }
    struct db_mesh_capability_grant grant;
    if (!mesh_drop_grant_from_open(&s->open, &grant) ||
        !db_mesh_capability_grant_insert(ndb, &grant))
        return false;
    return true;
}

static bool drop_emit_request(
    const struct mesh_private_object_chunk_request_v1 *request, void *opaque)
{
    struct mesh_stream *st = opaque;
    uint8_t wire[MESH_PRIVATE_OBJECT_FRAME_REQUEST_BYTES];
    size_t wire_len = 0;
    return mesh_private_object_frame_request_v1_encode(
               request, wire, sizeof(wire), &wire_len) ==
               MESH_PRIVATE_OBJECT_FRAME_OK &&
        mesh_drop_send_frame(st, MESH_PRIVATE_OBJECT_FRAME_REQUEST,
                             wire, wire_len);
}

static bool drop_receiver_admit(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    enum mesh_private_object_receiver_result outcome;
    if (!drop_admission(st)) return false;
    uint64_t first = st->id ? st->id : 1u;
    struct zcl_result admitted = mesh_private_object_receiver_admit(
        s->receiver, &s->open.offer, &s->admission, drop_peer_token(st), first,
        &outcome);
    if (!admitted.ok) return false;
    if (outcome == MESH_PRIVATE_OBJECT_RECEIVER_STAGED) {
        s->staged = true;
        return true;
    }
    return outcome == MESH_PRIVATE_OBJECT_RECEIVER_OK ||
        outcome == MESH_PRIVATE_OBJECT_RECEIVER_RESUME;
}

static bool drop_grant_save_and_admit(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    if (!s || !drop_preauthorize(st)) return false;
    struct node_db *ndb = g_drop_svc ? boot_node_db(g_drop_svc) : NULL;
    if (!ndb || !node_db_begin_immediate(ndb)) return false;
    bool ok = drop_grant_save(s) && drop_receiver_admit(st);
    if (ok) ok = node_db_commit(ndb);
    if (!ok) {
        (void)node_db_rollback(ndb);
        return false;
    }
    s->grant_saved = true;
    return true;
}

#ifdef ZCL_TESTING
bool boot_mesh_drop_test_grant_admit(struct boot_svc_ctx *svc,
    struct mesh_stream *st, struct mesh_drop_session *session)
{
    struct boot_svc_ctx *previous = g_drop_svc;
    st->service_state = session;
    g_drop_svc = svc;
    app_runtime_set_current(svc ? &svc->runtime : NULL);
    bool admitted = drop_grant_save_and_admit(st);
    g_drop_svc = previous;
    app_runtime_set_current(previous ? &previous->runtime : NULL);
    return admitted;
}
#endif

static bool drop_receiver_drive(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    size_t emitted = 0;
    enum mesh_private_object_receiver_result outcome;
    uint64_t now = (uint64_t)platform_time_monotonic_ms();
    if (!drop_admission(st)) return false;
    struct zcl_result driven = mesh_private_object_receiver_drive(
        s->receiver, &s->admission, drop_peer_token(st), now, drop_emit_request,
        st, &emitted, &outcome);
    return driven.ok && (outcome == MESH_PRIVATE_OBJECT_RECEIVER_OK ||
        outcome == MESH_PRIVATE_OBJECT_RECEIVER_WAIT ||
        outcome == MESH_PRIVATE_OBJECT_RECEIVER_BACKPRESSURE);
}

static void drop_send_ok(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    char hex[65], response[80];
    zcl_hex_encode(s->open.sha256, 32, hex);
    int len = snprintf(response, sizeof(response), "%s%s",
                       MESH_DROP_RESPONSE_OK_PREFIX, hex);
    if (len <= 0 || (size_t)len >= sizeof(response)) {
        drop_refuse(st, "drop_receipt");
        return;
    }
    s->delivered = true;
    s->code = MESH_DROP_RESULT_OK;
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE,
                      (const uint8_t *)response, (size_t)len);
}

static void drop_complete_abort(struct node_db *ndb, const char *final_path,
                                bool published, bool existed)
{
    (void)node_db_rollback(ndb);
    if (published && !existed)
        (void)mesh_drop_store_abandon(final_path);
}

static bool drop_complete(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    struct node_db *ndb = boot_node_db(g_drop_svc);
    if (!ndb || !node_db_begin_immediate(ndb)) return false;
    char final_path[4096];
    bool existed = false;
    bool published = mesh_drop_store_publish(
        g_drop_svc->datadir, &s->open, s->target_secret, final_path,
        sizeof(final_path), &existed);
    uint64_t now = (uint64_t)platform_time_wall_time_t();
    char grant_id[MESH_CAPABILITY_GRANT_ID_HEX + 1];
    zcl_hex_encode(s->open.offer.grant_id, 32, grant_id);
    enum mesh_capability_complete_result completed = MESH_CAPABILITY_COMPLETE_REFUSED;
    if (published)
        completed = db_mesh_capability_grant_complete(
            ndb, grant_id, s->admission.transfer_id,
            s->admission.pairing_revocation_generation,
            s->admission.grant_revocation_generation, (int64_t)now);
    bool ok = completed == MESH_CAPABILITY_COMPLETE_NEW ||
        completed == MESH_CAPABILITY_COMPLETE_REPLAY;
    if (ok) ok = node_db_commit(ndb);
    if (!ok) {
        drop_complete_abort(ndb, final_path, published, existed);
        return false;
    }
    if (!mesh_drop_store_finish_stage(g_drop_svc->datadir, &s->open))
        LOG_ERROR(DROP_TAG, "completed stage cleanup failed");
    drop_send_ok(st);
    return true;
}

static bool drop_receiver_chunk(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    struct mesh_drop_reassembly *pending = drop_pending(s);
    if (!pending) return false;
    struct mesh_private_object_frame_view_v1 view;
    enum mesh_private_object_receiver_result outcome;
    bool decoded = mesh_private_object_frame_v1_decode(
        &view, pending->bytes, pending->received) ==
        MESH_PRIVATE_OBJECT_FRAME_OK;
    bool ok = decoded && view.kind == MESH_PRIVATE_OBJECT_FRAME_CHUNK &&
        drop_admission(st);
    if (ok) {
        struct zcl_result stored = mesh_private_object_receiver_chunk(
            s->receiver, &view.body.chunk, &s->admission, drop_peer_token(st),
            &outcome);
        ok = stored.ok && (outcome == MESH_PRIVATE_OBJECT_RECEIVER_OK ||
            outcome == MESH_PRIVATE_OBJECT_RECEIVER_STAGED);
        drop_pending_pop(s);
        if (ok && outcome == MESH_PRIVATE_OBJECT_RECEIVER_STAGED)
            return drop_complete(st);
    }
    return ok;
}

static void drop_receiver_tick(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    if (!s->initialized && !drop_receiver_initialize(st)) {
        drop_refuse(st, "drop_unavailable");
        return;
    }
    if (!s->admitted && !drop_grant_save_and_admit(st)) {
        drop_refuse(st, "drop_admission");
        return;
    }
    s->admitted = true;
    if (s->staged) {
        if (!drop_complete(st)) drop_refuse(st, "drop_publication");
        return;
    }
    if (s->pending_count && !drop_receiver_chunk(st)) {
        drop_refuse(st, "drop_chunk");
        return;
    }
    if (!st->ended && !drop_receiver_drive(st))
        drop_refuse(st, "drop_schedule");
}

static bool drop_request_matches(struct mesh_drop_session *s,
                                 const struct mesh_private_object_frame_view_v1 *view)
{
    uint8_t transfer_id[32];
    if (view->kind != MESH_PRIVATE_OBJECT_FRAME_REQUEST ||
        view->body.request.chunk_request_id == 0 ||
        view->body.request.chunk_index != s->next_chunk ||
        mesh_private_object_offer_transfer_id_v1(&s->open.offer, transfer_id) !=
            MESH_PRIVATE_OBJECT_PROTO_OK)
        return false;
    return memcmp(view->body.request.transfer_id, transfer_id, 32) == 0 &&
        memcmp(view->body.request.offer_request_id, s->open.offer.request_id,
               32) == 0;
}

static bool drop_sender_chunk(struct mesh_stream *st)
{
    struct mesh_drop_session *s = st->service_state;
    struct mesh_drop_reassembly *pending = drop_pending(s);
    if (!pending) return false;
    struct mesh_private_object_frame_view_v1 view;
    if (mesh_private_object_frame_v1_decode(&view, pending->bytes,
            pending->received) != MESH_PRIVATE_OBJECT_FRAME_OK ||
        !drop_request_matches(s, &view)) {
        LOG_ERROR(DROP_TAG, "sender request decode or binding failed");
        return false;
    }
    uint32_t index = s->next_chunk;
    uint32_t plain_len = 0, sealed_len = 0;
    if (mesh_private_object_chunk_shape_v1(&s->open.offer, index, &plain_len,
                                           &sealed_len) !=
        MESH_PRIVATE_OBJECT_CHUNK_OK)
        return false;
    struct mesh_private_object_chunk_v1 chunk = {
        .chunk_request_id = view.body.request.chunk_request_id,
        .chunk_index = index,
        .sealed = s->sealed + (uint64_t)index * MESH_PRIVATE_OBJECT_CHUNK_BYTES,
        .sealed_len = sealed_len,
    };
    memcpy(chunk.transfer_id, view.body.request.transfer_id, 32);
    memcpy(chunk.offer_request_id, view.body.request.offer_request_id, 32);
    uint8_t *wire = zcl_calloc(1, MESH_PRIVATE_OBJECT_FRAME_MAX,
                               "mesh_drop_chunk_frame");
    if (!wire) return false;
    size_t wire_len = 0;
    bool ok = mesh_private_object_frame_chunk_v1_encode(
                  &chunk, wire, MESH_PRIVATE_OBJECT_FRAME_MAX, &wire_len) ==
                  MESH_PRIVATE_OBJECT_FRAME_OK &&
        mesh_drop_send_frame(st, MESH_PRIVATE_OBJECT_FRAME_CHUNK, wire, wire_len);
    memset(wire, 0, MESH_PRIVATE_OBJECT_FRAME_MAX);
    free(wire);
    if (ok) {
        s->next_chunk++;
        drop_pending_pop(s);
    } else {
        LOG_ERROR(DROP_TAG, "sender chunk %u encode or send failed", index);
    }
    return ok;
}

static void drop_service_tick(struct mesh_stream *st, int64_t now, void *ctx)
{
    (void)now;
    (void)ctx;
    if (st->ended) return;
    struct mesh_drop_session *s = st->service_state;
    if (!s) {
        drop_refuse(st, "drop_state");
        return;
    }
    if (st->local_initiator) {
        if (s->pending_count && !drop_sender_chunk(st))
            drop_refuse(st, "drop_request");
    } else {
        drop_receiver_tick(st);
    }
}

static enum mesh_stream_refusal drop_service_open(
    struct mesh_stream *st, const uint8_t *payload, size_t len, uint8_t *reply,
    size_t reply_cap, size_t *reply_len, void *ctx)
{
    (void)reply;
    (void)reply_cap;
    (void)ctx;
    *reply_len = 0;
    struct mesh_drop_session *s = zcl_calloc(1, sizeof(*s), "mesh_drop_session");
    if (!s) return MESH_STREAM_REFUSED_UNAVAILABLE;
    s->code = MESH_DROP_RESULT_REFUSED;
    if (!mesh_drop_open_decode(&s->open, payload, len)) {
        free(s);
        LOG_ERROR(DROP_TAG, "open decode refused");
        return MESH_STREAM_REFUSED_MALFORMED;
    }
    st->service_state = s;
    return MESH_STREAM_OK;
}

static bool drop_queue_completed(struct mesh_drop_session *s)
{
    if (!s->assembly.ready || s->pending_count >= 4) return false;
    s->pending[s->pending_tail] = s->assembly;
    s->pending_tail = (uint8_t)((s->pending_tail + 1u) % 4u);
    s->pending_count++;
    memset(&s->assembly, 0, sizeof(s->assembly));
    return true;
}

static struct mesh_drop_reassembly *drop_pending(struct mesh_drop_session *s)
{
    return s->pending_count ? &s->pending[s->pending_head] : NULL;
}

static void drop_pending_pop(struct mesh_drop_session *s)
{
    if (!s->pending_count) return;
    memset(&s->pending[s->pending_head], 0, sizeof(s->pending[0]));
    s->pending_head = (uint8_t)((s->pending_head + 1u) % 4u);
    s->pending_count--;
}

static void drop_service_data(struct mesh_stream *st, const uint8_t *payload,
                              size_t len, void *ctx)
{
    (void)ctx;
    struct mesh_drop_session *s = st->service_state;
    if (!s || !mesh_stream_grant(st, (uint32_t)len) ||
        !mesh_drop_fragment_accept(&s->assembly, payload, len) ||
        (s->assembly.ready && !drop_queue_completed(s))) {
        drop_refuse(st, "drop_frame");
        return;
    }
}

static bool drop_response_ok(const struct mesh_drop_session *s,
                             const uint8_t *payload, size_t len)
{
    char expected[80];
    char hex[65];
    zcl_hex_encode(s->open.sha256, 32, hex);
    int needed = snprintf(expected, sizeof(expected), "%s%s",
                          MESH_DROP_RESPONSE_OK_PREFIX, hex);
    return needed > 0 && (size_t)needed < sizeof(expected) &&
        len == (size_t)needed && memcmp(payload, expected, len) == 0;
}

static bool drop_refusal_ascii(const uint8_t *payload, size_t len)
{
    if (!payload || len == 0 || len >= 96) return false;
    for (size_t i = 0; i < len; i++)
        if (payload[i] < 0x20 || payload[i] > 0x7e) return false;
    return true;
}

static void drop_sender_close(struct mesh_drop_session *s,
                              enum mesh_stream_refusal reason,
                              const uint8_t *payload, size_t len)
{
    if (s->delivered || s->code == MESH_DROP_RESULT_TIMEOUT) return;
    if (reason == MESH_STREAM_CLOSED_BY_SERVICE && drop_response_ok(s, payload, len)) {
        s->delivered = true;
        s->code = MESH_DROP_RESULT_OK;
        s->refusal[0] = '\0';
        return;
    }
    s->code = MESH_DROP_RESULT_REFUSED;
    if (drop_refusal_ascii(payload, len)) {
        memcpy(s->refusal, payload, len);
        s->refusal[len] = '\0';
    } else {
        snprintf(s->refusal, sizeof(s->refusal), "%s",
                 mesh_stream_refusal_string(reason));
    }
}

static void drop_service_close(struct mesh_stream *st,
                               enum mesh_stream_refusal reason,
                               const uint8_t *payload, size_t len, void *ctx)
{
    (void)ctx;
    struct mesh_drop_session *s = st->service_state;
    if (s && st->local_initiator) drop_sender_close(s, reason, payload, len);
}

static void drop_service_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    struct mesh_drop_session *s = st->service_state;
    if (!s) return;
    mesh_private_object_receiver_free(s->receiver);
    if (s->sealed) {
        memory_cleanse(s->sealed, s->open.offer.ciphertext_size_bytes);
        free(s->sealed);
    }
    memory_cleanse(s, sizeof(*s));
    free(s);
    st->service_state = NULL;
}

static bool mesh_drop_register_service(void)
{
    if (g_drop_registered) return true;
    struct mesh_stream_service service;
    memset(&service, 0, sizeof(service));
    service.name = MESH_DROP_SERVICE_NAME;
    service.required_pairing_capability = MESH_PAIRING_CAP_PRIVATE_OBJECT;
    service.on_open = drop_service_open;
    service.on_data = drop_service_data;
    service.on_tick = drop_service_tick;
    service.on_close = drop_service_close;
    service.on_release = drop_service_release;
    if (!mesh_stream_service_register(&service)) return false;
    g_drop_registered = true;
    return true;
}

void boot_mesh_drop_wire(struct boot_svc_ctx *svc)
{
    if (g_drop_svc) {
        LOG_ERROR(DROP_TAG, "drop service is already wired");
        return;
    }
    g_drop_svc = svc;
    if (!mesh_drop_register_service()) {
        g_drop_svc = NULL;
        LOG_ERROR(DROP_TAG, "drop service registration failed");
    }
}

void boot_mesh_drop_shutdown(void)
{
    mesh_stream_service_unregister(MESH_DROP_SERVICE_NAME);
    g_drop_registered = false;
    g_drop_svc = NULL;
}

#ifdef ZCL_TESTING
bool boot_mesh_drop_test_bind(struct boot_svc_ctx *svc)
{
    g_drop_svc = svc;
    app_runtime_set_current(svc ? &svc->runtime : NULL);
    mesh_stream_test_bind(svc);
    return mesh_drop_register_service();
}

struct drop_test_tick {
    uint8_t remote[32];
};

static bool drop_test_tick_visit(struct mesh_stream *st, void *opaque)
{
    struct drop_test_tick *test = opaque;
    if (memcmp(st->peer_static, test->remote, 32) == 0)
        drop_service_tick(st, 0, NULL);
    return true;
}

void boot_mesh_drop_test_tick(const uint8_t remote_static[32])
{
    if (!remote_static) return;
    struct drop_test_tick test;
    memcpy(test.remote, remote_static, 32);
    mesh_stream_visit(MESH_DROP_SERVICE_NAME, drop_test_tick_visit, &test);
}
#endif
