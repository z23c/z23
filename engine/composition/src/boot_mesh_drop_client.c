/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pairing-bound drop sender and exact local file preparation. */
#include "boot_mesh_drop_internal.h"
#include "boot_mesh_status_internal.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "config/boot_internal.h"
#include "config/boot_zcode_dht.h"
#include "crypto/random_secret.h"
#include "crypto/sha256.h"
#include "crypto/sha3.h"
#include "models/mesh_pairing.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net/v2_identity.h"
#include "platform/positioned_file.h"
#include "platform/time_compat.h"
#include "services/mesh_pairing_service.h"
#include "session/mesh_private_object_crypto.h"
#include "session/mesh_private_object_root.h"
#include "util/safe_alloc.h"
#include "vcs/zcode_dht_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static enum mesh_drop_result_code drop_fail(struct mesh_drop_result *out,
    enum mesh_drop_result_code code, const char *message)
{
    if (out) {
        out->code = code;
        out->delivered = false;
        snprintf(out->refusal, sizeof(out->refusal), "%s", message);
    }
    return code;
}

static bool drop_hex_prefix(const char *text)
{
    size_t len = text ? strlen(text) : 0;
    if (len == 0 || len > 64) return false;
    for (size_t i = 0; i < len; i++)
        if ((text[i] < '0' || text[i] > '9') &&
            (text[i] < 'a' || text[i] > 'f'))
            return false;
    return true;
}

static bool drop_selector_id(const char *to, char id[65])
{
    const char *text = to && to[0] == '@' ? to + 1 : to;
    if (!text || strlen(text) != 64 || !drop_hex_prefix(text)) return false;
    memcpy(id, text, 65);
    return true;
}

static bool drop_pairing_allowed(struct node_db *ndb, const char *id,
                                 struct db_mesh_pairing *row)
{
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!db_mesh_pairing_find(ndb, id, row))
        return false;
    /* Owner-key joiner rows keep least-privilege STATUS_READ locally while the
     * receiver enforces MESH_PAIRING_CAP_PRIVATE_OBJECT on its own pairing row. */
    uint64_t required = row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY
        ? MESH_PAIRING_CAP_STATUS_READ
        : MESH_PAIRING_CAP_PRIVATE_OBJECT;
    return mesh_pairing_allows(row, required, now);
}

static bool drop_select_fingerprint(struct node_db *ndb, const char *prefix,
                                    char id[65], struct db_mesh_pairing *row)
{
    struct db_mesh_pairing rows[64];
    int count = db_mesh_pairing_list_after_checked(ndb, rows, 64, 0);
    if (count < 0) return false;
    size_t matches = 0;
    for (int i = 0; i < count; i++) {
        uint8_t fingerprint[32];
        char hex[65];
        if (!v2_identity_public_fingerprint(rows[i].peer_noise_pubkey,
                                            fingerprint))
            return false;
        zcl_hex_encode(fingerprint, 32, hex);
        if (strncmp(hex, prefix, strlen(prefix)) != 0) continue;
        matches++;
        *row = rows[i];
    }
    if (matches != 1) return false;
    memcpy(id, row->pairing_id, 65);
    return true;
}

static enum mesh_drop_result_code drop_select(struct node_db *ndb,
    const char *to, char id[65], struct db_mesh_pairing *row,
    struct mesh_drop_result *out)
{
    if (!ndb || !ndb->open || !to || !to[0])
        return drop_fail(out, MESH_DROP_RESULT_INVALID, "drop_target");
    if (drop_selector_id(to, id))
        return drop_pairing_allowed(ndb, id, row)
            ? MESH_DROP_RESULT_OK
            : drop_fail(out, MESH_DROP_RESULT_PERMISSION, "drop_permission");
    if (to[0] != '@' || !drop_hex_prefix(to + 1))
        return drop_fail(out, MESH_DROP_RESULT_INVALID, "drop_target");
    if (!drop_select_fingerprint(ndb, to + 1, id, row))
        return drop_fail(out, MESH_DROP_RESULT_NOT_PAIRED, "drop_target_unknown");
    return drop_pairing_allowed(ndb, id, row)
        ? MESH_DROP_RESULT_OK
        : drop_fail(out, MESH_DROP_RESULT_PERMISSION, "drop_permission");
}

static bool drop_source_identity(struct boot_svc_ctx *svc,
    const struct db_mesh_pairing *row, uint8_t source_master[32],
    uint8_t online_pub[32], uint8_t online_seed[32])
{
    char error[160];
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY) {
        memcpy(source_master, row->peer_master_pubkey, 32);
        return vcs_zcode_dht_online_key_load_or_create(
            svc->datadir, online_seed, online_pub, error, sizeof(error));
    }
    return boot_mesh_local_identity(boot_node_db(svc), svc->datadir,
                                    source_master, online_pub, online_seed);
}

static bool drop_network(const struct db_mesh_pairing *row,
                         uint8_t network[32])
{
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY) {
        sha3_256(row->peer_noise_pubkey, 32, network);
        return true;
    }
    return boot_zcode_dht_network_genesis(network);
}

static bool drop_remote_pairing(const uint8_t network[32],
    const uint8_t source_master[32], const uint8_t source_noise[32],
    uint8_t remote_pairing[32])
{
    char id[65];
    return mesh_pairing_id_derive(network, source_master, source_noise, id) &&
        zcl_hex_decode_lower(id, remote_pairing, 32);
}

static bool drop_client_authority(struct boot_svc_ctx *svc,
    const struct db_mesh_pairing *row, const char *id,
    const struct noise_transport_snapshot *session, const uint8_t network[32])
{
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY)
        return mesh_pairing_service_authorize_status(
            svc ? boot_node_db(svc) : NULL, NULL, id, NULL,
            session->remote_static, now) == MESH_PAIRING_OK;
    struct vcs_zcode_dht_delegation delegation;
    return boot_mesh_peer_delegation(row, &delegation) &&
        mesh_pairing_service_authorize_private_object(
            svc ? boot_node_db(svc) : NULL, network, id, &delegation,
            session->remote_static, now) == MESH_PAIRING_OK;
}

static bool drop_offer_identity(struct mesh_drop_session *s,
    struct boot_svc_ctx *svc, const struct db_mesh_pairing *row,
    const struct noise_transport_snapshot *session,
    const uint8_t online_seed[32], const uint8_t online_pub[32],
    const uint8_t source_master[32])
{
    struct mesh_private_object_offer_v1 *offer = &s->open.offer;
    const uint8_t *local_noise = svc->msg_processor->net_mgr->identity_pub;
    uint8_t network[32];
    if (!drop_network(row, network) ||
        !drop_remote_pairing(network, source_master, local_noise,
                             offer->pairing_id))
        return false;
    offer->version = MESH_PRIVATE_OBJECT_PROTO_VERSION;
    offer->flags = MESH_PRIVATE_OBJECT_FLAGS_NONE;
    memcpy(offer->network_genesis, network, 32);
    memcpy(offer->source_master_pubkey, source_master, 32);
    memcpy(offer->source_noise_static, local_noise, 32);
    memcpy(offer->source_online_pubkey, online_pub, 32);
    memcpy(offer->target_master_pubkey, row->peer_master_pubkey, 32);
    memcpy(offer->target_noise_static, row->peer_noise_pubkey, 32);
    memcpy(offer->transcript_hash, session->transcript_hash, 32);
    offer->connection_generation = session->connection_generation;
    offer->pairing_revocation_generation = row->revocation_generation;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (now <= 0 || now > INT64_MAX - 60 ||
        row->expires_at < now + 60)
        return false;
    offer->issued_unix = (uint64_t)now;
    offer->expires_unix = (uint64_t)now + 60;
    offer->chunk_size = MESH_PRIVATE_OBJECT_CHUNK_BYTES;
    offer->deny_mask = MESH_PRIVATE_OBJECT_DENY_REQUIRED;
    (void)online_seed;
    return true;
}

static const char *drop_path_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *backslash = strrchr(path, '\\');
    const char *name = path;
    if (slash && slash + 1 > name) name = slash + 1;
    if (backslash && backslash + 1 > name) name = backslash + 1;
    return name;
}

static bool drop_file_read(const char *path, uint8_t **plain,
                           struct platform_positioned_file_snapshot *snapshot,
                           uint64_t *size)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_size(&file, size) || *size == 0 ||
        *size > MESH_DROP_MAX_OBJECT_BYTES ||
        !platform_positioned_file_snapshot(&file, snapshot)) {
        platform_positioned_file_close(&file);
        return false;
    }
    *plain = zcl_calloc(1, (size_t)*size, "mesh_drop_plaintext");
    if (!*plain) {
        platform_positioned_file_close(&file);
        return false;
    }
    int64_t got = platform_positioned_file_read(&file, *plain, (size_t)*size, 0);
    struct platform_positioned_file_snapshot after;
    bool stable = platform_positioned_file_snapshot(&file, &after) &&
        platform_positioned_file_snapshot_equal(snapshot, &after);
    platform_positioned_file_close(&file);
    if (got != (int64_t)*size || !stable) {
        memory_cleanse(*plain, (size_t)*size);
        free(*plain);
        *plain = NULL;
        return false;
    }
    return true;
}

static bool drop_plaintext_roots(struct mesh_drop_session *s,
                                 const uint8_t *plain, uint64_t size)
{
    uint32_t chunks = (uint32_t)((size +
        MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES - 1u) /
        MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES);
    uint64_t sealed_size = size + (uint64_t)chunks * MESH_PRIVATE_OBJECT_TAG_BYTES;
    s->open.offer.object_size_bytes = size;
    s->open.offer.ciphertext_size_bytes = sealed_size;
    s->open.offer.chunk_count = chunks;
    struct mesh_private_object_root_v1 root;
    if (mesh_private_object_root_v1_init(&root,
            MESH_PRIVATE_OBJECT_ROOT_PLAINTEXT, size, sealed_size, chunks) !=
        MESH_PRIVATE_OBJECT_ROOT_OK)
        return false;
    struct sha256_ctx sha;
    sha256_init(&sha);
    for (uint32_t i = 0; i < chunks; i++) {
        uint64_t offset = (uint64_t)i * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
        size_t len = (size_t)(size - offset < MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES
            ? size - offset : MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES);
        sha256_write(&sha, plain + offset, len);
        if (mesh_private_object_root_v1_update(&root, i, plain + offset, len) !=
            MESH_PRIVATE_OBJECT_ROOT_OK)
            return false;
    }
    sha256_finalize(&sha, s->open.sha256);
    return mesh_private_object_root_v1_finalize(&root,
        s->open.offer.plaintext_root) == MESH_PRIVATE_OBJECT_ROOT_OK;
}

static bool drop_seal_chunks(struct mesh_drop_session *s, const uint8_t *plain)
{
    uint64_t sealed_size = s->open.offer.ciphertext_size_bytes;
    s->sealed = zcl_calloc(1, (size_t)sealed_size, "mesh_drop_ciphertext");
    if (!s->sealed) return false;
    uint8_t ephemeral[32];
    if (!zcl_random_secret_bytes(ephemeral, 32, "mesh_drop_ephemeral") ||
        mesh_private_object_ephemeral_offer_v1(&s->open.offer, ephemeral) !=
            MESH_PRIVATE_OBJECT_CHUNK_OK) {
        memory_cleanse(ephemeral, sizeof(ephemeral));
        return false;
    }
    struct mesh_private_object_root_v1 root;
    bool ok = mesh_private_object_root_v1_init(&root,
        MESH_PRIVATE_OBJECT_ROOT_CIPHERTEXT, s->open.offer.object_size_bytes,
        sealed_size, s->open.offer.chunk_count) == MESH_PRIVATE_OBJECT_ROOT_OK;
    for (uint32_t i = 0; ok && i < s->open.offer.chunk_count; i++) {
        uint64_t plain_offset = (uint64_t)i * MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
        uint64_t sealed_offset = (uint64_t)i * MESH_PRIVATE_OBJECT_CHUNK_BYTES;
        size_t plain_len = (size_t)(s->open.offer.object_size_bytes - plain_offset <
            MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES
            ? s->open.offer.object_size_bytes - plain_offset
            : MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES);
        size_t sealed_len = 0;
        ok = mesh_private_object_chunk_seal_v1(&s->open.offer, ephemeral, i,
            plain + plain_offset, plain_len, s->sealed + sealed_offset,
            MESH_PRIVATE_OBJECT_CHUNK_BYTES, &sealed_len) ==
            MESH_PRIVATE_OBJECT_CHUNK_OK &&
            mesh_private_object_root_v1_update(&root, i,
                s->sealed + sealed_offset, sealed_len) == MESH_PRIVATE_OBJECT_ROOT_OK;
    }
    memory_cleanse(ephemeral, sizeof(ephemeral));
    return ok && mesh_private_object_root_v1_finalize(&root,
        s->open.offer.ciphertext_root) == MESH_PRIVATE_OBJECT_ROOT_OK;
}

static bool drop_prepare_file(struct mesh_drop_session *s, const char *path)
{
    const char *name = drop_path_name(path);
    if (!mesh_drop_name_valid(name)) return false;
    snprintf(s->open.name, sizeof(s->open.name), "%s", name);
    uint8_t *plain = NULL;
    struct platform_positioned_file_snapshot snapshot;
    uint64_t size = 0;
    if (!drop_file_read(path, &plain, &snapshot, &size)) return false;
    bool ok = drop_plaintext_roots(s, plain, size) && drop_seal_chunks(s, plain);
    memory_cleanse(plain, (size_t)size);
    free(plain);
    return ok;
}

static void drop_session_free(struct mesh_drop_session *s)
{
    if (!s) return;
    if (s->sealed) {
        memory_cleanse(s->sealed, s->open.offer.ciphertext_size_bytes);
        free(s->sealed);
    }
    memory_cleanse(s, sizeof(*s));
    free(s);
}

struct drop_wait {
    uint64_t id;
    bool found;
    bool done;
    bool timed_out;
    struct mesh_drop_result result;
};

static void drop_wait_copy(struct drop_wait *wait,
                           const struct mesh_drop_session *s)
{
    wait->result.code = s->code;
    wait->result.delivered = s->delivered;
    snprintf(wait->result.refusal, sizeof(wait->result.refusal), "%s", s->refusal);
    snprintf(wait->result.name, sizeof(wait->result.name), "%s", s->open.name);
    zcl_hex_encode(s->open.sha256, 32, wait->result.sha256);
    wait->result.size = s->open.offer.object_size_bytes;
}

static bool drop_wait_visit(struct mesh_stream *st, void *opaque)
{
    struct drop_wait *wait = opaque;
    if (st->id != wait->id || !st->local_initiator) return true;
    wait->found = true;
    struct mesh_drop_session *s = st->service_state;
    if (!st->ended && !wait->timed_out) return false;
    if (!st->ended) {
        s->code = MESH_DROP_RESULT_TIMEOUT;
        snprintf(s->refusal, sizeof(s->refusal), "drop_timeout");
        mesh_stream_close(st, MESH_STREAM_ENDED_SHUTDOWN,
                          (const uint8_t *)"drop_timeout", 12);
    }
    drop_wait_copy(wait, s);
    wait->done = true;
    mesh_stream_release(st);
    return false;
}

static enum mesh_drop_result_code drop_wait(uint64_t id,
                                            struct mesh_drop_result *out)
{
    int64_t deadline = platform_time_monotonic_ms() + MESH_DROP_TRANSFER_TIMEOUT_MS;
    for (;;) {
        struct drop_wait wait = {.id = id};
        wait.timed_out = platform_time_monotonic_ms() >= deadline;
        mesh_stream_visit(MESH_DROP_SERVICE_NAME, drop_wait_visit, &wait);
        if (wait.done) {
            char id_copy[65];
            snprintf(id_copy, sizeof(id_copy), "%s", out->pairing_id);
            *out = wait.result;
            snprintf(out->pairing_id, sizeof(out->pairing_id), "%s", id_copy);
            return out->code;
        }
        if (wait.timed_out || !wait.found)
            return drop_fail(out, MESH_DROP_RESULT_UNAVAILABLE, "drop_stream_lost");
        platform_sleep_ms(10);
    }
}

struct drop_client_preflight {
    struct db_mesh_pairing row;
    struct noise_transport_snapshot session;
    struct p2p_node *peer;
    uint8_t source_master[32];
    uint8_t online_pub[32];
    uint8_t online_seed[32];
};

static enum mesh_drop_result_code drop_client_preflight(
    struct boot_svc_ctx *svc, const char *to, struct mesh_drop_result *out,
    struct drop_client_preflight *preflight)
{
    memset(preflight, 0, sizeof(*preflight));
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr ||
        !svc->msg_processor->net_mgr->noise_enabled)
        return drop_fail(out, MESH_DROP_RESULT_UNAVAILABLE, "drop_unavailable");
    enum mesh_drop_result_code selected = drop_select(
        boot_node_db(svc), to, out->pairing_id, &preflight->row, out);
    if (selected != MESH_DROP_RESULT_OK) return selected;
    preflight->peer = boot_mesh_find_session_peer(
        svc->msg_processor->net_mgr, preflight->row.peer_noise_pubkey,
        &preflight->session);
    if (!preflight->peer)
        return drop_fail(out, MESH_DROP_RESULT_PEER_NOT_CONNECTED,
                         "drop_peer_not_connected");
    uint8_t network[32];
    bool authorized = drop_network(&preflight->row, network) &&
        drop_client_authority(svc, &preflight->row, out->pairing_id,
                              &preflight->session, network);
    if (!authorized) {
        p2p_node_release(preflight->peer);
        preflight->peer = NULL;
        return drop_fail(out, MESH_DROP_RESULT_PERMISSION, "drop_permission");
    }
    if (drop_source_identity(svc, &preflight->row, preflight->source_master,
                             preflight->online_pub, preflight->online_seed))
        return MESH_DROP_RESULT_OK;
    p2p_node_release(preflight->peer);
    preflight->peer = NULL;
    return drop_fail(out, MESH_DROP_RESULT_IDENTITY, "drop_identity");
}

enum mesh_drop_result_code boot_mesh_drop_send(
    const char *to, const char *path, struct mesh_drop_result *out)
{
    if (!out) return MESH_DROP_RESULT_INVALID;
    memset(out, 0, sizeof(*out));
    if (!path || !path[0])
        return drop_fail(out, MESH_DROP_RESULT_INVALID, "drop_path");
    struct boot_svc_ctx *svc = mesh_drop_service_context();
    struct drop_client_preflight preflight;
    enum mesh_drop_result_code ready = drop_client_preflight(
        svc, to, out, &preflight);
    if (ready != MESH_DROP_RESULT_OK) return ready;
    struct mesh_drop_session *s = zcl_calloc(1, sizeof(*s), "mesh_drop_client");
    if (!s) {
        memory_cleanse(preflight.online_seed, sizeof(preflight.online_seed));
        p2p_node_release(preflight.peer);
        return drop_fail(out, MESH_DROP_RESULT_UNAVAILABLE, "drop_memory");
    }
    s->code = MESH_DROP_RESULT_UNAVAILABLE;
    bool prepared = drop_offer_identity(
        s, svc, &preflight.row, &preflight.session, preflight.online_seed,
        preflight.online_pub, preflight.source_master) &&
        drop_prepare_file(s, path);
    uint8_t wire[MESH_DROP_OPEN_MAX_BYTES];
    size_t wire_len = 0;
    if (prepared)
        prepared = mesh_drop_open_finalize(&s->open, preflight.online_seed,
                                           wire, sizeof(wire), &wire_len);
    memory_cleanse(preflight.online_seed, sizeof(preflight.online_seed));
    if (!prepared) {
        drop_session_free(s);
        p2p_node_release(preflight.peer);
        return drop_fail(out, MESH_DROP_RESULT_IO, "drop_prepare");
    }
    uint64_t id = 0;
    enum mesh_stream_refusal opened = mesh_stream_open_bound(
        MESH_DROP_SERVICE_NAME, preflight.session.remote_static,
        &preflight.session, 0, wire, wire_len, s, &id);
    p2p_node_release(preflight.peer);
    if (opened != MESH_STREAM_OK) {
        drop_session_free(s);
        return drop_fail(out, MESH_DROP_RESULT_REFUSED,
                         mesh_stream_refusal_string(opened));
    }
    return drop_wait(id, out);
}

bool boot_mesh_drop_inbox_json(struct json_value *out)
{
    struct boot_svc_ctx *svc = mesh_drop_service_context();
    return svc && svc->datadir && mesh_drop_store_inbox_json(svc->datadir, out);
}
