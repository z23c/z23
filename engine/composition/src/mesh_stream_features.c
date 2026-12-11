/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Pairing verification for negotiated stream features. */

#include "mesh_stream_internal.h"

#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "platform/time_compat.h"

#include <string.h>

#if defined(ZCL_TESTING)
static thread_local void (*g_sink_boundary)(bool, void *);
static thread_local void *g_sink_boundary_ctx;

void mesh_stream_test_set_sink_boundary(void (*callback)(bool, void *), void *ctx)
{
    g_sink_boundary = callback;
    g_sink_boundary_ctx = ctx;
}

void mesh_stream_test_sink_boundary(bool sending)
{
    if (g_sink_boundary)
        g_sink_boundary(sending, g_sink_boundary_ctx);
}
#endif

static bool stream_pairing_grants(const struct stream_data_authority *authority,
                                   const struct db_mesh_pairing *row, int64_t now)
{
    const struct mesh_stream_service *service = authority->service;
    uint64_t cap = service->required_pairing_capability;
    if (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
        service->owner_key_pairing_capability)
        cap = service->owner_key_pairing_capability;
    if (authority->local_initiator && service->outbound_pairing_capability)
        cap = service->outbound_pairing_capability;
    if (cap == 0)
        cap = MESH_PAIRING_CAP_STATUS_READ;
    return mesh_pairing_allows(row, cap, now) &&
           (!authority->feature_pairing_id[0] ||
            (strcmp(authority->feature_pairing_id, row->pairing_id) == 0 &&
             authority->feature_pairing_generation == row->revocation_generation));
}

static bool stream_feature_pairing(const struct stream_data_authority *authority,
                                   struct node_db *ndb, int64_t now,
                                   struct db_mesh_pairing *row)
{
    return authority->service->allow_extended_window &&
           authority->service->priority == MESH_STREAM_PRIO_BULK &&
           db_mesh_pairing_find_live_noise(ndb, authority->peer_static, now, row) &&
           stream_pairing_grants(authority, row, now);
}

/* Holding the primary mutex, require the local view (including pending
 * writes) and the latest committed view of the same grant. */
static bool stream_pairing_uncached(struct stream_data_authority *authority,
                                   struct node_db *ndb, int64_t now,
                                   struct db_mesh_pairing *row)
{
    if (!ndb->pairing_ro_db || !stream_feature_pairing(authority, ndb, now, row))
        return false;
    struct db_mesh_pairing committed;
    bool ok = db_mesh_pairing_find_live_noise_committed(ndb, authority->peer_static,
                                                      now, &committed) &&
           strcmp(row->pairing_id, committed.pairing_id) == 0 &&
           row->revocation_generation == committed.revocation_generation &&
           stream_pairing_grants(authority, &committed, now);
    if (ok)
        authority->expires_at = row->expires_at < committed.expires_at
                              ? row->expires_at : committed.expires_at;
    return ok;
}

bool mesh_stream_feature_pairing(struct mesh_stream *st,
                                 const struct mesh_stream_service *service,
                                 int64_t now, struct db_mesh_pairing *row)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open || !ndb->db)
        return false;
    struct stream_data_authority authority;
    mesh_stream_build_data_authority(st, service, &authority);
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    /* A feature offer or ACK must also have a committed grant. */
    bool pinned = !sqlite3_get_autocommit(ndb->db) ||
                  sqlite3_txn_state(ndb->db, "main") != SQLITE_TXN_NONE;
    bool ok = pinned ? stream_pairing_uncached(&authority, ndb, now, row)
                     : stream_feature_pairing(&authority, ndb, now, row);
    /* A clean FIN can drain a prefix before the first DATA check. */
    if (ok && st->pairing_cache.db != ndb->db) {
        st->pairing_cache.db = ndb->db;
        st->pairing_cache.epoch = 0;
    }
    sqlite3_mutex_leave(lock);
    return ok;
}

struct stream_pairing_snapshot {
    uint64_t epoch;
    int64_t changes;
    int64_t data_version;
};

/* Called with the connection mutex held. Fence writes on this handle with
 * total_changes and commits on other handles with data_version. */
static bool stream_pairing_snapshot_read(struct node_db *ndb,
                                         struct stream_pairing_snapshot *snapshot)
{
    snapshot->epoch = mesh_pairing_mutation_epoch();
    snapshot->changes = sqlite3_total_changes64(ndb->db);
    return node_db_read_data_version(ndb, &snapshot->data_version);
}

/* An unrelated write can invalidate a cache snapshot while the grant is live.
 * Retry once to catch a concurrent revocation and give the cache a stable read. */
static bool stream_pairing_recheck(struct stream_data_authority *authority,
                                   struct node_db *ndb, int64_t now,
                                   struct stream_pairing_snapshot *snapshot)
{
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        struct db_mesh_pairing row;
        if (!stream_feature_pairing(authority, ndb, now, &row))
            return false;
        struct stream_pairing_snapshot after;
        if (!stream_pairing_snapshot_read(ndb, &after)) {
            snapshot->epoch = 0;
            return stream_pairing_uncached(authority, ndb, now, &row);
        }
        authority->expires_at = row.expires_at;
        if (snapshot->epoch != 0 && snapshot->epoch == after.epoch &&
            snapshot->data_version == after.data_version &&
            snapshot->changes == after.changes &&
            after.epoch == mesh_pairing_mutation_epoch())
            return true;
        *snapshot = after;
    }
    snapshot->epoch = 0;
    return true;
}

static bool stream_pairing_refresh_locked(struct mesh_stream *st,
                                          const struct mesh_stream_service *service,
                                          struct node_db *ndb, int64_t now)
{
    struct stream_pairing_snapshot snapshot;
    bool cacheable = stream_pairing_snapshot_read(ndb, &snapshot);
    if (cacheable && snapshot.epoch != 0 && st->pairing_cache.epoch == snapshot.epoch &&
        st->pairing_cache.db == ndb->db &&
        st->pairing_cache.changes == snapshot.changes &&
        st->pairing_cache.data_version == snapshot.data_version &&
        now >= st->pairing_cache.checked_at &&
        now < st->pairing_cache.expires_at &&
        snapshot.epoch == mesh_pairing_mutation_epoch())
        return true;

    struct stream_data_authority authority;
    mesh_stream_build_data_authority(st, service, &authority);
    st->pairing_cache.expires_at = 0;
    st->pairing_cache.epoch = 0;
    /* Bind enqueue-time rechecks to the handle even without a cache entry. */
    st->pairing_cache.db = ndb->db;
    if (!cacheable) {
        struct db_mesh_pairing row;
        return stream_pairing_uncached(&authority, ndb, now, &row);
    }
    if (!stream_pairing_recheck(&authority, ndb, now, &snapshot))
        return false;
    if (snapshot.epoch != 0) {
        st->pairing_cache.epoch = snapshot.epoch;
        st->pairing_cache.changes = snapshot.changes;
        st->pairing_cache.data_version = snapshot.data_version;
        st->pairing_cache.checked_at = now;
        st->pairing_cache.expires_at = authority.expires_at;
    }
    return true;
}

bool mesh_stream_with_pairing_locked(struct mesh_stream *st,
                                     const struct mesh_stream_service *service,
                                     int64_t now, void (*write)(void *), void *ctx)
{
    if (!st->negotiated_features) {
        if (write)
            write(ctx);
        return true;
    }
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open || !ndb->db)
        return false;

    /* Stream lane -> sqlite3_db_mutex(ndb->db). Local writers such as
     * db_mesh_pairing_revoke serialize with the check and single nonblocking
     * send. At check entry, pairing_ro_db's PRAGMA main.data_version detects
     * separate-connection WAL commits so revoked grants fail before send.
     * Cross-process commits during I/O would require per-send write locks
     * to serialize. */
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    bool ok = stream_pairing_refresh_locked(st, service, ndb, now);
    if (ok && write)
        write(ctx);
    sqlite3_mutex_leave(lock);
    return ok;
}

bool mesh_stream_feature_pairing_current(struct mesh_stream *st,
                                         const struct mesh_stream_service *service,
                                         int64_t now)
{
    return mesh_stream_with_pairing_locked(st, service, now, NULL, NULL);
}

static bool stream_data_pairing_locked(struct stream_data_authority *authority,
                                       struct node_db *ndb)
{
    struct stream_pairing_snapshot snapshot;
    bool cacheable = stream_pairing_snapshot_read(ndb, &snapshot);
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (cacheable && authority->epoch != 0 && now >= authority->checked_at &&
        now < authority->expires_at &&
        snapshot.changes == authority->changes &&
        snapshot.data_version == authority->data_version &&
        snapshot.epoch == authority->epoch && mesh_pairing_mutation_epoch() == snapshot.epoch)
        return true;

    authority->epoch = 0;
    authority->expires_at = 0;
    if (!authority->feature_pairing_id[0])
        return false;
    if (!cacheable) {
        struct db_mesh_pairing row;
        return stream_pairing_uncached(authority, ndb, now, &row);
    }
    if (!stream_pairing_recheck(authority, ndb, now, &snapshot))
        return false;
    authority->epoch = snapshot.epoch;
    authority->changes = snapshot.changes;
    authority->data_version = snapshot.data_version;
    authority->checked_at = now;
    return true;
}

void mesh_stream_build_data_authority(const struct mesh_stream *st,
                                      const struct mesh_stream_service *service,
                                      struct stream_data_authority *out)
{
    *out = (struct stream_data_authority){
        .ended = &st->ended, .paired = st->negotiated_features != 0,
        .service = service, .local_initiator = st->local_initiator,
        .feature_pairing_generation = st->feature_pairing_generation,
        .epoch = st->pairing_cache.epoch, .expires_at = st->pairing_cache.expires_at,
        .checked_at = st->pairing_cache.checked_at,
        .db = st->pairing_cache.db, .changes = st->pairing_cache.changes,
        .data_version = st->pairing_cache.data_version,
    };
    memcpy(out->peer_static, st->peer_static, sizeof(out->peer_static));
    memcpy(out->feature_pairing_id, st->feature_pairing_id,
           sizeof(out->feature_pairing_id));
}

bool mesh_stream_with_data_authority_locked(struct stream_data_authority *authority,
                                            void (*write)(void *), void *ctx)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open || !ndb->db || ndb->db != authority->db)
        return false;

    /* sqlite3_db_mutex(ndb->db) serializes local writers with the check
     * and single nonblocking send. pairing_ro_db's PRAGMA main.data_version
     * detects separate-connection WAL commits at check entry so revoked grants
     * fail before send. Serializing cross-process commits across I/O would
     * require per-send write locks. */
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    bool ok = stream_data_pairing_locked(authority, ndb);
    if (ok && write)
        write(ctx);
    sqlite3_mutex_leave(lock);
    return ok;
}

bool mesh_stream_data_pairing_current(struct stream_data_authority *authority)
{
    return mesh_stream_with_data_authority_locked(authority, NULL, NULL);
}

void mesh_stream_record_feature(struct mesh_stream *st,
                                const struct db_mesh_pairing *row,
                                bool awaiting_ack)
{
    st->pairing_cache.expires_at = 0;
    memcpy(st->feature_pairing_id, row->pairing_id, sizeof(st->feature_pairing_id));
    st->feature_pairing_generation = row->revocation_generation;
    st->feature_offer_pending = awaiting_ack;
    st->negotiated_features = awaiting_ack ? 0 : MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
}

void mesh_stream_clear_features(struct mesh_stream *st)
{
    st->feature_offer_pending = false;
    st->negotiated_features = 0;
    st->feature_pairing_id[0] = '\0';
    st->feature_pairing_generation = 0;
    st->pairing_cache.expires_at = 0;
}

/* The peer's live pairing row for this Noise static, when one grants the
 * capability the service asked for. Unbounded DB lookup covers regular
 * pairings; OWNER_KEY-gated fallback preserves shell's stricter rule. */
bool mesh_stream_peer_pairing_allows(const struct mesh_stream_service *service,
                                       int64_t now_unix,
                                       const uint8_t peer_static[32])
{
    if (service->required_pairing_capability == 0)
        return true; /* the service owns its own, stronger decision */
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb)
        return false;
    if (db_mesh_pairing_noise_allows(ndb, peer_static, now_unix,
                                     service->required_pairing_capability))
        return true;
    if (service->owner_key_pairing_capability == 0)
        return false;
    struct db_mesh_pairing rows[64];
    int count = db_mesh_pairing_list(ndb, rows, sizeof(rows) / sizeof(rows[0]));
    for (int i = 0; i < count; i++) {
        if (rows[i].auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
            memcmp(rows[i].peer_noise_pubkey, peer_static, 32) == 0 &&
            mesh_pairing_allows(&rows[i],
                                service->owner_key_pairing_capability,
                                now_unix))
            return true;
    }
    return false;
}
