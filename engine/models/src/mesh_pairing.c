/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: ActiveRecord persistence for local machine pairing authority. */

#include "models/mesh_pairing.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "models/database_lifetime.h"
#include "net/net.h"
#include "net/netbase.h"
#include "platform/rng.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/path_util.h"

#include <limits.h>
#include <pthread.h>
#include <string.h>

/* Keep the epoch and in-flight writer count in one atomic snapshot. */
#define PAIRING_EPOCH_STEP (UINT64_C(1) << 16)
static _Atomic uint64_t g_pairing_mutation = PAIRING_EPOCH_STEP;

uint64_t mesh_pairing_mutation_epoch(void)
{
    uint64_t state = atomic_load_explicit(&g_pairing_mutation, memory_order_acquire);
    return (uint16_t)state == 0 ? state / PAIRING_EPOCH_STEP : 0;
}

void mesh_pairing_bump_mutation_epoch(void)
{
    atomic_fetch_add_explicit(&g_pairing_mutation, PAIRING_EPOCH_STEP,
                              memory_order_release);
}

void mesh_pairing_mutation_begin(void)
{
    atomic_fetch_add_explicit(&g_pairing_mutation, PAIRING_EPOCH_STEP + 1,
                              memory_order_acq_rel);
}

void mesh_pairing_mutation_end(void)
{
    atomic_fetch_add_explicit(&g_pairing_mutation, PAIRING_EPOCH_STEP - 1,
                              memory_order_release);
}

/* Called with the SQLite connection mutex held. A later transaction boundary
 * also needs a writer guard, even if ActiveRecord fails to queue its hook. */
static void mesh_pairing_write_begin(struct node_db *ndb)
{
    mesh_pairing_mutation_begin();
    if (!sqlite3_get_autocommit(ndb->db))
        ndb->pairing_write_pending = true;
}

static struct net_pairing_state g_mesh_pairing_bandwidth = {.revision = 1};
static struct ar_callbacks g_mesh_pairing_callbacks;
static pthread_once_t g_mesh_pairing_callbacks_once = PTHREAD_ONCE_INIT;
static _Atomic(void (*)(struct node_db *, const struct db_mesh_pairing *))
    g_mesh_pairing_change_hook;
/* The credential transactions below hold SQLite's recursive connection
 * mutex through COMMIT. Publish once after the outer mutex is released. */
static _Thread_local bool g_mesh_pairing_defer_change;

static void mesh_pairing_bandwidth_init(void)
{
    zcl_mutex_init(&g_mesh_pairing_bandwidth.lock);
}

struct net_pairing_state *db_mesh_pairing_bandwidth_state(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, mesh_pairing_bandwidth_init);
    return &g_mesh_pairing_bandwidth;
}

void mesh_pairing_register_change_hook(
    void (*hook)(struct node_db *, const struct db_mesh_pairing *))
{
    atomic_store(&g_mesh_pairing_change_hook, hook);
}

static void mesh_pairing_notify_change(struct node_db *ndb, const struct db_mesh_pairing *row)
{
    void (*hook)(struct node_db *, const struct db_mesh_pairing *) =
        atomic_load(&g_mesh_pairing_change_hook);
    if (hook)
        hook(ndb, row);
}

static void mesh_pairing_after_commit(void *record, void *ctx)
{
    mesh_pairing_bump_mutation_epoch();
    atomic_fetch_add(&g_mesh_pairing_bandwidth.revision, 1);
    if (!g_mesh_pairing_defer_change)
        mesh_pairing_notify_change(ctx, record);
}

bool mesh_pairing_id_derive(
    const uint8_t network_genesis[32], const uint8_t peer_master_pubkey[32],
    const uint8_t peer_noise_pubkey[32],
    char out[MESH_PAIRING_ID_HEX + 1])
{
    if (!network_genesis || !peer_master_pubkey || !peer_noise_pubkey ||
        !out || !zcl_bytes_any_set(network_genesis, 32) ||
        !zcl_bytes_any_set(peer_master_pubkey, 32) ||
        !zcl_bytes_any_set(peer_noise_pubkey, 32))
        LOG_FAIL("mesh_pairing", "derive: missing or zero identity input");
    static const uint8_t domain[] = "zcl.mesh.pairing.v1";
    struct sha3_256_ctx hash;
    uint8_t digest[32];
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain) - 1);
    sha3_256_write(&hash, network_genesis, 32);
    sha3_256_write(&hash, peer_master_pubkey, 32);
    sha3_256_write(&hash, peer_noise_pubkey, 32);
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

static bool mesh_pairing_before_validate(void *record, void *ctx)
{
    struct db_mesh_pairing *row = record;
    (void)ctx;
    if (!row)
        return false;
    return mesh_pairing_id_derive(
        row->network_genesis, row->peer_master_pubkey,
        row->peer_noise_pubkey, row->pairing_id);
}

static void mesh_pairing_callbacks_init(void)
{
    ar_callbacks_init(&g_mesh_pairing_callbacks);
    ar_register_before_validate(&g_mesh_pairing_callbacks,
                                mesh_pairing_before_validate);
    ar_register_after_commit(&g_mesh_pairing_callbacks, mesh_pairing_after_commit,
                             sizeof(struct db_mesh_pairing));
}

struct ar_callbacks *db_mesh_pairing_callbacks(void)
{
    pthread_once(&g_mesh_pairing_callbacks_once, mesh_pairing_callbacks_init);
    return &g_mesh_pairing_callbacks;
}

static struct ar_callbacks mesh_pairing_save_callbacks(struct node_db *ndb)
{
    struct ar_callbacks callbacks = *db_mesh_pairing_callbacks();
    callbacks.ctx = ndb;
    return callbacks;
}

bool mesh_pairing_endpoint_parse(const char *text, struct net_service *endpoint,
                                 char canonical[MESH_PAIRING_ENDPOINT_SIZE])
{
    if (!text || !*text || strlen(text) >= MESH_PAIRING_ENDPOINT_SIZE ||
        strspn(text, "0123456789abcdefghijklmnopqrstuvwxyz"
                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ.[]:") != strlen(text))
        return false;
    bool parsed = net_name_is_onion(text) ? lookup_onion(text, endpoint, 0)
                                          : lookup_numeric(text, endpoint, 0);
    if (!parsed || !endpoint->port || !net_addr_is_valid(&endpoint->addr))
        return false;
    int len = net_service_to_string(endpoint, canonical, MESH_PAIRING_ENDPOINT_SIZE);
    return len > 0 && len < MESH_PAIRING_ENDPOINT_SIZE;
}

static bool mesh_pairing_endpoint_valid(const struct db_mesh_pairing *row)
{
    if (!memchr(row->peer_endpoint, 0, sizeof(row->peer_endpoint)))
        LOG_FAIL("mesh_pairing", "validate: peer endpoint is unterminated");
    if (!row->peer_endpoint[0])
        return true;
    struct net_service endpoint;
    char canonical[MESH_PAIRING_ENDPOINT_SIZE];
    return mesh_pairing_endpoint_parse(row->peer_endpoint, &endpoint, canonical) &&
           strcmp(row->peer_endpoint, canonical) == 0;
}

bool mesh_pairing_owner_mask_valid(uint64_t mask)
{
    return (mask & MESH_PAIRING_CAP_STATUS_READ) != 0 &&
           (mask & ~MESH_PAIRING_CAP_OWNER_KNOWN) == 0;
}

static bool mesh_pairing_auth_valid(const struct db_mesh_pairing *row)
{
    return row->auth_mode == MESH_PAIR_AUTH_ZID_CHAIN ||
           (row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
            mesh_pairing_owner_mask_valid(row->capability_mask));
}

bool db_mesh_pairing_validate(const struct db_mesh_pairing *row,
                              struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!row) {
        validates_custom(errors, false, "record", "is null");
        return false;
    }
    char derived[MESH_PAIRING_ID_HEX + 1] = {0};
    bool identities = zcl_bytes_any_set(row->network_genesis, 32) &&
                      zcl_bytes_any_set(row->peer_master_pubkey, 32) &&
                      zcl_bytes_any_set(row->peer_noise_pubkey, 32);
    bool id_ok = identities && mesh_pairing_id_derive(
        row->network_genesis, row->peer_master_pubkey,
        row->peer_noise_pubkey, derived);
    validates_custom(errors, zcl_is_lower_hex(row->pairing_id, MESH_PAIRING_ID_HEX) && id_ok &&
                     strcmp(row->pairing_id, derived) == 0,
                     "pairing_id", "must match the bound public identities");
    validates_custom(errors, identities, "identities",
                     "must be non-zero public identities");
    validates_custom(errors, row->capability_mask != 0 &&
                     (row->capability_mask & ~MESH_PAIRING_CAP_KNOWN) == 0,
                     "capability_mask", "contains an unavailable capability");
    validates_custom(errors, mesh_pairing_endpoint_valid(row),
                     "peer_endpoint", "must be a canonical numeric or onion endpoint");
    validates_custom(errors, mesh_pairing_auth_valid(row),
                     "auth_mode", "invalid authority or owner-key capability");
    validates_custom(errors, row->delegation_sequence > 0 &&
                     row->delegation_sequence <= (uint64_t)INT64_MAX,
                     "delegation_sequence", "must be a positive int64");
    validates_custom(errors, row->paired_at > 0, "paired_at",
                     "must be positive");
    validates_custom(errors, row->expires_at > row->paired_at, "expires_at",
                     "must be after pairing");
    validates_custom(errors,
                     row->revocation_generation <= INT64_MAX &&
                     (row->revoked_at == 0 ||
                     (row->revoked_at >= row->paired_at &&
                      row->revocation_generation > 0)),
                     "revocation", "timestamp and generation disagree");
    return !ar_errors_any(errors);
}

bool db_mesh_pairing_insert(struct node_db *ndb,
                            const struct db_mesh_pairing *row)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !row)
        LOG_FAIL("mesh_pairing", "insert: bad args");
    bool owner = row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY;
    struct ar_callbacks callbacks = mesh_pairing_save_callbacks(ndb);
    AR_BEGIN_SAVE(&callbacks, "mesh_pairing", row, db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st,
        "INSERT INTO mesh_pairings(pairing_id,network_genesis,"
        "peer_master_pubkey,peer_noise_pubkey,capability_mask,"
        "delegation_sequence,paired_at,expires_at,revoked_at,"
        "revocation_generation,auth_mode,peer_endpoint,owner_capabilities) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)");
    AR_BIND_TEXT(st, 1, row->pairing_id);
    AR_BIND_BLOB(st, 2, row->network_genesis, 32);
    AR_BIND_BLOB(st, 3, row->peer_master_pubkey, 32);
    AR_BIND_BLOB(st, 4, row->peer_noise_pubkey, 32);
    AR_BIND_INT(st, 5, owner ? MESH_PAIRING_CAP_STATUS_READ : row->capability_mask);
    AR_BIND_INT(st, 6, (int64_t)row->delegation_sequence);
    AR_BIND_INT(st, 7, row->paired_at);
    AR_BIND_INT(st, 8, row->expires_at);
    AR_BIND_INT(st, 9, row->revoked_at);
    AR_BIND_INT(st, 10, (int64_t)row->revocation_generation);
    AR_BIND_INT(st, 11, row->auth_mode);
    AR_BIND_TEXT(st, 12, row->peer_endpoint);
    AR_BIND_INT(st, 13, owner ? row->capability_mask & ~MESH_PAIRING_CAP_STATUS_READ : 0);
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    mesh_pairing_write_begin(ndb);
    bool saved = false;
    AR_FINALIZE_STEP_DONE(st, saved);
    mesh_pairing_mutation_end();
    sqlite3_mutex_leave(lock);
    AR_FINISH_SAVE(&callbacks, row, saved);
}

static bool mesh_pairing_columns_valid(sqlite3_stmt *st)
{
    if (sqlite3_column_type(st, 0) != SQLITE_TEXT ||
        sqlite3_column_bytes(st, 0) != MESH_PAIRING_ID_HEX)
        LOG_FAIL("mesh_pairing", "read: malformed pairing id");
    for (int column = 1; column <= 3; column++)
        if (sqlite3_column_type(st, column) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, column) != 32)
            LOG_FAIL("mesh_pairing", "read: malformed identity column %d", column);
    for (int column = 4; column <= 10; column++)
        if (sqlite3_column_type(st, column) != SQLITE_INTEGER ||
            sqlite3_column_int64(st, column) < 0)
            LOG_FAIL("mesh_pairing", "read: malformed integer column %d", column);
    return sqlite3_column_int64(st, 10) <= MESH_PAIR_AUTH_OWNER_KEY;
}

static bool mesh_pairing_read_options(sqlite3_stmt *st, struct db_mesh_pairing *row)
{
    if (sqlite3_column_type(st, 11) != SQLITE_TEXT ||
        sqlite3_column_type(st, 12) != SQLITE_INTEGER)
        return false;
    int bytes = sqlite3_column_bytes(st, 11);
    const unsigned char *text = sqlite3_column_text(st, 11);
    if (!text || bytes < 0 || bytes >= MESH_PAIRING_ENDPOINT_SIZE ||
        memchr(text, 0, (size_t)bytes))
        return false;
    memcpy(row->peer_endpoint, text, (size_t)bytes);
    int64_t options = AR_COL_INT(st, 12);
    if (row->auth_mode != MESH_PAIR_AUTH_OWNER_KEY)
        return options == 0;
    if (options < 0 ||
        (options & ~(int64_t)(MESH_PAIRING_CAP_TUNNEL |
                              MESH_PAIRING_CAP_PRIVATE_OBJECT |
                              MESH_PAIRING_CAP_COMPILE)) != 0 ||
        row->capability_mask != MESH_PAIRING_CAP_STATUS_READ)
        return false;
    row->capability_mask |= (uint64_t)options;
    return true;
}

bool db_mesh_pairing_read_row(struct db_mesh_pairing *published, sqlite3_stmt *st)
{
    if (!mesh_pairing_columns_valid(st))
        LOG_FAIL("mesh_pairing", "read: stored authority columns refused");
    struct db_mesh_pairing decoded = {0};
    struct db_mesh_pairing *out = &decoded;
    AR_READ_STR(st, 0, out->pairing_id, sizeof(out->pairing_id));
    AR_READ_BLOB(st, 1, out->network_genesis, 32);
    AR_READ_BLOB(st, 2, out->peer_master_pubkey, 32);
    AR_READ_BLOB(st, 3, out->peer_noise_pubkey, 32);
    out->capability_mask = (uint64_t)AR_COL_INT(st, 4);
    out->delegation_sequence = (uint64_t)AR_COL_INT(st, 5);
    out->paired_at = AR_COL_INT(st, 6);
    out->expires_at = AR_COL_INT(st, 7);
    out->revoked_at = AR_COL_INT(st, 8);
    out->revocation_generation = (uint64_t)AR_COL_INT(st, 9);
    out->auth_mode = (enum mesh_pairing_auth_mode)AR_COL_INT(st, 10);
    struct ar_errors errors;
    if (!mesh_pairing_read_options(st, out) || !db_mesh_pairing_validate(out, &errors))
        LOG_FAIL("mesh_pairing", "read: invalid pairing authority");
    *published = decoded;
    return true;
}

#define MESH_PAIRING_COLS \
    "pairing_id,network_genesis,peer_master_pubkey,peer_noise_pubkey," \
    "capability_mask,delegation_sequence,paired_at,expires_at,revoked_at," \
    "revocation_generation,auth_mode,peer_endpoint,owner_capabilities"

bool db_mesh_pairing_find(struct node_db *ndb, const char *pairing_id,
                          struct db_mesh_pairing *out)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !pairing_id || !out)
        return false;
    AR_QUERY_ONE_BOOL(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings WHERE pairing_id=?",
        AR_BIND_TEXT(st, 1, pairing_id),
        if (!db_mesh_pairing_read_row(out, st)) {
            AR_FINALIZE(st);
            LOG_FAIL("mesh_pairing", "find: malformed stored pairing authority");
        });
}

static bool mesh_pairing_find_live_noise(sqlite3 *db, const uint8_t key[32],
                                         int64_t now, struct db_mesh_pairing *out)
{
    sqlite3_stmt *st = NULL;
    if (!db || !key || !out || now <= 0)
        return false;
    AR_PREPARE_BOOL_DB(db, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings "
        "WHERE peer_noise_pubkey=? AND revoked_at=0 AND expires_at>? LIMIT 2");
    struct db_mesh_pairing row;
    bool ok = AR_BIND_BLOB(st, 1, key, 32) == SQLITE_OK &&
              AR_BIND_INT(st, 2, now) == SQLITE_OK &&
              ar_step_checked(st, "find live Noise pairing", NULL) == ZCL_STEP_ROW &&
              db_mesh_pairing_read_row(&row, st) &&
              ar_step_checked(st, "check unique Noise pairing", NULL) == ZCL_STEP_DONE;
    if (sqlite3_finalize(st) != SQLITE_OK || !ok)
        return false;
    *out = row;
    return true;
}

bool db_mesh_pairing_find_live_noise(struct node_db *ndb, const uint8_t key[32],
                                     int64_t now, struct db_mesh_pairing *out)
{
    return ndb && ndb->open && mesh_pairing_find_live_noise(ndb->db, key, now, out);
}

static bool mesh_pairing_reader_integer(sqlite3 *db, const char *sql, int64_t *value)
{
    sqlite3_stmt *stmt = NULL;
    if (!node_db_prepare_readonly_stmt(db, sql, &stmt))
        return false;  // raw-return-ok:prepare-reports-the-error
    bool ok = ar_step_checked(stmt, "bind committed pairing reader", NULL) == ZCL_STEP_ROW;
    if (ok)
        *value = sqlite3_column_int64(stmt, 0);
    return sqlite3_finalize(stmt) == SQLITE_OK && ok;
}

static bool mesh_pairing_reader_matches(sqlite3 *db, const char *key,
                                        const char *token, size_t len)
{
    sqlite3_stmt *st = NULL;
    AR_PREPARE_BOOL_DB(db, st, "SELECT value FROM main.node_state WHERE key=?");
    bool ok = AR_BIND_TEXT(st, 1, key) == SQLITE_OK &&
              ar_step_checked(st, "read pairing reader token", NULL) == ZCL_STEP_ROW &&
              sqlite3_column_type(st, 0) == SQLITE_BLOB &&
              sqlite3_column_bytes(st, 0) == (int)len;
    const void *value = ok ? sqlite3_column_blob(st, 0) : NULL;
    ok = value && memcmp(value, token, len) == 0;
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

static bool mesh_pairing_prove_reader(struct node_db *ndb, sqlite3 *reader)
{
    static const char key[] = "pairing_reader_bind";
    static const char version[] = "PRAGMA main.data_version";
    uint8_t nonce[16];
    char token[2 * sizeof(nonce) + 1];
    int64_t before, after, header;
    if (!mesh_pairing_reader_integer(reader, "SELECT 1 FROM main.sqlite_master LIMIT 1",
                                      &header) ||
        !mesh_pairing_reader_integer(reader, version, &before) ||
        !rng_host_fill(nonce, sizeof(nonce)))
        return false;
    zcl_hex_encode(nonce, sizeof(nonce), token);
    /* The writer is in autocommit. Require the already-open reader to see
     * both the new commit and its exact challenge. */
    return node_db_state_set(ndb, key, token, sizeof(token) - 1) &&
           mesh_pairing_reader_matches(reader, key, token, sizeof(token) - 1) &&
           mesh_pairing_reader_integer(reader, version, &after) &&
           after != before;
}

void db_mesh_pairing_bind_reader(struct node_db *ndb)
{
    const char *path = sqlite3_db_filename(ndb->db, "main");
    if (!path || !path[0] || ndb->pairing_ro_db ||
        sqlite3_db_readonly(ndb->db, "main") != 0 ||
        !sqlite3_get_autocommit(ndb->db) ||
        sqlite3_txn_state(ndb->db, "main") != SQLITE_TXN_NONE)
        return;

    struct db_lifetime_scope scope;
    db_lifetime_scope_enter(&scope, "node_db.pairing_reader",
                            DB_LIFETIME_HANDLE_OWNER, ndb->lifetime_generation);
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db,
        SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_PRIVATECACHE,
        NULL);
    /* A rollback journal EXCLUSIVE lock can block this reader, including
     * when held by the primary handle itself. Bound the wait under stream locks. */
    if (rc == SQLITE_OK)
        rc = sqlite3_busy_timeout(db, 25);
    if (rc == SQLITE_OK && mesh_pairing_prove_reader(ndb, db))
        ndb->pairing_ro_db = db;
    else {
        LOG_WARN("mesh_pairing", "could not bind committed pairing reader (SQLite rc=%d)",
                 rc == SQLITE_OK ? sqlite3_errcode(db) : rc);
        sqlite3_close(db);
    }
    db_lifetime_scope_leave(&scope);
}

bool db_mesh_pairing_find_live_noise_committed(struct node_db *ndb,
    const uint8_t key[32], int64_t now, struct db_mesh_pairing *out)
{
    struct db_lifetime_scope scope;
    db_lifetime_scope_enter(&scope, "node_db.pairing_reader",
                            DB_LIFETIME_HANDLE_OWNER, ndb->lifetime_generation);
    /* The SELECT finalizes on every exit, releasing its read snapshot. */
    bool ok = mesh_pairing_find_live_noise(ndb->pairing_ro_db, key, now, out);
    db_lifetime_scope_leave(&scope);
    return ok;
}

static bool mesh_pairing_relay_read(sqlite3_stmt *st, uint64_t generation,
    struct mesh_pairing_relay_credential *credential)
{
    if (sqlite3_column_type(st, 13) != SQLITE_TEXT ||
        sqlite3_column_bytes(st, 13) != MESH_PAIRING_ID_HEX ||
        sqlite3_column_type(st, 14) != SQLITE_BLOB ||
        sqlite3_column_bytes(st, 14) != sizeof(credential->secret))
        return false;
    AR_READ_STR(st, 13, credential->pairing_id, sizeof(credential->pairing_id));
    AR_READ_BLOB(st, 14, credential->secret, sizeof(credential->secret));
    credential->generation = generation;
    return zcl_is_lower_hex(credential->pairing_id, MESH_PAIRING_ID_HEX) &&
           zcl_bytes_any_set(credential->secret, sizeof(credential->secret));
}

static bool mesh_pairing_relay_load_committed(struct node_db *ndb, const uint8_t peer[32],
    int64_t now, struct db_mesh_pairing *row,
    struct mesh_pairing_relay_credential *credential)
{
    sqlite3_stmt *st = NULL;
    AR_PREPARE_BOOL(ndb, st,
        "SELECT " MESH_PAIRING_COLS ",relay_e2e_pairing_id,relay_e2e_secret "
        "FROM mesh_pairings WHERE peer_noise_pubkey=? AND revoked_at=0 AND expires_at>? LIMIT 2");
    bool ok = AR_BIND_BLOB(st, 1, peer, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 2, now) == SQLITE_OK &&
        ar_step_checked(st, "find relay pairing", NULL) == ZCL_STEP_ROW &&
        db_mesh_pairing_read_row(row, st) &&
        mesh_pairing_relay_read(st, row->revocation_generation, credential) &&
        ar_step_checked(st, "check unique relay pairing", NULL) == ZCL_STEP_DONE;
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

int db_mesh_pairing_relay_load_committed(struct node_db *ndb,
    const uint8_t peer[32], int64_t now, struct db_mesh_pairing *row,
    struct mesh_pairing_relay_credential *credential)
{
    if (!credential)
        return 0;
    memory_cleanse(credential, sizeof(*credential));
    if (!ndb || !ndb->open || !peer || !row || now <= 0)
        return 0;
    sqlite3_mutex *mutex = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(mutex);
    int rc = 0;
    if (!sqlite3_get_autocommit(ndb->db))
        rc = -1;
    else if (mesh_pairing_relay_load_committed(ndb, peer, now, row, credential))
        rc = 1;
    sqlite3_mutex_leave(mutex);
    if (rc <= 0)
        memory_cleanse(credential, sizeof(*credential));
    return rc;
}

bool db_mesh_pairing_relay_load(struct node_db *ndb, const uint8_t peer[32],
    int64_t now, struct db_mesh_pairing *row,
    struct mesh_pairing_relay_credential *credential)
{
    return db_mesh_pairing_relay_load_committed(ndb, peer, now, row, credential) > 0;
}

static bool mesh_pairing_relay_save(struct node_db *ndb, struct db_mesh_pairing *row,
    const struct mesh_pairing_relay_credential *credential)
{
    sqlite3_stmt *st = NULL;
    struct ar_callbacks callbacks = mesh_pairing_save_callbacks(ndb);
    AR_BEGIN_SAVE(&callbacks, "mesh_pairing", row, db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_pairings SET relay_e2e_pairing_id=?1,relay_e2e_secret=?2,"
        "revocation_generation=?3 WHERE pairing_id=?4 AND revoked_at=0 AND "
        "revocation_generation=?5 AND (revocation_generation<?3 OR "
        "(relay_e2e_secret IS NULL AND relay_e2e_pairing_id IS NULL)) RETURNING pairing_id");
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    mesh_pairing_write_begin(ndb);
    bool ok = AR_BIND_TEXT(st, 1, credential->pairing_id) == SQLITE_OK &&
        AR_BIND_BLOB(st, 2, credential->secret, sizeof(credential->secret)) == SQLITE_OK &&
        AR_BIND_INT(st, 3, (int64_t)credential->generation) == SQLITE_OK &&
        AR_BIND_TEXT(st, 4, row->pairing_id) == SQLITE_OK &&
        AR_BIND_INT(st, 5, (int64_t)row->revocation_generation) == SQLITE_OK &&
        ar_step_checked(st, "save relay credential", NULL) == ZCL_STEP_ROW &&
        ar_step_checked(st, "finish relay credential", NULL) == ZCL_STEP_DONE;
    ok = sqlite3_finalize(st) == SQLITE_OK && ok;
    mesh_pairing_mutation_end();
    sqlite3_mutex_leave(lock);
    if (ok)
        row->revocation_generation = credential->generation;
    AR_FINISH_SAVE(&callbacks, row, ok);
}

static bool mesh_pairing_relay_install_tx(struct node_db *ndb, struct db_mesh_pairing *row,
    const struct mesh_pairing_relay_credential *credential)
{
    struct db_mesh_pairing existing;
    if (!db_mesh_pairing_find(ndb, row->pairing_id, &existing))
        return db_mesh_pairing_insert(ndb, row) && mesh_pairing_relay_save(ndb, row, credential);
    if (existing.revoked_at || existing.auth_mode != row->auth_mode ||
        existing.capability_mask != row->capability_mask ||
        credential->generation <= existing.revocation_generation)
        return false;
    return db_mesh_pairing_renew(ndb, &existing, row->expires_at, row->peer_endpoint, row) &&
        mesh_pairing_relay_save(ndb, row, credential);
}

bool db_mesh_pairing_relay_install(struct node_db *ndb, struct db_mesh_pairing *row,
    const struct mesh_pairing_relay_credential *credential)
{
    if (!ndb || !ndb->open || !row || !credential || credential->generation > INT64_MAX ||
        !zcl_is_lower_hex(credential->pairing_id, MESH_PAIRING_ID_HEX) ||
        !zcl_bytes_any_set(credential->secret, sizeof(credential->secret)))
        return false;
    sqlite3_mutex *mutex = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(mutex);
    g_mesh_pairing_defer_change = true;
    bool ok = false;
    if (sqlite3_get_autocommit(ndb->db) && node_db_begin_immediate(ndb)) {
        ok = mesh_pairing_relay_install_tx(ndb, row, credential) && node_db_commit(ndb);
        if (!ok && !node_db_rollback(ndb))
            LOG_ERROR("mesh_pairing", "relay credential install: rollback failed");
    }
    sqlite3_mutex_leave(mutex);
    g_mesh_pairing_defer_change = false;
    if (ok)
        mesh_pairing_notify_change(ndb, row);
    return ok;
}

int64_t db_mesh_pairing_committed_noise_expiry(struct node_db *ndb,
                                               const uint8_t key[32], int64_t now)
{
    if (!ndb || !ndb->open || !ndb->db)
        return -1;
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    struct db_mesh_pairing row;
    int64_t expiry = -1;
    if (sqlite3_get_autocommit(ndb->db))
        expiry = db_mesh_pairing_find_live_noise(ndb, key, now, &row)
            ? row.expires_at : 0;
    sqlite3_mutex_leave(lock);
    return expiry;
}

bool db_mesh_pairing_noise_allows(struct node_db *ndb, const uint8_t key[32],
                                  int64_t now, uint64_t capability)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !key || now <= 0 || !capability ||
        (capability & ~MESH_PAIRING_CAP_KNOWN) != 0)
        return false;
    AR_PREPARE_BOOL(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings "
        "WHERE peer_noise_pubkey=? AND revoked_at=0 AND expires_at>? "
        "AND ((capability_mask | owner_capabilities) & ?3)=?3 LIMIT 1");
    struct db_mesh_pairing row;
    bool allowed = AR_BIND_BLOB(st, 1, key, 32) == SQLITE_OK &&
                   AR_BIND_INT(st, 2, now) == SQLITE_OK &&
                   AR_BIND_INT(st, 3, capability) == SQLITE_OK &&
                   ar_step_checked(st, "check Noise capability", NULL) == ZCL_STEP_ROW &&
                   db_mesh_pairing_read_row(&row, st) &&
                   mesh_pairing_allows(&row, capability, now);
    return sqlite3_finalize(st) == SQLITE_OK && allowed;
}

bool db_mesh_pairing_next_endpoint(struct node_db *ndb, const char *after,
                                    int64_t now, struct db_mesh_pairing *out)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !after || !out || now <= 0)
        return false;
    AR_QUERY_ONE_BOOL(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings "
        "WHERE peer_endpoint<>'' AND revoked_at=0 AND expires_at>? "
        "AND pairing_id>? ORDER BY pairing_id LIMIT 1",
        AR_BIND_INT(st, 1, now); AR_BIND_TEXT(st, 2, after),
        if (!db_mesh_pairing_read_row(out, st)) {
            AR_FINALIZE(st);
            LOG_FAIL("mesh_pairing", "next endpoint: invalid stored authority");
        });
}

int db_mesh_pairing_list(struct node_db *ndb, struct db_mesh_pairing *out,
                         size_t max)
{
    return db_mesh_pairing_list_after(ndb, out, max, 0);
}

int db_mesh_pairing_list_after(struct node_db *ndb, struct db_mesh_pairing *out,
                               size_t max, size_t skip)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !out || max == 0)
        return 0;
    AR_QUERY_LIST(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings "
        "ORDER BY paired_at,pairing_id LIMIT ? OFFSET ?",
        out, max,
        do {
            AR_BIND_INT(st, 1, (int64_t)max);
            AR_BIND_INT(st, 2, (int64_t)skip);
        } while (0),
        if (!db_mesh_pairing_read_row(&out[count], st)) continue);
}

static int mesh_pairing_read_page(sqlite3_stmt *st, int status,
                                  struct db_mesh_pairing *out, size_t max)
{
    if (status != SQLITE_OK) {
        LOG_ERROR("mesh_pairing", "checked list: bind failed: %d", status);
        AR_FINALIZE(st);
        return -1;
    }
    int count = 0;
    while ((status = AR_STEP_ROW_READONLY(st)) == SQLITE_ROW && (size_t)count < max) {
        if (!db_mesh_pairing_read_row(&out[count], st))
            break;
        count++;
    }
    int finalized = sqlite3_finalize(st);
    if (status != SQLITE_DONE || finalized != SQLITE_OK) {
        LOG_ERROR("mesh_pairing", "checked list: step=%d finalize=%d", status, finalized);
        return -1;
    }
    return count;
}

int db_mesh_pairing_list_after_checked(
    struct node_db *ndb, struct db_mesh_pairing *out, size_t max, size_t skip)
{
    if (!ndb || !ndb->open || !out || max == 0 || max > INT_MAX ||
        (uint64_t)skip > (uint64_t)INT64_MAX) {
        LOG_ERROR("mesh_pairing", "checked list: bad arguments");
        return -1;
    }
    sqlite3_stmt *st = NULL;
    AR_PREPARE_RET(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings "
        "ORDER BY paired_at,pairing_id LIMIT ? OFFSET ?", -1);
    int status = sqlite3_bind_int64(st, 1, (int64_t)max);
    if (status == SQLITE_OK)
        status = sqlite3_bind_int64(st, 2, (int64_t)skip);
    return mesh_pairing_read_page(st, status, out, max);
}

int db_mesh_pairing_list_live_checked(struct node_db *ndb, struct db_mesh_pairing *out,
                                      size_t max, uint64_t capability, int64_t now)
{
    if (!ndb || !ndb->open || !out || max == 0 || max > INT_MAX || now <= 0 ||
        !capability || (capability & ~MESH_PAIRING_CAP_KNOWN)) {
        LOG_ERROR("mesh_pairing", "live list: bad arguments");
        return -1;
    }
    sqlite3_stmt *st = NULL;
    AR_PREPARE_RET(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings "
        "WHERE revoked_at=0 AND expires_at>?1 "
        "AND (capability_mask & ?2)=?2 "
        "ORDER BY paired_at,pairing_id LIMIT ?3", -1);
    int status = sqlite3_bind_int64(st, 1, now);
    if (status == SQLITE_OK)
        status = sqlite3_bind_int64(st, 2, (int64_t)capability);
    if (status == SQLITE_OK)
        status = sqlite3_bind_int64(st, 3, (int64_t)max);
    return mesh_pairing_read_page(st, status, out, max);
}

bool db_mesh_pairing_count_states(struct node_db *ndb, int64_t now,
                                  struct db_mesh_pairing_counts *out)
{
    if (!ndb || !ndb->open || now <= 0 || !out)
        LOG_FAIL("mesh_pairing", "count_states: bad args");
    memset(out, 0, sizeof(*out));
    sqlite3_stmt *st = NULL;
    AR_PREPARE_RET(ndb, st,
        "SELECT COUNT(*),"
        "COALESCE(SUM(CASE WHEN revoked_at=0 AND expires_at>? "
        "THEN 1 ELSE 0 END),0),"
        "COALESCE(SUM(CASE WHEN revoked_at=0 AND expires_at<=? "
        "THEN 1 ELSE 0 END),0),"
        "COALESCE(SUM(CASE WHEN revoked_at!=0 THEN 1 ELSE 0 END),0) "
        "FROM mesh_pairings", false);
    AR_BIND_INT(st, 1, now);
    AR_BIND_INT(st, 2, now);
    if (!AR_STEP_ROW(st)) {
        AR_FINALIZE(st);
        LOG_FAIL("mesh_pairing", "count_states: query returned no row");
    }
    out->total = AR_COL_INT(st, 0);
    out->active = AR_COL_INT(st, 1);
    out->expired = AR_COL_INT(st, 2);
    out->revoked = AR_COL_INT(st, 3);
    AR_FINALIZE(st);
    return out->total >= 0 && out->active >= 0 && out->expired >= 0 &&
           out->revoked >= 0 &&
           out->total == out->active + out->expired + out->revoked;
}

bool db_mesh_pairing_delete(struct node_db *ndb, const char *pairing_id)
{
    struct db_mesh_pairing row;
    if (!db_mesh_pairing_find(ndb, pairing_id, &row))
        LOG_FAIL("mesh_pairing", "delete: could not load pairing");
    sqlite3_stmt *st = NULL;
    struct ar_callbacks callbacks = mesh_pairing_save_callbacks(ndb);
    AR_BEGIN_SAVE(&callbacks, "mesh_pairing", &row,
                  db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st, "DELETE FROM mesh_pairings WHERE pairing_id=? RETURNING pairing_id");
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    mesh_pairing_write_begin(ndb);
    bool ok = AR_BIND_TEXT(st, 1, row.pairing_id) == SQLITE_OK &&
              ar_step_checked(st, "delete pairing", NULL) == ZCL_STEP_ROW &&
              ar_step_checked(st, "finish pairing delete", NULL) == ZCL_STEP_DONE;
    ok = sqlite3_finalize(st) == SQLITE_OK && ok;
    mesh_pairing_mutation_end();
    sqlite3_mutex_leave(lock);
    AR_FINISH_SAVE(&callbacks, &row, ok);
}

bool db_mesh_pairing_revoke(struct node_db *ndb, const char *pairing_id,
                            int64_t revoked_at)
{
    struct db_mesh_pairing row;
    if (!ndb || !ndb->open || !pairing_id || revoked_at <= 0 ||
        !db_mesh_pairing_find(ndb, pairing_id, &row))
        LOG_FAIL("mesh_pairing", "Could not revoke device access. Check that storage is open, the pairing exists, and the revocation time is greater than zero.");
    if (row.revoked_at != 0)
        return true;
    if (revoked_at < row.paired_at ||
        row.revocation_generation == INT64_MAX)
        LOG_FAIL("mesh_pairing", "Could not revoke device access. The revocation time must be at or after pairing, and the revocation counter must have room to increase.");
    uint64_t prior_generation = row.revocation_generation;
    row.revoked_at = revoked_at;
    row.revocation_generation++;
    sqlite3_stmt *st = NULL;
    struct ar_callbacks callbacks = mesh_pairing_save_callbacks(ndb);
    AR_BEGIN_SAVE(&callbacks, "mesh_pairing", &row,
                  db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_pairings SET revoked_at=?,revocation_generation=?,relay_e2e_secret=NULL "
        "WHERE pairing_id=? AND revoked_at=0 AND revocation_generation=? "
        "RETURNING pairing_id");
    AR_BIND_INT(st, 1, row.revoked_at);
    AR_BIND_INT(st, 2, (int64_t)row.revocation_generation);
    AR_BIND_TEXT(st, 3, row.pairing_id);
    AR_BIND_INT(st, 4, (int64_t)prior_generation);
    struct net_pairing_state *bandwidth = db_mesh_pairing_bandwidth_state();
    zcl_mutex_lock(&bandwidth->lock);
    bandwidth->revocations++;
    atomic_fetch_add(&bandwidth->revision, 1);
    zcl_mutex_unlock(&bandwidth->lock);
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    mesh_pairing_write_begin(ndb);
    bool ok = ar_step_checked(st, "revoke pairing", NULL) == ZCL_STEP_ROW &&
              ar_step_checked(st, "finish pairing revoke", NULL) == ZCL_STEP_DONE;
    ok = sqlite3_finalize(st) == SQLITE_OK && ok;
    mesh_pairing_mutation_end();
    sqlite3_mutex_leave(lock);
    /* Invalidate any lease resolved during the write, including on rollback.
     * In an outer transaction the committed lookup already defers until the
     * transaction ends. The after-commit hook also advances the revision. */
    zcl_mutex_lock(&bandwidth->lock);
    atomic_fetch_add(&bandwidth->revision, 1);
    bandwidth->revocations--;
    zcl_mutex_unlock(&bandwidth->lock);
    AR_FINISH_SAVE(&callbacks, &row, ok);
}

static bool mesh_pairing_renew_save(struct node_db *ndb,
                                    const struct db_mesh_pairing *before,
                                    struct db_mesh_pairing *next)
{
    sqlite3_stmt *st = NULL;
    struct ar_callbacks callbacks = mesh_pairing_save_callbacks(ndb);
    AR_BEGIN_SAVE(&callbacks, "mesh_pairing", next, db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_pairings SET expires_at=?1,peer_endpoint=?2 "
        "WHERE pairing_id=?3 AND revoked_at=0 AND expires_at=?4 AND peer_endpoint=?5 "
        "AND revocation_generation=?6 "
        "RETURNING pairing_id");
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    mesh_pairing_write_begin(ndb);
    bool saved = AR_BIND_INT(st, 1, next->expires_at) == SQLITE_OK &&
                 AR_BIND_TEXT(st, 2, next->peer_endpoint) == SQLITE_OK &&
                 AR_BIND_TEXT(st, 3, before->pairing_id) == SQLITE_OK &&
                 AR_BIND_INT(st, 4, before->expires_at) == SQLITE_OK &&
                 AR_BIND_TEXT(st, 5, before->peer_endpoint) == SQLITE_OK &&
                 AR_BIND_INT(st, 6, (int64_t)before->revocation_generation) == SQLITE_OK &&
                 ar_step_checked(st, "mesh_pairing renew", NULL) == ZCL_STEP_ROW &&
                 ar_step_checked(st, "mesh_pairing renew end", NULL) == ZCL_STEP_DONE;
    saved = sqlite3_finalize(st) == SQLITE_OK && saved;
    mesh_pairing_mutation_end();
    sqlite3_mutex_leave(lock);
    AR_FINISH_SAVE(&callbacks, next, saved);
}

bool db_mesh_pairing_renew(struct node_db *ndb, const struct db_mesh_pairing *before,
                           int64_t expires_at, const char *endpoint,
                           struct db_mesh_pairing *out)
{
    if (!ndb || !ndb->open || !before || !out || before->revoked_at != 0)
        LOG_FAIL("mesh_pairing", "renew: missing or revoked pairing");
    struct db_mesh_pairing next = *before;
    if (expires_at > next.expires_at)
        next.expires_at = expires_at;
    if (endpoint && *endpoint) {
        size_t size = strlen(endpoint);
        if (size >= sizeof(next.peer_endpoint))
            LOG_FAIL("mesh_pairing", "renew: endpoint exceeds bound");
        memcpy(next.peer_endpoint, endpoint, size + 1);
    }
    if ((next.expires_at != before->expires_at ||
         strcmp(next.peer_endpoint, before->peer_endpoint) != 0) &&
        !mesh_pairing_renew_save(ndb, before, &next))
        LOG_FAIL("mesh_pairing", "renew: ActiveRecord compare-and-save failed");
    *out = next;
    return true;
}

bool db_mesh_pairing_extend(struct node_db *ndb, const char *pairing_id,
                            int64_t expires_at)
{
    struct db_mesh_pairing row;
    if (!db_mesh_pairing_find(ndb, pairing_id, &row) || expires_at <= row.expires_at)
        LOG_FAIL("mesh_pairing", "extend: pairing missing or expiry not later");
    return db_mesh_pairing_renew(ndb, &row, expires_at, NULL, &row);
}

bool mesh_pairing_allows(const struct db_mesh_pairing *row,
                         uint64_t required_capability, int64_t now)
{
    if (!row || required_capability == 0 ||
        (required_capability & ~MESH_PAIRING_CAP_KNOWN) != 0 || now <= 0)
        return false;
    return row->revoked_at == 0 && now < row->expires_at &&
           (row->capability_mask & required_capability) ==
               required_capability;
}

static struct ar_callbacks mesh_pair_invite_callbacks;

static bool mesh_pair_invite_validate(const struct db_mesh_pair_invite *invite,
                                      struct ar_errors *errors)
{
    ar_errors_clear(errors);
    validates_custom(errors, zcl_bytes_any_set(invite->owner_pubkey, 32),
                     "owner_pubkey", "must be a non-zero public key");
    validates_custom(errors,
                      mesh_pairing_owner_mask_valid(invite->capability_mask),
                      "capability_mask", "contains an unavailable owner capability");
    validates_custom(errors, invite->created_at > 0 &&
                     invite->expires_at > invite->created_at,
                     "expires_at", "must be after creation");
    return !ar_errors_any(errors);
}

static bool mesh_pair_invite_save(struct node_db *ndb,
                                  const struct db_mesh_pair_invite *invite)
{
    sqlite3_stmt *st = NULL;
    AR_ADHOC_SAVE(ndb, st,
        "INSERT INTO mesh_pair_invites(invite_hash,owner_pubkey,capability_mask,"
        "created_at,expires_at,owner_capabilities) VALUES(?,?,?,?,?,?)",
        &mesh_pair_invite_callbacks, "mesh_pair_invite", invite,
        mesh_pair_invite_validate,
        AR_BIND_BLOB(st, 1, invite->invite_hash, 32);
        AR_BIND_BLOB(st, 2, invite->owner_pubkey, 32);
        AR_BIND_INT(st, 3, MESH_PAIRING_CAP_STATUS_READ);
        AR_BIND_INT(st, 4, invite->created_at);
        AR_BIND_INT(st, 5, invite->expires_at);
        AR_BIND_INT(st, 6, invite->capability_mask & ~MESH_PAIRING_CAP_STATUS_READ));
}

bool db_mesh_pair_invite_insert(struct node_db *ndb,
                                const struct db_mesh_pair_invite *invite)
{
    if (!ndb || !ndb->open || !invite)
        LOG_FAIL("mesh_pairing", "invite insert: bad args");
    sqlite3_mutex *mutex = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(mutex);
    bool ok = sqlite3_get_autocommit(ndb->db) && mesh_pair_invite_save(ndb, invite);
    sqlite3_mutex_leave(mutex);
    return ok;
}

struct mesh_pair_invite_claim {
    const uint8_t *hash;
    int64_t now;
};

static bool mesh_pair_invite_claim_validate(const struct mesh_pair_invite_claim *claim,
                                            struct ar_errors *errors)
{
    ar_errors_clear(errors);
    validates_custom(errors, claim->hash && claim->now > 0,
                     "claim", "requires an invite hash and a valid time");
    return !ar_errors_any(errors);
}

static bool mesh_pair_invite_read_grant(sqlite3_stmt *st, struct db_mesh_pairing *row)
{
    if (sqlite3_column_type(st, 0) != SQLITE_BLOB ||
        sqlite3_column_bytes(st, 0) != 32 ||
        sqlite3_column_type(st, 1) != SQLITE_INTEGER ||
        AR_COL_INT(st, 1) != MESH_PAIRING_CAP_STATUS_READ ||
        sqlite3_column_type(st, 2) != SQLITE_INTEGER)
        return false;
    int64_t options = AR_COL_INT(st, 2);
    if (options < 0 ||
        (options & ~(int64_t)(MESH_PAIRING_CAP_TUNNEL |
                              MESH_PAIRING_CAP_PRIVATE_OBJECT |
                              MESH_PAIRING_CAP_COMPILE)) != 0)
        return false;
    AR_READ_BLOB(st, 0, row->peer_master_pubkey, 32);
    row->capability_mask = MESH_PAIRING_CAP_STATUS_READ | (uint64_t)options;
    return true;
}

static bool mesh_pair_invite_consume(struct node_db *ndb,
                                     const uint8_t invite_hash[32],
                                     struct db_mesh_pairing *row)
{
    sqlite3_stmt *st = NULL;
    struct mesh_pair_invite_claim claim = {.hash = invite_hash, .now = row->paired_at};
    static struct ar_callbacks callbacks;
    AR_BEGIN_SAVE(&callbacks, "mesh_pair_invite_claim", &claim,
                  mesh_pair_invite_claim_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_pair_invites SET consumed_at=?1 "
        "WHERE invite_hash=?2 AND consumed_at=0 AND expires_at>?1 "
        "AND created_at<=?1 RETURNING owner_pubkey,capability_mask,owner_capabilities");
    bool ok = AR_BIND_INT(st, 1, claim.now) == SQLITE_OK &&
              AR_BIND_BLOB(st, 2, claim.hash, 32) == SQLITE_OK &&
              ar_step_checked(st, "mesh invite consume", NULL) == ZCL_STEP_ROW &&
              mesh_pair_invite_read_grant(st, row) &&
              ar_step_checked(st, "mesh invite consume end", NULL) == ZCL_STEP_DONE &&
              sqlite3_changes(ndb->db) == 1;
    ok = sqlite3_finalize(st) == SQLITE_OK && ok;
    AR_FINISH_SAVE(&callbacks, &claim, ok);
}

static bool mesh_pair_invite_accept_transaction(struct node_db *ndb,
                                                const uint8_t invite_hash[32],
                                                struct db_mesh_pairing *row, bool renew,
                                                struct mesh_pairing_relay_credential *credential)
{
    if (!sqlite3_get_autocommit(ndb->db) || !node_db_begin_immediate(ndb))
        LOG_FAIL("mesh_pairing", "invite accept: cannot begin transaction");
    bool ok = mesh_pair_invite_consume(ndb, invite_hash, row) &&
        mesh_pairing_id_derive(row->network_genesis, row->peer_master_pubkey,
                              row->peer_noise_pubkey, row->pairing_id);
    struct db_mesh_pairing existing;
    if (ok && db_mesh_pairing_find(ndb, row->pairing_id, &existing)) {
        ok = renew && existing.revoked_at == 0 && existing.revocation_generation < INT64_MAX;
        if (ok)
            credential->generation = existing.revocation_generation + 1;
    }
    if (ok) {
        memcpy(credential->pairing_id, row->pairing_id, sizeof(credential->pairing_id));
        ok = rng_host_fill(credential->secret, sizeof(credential->secret)) &&
            zcl_bytes_any_set(credential->secret, sizeof(credential->secret)) &&
            mesh_pairing_relay_install_tx(ndb, row, credential);
    }
    if (ok && node_db_commit(ndb))
        return true;
    if (!node_db_rollback(ndb))
        LOG_FAIL("mesh_pairing", "invite accept: rollback failed");
    return false;
}

bool db_mesh_pair_invite_accept(struct node_db *ndb,
                                const uint8_t invite_hash[32],
                                struct db_mesh_pairing *row, bool renew,
                                struct mesh_pairing_relay_credential *credential)
{
    if (!ndb || !ndb->open || !invite_hash || !row ||
        row->auth_mode != MESH_PAIR_AUTH_OWNER_KEY)
        LOG_FAIL("mesh_pairing", "invite accept: bad args");
    sqlite3_mutex *mutex = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(mutex);
    g_mesh_pairing_defer_change = true;
    memset(credential, 0, sizeof(*credential));
    bool ok = mesh_pair_invite_accept_transaction(ndb, invite_hash, row, renew, credential);
    if (!ok)
        memory_cleanse(credential, sizeof(*credential));
    sqlite3_mutex_leave(mutex);
    g_mesh_pairing_defer_change = false;
    if (ok)
        mesh_pairing_notify_change(ndb, row);
    return ok;
}
