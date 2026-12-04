/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: ActiveRecord persistence for local machine pairing authority. */

#include "models/mesh_pairing.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/path_util.h"

#include <limits.h>
#include <string.h>

DEFINE_MODEL_CALLBACKS(mesh_pairing)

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

DEFINE_MODEL_BEFORE_VALIDATE_READY(mesh_pairing,
                                   mesh_pairing_before_validate)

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
    validates_custom(errors, row->delegation_sequence > 0 &&
                     row->delegation_sequence <= (uint64_t)INT64_MAX,
                     "delegation_sequence", "must be a positive int64");
    validates_custom(errors, row->paired_at > 0, "paired_at",
                     "must be positive");
    validates_custom(errors, row->expires_at > row->paired_at, "expires_at",
                     "must be after pairing");
    validates_custom(errors,
                     (row->revoked_at == 0 &&
                      row->revocation_generation == 0) ||
                     (row->revoked_at >= row->paired_at &&
                      row->revocation_generation > 0),
                     "revocation", "timestamp and generation disagree");
    return !ar_errors_any(errors);
}

bool db_mesh_pairing_insert(struct node_db *ndb,
                            const struct db_mesh_pairing *row)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !row)
        LOG_FAIL("mesh_pairing", "insert: bad args");
    AR_ADHOC_SAVE(ndb, st,
        "INSERT INTO mesh_pairings(pairing_id,network_genesis,"
        "peer_master_pubkey,peer_noise_pubkey,capability_mask,"
        "delegation_sequence,paired_at,expires_at,revoked_at,"
        "revocation_generation) VALUES(?,?,?,?,?,?,?,?,?,?)",
        mesh_pairing_callbacks_ready(), "mesh_pairing", row,
        db_mesh_pairing_validate,
        AR_BIND_TEXT(st, 1, row->pairing_id);
        AR_BIND_BLOB(st, 2, row->network_genesis, 32);
        AR_BIND_BLOB(st, 3, row->peer_master_pubkey, 32);
        AR_BIND_BLOB(st, 4, row->peer_noise_pubkey, 32);
        AR_BIND_INT(st, 5, (int64_t)row->capability_mask);
        AR_BIND_INT(st, 6, (int64_t)row->delegation_sequence);
        AR_BIND_INT(st, 7, row->paired_at);
        AR_BIND_INT(st, 8, row->expires_at);
        AR_BIND_INT(st, 9, row->revoked_at);
        AR_BIND_INT(st, 10, (int64_t)row->revocation_generation));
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
    for (int column = 4; column <= 9; column++)
        if (sqlite3_column_type(st, column) != SQLITE_INTEGER ||
            sqlite3_column_int64(st, column) < 0)
            LOG_FAIL("mesh_pairing", "read: malformed integer column %d", column);
    return true;
}

static bool mesh_pairing_read(struct db_mesh_pairing *published, sqlite3_stmt *st)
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
    struct ar_errors errors;
    if (!db_mesh_pairing_validate(out, &errors))
        LOG_FAIL("mesh_pairing", "read: invalid pairing authority");
    *published = decoded;
    return true;
}

#define MESH_PAIRING_COLS \
    "pairing_id,network_genesis,peer_master_pubkey,peer_noise_pubkey," \
    "capability_mask,delegation_sequence,paired_at,expires_at,revoked_at," \
    "revocation_generation"

bool db_mesh_pairing_find(struct node_db *ndb, const char *pairing_id,
                          struct db_mesh_pairing *out)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !pairing_id || !out)
        return false;
    AR_QUERY_ONE_BOOL(ndb, st,
        "SELECT " MESH_PAIRING_COLS " FROM mesh_pairings WHERE pairing_id=?",
        AR_BIND_TEXT(st, 1, pairing_id),
        if (!mesh_pairing_read(out, st)) {
            AR_FINALIZE(st);
            LOG_FAIL("mesh_pairing", "find: malformed stored pairing authority");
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
        if (!mesh_pairing_read(&out[count], st)) continue);
}

static bool mesh_pairing_read_checked(struct db_mesh_pairing *out,
                                      sqlite3_stmt *st)
{
    if (sqlite3_column_type(st, 0) != SQLITE_TEXT)
        LOG_FAIL("mesh_pairing", "checked read: pairing ID is not text");
    const char *id = (const char *)sqlite3_column_text(st, 0);
    if (!id || sqlite3_column_bytes(st, 0) != MESH_PAIRING_ID_HEX ||
        !zcl_is_lower_hex(id, MESH_PAIRING_ID_HEX))
        LOG_FAIL("mesh_pairing", "checked read: malformed pairing ID");

    struct db_mesh_pairing row = {0};
    memcpy(row.pairing_id, id, MESH_PAIRING_ID_HEX);
    uint8_t *blobs[] = {
        row.network_genesis, row.peer_master_pubkey, row.peer_noise_pubkey
    };
    for (int col = 1; col <= 3; col++) {
        if (sqlite3_column_type(st, col) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, col) != 32)
            LOG_FAIL("mesh_pairing", "checked read: malformed blob column %d", col);
        const void *data = sqlite3_column_blob(st, col);
        if (!data)
            LOG_FAIL("mesh_pairing", "checked read: missing blob column %d", col);
        memcpy(blobs[col - 1], data, 32);
    }
    /* The table DDL makes all six integer columns NOT NULL, including the
     * revocation columns whose zero defaults must not be invented for NULL. */
    for (int col = 4; col <= 9; col++)
        if (sqlite3_column_type(st, col) != SQLITE_INTEGER)
            LOG_FAIL("mesh_pairing", "checked read: malformed integer column %d", col);
    row.capability_mask = (uint64_t)sqlite3_column_int64(st, 4);
    row.delegation_sequence = (uint64_t)sqlite3_column_int64(st, 5);
    row.paired_at = sqlite3_column_int64(st, 6);
    row.expires_at = sqlite3_column_int64(st, 7);
    row.revoked_at = sqlite3_column_int64(st, 8);
    row.revocation_generation = (uint64_t)sqlite3_column_int64(st, 9);
    *out = row;
    return true;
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
    if (status != SQLITE_OK) {
        LOG_ERROR("mesh_pairing", "checked list: bind failed: %d", status);
        AR_FINALIZE(st);
        return -1;
    }
    int count = 0;
    while ((status = AR_STEP_ROW_READONLY(st)) == SQLITE_ROW && (size_t)count < max) {
        if (!mesh_pairing_read_checked(&out[count], st))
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
        row.revocation_generation == UINT64_MAX)
        LOG_FAIL("mesh_pairing", "Could not revoke device access. The revocation time must be at or after pairing, and the revocation counter must have room to increase.");
    uint64_t prior_generation = row.revocation_generation;
    row.revoked_at = revoked_at;
    row.revocation_generation++;
    sqlite3_stmt *st = NULL;
    AR_BEGIN_SAVE(mesh_pairing_callbacks_ready(), "mesh_pairing", &row,
                  db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_pairings SET revoked_at=?,revocation_generation=? "
        "WHERE pairing_id=? AND revoked_at=0 AND revocation_generation=? "
        "RETURNING pairing_id");
    AR_BIND_INT(st, 1, row.revoked_at);
    AR_BIND_INT(st, 2, (int64_t)row.revocation_generation);
    AR_BIND_TEXT(st, 3, row.pairing_id);
    AR_BIND_INT(st, 4, (int64_t)prior_generation);
    bool ok = AR_STEP_ROW(st);
    AR_FINALIZE(st);
    AR_FINISH_SAVE(mesh_pairing_callbacks_ready(), &row, ok);
}

bool db_mesh_pairing_extend(struct node_db *ndb, const char *pairing_id,
                            int64_t expires_at)
{
    struct db_mesh_pairing row;
    if (!ndb || !ndb->open || !pairing_id ||
        !db_mesh_pairing_find(ndb, pairing_id, &row))
        LOG_FAIL("mesh_pairing", "extend: pairing not found or bad args");
    if (row.revoked_at != 0 || expires_at <= row.expires_at)
        LOG_FAIL("mesh_pairing",
                 "extend: revoked row or expiry %lld not after %lld",
                 (long long)expires_at, (long long)row.expires_at);
    int64_t prior_expires_at = row.expires_at;
    row.expires_at = expires_at;
    sqlite3_stmt *st = NULL;
    AR_BEGIN_SAVE(mesh_pairing_callbacks_ready(), "mesh_pairing", &row,
                  db_mesh_pairing_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_pairings SET expires_at=? "
        "WHERE pairing_id=? AND revoked_at=0 AND expires_at=? "
        "RETURNING pairing_id");
    AR_BIND_INT(st, 1, row.expires_at);
    AR_BIND_TEXT(st, 2, row.pairing_id);
    AR_BIND_INT(st, 3, prior_expires_at);
    bool ok = ar_step_checked(st, "mesh_pairing extend", NULL) ==
              ZCL_STEP_ROW;
    AR_FINALIZE(st);
    AR_FINISH_SAVE(mesh_pairing_callbacks_ready(), &row, ok);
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
