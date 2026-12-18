/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: ActiveRecord persistence for private mesh object grants. */

#include "models/mesh_capability_grant.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"

#include <limits.h>
#include <string.h>

struct ar_callbacks *db_mesh_capability_grant_callbacks(void)
{
    static struct ar_callbacks callbacks;
    return &callbacks;
}

static bool capability_hex_id(const char *value)
{
    uint8_t decoded[32];
    const char *end = value ? memchr(value, 0, MESH_CAPABILITY_GRANT_ID_HEX + 1) : NULL;
    return end && end - value == MESH_CAPABILITY_GRANT_ID_HEX &&
           zcl_hex_decode_lower(value, decoded, sizeof(decoded));
}

static uint32_t capability_chunk_count(uint64_t object_size)
{
    return (uint32_t)(object_size /
                          MESH_CAPABILITY_GRANT_CHUNK_PAYLOAD_BYTES +
                      (object_size %
                           MESH_CAPABILITY_GRANT_CHUNK_PAYLOAD_BYTES != 0));
}

bool mesh_capability_grant_id_derive(
    const struct db_mesh_capability_grant *grant,
    char out[MESH_CAPABILITY_GRANT_ID_HEX + 1])
{
    if (!grant || !out || !capability_hex_id(grant->pairing_id))
        LOG_FAIL("mesh_capability", "Cannot create the file receive permission ID; provide the permission record, an output buffer, and a pairing ID of 64 lowercase hexadecimal characters");
    static const uint8_t domain[] =
        "zcl.mesh.capability.private-object-receive.v2";
    uint8_t fields[80];
    zcl_write_u32_le(fields, (uint32_t)grant->operation);
    zcl_write_u64_le(fields + 4, grant->object_size_bytes);
    zcl_write_u64_le(fields + 12, grant->ciphertext_size_bytes);
    zcl_write_u64_le(fields + 20, grant->storage_limit_bytes);
    zcl_write_u64_le(fields + 28, grant->transfer_limit_bytes);
    zcl_write_u32_le(fields + 36, grant->max_chunk_bytes);
    zcl_write_u32_le(fields + 40, grant->chunk_count);
    zcl_write_u32_le(fields + 44, grant->wall_limit_seconds);
    zcl_write_u64_le(fields + 48, grant->deny_mask);
    zcl_write_u64_le(fields + 56, (uint64_t)grant->issued_at);
    zcl_write_u64_le(fields + 64, (uint64_t)grant->not_before);
    zcl_write_u64_le(fields + 72, (uint64_t)grant->expires_at);
    struct sha3_256_ctx hash;
    uint8_t digest[32];
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain) - 1);
    sha3_256_write(&hash, (const uint8_t *)grant->pairing_id,
                   MESH_PAIRING_ID_HEX);
    sha3_256_write(&hash, grant->target_master_pubkey, 32);
    sha3_256_write(&hash, grant->target_noise_static, 32);
    sha3_256_write(&hash, grant->plaintext_root, 32);
    sha3_256_write(&hash, grant->ciphertext_root, 32);
    sha3_256_write(&hash, grant->nonce, 32);
    sha3_256_write(&hash, fields, sizeof(fields));
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

static bool capability_geometry_valid(
    const struct db_mesh_capability_grant *grant)
{
    if (grant->object_size_bytes == 0 ||
        grant->object_size_bytes > MESH_CAPABILITY_GRANT_MAX_OBJECT_BYTES)
        return false;
    uint32_t chunks = capability_chunk_count(grant->object_size_bytes);
    uint64_t ciphertext = grant->object_size_bytes +
        (uint64_t)chunks * MESH_CAPABILITY_GRANT_CHUNK_TAG_BYTES;
    return chunks > 0 && chunks <= MESH_CAPABILITY_GRANT_MAX_CHUNKS &&
           grant->max_chunk_bytes == MESH_CAPABILITY_GRANT_CHUNK_BYTES &&
           grant->chunk_count == chunks &&
           grant->ciphertext_size_bytes == ciphertext &&
           ciphertext <= MESH_CAPABILITY_GRANT_MAX_CIPHERTEXT_BYTES;
}

static bool capability_storage_bounded(
    const struct db_mesh_capability_grant *grant)
{
    bool storage_sum_ok = grant->ciphertext_size_bytes <=
        UINT64_MAX - grant->object_size_bytes;
    uint64_t required_storage = storage_sum_ok
        ? grant->ciphertext_size_bytes + grant->object_size_bytes
        : UINT64_MAX;
    return storage_sum_ok &&
        grant->storage_limit_bytes >= required_storage &&
        grant->storage_limit_bytes <= MESH_CAPABILITY_GRANT_MAX_STORAGE_BYTES;
}

static bool capability_validity_window_bounded(
    const struct db_mesh_capability_grant *grant)
{
    return grant->issued_at > 0 && grant->not_before >= grant->issued_at &&
        grant->expires_at > grant->not_before &&
        grant->expires_at - grant->issued_at <=
            MESH_CAPABILITY_GRANT_MAX_LIFETIME_SECONDS;
}

static bool capability_lifecycle_consistent(
    const struct db_mesh_capability_grant *grant)
{
    bool transfer_set = zcl_bytes_any_set(grant->transfer_id, 32);
    return (grant->claimed_at == 0 && !transfer_set &&
            grant->consumed_at == 0) ||
        (grant->claimed_at >= grant->not_before &&
         grant->claimed_at < grant->expires_at && transfer_set &&
         (grant->consumed_at == 0 ||
          (grant->consumed_at >= grant->claimed_at &&
           grant->consumed_at < grant->expires_at)));
}

static bool capability_revocation_consistent(
    const struct db_mesh_capability_grant *grant)
{
    return (grant->revoked_at == 0 &&
            grant->revocation_generation == 0) ||
        (grant->revoked_at >= grant->issued_at &&
         grant->revocation_generation > 0 &&
         grant->revocation_generation <= INT64_MAX);
}

bool db_mesh_capability_grant_validate(
    const struct db_mesh_capability_grant *grant, struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!grant) {
        validates_custom(errors, false, "record", "is null");
        return false;
    }
    char derived[MESH_CAPABILITY_GRANT_ID_HEX + 1] = {0};
    bool pairing_ok = capability_hex_id(grant->pairing_id);
    bool derived_ok = pairing_ok &&
        mesh_capability_grant_id_derive(grant, derived);
    validates_custom(errors,
                     capability_hex_id(grant->grant_id) && derived_ok &&
                         strcmp(grant->grant_id, derived) == 0,
                     "grant_id", "must match every immutable grant field");
    validates_custom(errors, pairing_ok, "pairing_id",
                     "must be 64 canonical lowercase hex chars");
    validates_custom(errors, zcl_bytes_any_set(grant->target_master_pubkey, 32),
                     "target_master_pubkey", "must be non-zero");
    validates_custom(errors, zcl_bytes_any_set(grant->target_noise_static, 32),
                     "target_noise_static", "must be non-zero");
    validates_custom(errors,
                     grant->operation == MESH_CAPABILITY_PRIVATE_OBJECT_RECEIVE,
                     "operation", "must be private-object receive");
    validates_custom(errors, zcl_bytes_any_set(grant->plaintext_root, 32),
                     "plaintext_root", "must be non-zero");
    validates_custom(errors, zcl_bytes_any_set(grant->ciphertext_root, 32),
                     "ciphertext_root", "must be non-zero");
    validates_custom(errors, capability_geometry_valid(grant), "geometry",
                     "must use canonical sealed 64 KiB chunks");
    validates_custom(errors, capability_storage_bounded(grant),
                     "storage_limit_bytes", "does not bound both stages");
    validates_custom(errors,
                     grant->transfer_limit_bytes >=
                             grant->ciphertext_size_bytes &&
                         grant->transfer_limit_bytes <=
                             MESH_CAPABILITY_GRANT_MAX_CIPHERTEXT_BYTES,
                     "transfer_limit_bytes", "does not bound the ciphertext");
    validates_custom(errors,
                     grant->wall_limit_seconds > 0 &&
                         grant->wall_limit_seconds <=
                             MESH_CAPABILITY_GRANT_MAX_WALL_SECONDS,
                     "wall_limit_seconds", "is outside the wall-time cap");
    validates_custom(errors, zcl_bytes_any_set(grant->nonce, 32), "nonce",
                     "must be non-zero");
    validates_custom(errors,
                     grant->deny_mask == MESH_CAPABILITY_DENY_MANDATORY,
                     "deny_mask", "must deny every protected authority");
    validates_custom(errors, grant->issued_at > 0, "issued_at",
                     "must be positive");
    validates_custom(errors, capability_validity_window_bounded(grant),
                     "validity", "has an invalid or excessive window");
    validates_custom(errors, capability_lifecycle_consistent(grant),
                     "lifecycle", "claim, transfer, and completion disagree");
    validates_custom(errors, capability_revocation_consistent(grant),
                     "revocation", "timestamp and generation disagree");
    return !ar_errors_any(errors);
}

#define MESH_CAPABILITY_COLS \
    "grant_id,pairing_id,target_master_pubkey,target_noise_static,operation," \
    "plaintext_root,ciphertext_root,object_size_bytes,ciphertext_size_bytes," \
    "storage_limit_bytes,transfer_limit_bytes,max_chunk_bytes,chunk_count," \
    "wall_limit_seconds,nonce,deny_mask,issued_at,not_before,expires_at," \
    "transfer_id,claimed_at,consumed_at,revoked_at,revocation_generation"

static bool capability_row_types_valid(sqlite3_stmt *st)
{
    static const int ints[] = {4, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17,
                              18, 20, 21, 22, 23};
    static const int blobs[] = {2, 3, 5, 6, 14};
    for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); ++i)
        if (sqlite3_column_type(st, ints[i]) != SQLITE_INTEGER ||
            AR_COL_INT(st, ints[i]) < 0)
            return false;
    for (size_t i = 0; i < sizeof(blobs) / sizeof(blobs[0]); ++i)
        if (sqlite3_column_type(st, blobs[i]) != SQLITE_BLOB ||
            AR_COL_BYTES(st, blobs[i]) != 32)
            return false;
    for (int col = 0; col < 2; ++col) {
        if (sqlite3_column_type(st, col) != SQLITE_TEXT)
            return false;
        const char *id = AR_COL_TEXT(st, col);
        if (AR_COL_BYTES(st, col) != MESH_CAPABILITY_GRANT_ID_HEX ||
            !capability_hex_id(id))
            return false;
    }
    return true;
}

static bool capability_read(struct db_mesh_capability_grant *out,
                            sqlite3_stmt *st)
{
    if (!capability_row_types_valid(st) ||
        AR_COL_INT(st, 4) != MESH_CAPABILITY_PRIVATE_OBJECT_RECEIVE ||
        AR_COL_INT(st, 11) > UINT32_MAX || AR_COL_INT(st, 12) > UINT32_MAX ||
        AR_COL_INT(st, 13) > UINT32_MAX ||
        sqlite3_column_type(st, 19) != SQLITE_BLOB)
        return false;
    int transfer_len = AR_COL_BYTES(st, 19);
    if (transfer_len != (AR_COL_INT(st, 20) == 0 ? 0 : 32))
        return false;
    memset(out, 0, sizeof(*out));
    AR_READ_STR(st, 0, out->grant_id, sizeof(out->grant_id));
    AR_READ_STR(st, 1, out->pairing_id, sizeof(out->pairing_id));
    AR_READ_BLOB(st, 2, out->target_master_pubkey, 32);
    AR_READ_BLOB(st, 3, out->target_noise_static, 32);
    out->operation = (enum mesh_capability_operation)AR_COL_INT(st, 4);
    AR_READ_BLOB(st, 5, out->plaintext_root, 32);
    AR_READ_BLOB(st, 6, out->ciphertext_root, 32);
    out->object_size_bytes = (uint64_t)AR_COL_INT(st, 7);
    out->ciphertext_size_bytes = (uint64_t)AR_COL_INT(st, 8);
    out->storage_limit_bytes = (uint64_t)AR_COL_INT(st, 9);
    out->transfer_limit_bytes = (uint64_t)AR_COL_INT(st, 10);
    out->max_chunk_bytes = (uint32_t)AR_COL_INT(st, 11);
    out->chunk_count = (uint32_t)AR_COL_INT(st, 12);
    out->wall_limit_seconds = (uint32_t)AR_COL_INT(st, 13);
    AR_READ_BLOB(st, 14, out->nonce, 32);
    out->deny_mask = (uint64_t)AR_COL_INT(st, 15);
    out->issued_at = AR_COL_INT(st, 16);
    out->not_before = AR_COL_INT(st, 17);
    out->expires_at = AR_COL_INT(st, 18);
    if (transfer_len == 32)
        AR_READ_BLOB(st, 19, out->transfer_id, 32);
    out->claimed_at = AR_COL_INT(st, 20);
    out->consumed_at = AR_COL_INT(st, 21);
    out->revoked_at = AR_COL_INT(st, 22);
    out->revocation_generation = (uint64_t)AR_COL_INT(st, 23);
    struct ar_errors errors;
    return db_mesh_capability_grant_validate(out, &errors);
}

bool db_mesh_capability_grant_find(
    struct node_db *ndb, const char *grant_id,
    struct db_mesh_capability_grant *out)
{
    sqlite3_stmt *st = NULL;
    if (!ndb || !ndb->open || !capability_hex_id(grant_id) || !out)
        return false;
    AR_PREPARE_BOOL(ndb, st,
        "SELECT " MESH_CAPABILITY_COLS
        " FROM mesh_capability_grants WHERE grant_id=?");
    struct db_mesh_capability_grant row;
    bool found = AR_BIND_TEXT(st, 1, grant_id) == SQLITE_OK &&
        ar_step_checked(st, "find mesh capability grant", NULL) == ZCL_STEP_ROW &&
        capability_read(&row, st);
    AR_FINALIZE(st);
    if (found)
        *out = row;
    return found;
}

static bool capability_immutable_identity_equal(
    const struct db_mesh_capability_grant *left,
    const struct db_mesh_capability_grant *right)
{
    return strcmp(left->grant_id, right->grant_id) == 0 &&
           strcmp(left->pairing_id, right->pairing_id) == 0 &&
           memcmp(left->target_master_pubkey,
                  right->target_master_pubkey, 32) == 0 &&
           memcmp(left->target_noise_static,
                  right->target_noise_static, 32) == 0 &&
           left->operation == right->operation &&
           memcmp(left->plaintext_root, right->plaintext_root, 32) == 0 &&
           memcmp(left->ciphertext_root, right->ciphertext_root, 32) == 0 &&
           left->object_size_bytes == right->object_size_bytes &&
           left->ciphertext_size_bytes == right->ciphertext_size_bytes;
}

static bool capability_immutable_policy_equal(
    const struct db_mesh_capability_grant *left,
    const struct db_mesh_capability_grant *right)
{
    return left->storage_limit_bytes == right->storage_limit_bytes &&
           left->transfer_limit_bytes == right->transfer_limit_bytes &&
           left->max_chunk_bytes == right->max_chunk_bytes &&
           left->chunk_count == right->chunk_count &&
           left->wall_limit_seconds == right->wall_limit_seconds &&
           memcmp(left->nonce, right->nonce, 32) == 0 &&
           left->deny_mask == right->deny_mask &&
           left->issued_at == right->issued_at &&
           left->not_before == right->not_before &&
           left->expires_at == right->expires_at;
}

static bool capability_immutable_equal(
    const struct db_mesh_capability_grant *left,
    const struct db_mesh_capability_grant *right)
{
    return capability_immutable_identity_equal(left, right) &&
           capability_immutable_policy_equal(left, right);
}

static bool capability_grant_has_mutable_state(
    const struct db_mesh_capability_grant *grant)
{
    return grant->claimed_at != 0 || grant->consumed_at != 0 ||
           zcl_bytes_any_set(grant->transfer_id, 32) ||
           grant->revoked_at != 0 || grant->revocation_generation != 0;
}

static bool capability_grant_within_pairing(
    const struct db_mesh_capability_grant *grant,
    const struct db_mesh_pairing *pairing)
{
    return pairing->revoked_at == 0 &&
           grant->issued_at >= pairing->paired_at &&
           grant->expires_at <= pairing->expires_at;
}

static bool capability_bind_identity(sqlite3_stmt *st,
                                     const struct db_mesh_capability_grant *grant)
{
    return AR_BIND_TEXT(st, 1, grant->grant_id) == SQLITE_OK &&
        AR_BIND_TEXT(st, 2, grant->pairing_id) == SQLITE_OK &&
        AR_BIND_BLOB(st, 3, grant->target_master_pubkey, 32) == SQLITE_OK &&
        AR_BIND_BLOB(st, 4, grant->target_noise_static, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 5, grant->operation) == SQLITE_OK &&
        AR_BIND_BLOB(st, 6, grant->plaintext_root, 32) == SQLITE_OK &&
        AR_BIND_BLOB(st, 7, grant->ciphertext_root, 32) == SQLITE_OK;
}

static bool capability_bind_limits(sqlite3_stmt *st,
                                   const struct db_mesh_capability_grant *grant)
{
    return AR_BIND_INT(st, 8, grant->object_size_bytes) == SQLITE_OK &&
        AR_BIND_INT(st, 9, grant->ciphertext_size_bytes) == SQLITE_OK &&
        AR_BIND_INT(st, 10, grant->storage_limit_bytes) == SQLITE_OK &&
        AR_BIND_INT(st, 11, grant->transfer_limit_bytes) == SQLITE_OK &&
        AR_BIND_INT(st, 12, grant->max_chunk_bytes) == SQLITE_OK &&
        AR_BIND_INT(st, 13, grant->chunk_count) == SQLITE_OK &&
        AR_BIND_INT(st, 14, grant->wall_limit_seconds) == SQLITE_OK &&
        AR_BIND_BLOB(st, 15, grant->nonce, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 16, grant->deny_mask) == SQLITE_OK;
}

static bool capability_bind_times(sqlite3_stmt *st,
                                  const struct db_mesh_capability_grant *grant)
{
    return AR_BIND_INT(st, 17, grant->issued_at) == SQLITE_OK &&
        AR_BIND_INT(st, 18, grant->not_before) == SQLITE_OK &&
        AR_BIND_INT(st, 19, grant->expires_at) == SQLITE_OK &&
        AR_BIND_BLOB(st, 20, grant->transfer_id, 0) == SQLITE_OK &&
        AR_BIND_TEXT(st, 21, grant->pairing_id) == SQLITE_OK &&
        AR_BIND_INT(st, 22, grant->issued_at) == SQLITE_OK &&
        AR_BIND_INT(st, 23, grant->expires_at) == SQLITE_OK;
}

static enum zcl_step capability_insert_step(
    sqlite3_stmt *st, const struct db_mesh_capability_grant *grant)
{
    if (!capability_bind_identity(st, grant) ||
        !capability_bind_limits(st, grant) ||
        !capability_bind_times(st, grant))
        return ZCL_STEP_ERROR;
    if (AR_STEP_ROW(st))
        return ar_step_checked(st, "insert mesh capability grant", NULL) ==
            ZCL_STEP_DONE ? ZCL_STEP_ROW : ZCL_STEP_ERROR;
    /* Reset reports any error from the first step, even without a row. */
    return sqlite3_reset(st) == SQLITE_OK ? ZCL_STEP_DONE : ZCL_STEP_ERROR;
}

bool db_mesh_capability_grant_insert(
    struct node_db *ndb, const struct db_mesh_capability_grant *grant)
{
    if (!ndb || !ndb->open || !grant ||
        capability_grant_has_mutable_state(grant) ||
        !capability_hex_id(grant->pairing_id))
        LOG_FAIL("mesh_capability", "insert: bad arguments or mutable state");
    struct db_mesh_pairing pairing;
    if (!db_mesh_pairing_find(ndb, grant->pairing_id, &pairing) ||
        !capability_grant_within_pairing(grant, &pairing)) {
        LOG_ERROR("mesh_capability",
                  "insert: grant window or authority exceeds pairing %.64s",
                  grant->pairing_id);
        return false;
    }
    struct ar_callbacks *callbacks = db_mesh_capability_grant_callbacks();
    AR_BEGIN_SAVE(callbacks, "mesh_capability_grant", grant,
                  db_mesh_capability_grant_validate);
    sqlite3_stmt *st = NULL;
    AR_PREPARE_BOOL(ndb, st,
        "INSERT OR IGNORE INTO mesh_capability_grants(" MESH_CAPABILITY_COLS
        ") SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,0,0 "
        "WHERE EXISTS(SELECT 1 FROM mesh_pairings p WHERE p.pairing_id=? "
        "AND p.revoked_at=0 AND p.paired_at<=? AND p.expires_at>=?) "
        "RETURNING grant_id");
    enum zcl_step step = capability_insert_step(st, grant);
    AR_FINALIZE(st);
    bool saved = step == ZCL_STEP_ROW;
    if (step == ZCL_STEP_DONE) {
        struct db_mesh_capability_grant existing;
        saved = db_mesh_capability_grant_find(ndb, grant->grant_id,
                                              &existing) &&
                capability_immutable_equal(&existing, grant);
    }
    if (!saved)
        LOG_ERROR("mesh_capability", "insert: grant collision refused");
    AR_FINISH_SAVE(callbacks, grant, saved);
}

bool mesh_capability_grant_allows(
    const struct db_mesh_capability_grant *grant, int64_t now)
{
    return grant && now > 0 &&
           grant->operation == MESH_CAPABILITY_PRIVATE_OBJECT_RECEIVE &&
           grant->deny_mask == MESH_CAPABILITY_DENY_MANDATORY &&
           grant->consumed_at == 0 && grant->revoked_at == 0 &&
           now >= grant->not_before && now < grant->expires_at;
}

bool db_mesh_capability_grant_revoke(
    struct node_db *ndb, const char *grant_id, int64_t revoked_at)
{
    struct db_mesh_capability_grant row;
    if (!ndb || !ndb->open || revoked_at <= 0 ||
        !db_mesh_capability_grant_find(ndb, grant_id, &row))
        LOG_FAIL("mesh_capability", "revoke: grant not found or bad arguments");
    if (row.revoked_at != 0)
        return true;
    if (revoked_at < row.issued_at || row.revocation_generation == UINT64_MAX)
        LOG_FAIL("mesh_capability", "revoke: invalid time or generation");
    uint64_t prior_generation = row.revocation_generation;
    row.revoked_at = revoked_at;
    row.revocation_generation++;
    struct ar_callbacks *callbacks = db_mesh_capability_grant_callbacks();
    sqlite3_stmt *st = NULL;
    AR_BEGIN_SAVE(callbacks, "mesh_capability_grant", &row,
                  db_mesh_capability_grant_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_capability_grants SET revoked_at=?,"
        "revocation_generation=? WHERE grant_id=? AND revoked_at=0 AND "
        "revocation_generation=? RETURNING grant_id");
    bool saved =
        AR_BIND_INT(st, 1, row.revoked_at) == SQLITE_OK &&
        AR_BIND_INT(st, 2, (int64_t)row.revocation_generation) == SQLITE_OK &&
        AR_BIND_TEXT(st, 3, row.grant_id) == SQLITE_OK &&
        AR_BIND_INT(st, 4, (int64_t)prior_generation) == SQLITE_OK &&
        AR_STEP_ROW(st) &&
        ar_step_checked(st, "revoke mesh capability grant", NULL) == ZCL_STEP_DONE;
    AR_FINALIZE(st);
    AR_FINISH_SAVE(callbacks, &row, saved);
}

static bool capability_claim_new(
    struct node_db *ndb, struct db_mesh_capability_grant *row,
    const uint8_t transfer_id[32], uint64_t pairing_generation,
    uint64_t grant_generation, int64_t now)
{
    memcpy(row->transfer_id, transfer_id, 32);
    row->claimed_at = now;
    struct ar_callbacks *callbacks = db_mesh_capability_grant_callbacks();
    sqlite3_stmt *st = NULL;
    AR_BEGIN_SAVE(callbacks, "mesh_capability_grant", row,
                  db_mesh_capability_grant_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_capability_grants SET transfer_id=?,claimed_at=? "
        "WHERE grant_id=? AND length(transfer_id)=0 AND claimed_at=0 AND "
        "consumed_at=0 AND revoked_at=0 AND revocation_generation=? AND "
        "not_before<=? AND expires_at>? AND EXISTS(SELECT 1 FROM "
        "mesh_pairings p WHERE p.pairing_id=mesh_capability_grants.pairing_id "
        "AND p.revoked_at=0 AND p.revocation_generation=? AND "
        "p.expires_at>?) RETURNING grant_id");
    bool saved =
        AR_BIND_BLOB(st, 1, transfer_id, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 2, now) == SQLITE_OK &&
        AR_BIND_TEXT(st, 3, row->grant_id) == SQLITE_OK &&
        AR_BIND_INT(st, 4, (int64_t)grant_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 5, now) == SQLITE_OK &&
        AR_BIND_INT(st, 6, now) == SQLITE_OK &&
        AR_BIND_INT(st, 7, (int64_t)pairing_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 8, now) == SQLITE_OK &&
        AR_STEP_ROW(st) &&
        ar_step_checked(st, "claim mesh capability grant", NULL) == ZCL_STEP_DONE;
    AR_FINALIZE(st);
    AR_FINISH_SAVE(callbacks, row, saved);
}

static bool capability_resume_authorized(
    struct node_db *ndb, const char *grant_id,
    const uint8_t transfer_id[32], uint64_t pairing_generation,
    uint64_t grant_generation, int64_t now)
{
    sqlite3_stmt *st = NULL;
    AR_PREPARE_BOOL(ndb, st,
        "SELECT 1 FROM mesh_capability_grants g WHERE g.grant_id=? AND "
        "g.transfer_id=? AND g.claimed_at>0 AND g.consumed_at=0 AND "
        "g.revoked_at=0 AND g.revocation_generation=? AND g.not_before<=? "
        "AND g.expires_at>? AND EXISTS(SELECT 1 FROM mesh_pairings p WHERE "
        "p.pairing_id=g.pairing_id AND p.revoked_at=0 AND "
        "p.revocation_generation=? AND p.expires_at>?)");
    bool found =
        AR_BIND_TEXT(st, 1, grant_id) == SQLITE_OK &&
        AR_BIND_BLOB(st, 2, transfer_id, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 3, (int64_t)grant_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 4, now) == SQLITE_OK &&
        AR_BIND_INT(st, 5, now) == SQLITE_OK &&
        AR_BIND_INT(st, 6, (int64_t)pairing_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 7, now) == SQLITE_OK &&
        ar_step_checked(st, "mesh capability grant", NULL) == ZCL_STEP_ROW;
    AR_FINALIZE(st);
    return found;
}

enum mesh_capability_claim_result db_mesh_capability_grant_claim(
    struct node_db *ndb, const char *grant_id,
    const uint8_t transfer_id[32], uint64_t pairing_generation,
    uint64_t grant_generation, int64_t now)
{
    struct db_mesh_capability_grant row;
    if (!ndb || !ndb->open || !transfer_id ||
        !zcl_bytes_any_set(transfer_id, 32) || now <= 0 ||
        pairing_generation > (uint64_t)INT64_MAX ||
        grant_generation > (uint64_t)INT64_MAX ||
        !db_mesh_capability_grant_find(ndb, grant_id, &row) ||
        row.revocation_generation != grant_generation ||
        !mesh_capability_grant_allows(&row, now))
        return MESH_CAPABILITY_CLAIM_REFUSED;
    if (row.claimed_at == 0 && capability_claim_new(
            ndb, &row, transfer_id, pairing_generation, grant_generation, now))
        return MESH_CAPABILITY_CLAIM_NEW;
    return capability_resume_authorized(
               ndb, grant_id, transfer_id, pairing_generation,
               grant_generation, now)
               ? MESH_CAPABILITY_CLAIM_RESUME
               : MESH_CAPABILITY_CLAIM_REFUSED;
}

static bool capability_complete_new(
    struct node_db *ndb, struct db_mesh_capability_grant *row,
    const uint8_t transfer_id[32], uint64_t pairing_generation,
    uint64_t grant_generation, int64_t now)
{
    row->consumed_at = now;
    struct ar_callbacks *callbacks = db_mesh_capability_grant_callbacks();
    sqlite3_stmt *st = NULL;
    AR_BEGIN_SAVE(callbacks, "mesh_capability_grant", row,
                  db_mesh_capability_grant_validate);
    AR_PREPARE_BOOL(ndb, st,
        "UPDATE mesh_capability_grants SET consumed_at=? WHERE grant_id=? "
        "AND transfer_id=? AND claimed_at>0 AND consumed_at=0 AND "
        "revoked_at=0 AND revocation_generation=? AND not_before<=? AND "
        "expires_at>? AND EXISTS(SELECT 1 FROM mesh_pairings p WHERE "
        "p.pairing_id=mesh_capability_grants.pairing_id AND p.revoked_at=0 "
        "AND p.revocation_generation=? AND p.expires_at>?) RETURNING grant_id");
    bool saved =
        AR_BIND_INT(st, 1, now) == SQLITE_OK &&
        AR_BIND_TEXT(st, 2, row->grant_id) == SQLITE_OK &&
        AR_BIND_BLOB(st, 3, transfer_id, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 4, (int64_t)grant_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 5, now) == SQLITE_OK &&
        AR_BIND_INT(st, 6, now) == SQLITE_OK &&
        AR_BIND_INT(st, 7, (int64_t)pairing_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 8, now) == SQLITE_OK &&
        AR_STEP_ROW(st) &&
        ar_step_checked(st, "complete mesh capability grant", NULL) == ZCL_STEP_DONE;
    AR_FINALIZE(st);
    AR_FINISH_SAVE(callbacks, row, saved);
}

static bool capability_completion_replay_authorized(
    struct node_db *ndb, const char *grant_id,
    const uint8_t transfer_id[32], uint64_t pairing_generation,
    uint64_t grant_generation, int64_t now)
{
    sqlite3_stmt *st = NULL;
    AR_PREPARE_BOOL(ndb, st,
        "SELECT 1 FROM mesh_capability_grants g WHERE g.grant_id=? AND "
        "g.transfer_id=? AND g.claimed_at>0 AND g.consumed_at>0 AND "
        "g.revoked_at=0 AND g.revocation_generation=? AND g.expires_at>? "
        "AND EXISTS(SELECT 1 FROM mesh_pairings p WHERE "
        "p.pairing_id=g.pairing_id AND p.revoked_at=0 AND "
        "p.revocation_generation=? AND p.expires_at>?)");
    bool found =
        AR_BIND_TEXT(st, 1, grant_id) == SQLITE_OK &&
        AR_BIND_BLOB(st, 2, transfer_id, 32) == SQLITE_OK &&
        AR_BIND_INT(st, 3, (int64_t)grant_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 4, now) == SQLITE_OK &&
        AR_BIND_INT(st, 5, (int64_t)pairing_generation) == SQLITE_OK &&
        AR_BIND_INT(st, 6, now) == SQLITE_OK &&
        ar_step_checked(st, "mesh capability grant", NULL) == ZCL_STEP_ROW;
    AR_FINALIZE(st);
    return found;
}

static bool capability_complete_args_valid(
    struct node_db *ndb, const uint8_t transfer_id[32],
    uint64_t pairing_generation, uint64_t grant_generation, int64_t now)
{
    return ndb && ndb->open && transfer_id &&
           zcl_bytes_any_set(transfer_id, 32) && now > 0 &&
           pairing_generation <= (uint64_t)INT64_MAX &&
           grant_generation <= (uint64_t)INT64_MAX;
}

enum mesh_capability_complete_result db_mesh_capability_grant_complete(
    struct node_db *ndb, const char *grant_id,
    const uint8_t transfer_id[32], uint64_t pairing_generation,
    uint64_t grant_generation, int64_t now)
{
    struct db_mesh_capability_grant row;
    if (!capability_complete_args_valid(ndb, transfer_id, pairing_generation,
                                        grant_generation, now) ||
        !db_mesh_capability_grant_find(ndb, grant_id, &row) ||
        memcmp(row.transfer_id, transfer_id, 32) != 0)
        return MESH_CAPABILITY_COMPLETE_REFUSED;
    if (row.consumed_at != 0)
        return capability_completion_replay_authorized(
                   ndb, grant_id, transfer_id, pairing_generation,
                   grant_generation, now)
                   ? MESH_CAPABILITY_COMPLETE_REPLAY
                   : MESH_CAPABILITY_COMPLETE_REFUSED;
    if (row.claimed_at == 0 ||
        row.revocation_generation != grant_generation ||
        !mesh_capability_grant_allows(&row, now))
        return MESH_CAPABILITY_COMPLETE_REFUSED;
    return capability_complete_new(
               ndb, &row, transfer_id, pairing_generation,
               grant_generation, now)
               ? MESH_CAPABILITY_COMPLETE_NEW
               : MESH_CAPABILITY_COMPLETE_REFUSED;
}
