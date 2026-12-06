/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: ActiveRecord persistence for latest paired-machine evidence. */

#include "models/mesh_machine_observation.h"

#include "base/hex.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"

#include <limits.h>
#include <string.h>

DEFINE_MODEL_CALLBACKS(mesh_machine_observation)

static bool mesh_machine_pairing_id_valid(const char *value)
{
    uint8_t decoded[32];
    return value && strnlen(value, MESH_PAIRING_ID_HEX + 1) == MESH_PAIRING_ID_HEX &&
           zcl_hex_decode_lower(value, decoded, sizeof(decoded));
}

static bool mesh_machine_observation_decode(
    const struct db_mesh_machine_observation *row,
    struct mesh_status_receipt_v1 *receipt)
{
    uint8_t root[32];
    if (!row || !receipt ||
        mesh_status_receipt_v1_decode(receipt, row->receipt_wire,
                                      row->receipt_len) !=
            MESH_STATUS_PROTO_OK ||
        mesh_status_receipt_v1_root(receipt, root) != MESH_STATUS_PROTO_OK)
        return false;
    return memcmp(root, row->receipt_root, sizeof(root)) == 0;
}

bool db_mesh_machine_observation_validate(
    const struct db_mesh_machine_observation *row, struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!row) {
        validates_custom(errors, false, "record", "is missing; provide the machine status record");
        return false;
    }
    validates_custom(errors, mesh_machine_pairing_id_valid(row->pairing_id),
                     "pairing_id", "must contain exactly 64 characters using 0-9 and a-f; copy the full pairing ID");
    validates_custom(errors,
                     row->receipt_len >= MESH_STATUS_RECEIPT_V1_FIXED_BYTES &&
                         row->receipt_len <=
                             MESH_STATUS_RECEIPT_V1_MAX_WIRE_BYTES,
                     "receipt_wire", "has an invalid length");
    validates_custom(errors, row->observed_unix > 0, "observed_unix",
                     "must be positive");
    validates_custom(errors, row->expires_unix > row->observed_unix,
                     "expires_unix", "must be later than the time the machine status was observed");
    validates_custom(errors, row->received_unix > 0, "received_unix",
                     "must be positive");

    struct mesh_status_receipt_v1 receipt;
    bool decoded = mesh_machine_observation_decode(row, &receipt);
    validates_custom(errors, decoded, "receipt_wire",
                     "must be an exact valid signed receipt");
    if (decoded) {
        char pairing_id[MESH_PAIRING_ID_HEX + 1];
        zcl_hex_encode(receipt.pairing_id, 32, pairing_id);
        validates_custom(errors, strcmp(pairing_id, row->pairing_id) == 0,
                         "pairing_id", "differs from the signed receipt");
        validates_custom(errors, receipt.status == row->status, "status",
                         "differs from the signed receipt");
        validates_custom(errors,
                         receipt.observed_unix <= INT64_MAX &&
                             (int64_t)receipt.observed_unix ==
                                 row->observed_unix,
                         "observed_unix", "differs from the signed receipt");
        validates_custom(errors,
                         receipt.expires_unix <= INT64_MAX &&
                             (int64_t)receipt.expires_unix == row->expires_unix,
                         "expires_unix", "differs from the signed receipt");
    }
    return !ar_errors_any(errors);
}

static bool mesh_machine_observation_matches_pairing(
    const struct db_mesh_pairing *pairing,
    const struct mesh_status_receipt_v1 *receipt)
{
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    zcl_hex_encode(receipt->pairing_id, 32, pairing_id);
    bool network_matches = pairing->auth_mode == MESH_PAIR_AUTH_OWNER_KEY ||
        memcmp(pairing->network_genesis, receipt->network_genesis, 32) == 0;
    return strcmp(pairing->pairing_id, pairing_id) == 0 && network_matches &&
           memcmp(pairing->peer_master_pubkey,
                  receipt->responder_master_pubkey, 32) == 0 &&
           memcmp(pairing->peer_noise_pubkey,
                  receipt->responder_noise_static, 32) == 0;
}

bool db_mesh_machine_observation_save(
    struct node_db *ndb, const struct db_mesh_machine_observation *row)
{
    if (!ndb || !ndb->open || !row) {
        LOG_ERROR("mesh_machine_observation", "save: bad arguments");
        return false;
    }
    struct ar_callbacks *callbacks = db_mesh_machine_observation_callbacks();
    AR_BEGIN_SAVE(callbacks, "mesh_machine_observation", row,
                  db_mesh_machine_observation_validate);
    struct db_mesh_pairing pairing;
    struct mesh_status_receipt_v1 receipt;
    if (!db_mesh_pairing_find(ndb, row->pairing_id, &pairing) ||
        !mesh_machine_observation_decode(row, &receipt) ||
        !mesh_machine_observation_matches_pairing(&pairing, &receipt)) {
        LOG_ERROR("mesh_machine_observation",
                  "save: receipt identity does not match pairing %.64s",
                  row->pairing_id);
        AR_FINISH_SAVE(callbacks, row, false);
    }

    sqlite3_stmt *st = NULL;
    AR_PREPARE_BOOL(ndb, st,
        "INSERT INTO mesh_machine_observations("
        "pairing_id,receipt_wire,receipt_root,status,observed_unix,"
        "expires_unix,received_unix) VALUES(?,?,?,?,?,?,?) "
        "ON CONFLICT(pairing_id) DO UPDATE SET "
        "receipt_wire=excluded.receipt_wire,"
        "receipt_root=excluded.receipt_root,status=excluded.status,"
        "observed_unix=excluded.observed_unix,"
        "expires_unix=excluded.expires_unix,"
        "received_unix=excluded.received_unix "
        "WHERE excluded.observed_unix>mesh_machine_observations.observed_unix "
        "OR (excluded.observed_unix=mesh_machine_observations.observed_unix "
        "AND excluded.receipt_root=mesh_machine_observations.receipt_root) "
        "RETURNING pairing_id");
    AR_BIND_TEXT(st, 1, row->pairing_id);
    AR_BIND_BLOB(st, 2, row->receipt_wire, row->receipt_len);
    AR_BIND_BLOB(st, 3, row->receipt_root, 32);
    AR_BIND_INT(st, 4, row->status);
    AR_BIND_INT(st, 5, row->observed_unix);
    AR_BIND_INT(st, 6, row->expires_unix);
    AR_BIND_INT(st, 7, row->received_unix);
    bool saved = AR_STEP_ROW(st);
    AR_FINALIZE(st);
    if (!saved)
        LOG_ERROR("mesh_machine_observation",
                  "save: refused stale or equivocal receipt for pairing %.64s",
                  row->pairing_id);
    AR_FINISH_SAVE(callbacks, row, saved);
}

static bool mesh_machine_pairing_read(struct db_mesh_pairing *out,
                                      sqlite3_stmt *st)
{
    if (sqlite3_column_type(st, 10) != SQLITE_INTEGER)
        return false;
    int64_t auth_mode = sqlite3_column_int64(st, 10);
    if (auth_mode < 0 || auth_mode > MESH_PAIR_AUTH_OWNER_KEY)
        return false;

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
    out->auth_mode = (enum mesh_pairing_auth_mode)auth_mode;
    if (out->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
        sqlite3_column_type(st, 4) != SQLITE_INTEGER)
        return false;
    struct ar_errors errors;
    return db_mesh_pairing_validate(out, &errors);
}

static bool mesh_machine_observation_read(
    struct db_mesh_machine_observation *out, sqlite3_stmt *st, int first)
{
    int wire_len = AR_COL_BYTES(st, first + 1);
    const void *wire = sqlite3_column_blob(st, first + 1);
    if (!wire || wire_len < (int)MESH_STATUS_RECEIPT_V1_FIXED_BYTES ||
        wire_len > (int)MESH_STATUS_RECEIPT_V1_MAX_WIRE_BYTES)
        return false;
    AR_READ_STR(st, first, out->pairing_id, sizeof(out->pairing_id));
    memcpy(out->receipt_wire, wire, (size_t)wire_len);
    out->receipt_len = (size_t)wire_len;
    AR_READ_BLOB(st, first + 2, out->receipt_root, 32);
    out->status = (enum mesh_status_receipt_status)AR_COL_INT(st, first + 3);
    out->observed_unix = AR_COL_INT(st, first + 4);
    out->expires_unix = AR_COL_INT(st, first + 5);
    out->received_unix = AR_COL_INT(st, first + 6);
    return true;
}

int db_mesh_machine_observation_list(
    struct node_db *ndb, struct db_mesh_machine_view *out, size_t max,
    int64_t now)
{
    return db_mesh_machine_observation_list_after(ndb, out, max, now, 0);
}

int db_mesh_machine_observation_list_after(
    struct node_db *ndb, struct db_mesh_machine_view *out, size_t max,
    int64_t now, size_t skip)
{
    if (!ndb || !ndb->open || !out || max == 0 || now <= 0 ||
        max > INT_MAX || (uint64_t)skip > (uint64_t)INT64_MAX) {
        LOG_ERROR("mesh_machine_observation", "list: bad arguments");
        return -1;
    }
    sqlite3_stmt *st = NULL;
    AR_PREPARE_RET(ndb, st,
        "SELECT p.pairing_id,p.network_genesis,p.peer_master_pubkey,"
        "p.peer_noise_pubkey,p.capability_mask,p.delegation_sequence,"
        "p.paired_at,p.expires_at,p.revoked_at,p.revocation_generation,p.auth_mode,"
        "o.pairing_id,o.receipt_wire,o.receipt_root,o.status,"
        "o.observed_unix,o.expires_unix,o.received_unix "
        "FROM mesh_pairings p LEFT JOIN mesh_machine_observations o "
        "ON o.pairing_id=p.pairing_id "
        "ORDER BY p.paired_at,p.pairing_id LIMIT ? OFFSET ?", -1);
    AR_BIND_INT(st, 1, (int64_t)max);
    AR_BIND_INT(st, 2, (int64_t)skip);
    int count = 0;
    while ((size_t)count < max) {
        int step = AR_STEP_ROW_READONLY(st);
        if (step == SQLITE_DONE)
            break;
        if (step != SQLITE_ROW) {
            LOG_ERROR("mesh_machine_observation", "list: read failed: %d", step);
            AR_FINALIZE(st);
            return -1;
        }
        memset(&out[count], 0, sizeof(out[count]));
        if (!mesh_machine_pairing_read(&out[count].pairing, st)) {
            LOG_ERROR("mesh_machine_observation", "list: malformed pairing authority");
            AR_FINALIZE(st);
            return -1;
        }
        if (sqlite3_column_type(st, 11) != SQLITE_NULL) {
            out[count].has_observation = mesh_machine_observation_read(
                &out[count].observation, st, 11);
            if (!out[count].has_observation) {
                LOG_ERROR("mesh_machine_observation",
                          "list: malformed durable row for pairing %.64s",
                          out[count].pairing.pairing_id);
                AR_FINALIZE(st);
                return -1;
            }
        }
        count++;
    }
    AR_FINALIZE(st);
    return count;
}

static int mesh_machine_observations_read_selected(
    sqlite3_stmt *st, struct db_mesh_machine_observation *out, size_t max)
{
    int count = 0;
    for (;;) {
        int step = AR_STEP_ROW_READONLY(st);
        if (step == SQLITE_DONE)
            return count;
        if (step != SQLITE_ROW || (size_t)count >= max) {
            LOG_ERROR("mesh_machine_observation",
                      "by_ids: failed or oversized read: %d", step);
            return -1;
        }
        memset(&out[count], 0, sizeof(out[count]));
        if (!mesh_machine_observation_read(&out[count], st, 0)) {
            LOG_ERROR("mesh_machine_observation", "by_ids: malformed durable row");
            return -1;
        }
        count++;
    }
}

int db_mesh_machine_observation_list_by_ids(
    struct node_db *ndb, const char *const *pairing_ids, size_t id_count,
    struct db_mesh_machine_observation *out, size_t max)
{
    if (!ndb || !ndb->open || id_count > DB_MESH_OBSERVATION_ID_MAX ||
        max < id_count || max > INT_MAX || (id_count && (!pairing_ids || !out))) {
        LOG_ERROR("mesh_machine_observation", "by_ids: bad arguments");
        return -1;
    }
    for (size_t i = 0; i < id_count; i++) {
        if (!mesh_machine_pairing_id_valid(pairing_ids[i])) {
            LOG_ERROR("mesh_machine_observation", "by_ids: invalid pairing id");
            return -1;
        }
    }
    if (id_count == 0)
        return 0;
    sqlite3_stmt *st = NULL;
    AR_PREPARE_RET(ndb, st,
        "SELECT pairing_id,receipt_wire,receipt_root,status,observed_unix,"
        "expires_unix,received_unix FROM mesh_machine_observations "
        "WHERE pairing_id IN ("
        "?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,"
        "?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32) "
        "ORDER BY pairing_id", -1);
    for (size_t i = 0; i < id_count; i++) {
        int bound = sqlite3_bind_text(st, (int)i + 1, pairing_ids[i],
                                     MESH_PAIRING_ID_HEX, SQLITE_TRANSIENT);
        if (bound != SQLITE_OK) {
            LOG_ERROR("mesh_machine_observation", "by_ids: bind failed: %d", bound);
            AR_FINALIZE(st);
            return -1;
        }
    }
    int count = mesh_machine_observations_read_selected(st, out, max);
    AR_FINALIZE(st);
    return count;
}
