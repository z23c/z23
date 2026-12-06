/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Principal model (multi-user-server identity). One row per authenticated
 * public key. before_validate RECOMPUTES granted_capabilities from role via
 * the authz policy table, so no caller can persist an over-privileged mask;
 * validate then asserts that invariant. All writes go through the AR
 * lifecycle; all reads through AR_QUERY_* helpers. */

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "models/principal.h"
#include "models/model_text.h"
#include "models/authz_policy.h"
#include "config/runtime.h"
#include "json/json.h"
#include <limits.h>
#include <string.h>

static const char *const k_role_names[] = {
    "guest", "member", "operator", "owner",
};

const char *principal_role_name(enum principal_role role)
{
    if ((int)role < 0 || (int)role > PRINCIPAL_ROLE_OWNER)
        return "guest";
    return k_role_names[role];
}

bool principal_role_from_name(const char *name, enum principal_role *out)
{
    if (!name || !out)
        return false;
    for (int i = 0; i <= PRINCIPAL_ROLE_OWNER; i++) {
        if (strcmp(name, k_role_names[i]) == 0) {
            *out = (enum principal_role)i;
            return true;
        }
    }
    return false;
}

const char *principal_status_name(enum principal_status status)
{
    return status == PRINCIPAL_STATUS_SUSPENDED ? "suspended" : "active";
}

bool principal_status_from_name(const char *name, enum principal_status *out)
{
    if (!name || !out)
        return false;
    if (strcmp(name, "active") == 0) { *out = PRINCIPAL_STATUS_ACTIVE; return true; }
    if (strcmp(name, "suspended") == 0) { *out = PRINCIPAL_STATUS_SUSPENDED; return true; }
    return false;
}

static bool principal_hex_len_ok(size_t n)
{
    /* ed25519 pubkey = 32 bytes (64 hex); secp256k1 compressed = 33 (66);
     * uncompressed = 65 (130). */
    return n == 64 || n == 66 || n == 130;
}

static bool principal_is_hex(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

/* before_validate: normalize, default timestamps, and RECOMPUTE the derived
 * capability cache from role. This is the load-bearing security step — after
 * it runs, granted_capabilities is exactly the role's mask regardless of what
 * the caller supplied, so validate's equality check can never be satisfied by
 * an over-privileged mask. */
static bool principal_before_validate(void *record, void *ctx)
{
    struct db_principal *p = record;
    (void)ctx;
    if (!p || !memchr(p->address, '\0', sizeof(p->address)) ||
        !memchr(p->pubkey_hex, '\0', sizeof(p->pubkey_hex)) ||
        !memchr(p->znam_name, '\0', sizeof(p->znam_name)))
        return false;
    model_trim_ascii(p->address);
    model_trim_ascii(p->pubkey_hex);
    model_trim_ascii(p->znam_name);
    if (p->created_at == 0)
        p->created_at = (int64_t)platform_time_wall_time_t();
    p->granted_capabilities = authz_caps_for_role(p->role);
    return true;
}

struct ar_callbacks *db_principal_callbacks(void)
{
    static struct ar_callbacks callbacks = {
        .before_validate = { principal_before_validate },
        .n_before_validate = 1,
    };
    return &callbacks;
}

static bool principal_key_kind_ok(int64_t kind)
{
    return kind == PRINCIPAL_KEY_SECP256K1 || kind == PRINCIPAL_KEY_ED25519;
}

bool db_principal_validate(const struct db_principal *p, struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!p) {
        ar_errors_add(errors, "record", "is NULL");
        return false;
    }
    if (!memchr(p->address, '\0', sizeof(p->address)) ||
        !memchr(p->pubkey_hex, '\0', sizeof(p->pubkey_hex)) ||
        !memchr(p->znam_name, '\0', sizeof(p->znam_name))) {
        ar_errors_add(errors, "text fields", "must be NUL-terminated");
        return false;
    }
    validates_string_present(errors, p->address, "address");
    validates_string_present(errors, p->pubkey_hex, "pubkey_hex");
    validates_custom(errors,
        strlen(p->address) <= PRINCIPAL_ADDRESS_MAX,
        "address", "exceeds max length");
    validates_custom(errors,
        model_string_is_printable(p->address),
        "address", "contains non-printable characters");
    size_t hlen = strlen(p->pubkey_hex);
    validates_custom(errors,
        principal_hex_len_ok(hlen) && principal_is_hex(p->pubkey_hex, hlen),
        "pubkey_hex", "is not a valid hex public key");
    validates_custom(errors,
        principal_key_kind_ok(p->key_kind),
        "key_kind", "must use a supported key type: secp256k1 or ed25519");
    validates_custom(errors,
        (int)p->role >= PRINCIPAL_ROLE_GUEST &&
        (int)p->role <= PRINCIPAL_ROLE_OWNER,
        "role", "is not a known role");
    validates_custom(errors,
        (int)p->status == PRINCIPAL_STATUS_ACTIVE ||
        (int)p->status == PRINCIPAL_STATUS_SUSPENDED,
        "status", "is not a known status");
    validates_custom(errors, strlen(p->znam_name) <= PRINCIPAL_ZNAM_MAX,
        "znam_name", "exceeds max length");
    /* The invariant: the persisted mask is EXACTLY the role's authz mask. */
    validates_custom(errors,
        p->granted_capabilities == authz_caps_for_role(p->role),
        "granted_capabilities", "must match the permissions allowed for the selected role");
    return !ar_errors_any(errors);
}

bool db_principal_save(struct node_db *ndb, const struct db_principal *input)
{
    sqlite3_stmt *s = NULL;
    struct ar_callbacks *cbs;

    if (!ndb || !ndb->open || !input)
        LOG_FAIL("model", "db_principal_save: bad args");
    struct db_principal record = *input;
    struct db_principal *p = &record;
    cbs = db_principal_callbacks();
    AR_ADHOC_SAVE(ndb, s,
        "INSERT OR REPLACE INTO principals "
        "(address,pubkey_hex,key_kind,znam_name,role,granted_capabilities,"
        "created_at,last_login,status,sybil_proof_height) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        cbs, "principal", p, db_principal_validate,
        int rc = SQLITE_OK;
        rc |= AR_BIND_TEXT(s, 1, p->address);
        rc |= AR_BIND_TEXT(s, 2, p->pubkey_hex);
        rc |= AR_BIND_INT(s, 3, (int)p->key_kind);
        rc |= AR_BIND_TEXT(s, 4, p->znam_name);
        rc |= AR_BIND_TEXT(s, 5, principal_role_name(p->role));
        rc |= AR_BIND_INT(s, 6, (int64_t)p->granted_capabilities);
        rc |= AR_BIND_INT(s, 7, p->created_at);
        rc |= AR_BIND_INT(s, 8, p->last_login);
        rc |= AR_BIND_TEXT(s, 9, principal_status_name(p->status));
        rc |= AR_BIND_INT(s, 10, p->sybil_proof_height);
        if (rc != SQLITE_OK) {
            AR_FINALIZE(s);
            LOG_FAIL("principal", "Could not bind save values (SQLite %d).", rc);
        });
}

static bool principal_read_text(sqlite3_stmt *s, int col, char *out, size_t cap)
{
    int type = sqlite3_column_type(s, col);
    if (type != SQLITE_TEXT)
        return false;
    const char *text = AR_COL_TEXT(s, col);
    int bytes = AR_COL_BYTES(s, col);
    if (!text || (size_t)bytes >= cap || memchr(text, '\0', (size_t)bytes))
        return false;
    memcpy(out, text, (size_t)bytes + 1);
    return true;
}

static bool principal_read_row(struct db_principal *out, sqlite3_stmt *s)
{
    memset(out, 0, sizeof(*out));
    static const int int_cols[] = {2, 5, 6, 7, 9};
    for (size_t i = 0; i < sizeof(int_cols) / sizeof(int_cols[0]); i++)
        if (sqlite3_column_type(s, int_cols[i]) != SQLITE_INTEGER)
            LOG_FAIL("principal", "Invalid stored principal integer.");
    if (!principal_read_text(s, 0, out->address, sizeof(out->address)) ||
        !principal_read_text(s, 1, out->pubkey_hex, sizeof(out->pubkey_hex)) ||
        !principal_read_text(s, 3, out->znam_name, sizeof(out->znam_name)))
        LOG_FAIL("principal", "Invalid stored principal row.");
    char role[sizeof("operator")], status[sizeof("suspended")];
    int64_t kind = AR_COL_INT(s, 2);
    if (!principal_key_kind_ok(kind))
        LOG_FAIL("principal", "Invalid stored principal row.");
    if (!principal_read_text(s, 4, role, sizeof(role)) ||
        !principal_role_from_name(role, &out->role) ||
        !principal_read_text(s, 8, status, sizeof(status)) ||
        !principal_status_from_name(status, &out->status))
        LOG_FAIL("principal", "Invalid stored principal row.");
    out->key_kind = (enum principal_key_kind)kind;
    out->granted_capabilities = (uint64_t)AR_COL_INT(s, 5);
    out->created_at = AR_COL_INT(s, 6);
    out->last_login = AR_COL_INT(s, 7);
    out->sybil_proof_height = AR_COL_INT(s, 9);
    return true;
}

#define PRINCIPAL_COLS \
    "address,pubkey_hex,key_kind,znam_name,role,granted_capabilities," \
    "created_at,last_login,status,sybil_proof_height"

bool db_principal_find(struct node_db *ndb, const char *address,
                       struct db_principal *out)
{
    sqlite3_stmt *s = NULL;
    if (!ndb || !ndb->open || !address || !out) {
        LOG_FAIL("model", "db_principal_find: bad args");
        return false;
    }
    AR_QUERY_ONE_BOOL(ndb, s,
        "SELECT " PRINCIPAL_COLS " FROM principals WHERE address=?",
        AR_BIND_TEXT(s, 1, address),
        if (!principal_read_row(out, s)) { AR_FINALIZE(s); return false; });
}

bool db_principal_exists_pubkey(struct node_db *ndb, const char *pubkey_hex)
{
    sqlite3_stmt *s = NULL;
    if (!ndb || !ndb->open || !pubkey_hex) {
        LOG_FAIL("model", "db_principal_exists_pubkey: bad args");
        return false;
    }
    AR_QUERY_EXISTS(ndb, s,
        "SELECT 1 FROM principals WHERE pubkey_hex=? LIMIT 1",
        AR_BIND_TEXT(s, 1, pubkey_hex));
}

int db_principal_list(struct node_db *ndb, struct db_principal *out, size_t max)
{
    sqlite3_stmt *s = NULL;
    if (!ndb || !ndb->open || !out || max == 0 || max > INT_MAX)
        return 0;
    AR_QUERY_LIST(ndb, s,
        "SELECT " PRINCIPAL_COLS " FROM principals "
        "ORDER BY created_at ASC LIMIT ?",
        out, max,
        AR_BIND_INT(s, 1, (int64_t)max),
        if (!principal_read_row(&out[count], s)) continue);
}

int db_principal_count(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return 0;
    AR_QUERY_COUNT_SQL(ndb, "SELECT COUNT(*) FROM principals");
}

bool principal_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    struct node_db *ndb = app_runtime_node_db();
    json_push_kv_bool(out, "db_open", ndb && ndb->open);
    if (!ndb || !ndb->open) {
        json_push_kv_int(out, "count", 0);
        return true;
    }
    json_push_kv_int(out, "count", db_principal_count(ndb));

    struct db_principal rows[50];
    int n = db_principal_list(ndb, rows, 50);
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    for (int i = 0; i < n; i++) {
        struct json_value item;
        json_init(&item);
        json_set_object(&item);
        json_push_kv_str(&item, "address", rows[i].address);
        json_push_kv_str(&item, "role", principal_role_name(rows[i].role));
        json_push_kv_str(&item, "status", principal_status_name(rows[i].status));
        json_push_kv_int(&item, "key_kind", (int)rows[i].key_kind);
        json_push_kv_int(&item, "last_login", rows[i].last_login);
        json_push_kv_bool(&item, "has_znam", rows[i].znam_name[0] != '\0');
        json_push_back(&arr, &item);
        json_free(&item);
    }
    json_push_kv(out, "principals", &arr);
    json_free(&arr);
    return true;
}
