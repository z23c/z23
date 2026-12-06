/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ZCL Names resolution and its fail-closed error taxonomy.
 *
 * Read-only: typed ZNAM record reads, the connected tip, and tx history.
 * No writes, chain scan, or allocation. */

#include "controllers/name_resolver.h"
#include "controllers/name_controller.h"   /* znam_type_name */
#include "models/tx_index.h"
#include "models/block.h"
#include "validation/main_state.h"
#include "json/json.h"
#include "encoding/utilstrencodings.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <string.h>

/* ── Target-type parsing ────────────────────────────────────────── */

static bool znam_type_name_is_either(const char *s, const char *a,
                                     const char *b)
{
    return strcmp(s, a) == 0 || strcmp(s, b) == 0;
}

uint8_t znam_type_from_name(const char *s)
{
    if (!s || !s[0]) return 0;
    if (strcmp(s, "onion") == 0) return ZNAM_TYPE_ONION;
    if (znam_type_name_is_either(s, "zaddr", "z-address"))
        return ZNAM_TYPE_ZADDR;
    if (znam_type_name_is_either(s, "taddr", "t-address"))
        return ZNAM_TYPE_TADDR;
    if (znam_type_name_is_either(s, "btc", "bitcoin"))
        return ZNAM_TYPE_BTC;
    if (znam_type_name_is_either(s, "ltc", "litecoin"))
        return ZNAM_TYPE_LTC;
    if (znam_type_name_is_either(s, "doge", "dogecoin"))
        return ZNAM_TYPE_DOGE;
    if (znam_type_name_is_either(s, "content", "content-hash"))
        return ZNAM_TYPE_CONTENT;
    return 0;
}

/* ── Taxonomy vocabulary ────────────────────────────────────────── */

const char *name_resolve_status_code(enum name_resolve_status s)
{
    if (s == NAME_RESOLVE_UNCONFIRMED) return "NAME_UNCONFIRMED";
    if (s == NAME_RESOLVE_EXPIRED) return "NAME_EXPIRED";
    if (s == NAME_RESOLVE_REVOKED) return "NAME_REVOKED";
    if (s == NAME_RESOLVE_AMBIGUOUS) return "NAME_AMBIGUOUS";
    if (s == NAME_RESOLVE_REGISTRY_CORRUPT) return "NAME_REGISTRY_CORRUPT";
    switch (s) {
    case NAME_RESOLVE_OK:                    return "NAME_OK";
    case NAME_RESOLVE_MALFORMED:             return "NAME_MALFORMED";
    case NAME_RESOLVE_ABSENT:                return "NAME_ABSENT";
    case NAME_RESOLVE_NO_SUCH_TARGET:        return "NAME_NO_SUCH_TARGET";
    case NAME_RESOLVE_TYPE_UNKNOWN:          return "NAME_TYPE_UNKNOWN";
    case NAME_RESOLVE_REGISTRY_UNAVAILABLE:  return "NAME_REGISTRY_UNAVAILABLE";
    }
    return "NAME_UNKNOWN_STATUS";
}

const char *name_resolve_status_message(enum name_resolve_status s)
{
    if (s == NAME_RESOLVE_UNCONFIRMED)
        return "The name lacks a confirmed registration and lease at the active tip.";
    if (s == NAME_RESOLVE_EXPIRED)
        return "The name registration expired at or before the active tip.";
    if (s == NAME_RESOLVE_REVOKED)
        return "The name resolution is revoked and cannot be used.";
    if (s == NAME_RESOLVE_AMBIGUOUS)
        return "The name has conflicting records for the requested target type.";
    if (s == NAME_RESOLVE_REGISTRY_CORRUPT)
        return "The name registry contains an invalid record; resolution is refused.";
    switch (s) {
    case NAME_RESOLVE_OK:
        return "Resolved.";
    case NAME_RESOLVE_MALFORMED:
        return "That is not a valid ZCL Name. A name is 1-63 characters, "
               "lowercase letters, digits and hyphens only — nothing was "
               "looked up.";
    case NAME_RESOLVE_ABSENT:
        return "That name is well-formed but has never been registered on "
               "chain. It is available: anyone can claim it, "
               "first-come-first-served.";
    case NAME_RESOLVE_NO_SUCH_TARGET:
        return "That name IS registered, but its owner has published no "
               "record of the target type you asked for. The name has an "
               "owner — ask them to add one, or look at the records it "
               "does carry.";
    case NAME_RESOLVE_TYPE_UNKNOWN:
        return "That target type is not supported. Choose onion, zaddr, "
               "taddr, btc, ltc, doge, or content and try again.";
    case NAME_RESOLVE_REGISTRY_UNAVAILABLE:
        return "This node's name registry is not available right now, so "
               "the name could not be looked up. This says nothing about "
               "whether the name is registered.";
    }
    return "Unknown resolution status.";
}

const char *name_resolve_status_http(enum name_resolve_status s)
{
    if (s == NAME_RESOLVE_UNCONFIRMED) return "409 Conflict";
    if (s == NAME_RESOLVE_EXPIRED || s == NAME_RESOLVE_REVOKED) return "410 Gone";
    if (s == NAME_RESOLVE_AMBIGUOUS) return "409 Conflict";
    if (s == NAME_RESOLVE_REGISTRY_CORRUPT) return "503 Service Unavailable";
    switch (s) {
    case NAME_RESOLVE_OK:                    return "200 OK";
    case NAME_RESOLVE_MALFORMED:             return "400 Bad Request";
    case NAME_RESOLVE_TYPE_UNKNOWN:          return "400 Bad Request";
    case NAME_RESOLVE_ABSENT:                return "404 Not Found";
    case NAME_RESOLVE_NO_SUCH_TARGET:        return "404 Not Found";
    case NAME_RESOLVE_REGISTRY_UNAVAILABLE:  return "503 Service Unavailable";
    }
    return "500 Internal Server Error";
}

/* ── Resolution ─────────────────────────────────────────────────── */

static bool name_handle_normalize(const char *handle,
                                  char name[ZNAM_NAME_MAX + 1])
{
    if (!handle) return false;
    size_t len = strnlen(handle, ZNAM_NAME_MAX + 6);
    if (len >= ZNAM_NAME_MAX + 6) return false;
    const char *start = handle;
    if (len > 0 && start[0] == '@') {
        start++;
        len--;
    }
    if (len >= 4 && memcmp(start + len - 4, ".zcl", 4) == 0)
        len -= 4;
    if (len == 0 || len > ZNAM_NAME_MAX) return false;
    memcpy(name, start, len);
    name[len] = '\0';
    return znam_validate_name(name);
}

static int64_t name_resolve_current_height(struct node_db *ndb)
{
    if (ndb && ndb->open) {
        int height = db_block_max_height(ndb);
        if (height >= 0) return height;
    }
    struct name_controller_ctx ctx;
    name_controller_get_ctx(&ctx);
    if (ctx.main_state) {
        const struct block_index *tip = active_chain_tip(&ctx.main_state->chain_active);
        if (tip) return tip->nHeight;
    }
    return -1; // raw-return-ok:no connected tip makes resolution fail closed
}

static enum name_resolve_status name_resolution_proof(
    struct name_resolution *r, int64_t tip_height)
{
    static const uint8_t zero[32] = {0};
    const struct znam_entry *e = &r->entry;
    if (memcmp(e->reg_txid, zero, 32) == 0 ||
        memcmp(e->last_update_txid, zero, 32) == 0 ||
        e->reg_height < 0 || (e->expiry_height != 0 &&
                              e->expiry_height < e->reg_height))
        return NAME_RESOLVE_REGISTRY_CORRUPT;
    if (tip_height < 0 || e->expiry_height == 0 ||
        e->reg_height > tip_height)
        return NAME_RESOLVE_UNCONFIRMED;
    r->resolved_height = tip_height;
    if (tip_height >= e->expiry_height)
        return NAME_RESOLVE_EXPIRED;
    r->confirmations = tip_height - e->reg_height + 1;
    return NAME_RESOLVE_OK;
}

static enum name_resolve_status name_record_error(enum db_znam_read_result rc)
{
    if (rc == DB_ZNAM_READ_CORRUPT) return NAME_RESOLVE_REGISTRY_CORRUPT;
    return NAME_RESOLVE_REGISTRY_UNAVAILABLE;
}

static enum name_resolve_status name_resolve_target(
    struct node_db *ndb, const char *name, struct name_resolution *r)
{
    uint8_t want = r->requested_type ? r->requested_type : r->entry.target_type;
    char addr[ZNAM_VALUE_MAX + 1] = {0};
    char text[ZNAM_VALUE_MAX + 1] = {0};
    enum db_znam_read_result ar = db_znam_addr_read(
        ndb, name, want, addr, sizeof(addr));
    enum db_znam_read_result tr = want == ZNAM_TYPE_ONION
        ? db_znam_text_read(ndb, name, "onion", text, sizeof(text))
        : DB_ZNAM_READ_MISSING;
    if (ar == DB_ZNAM_READ_ERROR || ar == DB_ZNAM_READ_CORRUPT)
        return name_record_error(ar);
    if (tr == DB_ZNAM_READ_ERROR || tr == DB_ZNAM_READ_CORRUPT)
        return name_record_error(tr);

    const char *primary = r->entry.target_type == want
        ? r->entry.target_value : "";
    const char *values[] = {primary, addr, text};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        if (!values[i][0]) continue;
        if (r->value[0] && strcmp(r->value, values[i]) != 0)
            return NAME_RESOLVE_AMBIGUOUS;
        snprintf(r->value, sizeof(r->value), "%s", values[i]);
    }
    if (!r->value[0]) return NAME_RESOLVE_NO_SUCH_TARGET;
    r->matched_type = want;
    return NAME_RESOLVE_OK;
}

enum name_resolve_status name_resolve_at(struct node_db *ndb, const char *name,
                                         uint8_t want_type, int64_t tip_height,
                                         struct name_resolution *out)
{
    struct name_resolution scratch;
    struct name_resolution *r = out ? out : &scratch;
    char canonical[ZNAM_NAME_MAX + 1];
    memset(r, 0, sizeof(*r));
    r->requested_type = want_type;

    if (!name_handle_normalize(name, canonical))
        return NAME_RESOLVE_MALFORMED;
    if (want_type > ZNAM_TYPE_CONTENT)
        return NAME_RESOLVE_TYPE_UNKNOWN;
    if (!ndb || !ndb->open)
        return NAME_RESOLVE_REGISTRY_UNAVAILABLE;

    enum db_znam_read_result found = db_znam_find_read(ndb, canonical, &r->entry);
    if (found == DB_ZNAM_READ_MISSING) return NAME_RESOLVE_ABSENT;
    if (found == DB_ZNAM_READ_REVOKED) return NAME_RESOLVE_REVOKED;
    if (found == DB_ZNAM_READ_ERROR || found == DB_ZNAM_READ_CORRUPT)
        return name_record_error(found);
    r->have_entry = true;

    enum name_resolve_status proof = name_resolution_proof(r, tip_height);
    if (proof != NAME_RESOLVE_OK) return proof;
    enum name_resolve_status target = name_resolve_target(ndb, canonical, r);
    if (target != NAME_RESOLVE_OK) {
        r->matched_type = 0;
        r->value[0] = '\0';
        r->confirmations = 0;
    }
    return target;
}

enum name_resolve_status name_resolve(struct node_db *ndb, const char *name,
                                      uint8_t want_type,
                                      struct name_resolution *out)
{
    return name_resolve_at(ndb, name, want_type,
                           name_resolve_current_height(ndb), out);
}

/* ── Site routing ───────────────────────────────────────────────── */

enum name_route_kind name_resolve_route(struct node_db *ndb,
                                        const struct znam_entry *e,
                                        char *target, size_t target_cap)
{
    if (target && target_cap) target[0] = '\0';
    if (!ndb || !e || !target || target_cap == 0)
        return NAME_ROUTE_PROFILE;

    /* onion: explicit text record wins over the primary target, matching
     * the precedence this site has always served. */
    if (db_znam_text_get(ndb, e->name, "onion", target, target_cap) &&
        target[0])
        return NAME_ROUTE_ONION;

    if (e->target_type == ZNAM_TYPE_ONION && e->target_value[0]) {
        snprintf(target, target_cap, "%s", e->target_value);
        return NAME_ROUTE_ONION;
    }

    if (db_znam_text_get(ndb, e->name, "url", target, target_cap) && target[0])
        return NAME_ROUTE_URL;

    target[0] = '\0';
    return NAME_ROUTE_PROFILE;
}

/* ── Chain history ──────────────────────────────────────────────── */

void name_history_load(struct node_db *ndb, const struct znam_entry *e,
                       struct name_history *out)
{
    struct db_tx_index txrow;
    bool reversed = false;

    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->last_change_height = -1;
    if (!e) return;

    out->reg_height = e->reg_height;
    out->expiry_height = e->expiry_height;
    HexStr(e->reg_txid, 32, false, out->reg_txid_hex, sizeof(out->reg_txid_hex));
    HexStr(e->last_update_txid, 32, false, out->last_change_txid_hex,
           sizeof(out->last_change_txid_hex));
    out->changed = memcmp(e->reg_txid, e->last_update_txid, 32) != 0;

    /* The change height is derived, not stored: look the change tx up in
     * the tx index. A node without -txindex simply reports -1 (unknown) —
     * it never guesses, and it never reports "no change". */
    if (!out->changed) {
        out->last_change_height = e->reg_height;
        return;
    }
    if (ndb && db_tx_find_native_or_reversed(ndb, e->last_update_txid, &txrow,
                                             &reversed))
        out->last_change_height = txrow.block_height;
}

void name_history_append_json(struct node_db *ndb, const struct znam_entry *e,
                              struct json_value *obj)
{
    struct name_history h;
    struct json_value hist = {0};

    if (!obj || !e) return;
    name_history_load(ndb, e, &h);

    json_set_object(&hist);
    json_push_kv_str(&hist, "schema", "zcl.names.history.v1");
    json_push_kv_str(&hist, "authority", "confirmed_chain_history");
    json_push_kv_int(&hist, "registered_height", h.reg_height);
    json_push_kv_str(&hist, "registered_txid", h.reg_txid_hex);
    json_push_kv_bool(&hist, "changed_since_registration", h.changed);
    json_push_kv_int(&hist, "last_change_height", h.last_change_height);
    json_push_kv_str(&hist, "last_change_txid", h.last_change_txid_hex);
    json_push_kv_bool(&hist, "last_change_height_known",
                      h.last_change_height >= 0);
    json_push_kv_int(&hist, "expiry_height", h.expiry_height);
    json_push_kv_str(&hist, "note",
        "Every change to this name is a transaction at a height. A "
        "certificate authority can be quietly coerced into re-issuing; a "
        "chain cannot hide the update.");
    json_push_kv(obj, "history", &hist);
    json_free(&hist);
}

/* ── RPC glue ───────────────────────────────────────────────────── */

bool name_resolve_error_json(struct node_db *ndb, const char *name,
                             const char *type_str,
                             struct name_resolution *out,
                             struct json_value *result)
{
    enum name_resolve_status st;
    uint8_t want = 0;

    if (type_str && type_str[0]) {
        want = znam_type_from_name(type_str);
        if (want == 0) st = NAME_RESOLVE_TYPE_UNKNOWN;
        else           st = name_resolve(ndb, name, want, out);
    } else {
        st = name_resolve(ndb, name, 0, out);
    }
    if (st == NAME_RESOLVE_OK) return false;

    json_set_object(result);
    json_push_kv_str(result, "schema", "zcl.names.resolve_error.v1");
    json_push_kv_str(result, "name", name ? name : "");
    json_push_kv_bool(result, "resolved", false);
    json_push_kv_str(result, "error_code", name_resolve_status_code(st));
    json_push_kv_str(result, "error", name_resolve_status_message(st));
    json_push_kv_str(result, "http_status", name_resolve_status_http(st));
    json_push_kv_bool(result, "registered", out && out->have_entry);
    if (type_str && type_str[0])
        json_push_kv_str(result, "requested_type", type_str);
    if (out && out->have_entry) {
        json_push_kv_str(result, "owner", out->entry.owner_address);
        json_push_kv_str(result, "available_type",
                         znam_type_name(out->entry.target_type));
        name_history_append_json(ndb, &out->entry, result);
    }
    return true;
}
