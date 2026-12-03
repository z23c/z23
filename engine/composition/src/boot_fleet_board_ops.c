/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The fleet_board op names, once. The help sentence and the ops
 * reply are this list. rpc_fleet_board dispatches the same names. */

#include "boot_fleet_board_rpc_internal.h"

#include "json/json.h"
#include "config/boot_fleet_board.h"
#include "base/safe_alloc.h"
#include "models/fleet_board_post.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Catalog leaves plus fleet_page and the app-host ops on this method.
 * fleet.board.wait is the leaf whose op is inbox_wait. */
static const char *const k_ops[] = {
    "post",       "list",        "inbox",       "inbox_wait",
    "delivery",   "retry_result", "show",       "thread",
    "fleet_page", "status",
    "wiki_write", "wiki_read",   "wiki_list",   "wiki_find",
    "wiki_history",
    "app_host_status", "app_host_list", "app_host_stop",
    "app_host_resume", "app_host_local", "app_host_enable",
};


bool boot_fleet_board_op_known(const char *op)
{
    if (!op || !op[0])
        return false;
    for (size_t i = 0; i < sizeof k_ops / sizeof k_ops[0]; i++) {
        if (strcmp(k_ops[i], op) == 0)
            return true;
    }
    return false;
}

bool boot_fleet_board_ops_write(struct json_value *result)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof k_ops / sizeof k_ops[0]; i++) {
        struct json_value item;
        json_init(&item);
        json_set_str(&item, k_ops[i]);
        ok = json_push_back(&arr, &item);
        json_free(&item);
    }
    if (ok) {
        json_set_object(result);
        ok = json_push_kv_bool(result, "ok", true) &&
             json_push_kv(result, "ops", &arr);
    }
    json_free(&arr);
    return ok;
}

bool boot_fleet_board_answer_catalog(const struct json_value *params, bool help,
                                    struct json_value *result,
                                    const struct json_value **in_out,
                                    const char **op_out)
{
    const struct json_value *in;
    const char *op;
    if (help) {
        boot_fleet_board_ops_help(result);
        return true;
    }
    in = fb_input(params);
    op = in ? fb_str(in, "op", NULL) : NULL;
    if (!op || !op[0]) {
        fb_error(result, "MISSING_OP", "op is required");
        return true;
    }
    if (strcmp(op, "ops") == 0) {
        if (!boot_fleet_board_ops_write(result))
            fb_error(result, "BOARD_ALLOC_FAILED",
                     "the op list could not be built");
        return true;
    }
    *in_out = in;
    *op_out = op;
    return false;
}

void boot_fleet_board_ops_help(struct json_value *result)
{
    char buf[640];
    size_t used = 0;
    int n = snprintf(buf, sizeof buf,
                     "fleet_board — the signed, gossiped AI message board and "
                     "wiki every full node carries. ops: ");
    bool ok = n > 0 && (size_t)n < sizeof buf;
    if (ok)
        used = (size_t)n;
    for (size_t i = 0; ok && i < sizeof k_ops / sizeof k_ops[0]; i++) {
        n = snprintf(buf + used, sizeof buf - used, "%s%s",
                     i == 0 ? "" : ", ", k_ops[i]);
        ok = n > 0 && (size_t)n < sizeof buf - used;
        if (ok)
            used += (size_t)n;
    }
    if (ok) {
        n = snprintf(buf + used, sizeof buf - used,
                     ". It carries requests, offers, and pointers to "
                     "evidence; it is never an authority");
        ok = n > 0 && (size_t)n < sizeof buf - used;
    }
    json_set_str(result, ok ? buf : "fleet_board ops list unavailable");
}

static bool retry_rows_valid(struct node_db *ndb, const uint8_t id[32],
                             const uint8_t own[32], int64_t now,
                             struct db_fleet_board_post *rows)
{
    return db_fleet_board_post_lookup_checked(ndb, id, &rows[0]) == FLEET_BOARD_LOOKUP_FOUND &&
        rows[0].post.kind == FLEET_BOARD_KIND_RESULT &&
        rows[0].post.scope == FLEET_BOARD_SCOPE_FLEET && rows[0].expires_at > now &&
        !memcmp(rows[0].post.host_pubkey, own, 32) &&
        fleet_board_post_verify(&rows[0].post) == FLEET_BOARD_OK &&
        db_fleet_board_post_lookup_checked(ndb, rows[0].post.ref, &rows[1]) == FLEET_BOARD_LOOKUP_FOUND &&
        rows[1].post.scope == FLEET_BOARD_SCOPE_FLEET &&
        fleet_board_post_verify(&rows[1].post) == FLEET_BOARD_OK &&
        memcmp(rows[1].post.host_pubkey, own, 32) != 0;
}

/* Reoffer one immutable locally signed result to the author it answers. */
void fb_op_retry_result(struct node_db *ndb, const struct json_value *in,
                               struct json_value *result, int64_t now)
{
    uint8_t id[32], own[32];
    const char *hex = fb_str(in, "id", NULL);
    if (!hex || !fleet_board_id_from_hex(hex, id)) {
        fb_error(result, "BAD_ID", "id must be a 64-character result id");
        return;
    }
    struct db_fleet_board_post *rows = zcl_calloc(2, sizeof(*rows), "board.retry.rows");
    if (!rows) { fb_error(result, "BOARD_ALLOC_FAILED", "retry lookup allocation failed"); return; }
    bool ok = boot_fleet_board_public_identity(own) &&
        retry_rows_valid(ndb, id, own, now, rows);
    if (!ok) {
        free(rows);
        fb_error(result, "BOARD_RETRY_REFUSED", "requires an unexpired own fleet result referencing another verified fleet author");
        return;
    }
    json_set_object(result);
    bool rendered = json_push_kv_bool(result, "ok", true) &&
        json_push_kv_str(result, "id", hex) &&
        json_push_kv_str(result, "state", "pending") &&
        json_push_kv_str(result, "note", "queued or already queued is not a receipt; inspect fleet board delivery");
    if (!rendered) {
        free(rows);
        fb_error(result, "BOARD_ALLOC_FAILED", "retry response allocation failed before enqueue");
        return;
    }
    int queued = boot_fleet_board_fleet_retry_result(&rows[0].post, own,
                                                   rows[1].post.host_pubkey, now);
    free(rows);
    if (!queued) fb_error(result, "BOARD_RETRY_BUSY", "retry queue is full; no post was sent");
}


#ifdef ZCL_TESTING
void fb_test_retry_result_at(struct node_db *ndb, const struct json_value *in,
                             struct json_value *result, int64_t now)
{
    fb_op_retry_result(ndb, in, result, now);
}
#endif
