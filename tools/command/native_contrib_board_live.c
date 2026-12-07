/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: read public/contrib through the same board call contrib watch uses. */
#include "native_contrib_autopilot_cmd_priv.h"
#include "native_contrib_next_priv.h"

#include "command/native_fleet_contrib.h"

#include <string.h>

static int cbl_request(struct json_value *in)
{
    int ok;
    json_set_object(in);
    ok = json_push_kv_str(in, "op", "list");
    if (ok) ok = json_push_kv_str(in, "scope", "public");
    if (ok) ok = json_push_kv_str(in, "room", "contrib");
    /* One page. The parser refuses a longer list than this cap. */
    if (ok)
        ok = json_push_kv_int(in, "limit", (int64_t)ZCL_CONTRIB_NEXT_POSTS_MAX);
    return ok;
}

static int cbl_seal(struct json_value *doc, const struct json_value *body)
{
    int ok;
    json_set_object(doc);
    ok = json_push_kv_str(doc, "schema", "zcl.result.v1");
    if (ok) ok = json_push_kv_bool(doc, "ok", true);
    if (ok)
        ok = json_push_kv_str(doc, "data_schema", "zcl.fleet_board_list.v1");
    if (ok) ok = json_push_kv(doc, "data", body);
    return ok;
}

static void cbl_empty(struct json_value *doc)
{
    json_free(doc);
    json_init(doc);
}

const char *zcl_contrib_board_fail_wire(const char *code)
{
    if (!code) return "BAD_BOARD";
    if (strcmp(code, "BAD_BOARD_EXCL") == 0) return "BAD_BOARD";
    if (strcmp(code, "BAD_BOARD_NODE") == 0) return "BAD_BOARD";
    return code;
}

int zcl_contrib_board_live_doc(struct zcl_command_reply *reply,
                               struct json_value *doc)
{
    struct json_value in;
    struct json_value body;
    int ok = 0;
    if (!reply || !doc) return 0;
    json_init(doc);
    json_init(&in);
    json_init(&body);
    if (cbl_request(&in) && zcl_contrib_board_call(reply, &in, &body))
        ok = cbl_seal(doc, &body);
    json_free(&body);
    json_free(&in);
    if (!ok) cbl_empty(doc);
    return ok;
}

int apc_load_board_node(struct zcl_command_reply *reply,
                        struct zcl_contrib_autopilot_candidate **out,
                        size_t *count)
{
    struct json_value doc;
    int ok;
    if (!zcl_contrib_board_live_doc(reply, &doc)) return 0;
    ok = apc_board_from_doc(reply, &doc, out, count);
    json_free(&doc);
    return ok;
}
