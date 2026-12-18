/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Validate and bound one descriptive board-thread RPC response. */

#include "command/native_command.h"
#include "command/native_fleet.h"
#include "kernel/command_registry.h"
#include "models/fleet_board_thread.h"
#include "base/hex.h"
#include "json/json.h"

#include <string.h>

struct thread_request {
    uint8_t id[32];
    unsigned limit;
    unsigned offset;
};

struct thread_page_values {
    unsigned offset;
    unsigned limit;
    unsigned returned;
    unsigned total;
    unsigned next;
};

static bool thread_unique(const struct json_value *obj)
{
    if (!obj || obj->type != JSON_OBJ)
        return false;
    for (size_t i = 0; i < obj->num_children; i++) {
        if (!obj->keys[i])
            return false;
        for (size_t j = 0; j < i; j++) {
            if (strcmp(obj->keys[i], obj->keys[j]) == 0)
                return false;
        }
    }
    return true;
}

static bool thread_fields(
    const struct json_value *obj, const char *const *keys,
    size_t count, enum json_type type)
{
    if (!obj || obj->type != JSON_OBJ)
        return false;
    for (size_t i = 0; i < count; i++) {
        const struct json_value *v = json_get(obj, keys[i]);
        if (!v || v->type != type)
            return false;
        if (type == JSON_STR && !v->val.s)
            return false;
    }
    return true;
}

static bool thread_uint(
    const struct json_value *obj, const char *key,
    unsigned max, unsigned *out)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_INT)
        return false;
    int64_t n = json_get_int(v);
    if (n < 0 || n > (int64_t)max)
        return false;
    *out = (unsigned)n;
    return true;
}

static bool thread_request_uint(
    const struct json_value *in, const char *key,
    unsigned fallback, unsigned min, unsigned max, unsigned *out)
{
    if (!json_get(in, key)) {
        *out = fallback;
        return true;
    }
    if (!thread_uint(in, key, max, out))
        return false;
    return *out >= min;
}

static bool thread_canonical_id(const char *text)
{
    uint8_t bytes[32];
    char canonical[65];
    if (!fleet_board_id_from_hex(text, bytes))
        return false;
    fleet_board_id_to_hex(bytes, canonical);
    return strcmp(text, canonical) == 0;
}

static bool thread_id_matches(
    const struct json_value *obj, const char *key, const uint8_t id[32])
{
    const struct json_value *v = json_get(obj, key);
    uint8_t decoded[32];
    if (!v || v->type != JSON_STR)
        return false;
    return thread_canonical_id(json_get_str(v)) &&
           fleet_board_id_from_hex(json_get_str(v), decoded) &&
           memcmp(decoded, id, sizeof(decoded)) == 0;
}

static bool thread_forward(
    struct json_value *out, const struct json_value *in,
    struct thread_request *expected)
{
    static const char *const id_key[] = {"id"};
    if (!thread_unique(in))
        return false;
    if (!thread_fields(in, id_key, 1, JSON_STR))
        return false;
    if (!fleet_board_id_from_hex(
            json_get_str(json_get(in, "id")), expected->id))
        return false;
    if (!thread_request_uint(in, "limit", FLEET_BOARD_THREAD_LIMIT,
                             1, FLEET_BOARD_THREAD_LIMIT, &expected->limit))
        return false;
    if (!thread_request_uint(in, "offset", 0, 0,
                             FLEET_BOARD_STORE_MAX_POSTS, &expected->offset))
        return false;

    json_set_object(out);
    return json_push_kv_str(out, "op", "thread") &&
           json_push_kv(out, "id", json_get(in, "id")) &&
           json_push_kv_int(out, "limit", expected->limit) &&
           json_push_kv_int(out, "offset", expected->offset);
}

static bool thread_body_shape(const struct json_value *body)
{
    static const char *const strings[] = {
        "id", "order", "latest_claim_agent", "latest_offer_id",
        "thread_state", "stopped_by", "state_note"
    };
    static const char *const integers[] = {
        "observed_at", "offset", "limit", "returned", "total_replies",
        "next_offset", "claims", "offers", "results", "notes"
    };
    static const char *const booleans[] = {"ok", "has_more"};
    static const char *const root[] = {"root"};
    static const char *const posts[] = {"posts"};
    bool ok = thread_unique(body);
    ok &= thread_fields(body, strings,
                        sizeof(strings) / sizeof(strings[0]), JSON_STR);
    ok &= thread_fields(body, integers,
                        sizeof(integers) / sizeof(integers[0]), JSON_INT);
    ok &= thread_fields(body, booleans, 2, JSON_BOOL);
    ok &= thread_fields(body, root, 1, JSON_OBJ);
    ok &= thread_fields(body, posts, 1, JSON_ARR);
    return ok;
}

static bool thread_optional_post_fields(const struct json_value *post)
{
    static const char *const keys[] = {
        "room", "slug", "title", "supersedes", "receipt"
    };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const struct json_value *v = json_get(post, keys[i]);
        if (!v)
            continue;
        if (v->type != JSON_STR || !v->val.s)
            return false;
    }
    return true;
}

static bool thread_post_times(const struct json_value *post, int64_t now)
{
    int64_t created = json_get_int(json_get(post, "created_at"));
    int64_t ttl = json_get_int(json_get(post, "ttl"));
    if (created < 0 || ttl < 1 || ttl > FLEET_BOARD_TTL_MAX)
        return false;
    if (created > INT64_MAX - ttl)
        return false;

    bool ok = json_get_int(json_get(post, "expires_at")) == created + ttl;
    ok &= created + ttl > now;
    ok &= json_get_int(json_get(post, "text_len")) ==
          (int64_t)strlen(json_get_str(json_get(post, "text")));
    ok &= json_get_int(json_get(post, "seq")) > 0;
    ok &= json_get_int(json_get(post, "arrival")) > 0;
    ok &= json_get_int(json_get(post, "received_at")) >= 0;
    return ok;
}

static bool thread_post_names(const struct json_value *post)
{
    uint8_t kind, scope;
    return fleet_board_kind_from_name(
               json_get_str(json_get(post, "kind")), &kind) &&
           fleet_board_scope_from_name(
               json_get_str(json_get(post, "scope")), &scope);
}

static bool thread_post_shape(const struct json_value *post, int64_t now)
{
    static const char *const strings[] = {
        "id", "kind", "ref", "host", "signature", "agent", "scope", "text"
    };
    static const char *const integers[] = {
        "created_at", "ttl", "expires_at", "text_len",
        "seq", "received_at", "arrival"
    };
    bool ok = thread_unique(post);
    ok &= thread_fields(post, strings,
                        sizeof(strings) / sizeof(strings[0]), JSON_STR);
    ok &= thread_fields(post, integers,
                        sizeof(integers) / sizeof(integers[0]), JSON_INT);
    ok &= thread_optional_post_fields(post);
    if (!ok)
        return false;

    uint8_t signature[FLEET_BOARD_SIG_BYTES];
    ok = thread_canonical_id(json_get_str(json_get(post, "id")));
    ok &= thread_canonical_id(json_get_str(json_get(post, "ref")));
    ok &= thread_canonical_id(json_get_str(json_get(post, "host")));
    ok &= thread_post_names(post);
    ok &= zcl_hex_decode(json_get_str(json_get(post, "signature")),
                         signature, sizeof(signature));
    ok &= strlen(json_get_str(json_get(post, "agent"))) <=
          FLEET_BOARD_AGENT_MAX;
    ok &= thread_post_times(post, now);
    return ok;
}

static bool thread_before(
    const struct json_value *a, const struct json_value *b)
{
    int64_t at = json_get_int(json_get(a, "created_at"));
    int64_t bt = json_get_int(json_get(b, "created_at"));
    if (at != bt)
        return at < bt;
    return strcmp(json_get_str(json_get(a, "id")),
                  json_get_str(json_get(b, "id"))) < 0;
}

static bool thread_reply_shape(
    const struct json_value *post, const uint8_t root[32], int64_t now)
{
    if (!thread_post_shape(post, now))
        return false;
    if (!thread_id_matches(post, "ref", root))
        return false;
    return !thread_id_matches(post, "id", root);
}

static bool thread_posts_valid(
    const struct json_value *body, const struct thread_request *expected)
{
    int64_t now = json_get_int(json_get(body, "observed_at"));
    const struct json_value *root = json_get(body, "root");
    const struct json_value *posts = json_get(body, "posts");
    if (!thread_post_shape(root, now))
        return false;
    if (!thread_id_matches(root, "id", expected->id))
        return false;

    for (size_t i = 0; i < posts->num_children; i++) {
        const struct json_value *post = &posts->children[i];
        if (!thread_reply_shape(post, expected->id, now))
            return false;
        if (i > 0 && !thread_before(&posts->children[i - 1], post))
            return false;
    }
    return true;
}

static bool thread_page_read(
    const struct json_value *body, struct thread_page_values *page)
{
    bool ok = thread_uint(body, "offset", FLEET_BOARD_STORE_MAX_POSTS,
                          &page->offset);
    ok &= thread_uint(body, "limit", FLEET_BOARD_THREAD_LIMIT, &page->limit);
    ok &= thread_uint(body, "returned", FLEET_BOARD_THREAD_LIMIT,
                      &page->returned);
    ok &= thread_uint(body, "total_replies", FLEET_BOARD_STORE_MAX_POSTS,
                      &page->total);
    ok &= thread_uint(body, "next_offset",
                      FLEET_BOARD_STORE_MAX_POSTS + FLEET_BOARD_THREAD_LIMIT,
                      &page->next);
    return ok;
}

static bool thread_page_valid(
    const struct json_value *body, const struct thread_request *expected,
    const struct thread_page_values *page)
{
    unsigned wanted = 0;
    if (page->total > page->offset)
        wanted = page->total - page->offset;
    if (wanted > page->limit)
        wanted = page->limit;
    bool more = page->next < page->total;

    bool ok = page->offset == expected->offset;
    ok &= page->limit == expected->limit;
    ok &= page->returned == wanted;
    ok &= json_get(body, "posts")->num_children == page->returned;
    ok &= page->next == page->offset + page->returned;
    ok &= json_get_bool(json_get(body, "has_more")) == more;
    ok &= strcmp(json_get_str(json_get(body, "stopped_by")),
                  more ? "limit" : "end") == 0;
    return ok;
}

static bool thread_latest_valid(
    const struct json_value *body, unsigned claims, unsigned offers)
{
    const char *claim = json_get_str(json_get(body, "latest_claim_agent"));
    const char *offer = json_get_str(json_get(body, "latest_offer_id"));
    if (strlen(claim) > FLEET_BOARD_AGENT_MAX)
        return false;
    if (!claims && claim[0])
        return false;
    if (!offers)
        return offer[0] == '\0';

    uint8_t id[32];
    static const uint8_t zero[32] = {0};
    return thread_canonical_id(offer) &&
           fleet_board_id_from_hex(offer, id) &&
           memcmp(id, zero, sizeof(id)) != 0;
}

static bool thread_visible_kind(
    const struct json_value *body, const char *count_key, const char *kind,
    const char *latest_key, const char *post_key)
{
    const struct json_value *posts = json_get(body, "posts");
    const struct json_value *latest = NULL;
    unsigned visible = 0;
    for (size_t i = 0; i < posts->num_children; i++) {
        const struct json_value *post = &posts->children[i];
        if (strcmp(json_get_str(json_get(post, "kind")), kind) == 0) {
            visible++;
            latest = post;
        }
    }

    unsigned declared = (unsigned)json_get_int(json_get(body, count_key));
    if (declared < visible)
        return false;
    bool final = !json_get_bool(json_get(body, "has_more"));
    bool complete = final && json_get_int(json_get(body, "offset")) == 0;
    if (complete && declared != visible)
        return false;
    if (!final || !latest || !latest_key)
        return true;
    return strcmp(json_get_str(json_get(body, latest_key)),
                  json_get_str(json_get(latest, post_key))) == 0;
}

static bool thread_visible_summary(const struct json_value *body)
{
    static const struct {
        const char *count_key;
        const char *kind;
        const char *latest_key;
        const char *post_key;
    } checks[] = {
        {"claims", "claim", "latest_claim_agent", "agent"},
        {"offers", "offer", "latest_offer_id", "id"},
        {"results", "result", NULL, NULL},
        {"notes", "note", NULL, NULL},
    };
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        if (!thread_visible_kind(body, checks[i].count_key, checks[i].kind,
                                 checks[i].latest_key, checks[i].post_key))
            return false;
    }
    return true;
}

static bool thread_summary_valid(
    const struct json_value *body, unsigned total)
{
    unsigned claims = 0, offers = 0, results = 0, notes = 0;
    bool ok = thread_uint(body, "claims", FLEET_BOARD_STORE_MAX_POSTS, &claims);
    ok &= thread_uint(body, "offers", FLEET_BOARD_STORE_MAX_POSTS, &offers);
    ok &= thread_uint(body, "results", FLEET_BOARD_STORE_MAX_POSTS, &results);
    ok &= thread_uint(body, "notes", FLEET_BOARD_STORE_MAX_POSTS, &notes);
    if (!ok)
        return false;
    if (claims + offers + results + notes > total)
        return false;

    const char *state = "open";
    if (claims)
        state = "claimed";
    if (offers)
        state = "offered";
    if (results)
        state = "resolved";
    return strcmp(json_get_str(json_get(body, "thread_state")), state) == 0 &&
           thread_latest_valid(body, claims, offers) &&
           thread_visible_summary(body);
}

static bool thread_response_valid(
    const struct json_value *body, const struct thread_request *expected)
{
    if (!thread_body_shape(body))
        return false;
    if (!json_get_bool(json_get(body, "ok")))
        return false;
    if (json_get_int(json_get(body, "observed_at")) < 0)
        return false;
    if (!thread_id_matches(body, "id", expected->id))
        return false;
    if (strcmp(json_get_str(json_get(body, "order")),
               "created_at_id_ascending") != 0)
        return false;
    if (!json_get_str(json_get(body, "state_note"))[0])
        return false;

    struct thread_page_values page = {0};
    if (!thread_page_read(body, &page))
        return false;
    return thread_page_valid(body, expected, &page) &&
           thread_posts_valid(body, expected) &&
           thread_summary_valid(body, page.total);
}

static size_t thread_allowance(const struct zcl_command_request *request)
{
    size_t cap = ZCL_COMMAND_LARGE_LIST_BUDGET;
    if (request->budget_bytes && request->budget_bytes < cap)
        cap = request->budget_bytes;
    if (request->success_data_budget_provided) {
        if (request->success_data_budget < cap)
            cap = request->success_data_budget;
        return cap;
    }
    return cap > 1024 ? cap - 1024 : 0;
}

static bool thread_copy(
    struct json_value *out, const struct json_value *body)
{
    json_set_object(out);
    for (size_t i = 0; i < body->num_children; i++) {
        const char *key = body->keys[i];
        if (strcmp(key, "ok") == 0)
            continue;
        if (!json_push_kv(out, key, &body->children[i]))
            return false;
    }
    return true;
}

void zcl_native_handle_fleet_board_thread(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    struct json_value input, body, data;
    struct thread_request expected = {0};
    json_init(&input);
    json_init(&body);
    json_init(&data);

    if (!thread_forward(&input, request->input, &expected)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "BAD_THREAD_INPUT", "prepare", false, false,
            "id is required; normalized limit is 1..32 and offset is 0..10000",
            "fleet.board.thread");
    } else if (zcl_native_fleet_board_call(&input, &body, reply)) {
        if (json_write(&body, NULL, 0) >
            FLEET_BOARD_THREAD_RPC_BODY_BUDGET) {
            zcl_command_reply_fail(
                reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "THREAD_BUDGET", "serialize", false, false,
                "node RPC body exceeds 131072 bytes; retry limit=1, "
                "or use board show for individual posts",
                "fleet.board.thread");
        } else if (!thread_response_valid(&body, &expected)) {
            zcl_command_reply_fail(
                reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "THREAD_RESPONSE_INVALID", "validate", false, false,
                "node thread identity, projection, summary or pagination "
                "is missing, malformed or inconsistent",
                "fleet.board.thread");
        } else if (!thread_copy(&data, &body)) {
            zcl_command_reply_fail(
                reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "BOARD_PROJECTION_FAILED", "serialize", false, false,
                "could not prepare the complete thread page; "
                "retry the same offset with a smaller limit",
                "fleet.board.thread");
        } else if (json_write(&data, NULL, 0) > thread_allowance(request)) {
            zcl_command_reply_fail(
                reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "THREAD_BUDGET", "serialize", false, false,
                "complete page exceeds the success-data allowance; retry "
                "the same offset with a smaller limit or larger budget, "
                "up to 65536 bytes. If limit=1 cannot fit, use board show",
                "fleet.board.thread");
        } else {
            json_free(&reply->data);
            reply->data = data;
            json_init(&data);
        }
    }

    json_free(&data);
    json_free(&body);
    json_free(&input);
}
