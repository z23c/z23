/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Complete descriptive thread summaries with bounded pages. */

#include "boot_fleet_board_rpc_internal.h"
#include "models/fleet_board_thread.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>

struct thread_view {
    uint8_t id[32];
    unsigned limit;
    unsigned offset;
    unsigned total;
    unsigned returned;
    unsigned claims;
    unsigned offers;
    unsigned results;
    unsigned notes;
    bool root_seen;
    bool thread_full;
    char latest_claim_agent[FLEET_BOARD_AGENT_MAX + 1];
    char latest_offer_id[65];
    struct json_value root;
    struct json_value posts;
};

static bool thread_digits(const char *s, unsigned max, unsigned *out)
{
    unsigned n = 0;
    if (!s || !s[0])
        return false;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9')
            return false;
        n = n * 10u + (unsigned)(c - '0');
        if (n > max)
            return false;
    }
    *out = n;
    return true;
}

static bool thread_number(
    const struct json_value *in, const char *key,
    unsigned fallback, unsigned min, unsigned max, unsigned *out)
{
    const struct json_value *v = json_get(in, key);
    unsigned n = fallback;
    if (v) {
        if (v->type == JSON_INT) {
            int64_t value = json_get_int(v);
            if (value < 0 || value > (int64_t)max)
                return false;
            n = (unsigned)value;
        } else if (v->type == JSON_STR) {
            if (!thread_digits(json_get_str(v), max, &n))
                return false;
        } else {
            return false;
        }
    }
    if (n < min)
        return false;
    *out = n;
    return true;
}

static bool thread_parse(
    const struct json_value *in, struct thread_view *view)
{
    const struct json_value *id = json_get(in, "id");
    if (!id || id->type != JSON_STR)
        return false;
    if (!fleet_board_id_from_hex(json_get_str(id), view->id))
        return false;
    return thread_number(in, "limit", FLEET_BOARD_THREAD_LIMIT,
                         1, FLEET_BOARD_THREAD_LIMIT, &view->limit) &&
           thread_number(in, "offset", 0, 0,
                         FLEET_BOARD_STORE_MAX_POSTS, &view->offset);
}

static const char *thread_state(const struct thread_view *view)
{
    if (view->results)
        return "resolved";
    if (view->offers)
        return "offered";
    return view->claims ? "claimed" : "open";
}

static void thread_count(
    struct thread_view *view, const struct fleet_board_post *post)
{
    switch (post->kind) {
    case FLEET_BOARD_KIND_CLAIM:
        view->claims++;
        (void)snprintf(view->latest_claim_agent,
                       sizeof(view->latest_claim_agent), "%s", post->agent);
        break;
    case FLEET_BOARD_KIND_OFFER:
        view->offers++;
        fleet_board_id_to_hex(post->id, view->latest_offer_id);
        break;
    case FLEET_BOARD_KIND_RESULT:
        view->results++;
        break;
    case FLEET_BOARD_KIND_NOTE:
        view->notes++;
        break;
    default:
        break;
    }
}

static bool thread_visit(const struct db_fleet_board_post *row, void *ctx)
{
    struct thread_view *view = ctx;

    if (memcmp(row->post.id, view->id, 32) == 0) {
        if (view->root_seen)
            return false;
        view->root_seen = true;
        json_set_object(&view->root);
        return fb_render_post_fields(&view->root, row, true) &&
               json_push_kv_int(&view->root, "arrival", row->arrival);
    }

    if (view->total >= FLEET_BOARD_STORE_MAX_POSTS) {
        view->thread_full = true;
        return false;
    }
    thread_count(view, &row->post);
    unsigned index = view->total++;

    if (index < view->offset || view->returned >= view->limit)
        return true;

    struct json_value item;
    json_init(&item);
    json_set_object(&item);
    bool ok = fb_render_post_fields(&item, row, true) &&
              json_push_kv_int(&item, "arrival", row->arrival) &&
              json_push_back(&view->posts, &item);
    json_free(&item);
    if (ok)
        view->returned++;
    return ok;
}

static bool thread_summary(
    struct json_value *out, const struct thread_view *view)
{
    return json_push_kv_int(out, "claims", view->claims) &&
           json_push_kv_int(out, "offers", view->offers) &&
           json_push_kv_int(out, "results", view->results) &&
           json_push_kv_int(out, "notes", view->notes) &&
           json_push_kv_str(out, "latest_claim_agent",
                            view->latest_claim_agent) &&
           json_push_kv_str(out, "latest_offer_id", view->latest_offer_id) &&
           json_push_kv_str(out, "thread_state", thread_state(view));
}

static bool thread_page(
    struct json_value *out, const struct thread_view *view)
{
    unsigned next = view->offset + view->returned;
    bool more = next < view->total;
    return json_push_kv_int(out, "offset", view->offset) &&
           json_push_kv_int(out, "limit", view->limit) &&
           json_push_kv_int(out, "returned", view->returned) &&
           json_push_kv_int(out, "total_replies", view->total) &&
           json_push_kv_int(out, "next_offset", next) &&
           json_push_kv_bool(out, "has_more", more) &&
           json_push_kv_str(out, "stopped_by", more ? "limit" : "end");
}

static bool thread_render(
    struct json_value *out, const struct thread_view *view, int64_t now)
{
    char id[65];
    fleet_board_id_to_hex(view->id, id);
    json_set_object(out);
    bool ok = json_push_kv_bool(out, "ok", true) &&
              json_push_kv_str(out, "id", id) &&
              json_push_kv_int(out, "observed_at", now) &&
              json_push_kv_str(out, "order", "created_at_id_ascending") &&
              json_push_kv(out, "root", &view->root) &&
              json_push_kv(out, "posts", &view->posts);
    return ok && thread_summary(out, view) && thread_page(out, view) &&
           json_push_kv_str(out, "state_note",
               "Descriptive local board statements only. Agent labels are "
               "self-chosen; claims, offers and results establish neither "
               "ownership nor gate acceptance.");
}

static void thread_read_error(struct json_value *result,
                              const struct thread_view *view)
{
    if (view->thread_full)
        fb_error(result, "THREAD_TOO_LARGE",
                 "the thread exceeds the local reply capacity; "
                 "no summary or page is available");
    else
        fb_error(result, "BOARD_READ_FAILED",
                 "The complete conversation could not be read and checked, so "
                 "no summary or page is available. Try again; if this continues, "
                 "check the node logs for details.");
}

#ifdef ZCL_TESTING
/* The model currently enforces its row ceiling before invoking the visitor.
 * Exercise the visitor's independent ceiling without fabricating model status. */
void fb_test_thread_visit_refusal(bool duplicate_root, struct json_value *result)
{
    struct thread_view view = {.total = FLEET_BOARD_STORE_MAX_POSTS};
    struct db_fleet_board_post row = {0};
    view.id[0] = 1;
    view.root_seen = duplicate_root;
    row.post.id[0] = duplicate_root ? 1 : 2;
    json_init(&view.root);
    json_init(&view.posts);
    if (!thread_visit(&row, &view))
        thread_read_error(result, &view);
    json_free(&view.posts);
    json_free(&view.root);
}
#endif

void fb_op_thread(
    struct node_db *ndb, const struct json_value *in,
    struct json_value *result, int64_t now)
{
    struct thread_view view = {0};
    if (!thread_parse(in, &view)) {
        fb_error(result, "BAD_THREAD_INPUT",
                 "id is a 64-character post id; limit is 1..32; "
                 "offset is 0..10000");
        return;
    }

    json_init(&view.root);
    json_init(&view.posts);
    json_set_array(&view.posts);
    enum fleet_board_lookup_status status =
        db_fleet_board_thread_scan(ndb, view.id, now, thread_visit, &view);

    if (status == FLEET_BOARD_LOOKUP_ERROR)
        thread_read_error(result, &view);
    else if (status == FLEET_BOARD_LOOKUP_ABSENT)
        fb_error(result, "NOT_FOUND",
                 "no unexpired root with that id is held here");
    else if (!thread_render(result, &view, now))
        fb_error(result, "BOARD_ALLOC_FAILED",
                 "the complete thread response could not be constructed");
    else if (json_write(result, NULL, 0) >
             FLEET_BOARD_THREAD_RPC_BODY_BUDGET)
        fb_error(result, "THREAD_BUDGET",
                 "the node RPC body exceeds 131072 bytes; retry the same "
                 "offset with limit=1. If limit=1 also fails, use board show "
                 "for individual posts; this operation cannot fit the page");

    json_free(&view.posts);
    json_free(&view.root);
}
