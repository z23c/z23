/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Resident fleet board list and exact-post read RPCs. */
#include "boot_fleet_board_rpc_internal.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "models/fleet_board_post.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Signed creation is supplied by the author; storage time is this node's
 * clock. The difference is descriptive and may be negative under clock skew. */
static bool fb_show_store_offset(struct json_value *result,
                                 const struct db_fleet_board_post *row)
{
    struct json_value offset;
    json_init(&offset);
    if (row->post.created_at > 0 && row->post.created_at <= INT64_MAX &&
        row->received_at > 0)
        json_set_int(&offset, row->received_at - (int64_t)row->post.created_at);
    else
        json_set_null(&offset);
    bool ok = json_push_kv(result, "created_to_local_store_s", &offset);
    json_free(&offset);
    return ok;
}

static void fb_show_ambiguous(struct json_value *result,
                              const uint8_t matches[][32], size_t count)
{
    fb_error(result, "AMBIGUOUS_ID",
             "id prefix matches multiple posts; pass more hex characters");
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++) {
        char hex[65];
        fleet_board_id_to_hex(matches[i], hex);
        struct json_value item;
        json_init(&item);
        json_set_str(&item, hex);
        ok = json_push_back(&arr, &item);
        json_free(&item);
    }
    if (ok)
        (void)json_push_kv(result, "matches", &arr);
    json_free(&arr);
}

void fb_op_show(struct node_db *ndb, const struct json_value *in,
                struct json_value *result)
{
    const char *hex = fb_str(in, "id", NULL);
    struct db_fleet_board_post row;
    uint8_t matches[5][32];
    size_t match_count = 0;
    enum fleet_board_prefix_status status =
        db_fleet_board_post_find_prefix(ndb, hex, &row, matches, 5,
                                        &match_count);
    if (status == FLEET_BOARD_PREFIX_INVALID) {
        fb_error(result, "BAD_ID",
                 "id must be an 8 to 64 character hex post id");
        return;
    }
    if (status == FLEET_BOARD_PREFIX_UNREADABLE) {
        fb_error(result, "BOARD_READ_FAILED",
                 "the local board post could not be read; inspect node storage logs");
        return;
    }
    if (status == FLEET_BOARD_PREFIX_NOT_FOUND) {
        fb_error(result, "NOT_FOUND", "no post with that id is held here");
        return;
    }
    if (status == FLEET_BOARD_PREFIX_AMBIGUOUS) {
        fb_show_ambiguous(result, matches, match_count);
        return;
    }
    json_set_object(result);
    if (!json_push_kv_bool(result, "ok", true) ||
        !fb_render_post_fields(result, &row, true) ||
        !fb_show_store_offset(result, &row))
        fb_error(result, "READ_PROJECTION_FAILED",
                 "The complete post could not be prepared for display. Please try reading it again.");
}
bool fb_render_list(struct json_value *result,
                           const struct db_fleet_board_post *rows, int n)
{
    json_set_object(result);
    bool ok = json_push_kv_bool(result, "ok", true);
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    for (int i = 0; ok && i < n; i++) {
        struct json_value item;
        json_init(&item);
        json_set_object(&item);
        ok = fb_render_post_fields(&item, &rows[i], true) &&
             json_push_kv_int(&item, "arrival", rows[i].arrival) &&
             json_push_back(&arr, &item);
        json_free(&item);
    }
    ok = ok && json_push_kv(result, "posts", &arr);
    json_free(&arr);
    return ok && json_push_kv_int(result, "returned", n);
}

static bool fb_list_bad_cursor(struct json_value *result, const char *why)
{
    fb_error(result, "BAD_CURSOR", why);
    return false;
}

static bool fb_list_cursor(const struct json_value *in, struct json_value *result,
                           struct fleet_board_filter *filter)
{
    const struct json_value *before_time = json_get(in, "before_created_at");
    const struct json_value *before_id = json_get(in, "before_id");
    if ((before_time != NULL) != (before_id != NULL) ||
        (before_time && (before_time->type != JSON_INT ||
         json_get_int(before_time) <= 0 || before_id->type != JSON_STR ||
         !zcl_hex_decode_lower(json_get_str(before_id), filter->before_id, 32))))
        return fb_list_bad_cursor(result, "before_created_at and before_id must be a positive timestamp and 64-character post id together");
    if (before_time) {
        filter->before_set = true;
        filter->before_created_at = json_get_int(before_time);
    }
    return true;
}

/* `before=<post id>`: the page that follows that post, newest first. The id
 * is resolved to the (created_at, id) keyset the pair above names, so it is
 * the same cursor in a shorter spelling. */
static bool fb_list_before_post(struct node_db *ndb, const struct json_value *in,
                                struct json_value *result, int64_t now,
                                struct fleet_board_filter *filter)
{
    const char *hex = fb_str(in, "before", NULL);
    if (!hex)
        return true;
    struct fleet_board_filter by_id = {0};
    struct db_fleet_board_post row;
    bool complete = false;
    if (filter->before_set || !fleet_board_id_from_hex(hex, by_id.id))
        return fb_list_bad_cursor(result, "before is one 64-character post id and cannot be combined with before_created_at");
    by_id.id_set = true;
    if (db_fleet_board_list_checked(ndb, &by_id, now, &row, 1, &complete) != 1)
        return fb_list_bad_cursor(result, complete
            ? "before names a post this node does not hold (it may have expired); pass before_created_at and before_id instead"
            : "the board could not be read to resolve before; try again");
    filter->before_set = true;
    filter->before_created_at = (int64_t)row.post.created_at;
    memcpy(filter->before_id, row.post.id, 32);
    return true;
}

static bool fb_list_after(const struct json_value *in, struct json_value *result,
                          struct fleet_board_filter *filter)
{
    const struct json_value *after = json_get(in, "after");
    if (!after)
        return true;
    if (after->type != JSON_INT || json_get_int(after) < 0)
        return fb_list_bad_cursor(result, "after is a non-negative arrival number (a post's arrival, or head_arrival)");
    if (filter->before_set)
        return fb_list_bad_cursor(result, "after reads forward and before reads backward; pass one");
    filter->after_set = true;
    filter->after_arrival = json_get_int(after);
    return true;
}

static bool fb_list_room(const struct json_value *in, struct json_value *result,
                         struct fleet_board_filter *filter)
{
    const struct json_value *room = json_get(in, "room");
    const char *name = room && room->type == JSON_STR ? json_get_str(room) : "";
    if (room && (room->type != JSON_STR || !name || (name[0] && !fleet_board_room_valid(name)))) {
        fb_error(result, "BAD_ROOM", "Use 1..32 lowercase letters or digits, with internal hyphens allowed, or omit the room filter.");
        json_push_kv_str(result, "next_action", "use_valid_exact_room_or_omit_filter");
        return false;
    }
    (void)snprintf(filter->room, sizeof(filter->room), "%s", name);
    return true;
}

/* Rooms left out unless asked for. A bare listing drops the vitals room (one
 * post per machine per minute); naming any room, or `exclude_room=none`, keeps
 * the caller in charge. */
static bool fb_list_exclude_room(const struct json_value *in, struct json_value *result,
                                 struct fleet_board_filter *filter)
{
    const char *name = fb_str(in, "exclude_room", NULL);
    if (name && !strcmp(name, "none"))
        return true;
    if (!name && !filter->room[0])
        name = FLEET_BOARD_ROOM_VITALS;
    if (name && (!fleet_board_room_valid(name) || !strcmp(name, filter->room))) {
        fb_error(result, "BAD_ROOM", "exclude_room is one valid room name other than room, or none to exclude nothing");
        return false;
    }
    if (name)
        (void)snprintf(filter->exclude_room, sizeof(filter->exclude_room), "%s", name);
    return true;
}

static bool fb_list_ref(const struct json_value *in, struct json_value *result,
                        struct fleet_board_filter *filter)
{
    const char *hex = fb_str(in, "ref", NULL);
    if (!hex)
        return true;
    if (!fleet_board_id_from_hex(hex, filter->ref)) {
        fb_error(result, "BAD_REF", "ref must be a 64-character post id hex");
        return false;
    }
    filter->ref_set = true;
    return true;
}

static bool fb_list_kind_name(const struct json_value *in, const char *key,
                              struct json_value *result, uint8_t *out)
{
    const struct json_value *v = json_get(in, key);
    if (v && v->type != JSON_STR) {
        fb_error(result, "BAD_KIND", "kind must be a string");
        return false;
    }
    const char *kind = json_get_str(v);
    if (kind && kind[0] && !fleet_board_kind_from_name(kind, out)) {
        fb_error(result, "BAD_KIND", "unknown post kind");
        return false;
    }
    return true;
}

static bool fb_list_agent(const struct json_value *in, const char *key,
                          struct json_value *result, char *out)
{
    const struct json_value *v = json_get(in, key);
    const char *agent = fb_str(in, key, "");
    if ((v && v->type != JSON_STR) || strlen(agent) > FLEET_BOARD_AGENT_MAX) {
        fb_error(result, "BAD_AGENT", "agent names must be strings of at most 32 bytes");
        return false;
    }
    (void)snprintf(out, FLEET_BOARD_AGENT_MAX + 1, "%s", agent);
    return true;
}

/* scope: public, fleet, legacy, or all (the default: every scope, no filter).
 * "legacy" selects the pre-scope rows explicitly; "public" means the signed
 * public scope only, while a bare list sees both. */
static bool fb_list_scope(const struct json_value *in, struct json_value *result,
                          struct fleet_board_filter *filter)
{
    const char *scope = fb_str(in, "scope", NULL);
    if (!scope || !scope[0] || !strcmp(scope, "all"))
        return true;
    filter->scope_set = true;
    if (strcmp(scope, "legacy") == 0) {
        filter->scope = FLEET_BOARD_SCOPE_LEGACY_PUBLIC;
        return true;
    }
    if (fleet_board_scope_from_name(scope, &filter->scope))
        return true;
    fb_error(result, "BAD_SCOPE", "scope must be public, fleet, legacy, or all");
    return false;
}

static bool fb_list_filter_selectors(const struct json_value *in,
                                     struct json_value *result,
                                     struct fleet_board_filter *filter)
{
    const struct json_value *v = json_get(in, "host");
    if (v && v->type != JSON_STR) {
        fb_error(result, "BAD_HOST", "host must be a 64-character public key hex string");
        return false;
    }
    const char *host = fb_str(in, "host", NULL);
    if (host && host[0]) {
        if (!fleet_board_id_from_hex(host, filter->host_pubkey)) {
            fb_error(result, "BAD_HOST",
                     "host must be a 64-character public key hex");
            return false;
        }
        filter->host_set = true;
    }
    return fb_list_kind_name(in, "kind", result, &filter->kind) &&
           fb_list_kind_name(in, "exclude_kind", result, &filter->exclude_kind) &&
           fb_list_agent(in, "agent", result, filter->agent) &&
           fb_list_agent(in, "exclude_agent", result, filter->exclude_agent) &&
           fb_list_ref(in, result, filter);
}

static bool fb_list_open(const struct json_value *in, struct json_value *result,
                         struct fleet_board_filter *filter)
{
    const struct json_value *v = json_get(in, "open");
    if (v && v->type != JSON_BOOL) {
        fb_error(result, "BAD_OPEN", "open must be a boolean");
        return false;
    }
    filter->open_only = v && v->val.b;
    if (filter->open_only && filter->kind != 0 &&
        filter->kind != FLEET_BOARD_KIND_PROBLEM &&
        filter->kind != FLEET_BOARD_KIND_NEED &&
        filter->kind != FLEET_BOARD_KIND_CLAIM) {
        fb_error(result, "BAD_OPEN", "open applies only to problem, need, or claim");
        return false;
    }
    return true;
}

static bool fb_list_slug_since(const struct json_value *in,
                               struct json_value *result,
                               struct fleet_board_filter *filter)
{
    const struct json_value *since = json_get(in, "since");
    if (since && since->type != JSON_INT) {
        fb_error(result, "BAD_SINCE", "since must be an integer timestamp");
        return false;
    }
    const struct json_value *v = json_get(in, "slug");
    const char *slug = fb_str(in, "slug", "");
    if ((v && v->type != JSON_STR) || strlen(slug) >= sizeof(filter->slug)) {
        fb_error(result, "BAD_SLUG", "slug must be a string within the board slug byte limit");
        return false;
    }
    filter->since = fb_int(in, "since", 0);
    (void)snprintf(filter->slug, sizeof(filter->slug), "%s", slug);
    return true;
}

static bool fb_list_filter(struct node_db *ndb, const struct json_value *in,
                           struct json_value *result, int64_t now,
                           struct fleet_board_filter *out)
{
    struct fleet_board_filter filter = {0};
    if (!fb_list_cursor(in, result, &filter) ||
        !fb_list_before_post(ndb, in, result, now, &filter) ||
        !fb_list_after(in, result, &filter) ||
        !fb_list_filter_selectors(in, result, &filter) ||
        !fb_list_open(in, result, &filter))
        return false;
    if (!fb_list_slug_since(in, result, &filter) ||
        !fb_list_scope(in, result, &filter) ||
        !fb_list_room(in, result, &filter) ||
        !fb_list_exclude_room(in, result, &filter))
        return false;
    *out = filter;
    return true;
}

/* How the page ended, so a short page is never mistaken for the end of the
 * board: `end` (nothing older/newer matches) or `limit` (the row limit was
 * reached). The command layer reports `byte_budget` when its reply budget cuts
 * the page short. */
static bool fb_list_describe(struct json_value *result, int64_t asked,
                             int64_t applied, int64_t head,
                             const struct fleet_board_filter *filter, bool has_more)
{
    bool ok = json_push_kv_int(result, "limit", asked) &&
              json_push_kv_int(result, "limit_applied", applied) &&
              json_push_kv_int(result, "limit_max", FLEET_BOARD_LIST_MAX) &&
              json_push_kv_int(result, "head_arrival", head) &&
              json_push_kv_str(result, "order",
                               filter->after_set ? "oldest_first" : "newest_first") &&
              json_push_kv_str(result, "stopped_by", has_more ? "limit" : "end");
    if (filter->exclude_room[0])
        ok = ok && json_push_kv_str(result, "excluded_room", filter->exclude_room);
    return ok;
}

static bool fb_list_cursors(struct json_value *result,
                            const struct fleet_board_filter *filter,
                            const struct db_fleet_board_post *rows, int n,
                            bool has_more)
{
    char id[65];
    if (filter->after_set) {
        int64_t last = n > 0 ? rows[n - 1].arrival : filter->after_arrival;
        return json_push_kv_int(result, "next_after", last);
    }
    if (!has_more || n <= 0)
        return true;
    fleet_board_id_to_hex(rows[n - 1].post.id, id);
    return json_push_kv_int(result, "next_created_at", rows[n - 1].post.created_at) &&
           json_push_kv_str(result, "next_id", id) &&
           json_push_kv_str(result, "next_before", id);
}

static bool fb_list_render(struct json_value *result,
                           const struct fleet_board_filter *filter,
                           const struct db_fleet_board_post *rows, int n,
                           bool has_more, int64_t asked, int64_t applied,
                           int64_t head)
{
    return fb_render_list(result, rows, n) &&
           json_push_kv_bool(result, "has_more", has_more) &&
           fb_list_describe(result, asked, applied, head, filter, has_more) &&
           fb_list_cursors(result, filter, rows, n, has_more);
}

void fb_op_list(struct node_db *ndb, const struct json_value *in,
                       struct json_value *result, int64_t now)
{
    struct fleet_board_filter filter;
    if (!fb_list_filter(ndb, in, result, now, &filter)) return;

    int64_t asked = fb_int(in, "limit", 50);
    int64_t limit = asked;
    if (limit <= 0 || limit > FLEET_BOARD_LIST_MAX)
        limit = FLEET_BOARD_LIST_MAX;
    /* Snapshot ceiling, read before the page: a post that arrives meanwhile
     * is left for the next `after=head_arrival` read instead of landing in
     * both. */
    int64_t head = 0;
    if (!db_fleet_board_head_arrival(ndb, &head)) {
        fb_error(result, "BOARD_READ_FAILED",
                 "the board list could not be read completely; try again");
        return;
    }
    filter.max_arrival = head;

    struct db_fleet_board_post *rows =
        zcl_calloc((size_t)limit, sizeof(*rows), "fleet_board.rpc.list");
    if (!rows) {
        fb_error(result, "BOARD_ALLOC_FAILED",
                 "the bounded board result snapshot could not be allocated");
        return;
    }
    bool complete = false;
    bool has_more = false;
    int n = db_fleet_board_list_page(ndb, &filter, now, rows, (size_t)limit,
                                     &complete, &has_more);
    if (!complete)
        fb_error(result, "BOARD_READ_FAILED",
                 "the board list could not be read completely; try again");
    else if (!fb_list_render(result, &filter, rows, n, has_more, asked, limit, head))
        fb_error(result, "BOARD_ALLOC_FAILED", "the board page continuation could not be allocated");
    free(rows);
}

/* ── bundle_find: a held bundle post whose bytes hash to a named sha256 ──
 *
 * `fleet bundle fetch` asks this before it goes to the network. The newest
 * FB_BUNDLE_SCAN_MAX live bundle posts are decoded; one whose raw size and
 * SHA-256 both match is returned whole, and the caller checks the hash
 * again before writing a byte. A miss is NOT_FOUND, never a claim that no
 * peer holds it. Nothing here parses or runs the bytes. */
enum { FB_BUNDLE_SCAN_MAX = 64 };

static bool fb_bundle_row_matches(const struct db_fleet_board_post *row,
                                  uint8_t *raw, const uint8_t want[32],
                                  int64_t size)
{
    size_t len = 0;
    if (!fleet_board_bundle_decode(row->post.text, row->post.text_len, raw,
                                   FLEET_BOARD_BUNDLE_RAW_MAX, &len) ||
        (int64_t)len != size)
        return false;
    uint8_t digest[32];
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_write(&ctx, raw, len);
    sha256_finalize(&ctx, digest);
    return memcmp(digest, want, 32) == 0;
}

bool fb_bundle_ref_ok(const struct fleet_board_post *post,
                      struct json_value *result)
{
    static const uint8_t no_ref[FLEET_BOARD_ID_BYTES] = {0};
    if (post->kind != FLEET_BOARD_KIND_BUNDLE ||
        memcmp(post->ref, no_ref, sizeof(no_ref)) != 0)
        return true;
    fb_error(result, "BUNDLE_NEEDS_REF",
             "a bundle post must name the post it belongs to: pass ref");
    return false;
}

static bool fb_bundle_query(const struct json_value *in, uint8_t want[32],
                            int64_t *size)
{
    const char *hex = fb_str(in, "sha256", NULL);
    *size = fb_int(in, "size", 0);
    return hex && strlen(hex) == 64 && zcl_hex_decode(hex, want, 32) &&
           *size >= 1 && *size <= FLEET_BOARD_BUNDLE_RAW_MAX;
}

void fb_op_bundle_find(struct node_db *ndb, const struct json_value *in,
                       struct json_value *result, int64_t now)
{
    uint8_t want[32];
    int64_t size = 0;
    if (!fb_bundle_query(in, want, &size)) {
        fb_error(result, "BAD_BUNDLE_QUERY",
                 "sha256 must be 64 hex characters and size 1..12288 bytes");
        return;
    }
    struct db_fleet_board_post *rows =
        zcl_calloc(FB_BUNDLE_SCAN_MAX, sizeof(*rows), "fleet_board.rpc.bundle");
    uint8_t *raw = zcl_malloc(FLEET_BOARD_BUNDLE_RAW_MAX, "fleet_board.rpc.bundle");
    if (!rows || !raw) {
        free(rows);
        free(raw);
        fb_error(result, "BOARD_ALLOC_FAILED",
                 "The bundle lookup could not be prepared. Try again.");
        return;
    }
    struct fleet_board_filter filter;
    memset(&filter, 0, sizeof(filter));
    filter.kind = FLEET_BOARD_KIND_BUNDLE;
    bool complete = false;
    int n = db_fleet_board_list_checked(ndb, &filter, now, rows,
                                        FB_BUNDLE_SCAN_MAX, &complete);
    int hit = -1;
    for (int i = 0; i < n && hit < 0; i++)
        if (fb_bundle_row_matches(&rows[i], raw, want, size))
            hit = i;
    if (hit < 0 && !complete)
        fb_error(result, "BOARD_READ_FAILED",
                 "the local board could not be read in full; this is not a miss");
    else if (hit < 0)
        fb_error(result, "NOT_FOUND",
                 "no held bundle post has that sha256 and size");
    else {
        json_set_object(result);
        if (!json_push_kv_bool(result, "ok", true) ||
            !fb_render_post_fields(result, &rows[hit], true))
            fb_error(result, "READ_PROJECTION_FAILED",
                     "The bundle post could not be prepared. Try again.");
    }
    free(rows);
    free(raw);
}
