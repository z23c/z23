/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zcl.app_offer.v1 and v2 catalog entries and reads (see
 * command/native_app_offer.h). Every post is untrusted: its board
 * signature is checked here again, and its text is parsed strictly. */

#include "command/native_app_offer.h"

#include "command/native_app_compose.h"
#include "command/native_fleet_bundle.h"
#include "command/native_app_get_stage.h"
#include "command/app_image.h"
#include "command/native_zcode_package_copy.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "net/acme_b64url.h"
#include "platform/time_compat.h"
#include "platform/toolchain.h"
#include "session/fleet_board_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZAO_PARAMS 256u
#define ZAO_ONION_STATUS_MAX (64u * 1024u)

bool zcl_app_offer_local_endpoint(char host[static 63],
                                  char endpoint[static ZCL_APP_OFFER_ONION_MAX + 1u],
                                  bool *status_read)
{
    struct json_value in; struct zcl_command_reply inner;
    host[0] = endpoint[0] = '\0'; json_init(&in); json_set_object(&in);
    bool ok = zcl_app_offer_call("core.network.onion.status", &in, &inner);
    json_free(&in); if (status_read) *status_read = ok;
    bool ready = ok && vcs_app_offer_endpoint(&inner.data, host, endpoint);
    zcl_command_reply_free(&inner); return ready;
}

bool zcl_app_offer_local_noise_identity(char peer_identity[static 65])
{
    struct json_value in; struct zcl_command_reply inner;
    peer_identity[0] = '\0'; json_init(&in); json_set_object(&in);
    bool ok = zcl_app_offer_call("ops.mesh.identity", &in, &inner);
    json_free(&in);
    const struct json_value *tr = ok ? json_get(&inner.data, "transport") : NULL;
    const struct json_value *fpv =
        tr && tr->type == JSON_OBJ ? json_get(tr, "local_noise_fingerprint_sha3") : NULL;
    const char *fp = fpv && fpv->type == JSON_STR ? json_get_str(fpv) : NULL;
    bool ready = fp && vcs_app_offer_hex_valid(fp, 32);
    if (ready)
        (void)snprintf(peer_identity, 65, "%s", fp);
    zcl_command_reply_free(&inner);
    return ready;
}

/* ── one post, re-verified here ──────────────────────────────────────── */

static const char *zao_str(const struct json_value *post, const char *key)
{
    const struct json_value *v = json_get(post, key);
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

static bool zao_int(const struct json_value *post, const char *key,
                    int64_t lo, int64_t hi, int64_t *out)
{
    const struct json_value *v = json_get(post, key);
    if (!v || v->type != JSON_INT || json_get_int(v) < lo ||
        json_get_int(v) > hi)
        return false;
    *out = json_get_int(v);
    return true;
}

static bool zao_text_field(char *dst, size_t cap, const char *s)
{
    if (!s)
        s = "";
    if (strlen(s) >= cap)
        return false;
    (void)snprintf(dst, cap, "%s", s);
    return true;
}

static bool zao_post_text(const struct json_value *post,
                          struct fleet_board_post *p, const char *room,
                          const char *text)
{
    return zao_text_field(p->room, sizeof(p->room), room) &&
           zao_text_field(p->agent, sizeof(p->agent), zao_str(post, "agent")) &&
           zao_text_field(p->receipt, sizeof(p->receipt), zao_str(post, "receipt")) &&
           zao_text_field(p->text, sizeof(p->text), text);
}

/* The signed fields of a public offer post, from the node's rendering. */
static bool zao_post_fields(const struct json_value *post,
                            struct fleet_board_post *p, const char *expected_kind)
{
    int64_t created = 0, ttl = 0, text_len = 0;
    const char *text = zao_str(post, "text");
    const char *kind = zao_str(post, "kind");
    const char *scope = zao_str(post, "scope");
    const char *room = zao_str(post, "room");
    bool ok = kind && strcmp(kind, expected_kind) == 0 && scope &&
              strcmp(scope, "public") == 0 && room &&
              strcmp(room, ZCL_APP_OFFER_ROOM) == 0 && text &&
              !zao_str(post, "slug") &&
              fleet_board_kind_from_name(kind, &p->kind) &&
              fleet_board_scope_from_name(scope, &p->scope) &&
              zao_int(post, "created_at", 1, INT64_MAX, &created) &&
              zao_int(post, "ttl", 1, FLEET_BOARD_TTL_MAX, &ttl) &&
              zao_int(post, "text_len", 1, ZCL_APP_OFFER_TEXT_MAX,
                      &text_len) &&
              (size_t)text_len == strlen(text);
    ok = ok && zao_post_text(post, p, room, text);
    p->created_at = (uint64_t)created;
    p->ttl = (uint32_t)ttl;
    p->text_len = (uint32_t)text_len;
    return ok;
}

static bool zao_post_keys(const struct json_value *post,
                          struct fleet_board_post *p)
{
    const char *sig = zao_str(post, "signature");
    const char *ref = zao_str(post, "ref");
    return fleet_board_id_from_hex(zao_str(post, "id"), p->id) &&
           fleet_board_id_from_hex(zao_str(post, "host"), p->host_pubkey) &&
           (!ref || fleet_board_id_from_hex(ref, p->ref)) && sig &&
           strlen(sig) == 2u * FLEET_BOARD_SIG_BYTES &&
           zcl_hex_decode_lower(sig, p->signature, FLEET_BOARD_SIG_BYTES);
}

bool zcl_app_offer_parse_row(struct zcl_app_offer_row *row,
                             const char *text, size_t len)
{
    if (!row) return false;
    memset(&row->offer, 0, sizeof(row->offer));
    memset(&row->offer_v2, 0, sizeof(row->offer_v2));
    row->has_v2 = false;
    if (zcl_app_offer_parse(text, len, &row->offer)) return true;
    if (!zcl_app_offer_parse_v2(text, len, &row->offer_v2)) return false;
    const struct zcl_app_offer_v2 *o = &row->offer_v2;
    (void)snprintf(row->offer.name, sizeof(row->offer.name), "%s", o->name);
    (void)snprintf(row->offer.root, sizeof(row->offer.root), "%s", o->root);
    (void)snprintf(row->offer.publisher, sizeof(row->offer.publisher), "%s", o->publisher);
    (void)snprintf(row->offer.carrier, sizeof(row->offer.carrier), "%s", o->carrier);
    (void)snprintf(row->offer.sha256, sizeof(row->offer.sha256), "%s", o->sha256);
    row->offer.size = o->size;
    if (!strcmp(o->route.transport, "tor"))
        (void)snprintf(row->offer.onion, sizeof(row->offer.onion), "%s", o->route.endpoint);
    row->has_v2 = true;
    return true;
}

bool zcl_app_offer_from_post(const struct json_value *post,
                             struct zcl_app_offer_row *row)
{
    if (!post || post->type != JSON_OBJ || !row)
        return false;
    memset(row, 0, sizeof(*row));
    struct fleet_board_post *p =
        zcl_calloc(1, sizeof(*p), "app.offer.post");
    if (!p)
        return false;
    bool ok = zao_post_fields(post, p, ZCL_APP_OFFER_KIND) && zao_post_keys(post, p) &&
              fleet_board_post_validate(p) == FLEET_BOARD_OK &&
              fleet_board_post_verify(p) == FLEET_BOARD_OK &&
              fleet_board_post_check_time(p, platform_time_wall_unix()) ==
                  FLEET_BOARD_OK &&
              zcl_app_offer_parse_row(row, p->text, p->text_len);
    if (ok) {
        fleet_board_id_to_hex(p->id, row->post_id);
        fleet_board_id_to_hex(p->host_pubkey, row->host);
        row->created_at = (int64_t)p->created_at;
    } else {
        memset(row, 0, sizeof(*row));
    }
    free(p);
    return ok;
}

/* ── the z23://app/offer?offer=... URI codec ────────────────────────── */

static const char zao_b64url[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* The payload of one URI: non-empty, only the strict unpadded base64url
 * alphabet (which already excludes '=', '&', '#', whitespace and every
 * other URI delimiter), not longer than any encodable offer, and not a
 * length that encodes no whole byte. */
static bool zao_uri_payload(const char *b64, size_t *len)
{
    size_t n = strspn(b64, zao_b64url);
    *len = n;
    return n > 0 && b64[n] == '\0' &&
           n <= (ZCL_APP_OFFER_TEXT_MAX * 4u + 2u) / 3u && n % 4u != 1u;
}

static bool zao_canonical_offer(const char *text, size_t len,
                                char canonical[ZCL_APP_OFFER_TEXT_MAX + 1u])
{
    struct zcl_app_offer offer;
    return len > 0 && len <= ZCL_APP_OFFER_TEXT_MAX &&
           zcl_app_offer_parse(text, len, &offer) &&
           zcl_app_offer_format(&offer, canonical, ZCL_APP_OFFER_TEXT_MAX + 1u) &&
           strlen(canonical) == len && memcmp(canonical, text, len) == 0;
}

bool zcl_app_offer_uri_format(const char *offer_text, char *out,
                              size_t out_cap)
{
    if (!offer_text || !out || out_cap == 0) {
        if (out && out_cap) out[0] = '\0';
        return false;
    }
    /* Read and validate into stack scratch before writing out, so overlapping
     * buffers (including out == offer_text) work safely. */
    char canonical[ZCL_APP_OFFER_TEXT_MAX + 1u];
    size_t text_len = strlen(offer_text);
    size_t prefix_len = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    if (!zao_canonical_offer(offer_text, text_len, canonical) ||
        out_cap < prefix_len + (text_len * 4u + 2u) / 3u + 1u) {
        out[0] = '\0';
        return false;
    }
    memcpy(out, ZCL_APP_OFFER_URI_PREFIX, prefix_len);
    if (acme_b64url_encode(canonical, text_len, out + prefix_len,
                           out_cap - prefix_len) == 0) {
        out[0] = '\0';
        return false;
    }
    return true;
}

bool zcl_app_offer_uri_unwrap(const char *input, char *out, size_t out_cap)
{
    if (!input || !out || out_cap == 0) {
        if (out && out_cap) out[0] = '\0';
        return false;
    }
    size_t prefix_len = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    size_t b64_len = 0;
    uint8_t wire[ZCL_APP_OFFER_TEXT_MAX + 1u];
    char canonical[ZCL_APP_OFFER_TEXT_MAX + 1u];
    size_t decoded = 0;
    if (strncmp(input, ZCL_APP_OFFER_URI_PREFIX, prefix_len) != 0 ||
        !zao_uri_payload(input + prefix_len, &b64_len) ||
        !acme_b64url_decode(input + prefix_len, wire, sizeof(wire), &decoded) ||
        decoded == 0 || memchr(wire, 0, decoded) || decoded + 1u > out_cap ||
        !zao_canonical_offer((const char *)wire, decoded, canonical)) {
        out[0] = '\0';
        return false;
    }
    memcpy(out, canonical, decoded + 1u);
    return true;
}

bool zcl_app_offer_parse_text_or_uri(const char *text, size_t len,
                                     struct zcl_app_offer *o)
{
    if (!o)
        return false;
    memset(o, 0, sizeof(*o));
    if (!text || len == 0 || memchr(text, '\0', len))
        return false;
    size_t prefix_len = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    if (len <= prefix_len ||
        strncmp(text, ZCL_APP_OFFER_URI_PREFIX, prefix_len) != 0)
        return zcl_app_offer_parse(text, len, o);
    if (len >= ZCL_APP_OFFER_URI_MAX)
        return false;
    /* The URI branch needs a NUL-terminated string; copy before unwrapping
     * so a caller's fixed-length span needs no terminator of its own. */
    char uri[ZCL_APP_OFFER_URI_MAX];
    memcpy(uri, text, len);
    uri[len] = '\0';
    char offer_text[ZCL_APP_OFFER_TEXT_MAX + 1u];
    if (!zcl_app_offer_uri_unwrap(uri, offer_text, sizeof(offer_text)))
        return false;
    return zcl_app_offer_parse(offer_text, strlen(offer_text), o);
}

/* ── the catalog ─────────────────────────────────────────────────────── */

static bool zao_same_route(const struct zcl_app_offer_row *a,
                           const struct zcl_app_offer_row *b)
{
    if (a->has_v2 != b->has_v2) return false;
    if (!a->has_v2) return !strcmp(a->offer.onion, b->offer.onion);
    return !strcmp(a->offer_v2.route.transport, b->offer_v2.route.transport) &&
        !strcmp(a->offer_v2.route.endpoint, b->offer_v2.route.endpoint) &&
        !strcmp(a->offer_v2.route.peer_identity, b->offer_v2.route.peer_identity);
}

/* Coalesce repeats only when the signed host and advertised bytes agree. */
static bool zao_add_row(struct zcl_app_offer_row *rows, size_t cap,
                        size_t *count, const struct zcl_app_offer_row *row)
{
    for (size_t i = 0; i < *count; i++) {
        const struct zcl_app_offer *a = &rows[i].offer, *b = &row->offer;
        if (strcmp(rows[i].host, row->host) || strcmp(a->name, b->name) ||
            strcmp(a->root, b->root) || strcmp(a->publisher, b->publisher) ||
            strcmp(a->carrier, b->carrier) || strcmp(a->sha256, b->sha256) ||
            a->size != b->size || !zao_same_route(&rows[i], row))
            continue;
        if (row->created_at > rows[i].created_at)
            rows[i] = *row;
        return true;
    }
    if (*count >= cap)
        return false;
    rows[(*count)++] = *row;
    return true;
}

static int zao_newest_first(const void *a, const void *b)
{
    const struct zcl_app_offer_row *x = a, *y = b;
    if (x->created_at != y->created_at)
        return x->created_at < y->created_at ? 1 : -1;
    int cmp = strcmp(x->offer.root, y->offer.root);
    if (!cmp) cmp = strcmp(x->host, y->host);
    return cmp ? cmp : strcmp(x->post_id, y->post_id);
}

bool zcl_app_offer_exact(const char *id, struct zcl_app_offer_row *row,
                         struct zcl_command_reply *why)
{
    struct json_value in;
    const char *kv[] = {"id", id};
    bool built = zcl_app_input(&in, kv, 2);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_SHOW, &in, why);
    json_free(&in);
    if (!built) {
        zcl_command_reply_init(why, "zcl.app_offer.inner.v1");
        zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_INTERNAL, "ALLOC", "prepare", false, false,
            "Could not prepare the app offer lookup. Try again.", ZCL_APP_OFFER_BOARD_SHOW);
        return false;
    }
    if (!ok) return false;
    if (!zcl_app_offer_from_post(&why->data, row) || strcmp(row->post_id, id)) {
        zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_FAILED, "OFFER_INVALID", "execute", false, false,
            "This app offer is invalid, expired or does not match the selected offer. Refresh the app list and choose an offer again.", ZCL_APP_OFFER_BOARD_SHOW);
        return false;
    }
    return true;
}

static bool zao_cursor(const struct json_value *post, struct zcl_app_offer_position *out)
{
    uint8_t bytes[32];
    const char *id = zao_str(post, "id");
    if (!zao_int(post, "created_at", 1, INT64_MAX, &out->created_at) ||
        !id || strlen(id) != 64 || !zcl_hex_decode_lower(id, bytes, sizeof(bytes))) return false;
    memcpy(out->id, id, 65);
    return true;
}

static bool zao_cursor_older(const struct zcl_app_offer_position *a,
                             const struct zcl_app_offer_position *b)
{
    return a->created_at < b->created_at ||
        (a->created_at == b->created_at && strcmp(a->id, b->id) < 0);
}

static bool zao_page_shape(const struct json_value *data, size_t cap)
{
    const struct json_value *posts = json_get(data, "posts"), *more = json_get(data, "has_more");
    const struct json_value *returned = json_get(data, "returned");
    return posts && posts->type == JSON_ARR && json_size(posts) <= cap &&
        more && more->type == JSON_BOOL && returned && returned->type == JSON_INT &&
        json_get_int(returned) == (int64_t)json_size(posts);
}

static bool zao_page_rows(const struct json_value *posts, struct zcl_app_offer_row *rows,
    size_t cap, const struct zcl_app_offer_position *before, struct zcl_app_offer_page *page,
    struct zcl_app_offer_position *last)
{
    struct zcl_app_offer_position previous = {0}, current = {0};
    if (before) previous = *before;
    for (size_t i = 0; i < json_size(posts); ++i) {
        const struct json_value *post = json_at(posts, i);
        if (!zao_cursor(post, &current) || (previous.created_at && !zao_cursor_older(&current, &previous))) return false;
        previous = current;
        struct zcl_app_offer_row row;
        if (zcl_app_offer_from_post(post, &row) && !zao_add_row(rows, cap, &page->count, &row)) return false;
    }
    *last = current;
    if (page->count > 1) qsort(rows, page->count, sizeof(rows[0]), zao_newest_first);
    return true;
}

static bool zao_page_next(const struct json_value *data, size_t count,
    const struct zcl_app_offer_position *last, struct zcl_app_offer_page *page)
{
    page->has_more = json_get_bool(json_get(data, "has_more"));
    const struct json_value *next_time = json_get(data, "next_created_at"), *next_id = json_get(data, "next_id");
    if (!page->has_more) return !next_time && !next_id;
    if (!count || !next_time || next_time->type != JSON_INT ||
        !next_id || next_id->type != JSON_STR || json_get_int(next_time) != last->created_at ||
        strcmp(json_get_str(next_id), last->id)) return false;
    page->next = *last;
    return true;
}

static bool zao_page_parse(const struct json_value *data, struct zcl_app_offer_row *rows,
    size_t cap, const struct zcl_app_offer_position *before, struct zcl_app_offer_page *page)
{
    struct zcl_app_offer_position last = {0};
    if (!zao_page_shape(data, cap)) return false;
    const struct json_value *posts = json_get(data, "posts");
    return zao_page_rows(posts, rows, cap, before, page, &last) &&
        zao_page_next(data, json_size(posts), &last, page);
}

bool zcl_app_offer_catalog_page(struct zcl_app_offer_row *rows, size_t cap,
    const struct zcl_app_offer_position *before, struct zcl_app_offer_page *page,
    struct zcl_command_reply *why)
{
    struct json_value in;
    const char *kv[] = {"room", ZCL_APP_OFFER_ROOM, "scope", "public", "kind", ZCL_APP_OFFER_KIND};
    memset(page, 0, sizeof(*page));
    bool built = cap && cap <= ZCL_APP_OFFER_ROWS_MAX && zcl_app_input(&in, kv, 6);
    if (built) built = json_push_kv_int(&in, "limit", (int64_t)cap);
    if (built && before) built = json_push_kv_int(&in, "before_created_at", before->created_at) &&
        json_push_kv_str(&in, "before_id", before->id);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_LIST, &in, why);
    if (cap && cap <= ZCL_APP_OFFER_ROWS_MAX) json_free(&in);
    if (!built) {
        zcl_command_reply_init(why, "zcl.app_offer.inner.v1");
        zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "ALLOC", "prepare", false, false, "board page input", ZCL_APP_OFFER_BOARD_LIST);
        return false;
    }
    if (!ok) return false;
    if (!zao_page_parse(&why->data, rows, cap, before, page)) {
        memset(page, 0, sizeof(*page));
        zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_TRANSIENT,
            "CATALOG_INCOMPLETE", "execute", true, false, "board paging response is invalid or unsupported", ZCL_APP_OFFER_BOARD_LIST);
        return false;
    }
    return true;
}

bool zcl_app_offer_catalog(struct zcl_app_offer_row *rows, size_t cap,
                           size_t *count, struct zcl_command_reply *why)
{
    struct json_value in;
    struct zcl_app_offer_row row;
    *count = 0;
    const char *kv[] = {"room", ZCL_APP_OFFER_ROOM, "scope", "public",
                        "kind", ZCL_APP_OFFER_KIND};
    bool built = zcl_app_input(&in, kv, 6) &&
                 json_push_kv_int(&in, "limit", ZCL_APP_OFFER_ROWS_MAX);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_LIST, &in, why);
    json_free(&in);
    if (!built) {
        zcl_command_reply_init(why, "zcl.app_offer.inner.v1");
        zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "ALLOC", "prepare",
                               false, false, "board list input",
                               ZCL_APP_OFFER_BOARD_LIST);
    }
    if (!ok)
        return false;
    const struct json_value *posts = json_get(&why->data, "posts");
    if (!posts || posts->type != JSON_ARR ||
        json_size(posts) >= ZCL_APP_OFFER_ROWS_MAX) {
        zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_TRANSIENT, "CATALOG_INCOMPLETE", "execute",
            true, false, "board response is malformed or reaches the catalog limit",
            ZCL_APP_OFFER_BOARD_LIST);
        return false;
    }
    for (size_t i = 0; i < json_size(posts); i++) {
        if (zcl_app_offer_from_post(json_at(posts, i), &row) &&
            !zao_add_row(rows, cap, count, &row)) {
            *count = 0;
            zcl_command_reply_fail(why, ZCL_COMMAND_STATUS_FAILED,
                ZCL_COMMAND_EXIT_TRANSIENT, "CATALOG_INCOMPLETE", "execute",
                true, false, "catalog exceeds the caller's capacity",
                ZCL_APP_OFFER_BOARD_LIST);
            return false;
        }
    }
    if (*count > 1)
        qsort(rows, *count, sizeof(rows[0]), zao_newest_first);
    return true;
}

static bool zar_target(const char *s)
{
    if (!s || !*s || strlen(s) >= sizeof(((struct zcl_app_rebuild *)0)->target)) return false;
    for (; *s; ++s)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '-' || *s == '_')) return false;
    return true;
}

static bool zar_valid(const struct zcl_app_rebuild *r)
{
    return r && vcs_app_offer_hex_valid(r->publisher, 33) && vcs_app_offer_hex_valid(r->release_root, 32) &&
        vcs_app_offer_hex_valid(r->package_root, 32) && vcs_app_offer_hex_valid(r->version, 32) &&
        vcs_app_offer_hex_valid(r->image, 32) && vcs_app_offer_hex_valid(r->closure, 32) &&
        vcs_app_offer_hex_valid(r->environment, 32) && vcs_app_offer_hex_valid(r->dependency, 32) &&
        vcs_app_offer_hex_valid(r->record, 32) && zar_target(r->target);
}

bool zcl_app_rebuild_format(const struct zcl_app_rebuild *r, char *out, size_t cap)
{
    if (!out || !cap || !zar_valid(r)) return false;
    int n = snprintf(out, cap, "{\"schema\":\"zcl.app_rebuild.v1\",\"publisher\":\"%s\","
        "\"release_root\":\"%s\",\"package_root\":\"%s\",\"version\":\"%s\","
        "\"image\":\"%s\",\"closure\":\"%s\",\"environment\":\"%s\","
        "\"dependency\":\"%s\",\"record\":\"%s\",\"target\":\"%s\"}",
        r->publisher, r->release_root, r->package_root, r->version, r->image,
        r->closure, r->environment, r->dependency, r->record, r->target);
    return n > 0 && (size_t)n < cap && (size_t)n <= ZCL_APP_OFFER_TEXT_MAX;
}

static bool zar_parse(const char *text, struct zcl_app_rebuild *r)
{
    struct json_value doc; json_init(&doc);
    bool ok = text && json_read(&doc, text, strlen(text)) && doc.type == JSON_OBJ && doc.num_children == 11;
    const char *keys[] = {"publisher", "release_root", "package_root", "version", "image", "closure", "environment", "dependency", "record", "target"};
    char *dst[] = {r->publisher, r->release_root, r->package_root, r->version, r->image, r->closure, r->environment, r->dependency, r->record, r->target};
    const size_t caps[] = {sizeof(r->publisher), sizeof(r->release_root), sizeof(r->package_root), sizeof(r->version), sizeof(r->image), sizeof(r->closure), sizeof(r->environment), sizeof(r->dependency), sizeof(r->record), sizeof(r->target)};
    if (ok) { const char *schema = zao_str(&doc, "schema"); ok = schema && !strcmp(schema, "zcl.app_rebuild.v1"); }
    for (size_t i = 0; ok && i < 10; ++i) {
        const char *s = zao_str(&doc, keys[i]);
        if (!s || strlen(s) >= caps[i]) ok = false;
        else memcpy(dst[i], s, strlen(s) + 1);
    }
    if (ok) {
        char canonical[ZCL_APP_OFFER_TEXT_MAX + 1u];
        ok = zar_valid(r) && zcl_app_rebuild_format(r, canonical, sizeof(canonical)) && !strcmp(canonical, text);
    }
    json_free(&doc); return ok;
}

static int zar_post(const struct json_value *post, struct zcl_app_rebuild *r, char host[65])
{
    struct fleet_board_post *p = zcl_calloc(1, sizeof(*p), "app.rebuild.post");
    if (!p) return -1;
    bool ok = zao_post_fields(post, p, "result") && zao_post_keys(post, p) &&
        fleet_board_post_validate(p) == FLEET_BOARD_OK && fleet_board_post_verify(p) == FLEET_BOARD_OK &&
        fleet_board_post_check_time(p, platform_time_wall_unix()) == FLEET_BOARD_OK && zar_parse(p->text, r);
    if (ok) fleet_board_id_to_hex(p->host_pubkey, host);
    free(p); return ok ? 1 : 0;
}

/* Match the observed release, image and environment. Build/version details
 * remain signed in each observation but are not claimed to identify people. */
static bool zar_matches(const struct zcl_app_rebuild *a, const struct zcl_app_rebuild *b)
{
    return !strcmp(a->publisher, b->publisher) && !strcmp(a->release_root, b->release_root) &&
        !strcmp(a->image, b->image) && !strcmp(a->target, b->target) && !strcmp(a->environment, b->environment);
}

static int zar_count_one(const struct zcl_app_rebuild *local, const char *exclude,
    char hosts[ZCL_APP_OFFER_ROWS_MAX][65], size_t *count, const struct json_value *post)
{
    struct zcl_app_rebuild r = {0};
    char host[65];
    int valid = zar_post(post, &r, host);
    if (valid <= 0) return valid;
    if (!zar_matches(&r, local) || (exclude && !strcmp(host, exclude))) return 0;
    size_t j = 0;
    while (j < *count && strcmp(hosts[j], host)) ++j;
    if (j == *count) {
        memcpy(hosts[*count], host, sizeof(host));
        ++*count;
    }
    return 1;
}

static bool zar_count(const struct zcl_app_rebuild *local, const char *exclude,
                      size_t *count, struct zcl_command_reply *why)
{
    struct json_value in; *count = 0;
    const char *kv[] = {"room", "apps", "scope", "public", "kind", "result"};
    bool built = zcl_app_input(&in, kv, 6) && json_push_kv_int(&in, "limit", ZCL_APP_OFFER_ROWS_MAX);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_LIST, &in, why);
    json_free(&in);
    if (!built) { zcl_command_reply_init(why, "zcl.app_rebuild.list.v1"); return false; }
    if (!ok) return false;
    const struct json_value *posts = json_get(&why->data, "posts");
    if (!posts || posts->type != JSON_ARR || json_size(posts) >= ZCL_APP_OFFER_ROWS_MAX) return false;
    char hosts[ZCL_APP_OFFER_ROWS_MAX][65];
    for (size_t i = 0; i < json_size(posts); ++i)
        if (zar_count_one(local, exclude, hosts, count, json_at(posts, i)) < 0) {
            *count = 0;
            return false;
        }
    return true;
}

bool zcl_app_rebuild_count(const struct zcl_app_rebuild *local, size_t *count,
                           struct zcl_command_reply *why)
{
    return zar_count(local, NULL, count, why);
}

bool zcl_app_rebuild_count_independent(const struct zcl_app_rebuild *local,
    const char *exclude_host, size_t *count, struct zcl_command_reply *why)
{
    if (!vcs_app_offer_hex_valid(exclude_host, 32)) {
        zcl_command_reply_init(why, "zcl.app_rebuild.list.v1");
        *count = 0;
        return false;
    }
    return zar_count(local, exclude_host, count, why);
}

void zcl_app_offer_age(int64_t created_at, int64_t now, char *out,
                       size_t cap)
{
    int64_t s = now > created_at ? now - created_at : 0;
    if (s < 60)
        (void)snprintf(out, cap, "%llds", (long long)s);
    else if (s < 3600)
        (void)snprintf(out, cap, "%lldm", (long long)(s / 60));
    else if (s < 86400)
        (void)snprintf(out, cap, "%lldh", (long long)(s / 3600));
    else
        (void)snprintf(out, cap, "%lldd", (long long)(s / 86400));
}

/* ── the transport seam ──────────────────────────────────────────────── */

/* The message (with its code, when present) of an application refusal body
 * inside the JSON-RPC result: the node's fleet_board RPC answers
 * {"ok":false,"code":...,"message":...} where a transport error would carry
 * the {"error":{...}} envelope. An ok:true body that merely misses its
 * payload is not a refusal and stays unexplained. */
static const char *zao_result_refusal(const struct json_value *body,
                                      const char **label)
{
    *label = NULL;
    const struct json_value *ok = json_get(body, "ok");
    if (ok && !(ok->type == JSON_BOOL && !ok->val.b))
        return NULL;
    const struct json_value *code = json_get(body, "code");
    *label = code && code->type == JSON_STR ? json_get_str(code) : NULL;
    const struct json_value *msg = json_get(body, "message");
    return msg && msg->type == JSON_STR ? json_get_str(msg) : NULL;
}

/* The node RPC's own error message from a parsed refusal body, or an empty
 * string when the body holds none. Two shapes carry one: the transport
 * envelope {"error":{...}} and the application refusal above. Called while
 * the reply object is alive. */
static void zao_board_refusal_reason(const struct json_value *body,
                                     char *reason, size_t cap)
{
    reason[0] = '\0';
    if (!body || body->type != JSON_OBJ)
        return;
    const struct json_value *err = json_get(body, "error");
    const struct json_value *msg =
        err && err->type == JSON_OBJ ? json_get(err, "message") : NULL;
    const char *label = NULL;
    const char *text = msg && msg->type == JSON_STR
        ? json_get_str(msg)
        : zao_result_refusal(body, &label);
    if (!text)
        return;
    if (label && *label)
        (void)snprintf(reason, cap, "%s: %s", label, text);
    else
        (void)snprintf(reason, cap, "%s", text);
}

/* The BOARD_UNREADABLE failure, naming the node's own refusal when it gave
 * one and the start-the-node remedy only when nothing answered. */
static void zao_board_unreadable_fail(struct zcl_command_reply *out,
                                      const char *node_reason, bool unreachable)
{
    char why[320];
    if (unreachable)
        (void)snprintf(why, sizeof(why),
                       "Could not query the selected node. Check that it is "
                       "running and this profile has its RPC credentials, then retry.");
    else if (node_reason[0])
        (void)snprintf(why, sizeof(why),
                       "the node's board refused the listing: %s",
                       node_reason);
    else
        (void)snprintf(why, sizeof(why),
                       "the node's board did not answer; start the "
                       "node (z23) and try again");
    zcl_command_reply_fail(out, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_TRANSIENT, "BOARD_UNREADABLE",
                           "execute", true, false, why,
                           "fleet_board list room=apps");
}

/* The node's whole board list for these filters, unpaged: the leaf's
 * reply budget would cut it to a few posts. */
/* The board list params array ("[<filters with op:list>]"), or an empty
 * string when the filters do not fit. */
static bool zao_board_params(const struct json_value *input, char *params,
                             size_t cap)
{
    struct json_value fwd;
    json_init(&fwd);
    json_copy(&fwd, input);
    bool ok = json_push_kv_str(&fwd, "op", "list");
    size_t n = ok ? json_write(&fwd, params + 1, cap - 2u) : 0;
    json_free(&fwd);
    if (!ok || n == 0 || n >= cap - 2u)
        return params[0] = '\0', false;
    params[0] = '[';
    params[1 + n] = ']';
    params[2 + n] = '\0';
    return true;
}

static bool zao_board_rpc_unreachable(const struct json_value *body, bool parsed)
{
    if (!parsed || json_get(body, "ok")) return false;
    const struct json_value *err = json_get(body, "error");
    const struct json_value *code = err && err->type == JSON_OBJ ? json_get(err, "code") : NULL;
    return code && code->type == JSON_INT && json_get_int(code) == NODE_RPC_UNREACHABLE;
}
static bool zao_board_list(const struct json_value *input,
                           struct zcl_command_reply *out)
{
    char params[ZAO_PARAMS];
    struct json_value body;
    char *raw = NULL;
    bool ok = zao_board_params(input, params, sizeof(params));
    if (ok) {
        zcl_native_bridge_ensure_rpc();
        raw = node_rpc_call("fleet_board", params);
    }
    json_init(&body);
    bool parsed = raw && json_read(&body, raw, strlen(raw)) && body.type == JSON_OBJ;
    ok = parsed &&
         json_get_bool_or(&body, "ok", false) &&
         json_get(&body, "posts") &&
         json_get(&body, "posts")->type == JSON_ARR;
    /* A node that ANSWERED with its own refusal (version skew, room policy)
     * has more to say than "start the node": keep its message so the
     * operator sees the real cause while the reply object is still alive. */
    bool unreachable = zao_board_rpc_unreachable(&body, parsed);
    char node_reason[192];
    zao_board_refusal_reason(!ok ? &body : NULL, node_reason,
                             sizeof(node_reason));
    free(raw);
    if (ok) {
        static const char *const keys[] = {"posts", "returned", "has_more", "next_created_at", "next_id"};
        for (size_t i = 0; ok && i < sizeof(keys) / sizeof(keys[0]); ++i) {
            const struct json_value *v = json_get(&body, keys[i]);
            if (v) ok = json_push_kv(&out->data, keys[i], v);
        }
    }
    json_free(&body);
    if (!ok)
        zao_board_unreadable_fail(out, node_reason, unreachable);
    return ok;
}

static bool zao_onion_shape(const struct json_value *body)
{
    const char *schema = zao_str(body, "schema");
    const struct json_value *tor = json_get(body, "tor_ready"), *service = json_get(body, "onion_service_ready");
    return body && body->type == JSON_OBJ && schema && !strcmp(schema, "zcl.onion_status.v1") &&
        zao_str(body, "bootstrap_state") && zao_str(body, "onion_address") &&
        tor && tor->type == JSON_BOOL && service && service->type == JSON_BOOL;
}

/* The normal command view can page the port map after a busy dial ledger.
 * Read the node's bounded RPC body so readiness and its port are one snapshot. */
static bool zao_onion_status(struct zcl_command_reply *out)
{
    zcl_command_reply_init(out, "zcl.onion_status.v1");
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call("onionstatus", "[]");
    struct json_value body; json_init(&body);
    size_t n = raw ? strnlen(raw, ZAO_ONION_STATUS_MAX + 1u) : 0;
    bool ok = n && n <= ZAO_ONION_STATUS_MAX && json_read(&body, raw, n) &&
        zao_onion_shape(&body) && json_copy_checked(&out->data, &body);
    free(raw); json_free(&body);
    if (!ok) zcl_command_reply_fail(out, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_TRANSIENT,
        "ONION_STATUS_UNREADABLE", "execute", true, false, "node onion status was unavailable or malformed", "onionstatus");
    return ok;
}

static bool zao_default_call(const char *path, const struct json_value *input,
                             struct zcl_command_reply *out)
{
    if (strcmp(path, ZCL_APP_OFFER_BOARD_LIST) == 0) {
        zcl_command_reply_init(out, "zcl.app_offer.board_list.v1");
        return zao_board_list(input, out);
    }
    if (strcmp(path, "core.network.onion.status") == 0)
        return zao_onion_status(out);
    if (strcmp(path, ZCL_APP_HOST_ENABLE) == 0) {
        struct json_value in, body;
        json_init(&in); json_init(&body);
        zcl_command_reply_init(out, "zcl.app_host_enable.v1");
        bool built = json_copy_checked(&in, input) && json_push_kv_str(&in, "op", "app_host_enable");
        bool called = built && zcl_native_fleet_board_call(&in, &body, out);
        bool ok = called && json_copy_checked(&out->data, &body);
        if (!built || (called && !ok))
            zcl_command_reply_fail(out, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                "ALLOC", "execute", false, called, "cannot prepare or copy hosting request", "app.host.enable");
        else if (!called) out->error.mutated = true;
        json_free(&in); json_free(&body);
        return ok;
    }
    return zcl_app_inner_call(path, input, out, NULL);
}

static zcl_app_offer_call_fn g_zao_call;

void zcl_app_offer_set_call(zcl_app_offer_call_fn fn)
{
    g_zao_call = fn;
}

bool zcl_app_offer_call(const char *path, const struct json_value *input,
                        struct zcl_command_reply *out)
{
    return (g_zao_call ? g_zao_call : zao_default_call)(path, input, out);
}

#define AOR_COMMAND "app.get"
#define AOR_QUORUM_MAX 64

bool app_offer_min_rebuilders(const struct json_value *input, int64_t *minimum)
{
    if (!minimum) return false;
    *minimum = 0;
    const struct json_value *value = json_get(input, "min_rebuilders");
    if (!value) return true;
    if (value->type != JSON_INT || json_get_int(value) < 1 ||
        json_get_int(value) > AOR_QUORUM_MAX) return false;
    *minimum = json_get_int(value);
    return true;
}

void app_offer_quorum_plan(const char *domain, const uint8_t base[32],
                           int64_t minimum, uint8_t out[32])
{
    char base_hex[65], bound[24];
    zcl_hex_encode(base, 32, base_hex);
    (void)snprintf(bound, sizeof(bound), "%lld", (long long)minimum);
    const char *parts[] = {base_hex, bound, "prelaunch-rebuild-quorum-v1"};
    vcs_app_plan_hash(domain, parts, 3, out);
}

static bool aor_record_field(const struct json_value *build, const char *key,
                             const uint8_t expected[32])
{
    uint8_t value[32];
    const char *s = zcl_package_copy_str(build, key);
    return vcs_app_offer_hex_valid(s, 32) && zcl_hex_decode_lower(s, value, sizeof(value)) &&
        !memcmp(value, expected, sizeof(value));
}

static bool aor_record_keys(const struct json_value *build, uint8_t package[32],
                            uint8_t environment[32], uint8_t dependency[32])
{
    if (!build || build->type != JSON_OBJ) return false;
    const char *version = zcl_package_copy_str(build, "version");
    const char *pkg = zcl_package_copy_str(build, "package_root");
    const char *env = zcl_package_copy_str(build, "env_root");
    const char *dep = zcl_package_copy_str(build, "dependency_root");
    return vcs_app_offer_hex_valid(version, 32) && vcs_app_offer_hex_valid(pkg, 32) &&
        vcs_app_offer_hex_valid(env, 32) && vcs_app_offer_hex_valid(dep, 32) &&
        zcl_hex_decode_lower(pkg, package, 32) &&
        zcl_hex_decode_lower(env, environment, 32) &&
        zcl_hex_decode_lower(dep, dependency, 32);
}

static bool aor_load_record(const struct json_value *build, const char *opened,
                            struct app_image_build *rec, uint8_t record[32])
{
    const char *store = zcl_package_copy_str(build, "record_store");
    uint8_t package[32], environment[32], dependency[32];
    if (!store || !aor_record_keys(build, package, environment, dependency)) return false;
    bool hit = false;
    if (!app_image_build_load(store, package, environment, dependency, rec, &hit).ok ||
        !hit || !app_image_build_id(rec, record).ok ||
        !aor_record_field(build, "record_id", record) ||
        !aor_record_field(build, "closure_root", rec->closure_root) ||
        !aor_record_field(build, "image_sha3", rec->image_sha3)) return false;
    uint8_t opened_hash[32];
    return vcs_app_offer_hex_valid(opened, 32) && zcl_hex_decode_lower(opened, opened_hash, 32) &&
        !memcmp(opened_hash, rec->image_sha3, 32);
}

static bool aor_observation(const struct zcl_app_offer_row *row,
                            const struct json_value *build, const char *opened,
                            struct zcl_app_rebuild *r)
{
    struct app_image_build rec;
    uint8_t record[32];
    if (!row || !aor_load_record(build, opened, &rec, record)) return false;
    const char *version = zcl_package_copy_str(build, "version");
    memset(r, 0, sizeof(*r));
    (void)snprintf(r->publisher, sizeof(r->publisher), "%s", row->offer.publisher);
    (void)snprintf(r->release_root, sizeof(r->release_root), "%s", row->offer.root);
    (void)snprintf(r->version, sizeof(r->version), "%s", version);
    zcl_hex_encode(rec.package_root, 32, r->package_root);
    zcl_hex_encode(rec.closure_root, 32, r->closure);
    zcl_hex_encode(rec.env_root, 32, r->environment);
    zcl_hex_encode(rec.dependency_root, 32, r->dependency);
    zcl_hex_encode(rec.image_sha3, 32, r->image);
    zcl_hex_encode(record, 32, r->record);
    return platform_toolchain_canonical_target(r->target, sizeof(r->target));
}

static void aor_rebuild_post(struct json_value *data, const struct zcl_app_rebuild *r)
{
    char text[ZCL_APP_OFFER_TEXT_MAX + 1u];
    if (!zcl_app_rebuild_format(r, text, sizeof(text))) {
        (void)json_push_kv_str(data, "rebuild_report", "unavailable: invalid observation");
        return;
    }
    struct json_value in;
    struct zcl_command_reply post;
    const char *kv[] = {"room", "apps", "scope", "public", "kind", "result", "text", text};
    bool built = zcl_app_input(&in, kv, 8) && json_push_kv_int(&in, "ttl", 2592000);
    bool posted = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_POST, &in, &post);
    json_free(&in);
    if (!built) zcl_command_reply_init(&post, "zcl.app_rebuild.post.v1");
    const char *id = posted ? zcl_app_inner_str(&post, "id") : NULL;
    if (!vcs_app_offer_hex_valid(id, 32)) {
        (void)json_push_kv_str(data, "rebuild_report", "publication unconfirmed; retry the observation");
        (void)json_push_kv_str(data, "rebuild_retry_text", text);
        char retry[ZCL_APP_OFFER_TEXT_MAX + 160u];
        int n = snprintf(retry, sizeof(retry),
            "z23 fleet board post --kind=result --scope=public --room=apps --ttl=2592000 --text='%s'", text);
        if (n > 0 && (size_t)n < sizeof(retry))
            (void)json_push_kv_str(data, "rebuild_retry", retry);
        zcl_command_reply_free(&post);
        return;
    }
    (void)json_push_kv_str(data, "rebuild_report", "published");
    (void)json_push_kv_str(data, "rebuild_post_id", id);
    zcl_command_reply_free(&post);
}

static bool aor_report_count(const struct zcl_app_rebuild *r,
                             struct zcl_command_reply *reply)
{
    struct zcl_command_reply why;
    size_t count = 0;
    bool ok = zcl_app_rebuild_count(r, &count, &why);
    bool described;
    if (ok) {
        described = json_push_kv_int(&reply->data, "matching_rebuild_keys", (int64_t)count) &&
            json_push_kv_str(&reply->data, "rebuild_count_status",
                             "local snapshot; global count unknown");
    } else {
        described = json_push_kv_str(&reply->data, "rebuild_count_status",
                                     "incomplete: board query unavailable or capped");
    }
    zcl_command_reply_free(&why);
    return described;
}

static bool aor_observation_valid(const struct zcl_app_offer_row *row,
    const struct json_value *build, const char *image, struct zcl_app_rebuild *r)
{
    const struct json_value *made = json_get(build, "make_ran");
    return made && made->type == JSON_BOOL && aor_observation(row, build, image, r);
}

void app_offer_rebuild_report(const struct zcl_app_offer_row *row,
    const struct json_value *build, const char *image, struct zcl_command_reply *reply)
{
    struct zcl_app_rebuild r;
    struct json_value *data = &reply->data;
    if (!aor_observation_valid(row, build, image, &r)) {
        (void)json_push_kv_str(data, "rebuild_report",
                               "unavailable: build evidence could not be verified");
        (void)json_push_kv_str(data, "rebuild_count_status",
                               "incomplete: build evidence unavailable");
        return;
    }
    if (json_get_bool(json_get(build, "make_ran"))) aor_rebuild_post(data, &r);
    else (void)json_push_kv_str(data, "rebuild_report", "not published: cached image");
    (void)aor_report_count(&r, reply);
}

static const struct json_value *aor_rebuild_envelope(const struct json_value *wire,
                                                      const char *command)
{
    const char *actual = zcl_package_copy_str(wire, "command");
    const char *status = zcl_package_copy_str(wire, "status");
    const struct json_value *ok = json_get(wire, "ok"), *data = json_get(wire, "data");
    return actual && !strcmp(actual, command) && status && !strcmp(status, "passed") &&
        ok && ok->type == JSON_BOOL && json_get_bool(ok) && data &&
        data->type == JSON_OBJ ? data : NULL;
}

enum app_get_rebuild_state app_get_rebuild_prepare(const struct zcl_app_offer_row *row,
    const struct json_value *wire, const struct json_value *open_wire,
    struct zcl_app_rebuild *observation)
{
    const struct json_value *data = aor_rebuild_envelope(wire, "app.build");
    const struct json_value *made = json_get(data, "make_ran");
    const struct json_value *opened = aor_rebuild_envelope(open_wire, "app.open");
    const char *image = zcl_package_copy_str(opened, "image_sha3");
    const char *version = zcl_package_copy_str(data, "version");
    const char *open_version = zcl_package_copy_str(opened, "version");
    const char *package = zcl_package_copy_str(data, "package_root");
    const char *open_package = zcl_package_copy_str(opened, "package_root");
    if (!row || !observation || !data || !opened || !made || made->type != JSON_BOOL)
        return APP_GET_REBUILD_INVALID;
    if (!version || !open_version || strcmp(version, open_version) || !package ||
        !open_package || strcmp(package, open_package)) return APP_GET_REBUILD_INVALID;
    if (!aor_observation(row, data, image, observation)) return APP_GET_REBUILD_INVALID;
    return json_get_bool(made) ? APP_GET_REBUILD_FRESH : APP_GET_REBUILD_CACHED;
}

bool app_get_rebuild_publish(const struct zcl_app_rebuild *observation,
                             struct zcl_command_reply *reply)
{
    if (!observation || !reply) return false;
    aor_rebuild_post(&reply->data, observation);
    const char *status = zcl_package_copy_str(&reply->data, "rebuild_report");
    const char *id = zcl_package_copy_str(&reply->data, "rebuild_post_id");
    const char *retry = zcl_package_copy_str(&reply->data, "rebuild_retry_text");
    if (!status || (!strcmp(status, "published") ? !vcs_app_offer_hex_valid(id, 32) : !retry)) {
        app_get_rebuild_result_unavailable(reply);
        return false;
    }
    bool described = aor_report_count(observation, reply);
    if (!described) app_get_rebuild_result_unavailable(reply);
    return described;
}

void app_get_rebuild_result_unavailable(struct zcl_command_reply *reply)
{
    if (!reply) return;
    struct json_value facts;
    json_init(&facts);
    json_set_object(&facts);
    const char *keys[] = {"rebuild_report", "rebuild_post_id", "rebuild_retry_text"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        const struct json_value *value = json_get(&reply->data, keys[i]);
        if (value) (void)json_push_kv(&facts, keys[i], value);
    }
    (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
    zcl_package_copy_fail(reply, "REBUILD_RESULT_UNAVAILABLE", true,
        "the copy remains; the public report may have been posted, so inspect before retrying",
        AOR_COMMAND);
}

static bool aor_local_host(char host[65])
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    struct zcl_command_reply status;
    bool ok = zcl_app_offer_call(ZCL_APP_OFFER_BOARD_STATUS, &in, &status);
    json_free(&in);
    const char *host_text = ok ? zcl_app_inner_str(&status, "host") : NULL;
    ok = vcs_app_offer_hex_valid(host_text, 32);
    if (ok) memcpy(host, host_text, 65);
    zcl_command_reply_free(&status);
    return ok;
}

static bool aor_gate_refuse(struct zcl_command_reply *reply, const char *code,
                            const char *message, int64_t minimum, size_t observed)
{
    (void)json_push_kv_int(&reply->data, "min_rebuilders", minimum);
    (void)json_push_kv_int(&reply->data, "independent_rebuilders", (int64_t)observed);
    (void)json_push_kv_str(&reply->data, "rebuild_quorum", "refused");
    zcl_package_copy_fail(reply, code, true, message, AOR_COMMAND);
    return false;
}

static bool aor_gate_observation(const struct zcl_app_offer_row *row,
    const struct json_value *build, struct zcl_app_rebuild *observation,
    struct zcl_command_reply *reply, int64_t minimum)
{
    const char *image = zcl_package_copy_str(build, "image_sha3");
    if (aor_observation_valid(row, build, image, observation)) return true;
    return aor_gate_refuse(reply, "REBUILD_QUORUM_UNAVAILABLE",
        "build evidence could not be verified before launch", minimum, 0);
}

static bool aor_gate_publication(const struct json_value *build,
    const struct zcl_app_rebuild *observation, struct zcl_command_reply *reply,
    int64_t minimum)
{
    if (!json_get_bool(json_get(build, "make_ran"))) {
        (void)json_push_kv_str(&reply->data, "rebuild_report", "not published: cached image");
        return true;
    }
    aor_rebuild_post(&reply->data, observation);
    const char *status = zcl_package_copy_str(&reply->data, "rebuild_report");
    if (status && !strcmp(status, "published")) return true;
    return aor_gate_refuse(reply, "REBUILD_QUORUM_UNAVAILABLE",
        "the local rebuild receipt could not be confirmed before launch", minimum, 0);
}

static bool aor_gate_count(const struct zcl_app_rebuild *observation,
    struct zcl_command_reply *reply, int64_t minimum, size_t *observed)
{
    char host[65];
    if (!aor_local_host(host))
        return aor_gate_refuse(reply, "REBUILD_QUORUM_UNAVAILABLE",
            "the local board identity is unavailable before launch", minimum, 0);
    struct zcl_command_reply why;
    bool ok = zcl_app_rebuild_count_independent(observation, host, observed, &why);
    zcl_command_reply_free(&why);
    if (!ok) return aor_gate_refuse(reply, "REBUILD_QUORUM_UNAVAILABLE",
        "independent rebuild receipts are unavailable or capped", minimum, 0);
    (void)json_push_kv_int(&reply->data, "matching_rebuild_keys", (int64_t)*observed);
    (void)json_push_kv_str(&reply->data, "rebuild_count_status",
                           "local snapshot; global count unknown");
    return true;
}

bool app_offer_rebuild_gate(const struct zcl_app_offer_row *row,
    const struct json_value *build, int64_t minimum, struct zcl_command_reply *reply)
{
    struct zcl_app_rebuild observation;
    size_t observed = 0;
    if (minimum < 1 || minimum > AOR_QUORUM_MAX ||
        !aor_gate_observation(row, build, &observation, reply, minimum) ||
        !aor_gate_publication(build, &observation, reply, minimum) ||
        !aor_gate_count(&observation, reply, minimum, &observed)) return false;
    if (observed < (size_t)minimum)
        return aor_gate_refuse(reply, "REBUILD_QUORUM_UNMET",
            "independent rebuild quorum is not satisfied; execution was not attempted",
            minimum, observed);
    return json_push_kv_int(&reply->data, "min_rebuilders", minimum) &&
        json_push_kv_int(&reply->data, "independent_rebuilders", (int64_t)observed) &&
        json_push_kv_str(&reply->data, "rebuild_quorum", "satisfied");
}

const char *zcl_app_offer_peer_selector(const struct zcl_app_offer_row *row,
                                        char buf[72])
{
    if (!row || !buf)
        return "";
    if (!row->has_v2)
        return row->offer.onion;
    if (!strcmp(row->offer_v2.route.transport, "tcp")) {
        (void)snprintf(buf, 72, "noise:%s", row->offer_v2.route.peer_identity);
        return buf;
    }
    return row->offer_v2.route.endpoint;
}

static bool aor_same_carrier(const struct zcl_app_offer *a,
                             const struct zcl_app_offer *b)
{
    return a->size == b->size && !strcmp(a->carrier, b->carrier) &&
           !strcmp(a->sha256, b->sha256);
}

static bool aor_str_seen(const char seen[8][72], size_t count, const char *p)
{
    for (size_t i = 0; i < count; i++)
        if (!strcmp(seen[i], p)) return true;
    return false;
}

static bool aor_append_str(char seen[8][72], size_t *n_seen,
                           const char *val, struct json_value *arr)
{
    if (!val || !val[0] || *n_seen >= 8u || aor_str_seen(seen, *n_seen, val))
        return true;
    (void)snprintf(seen[(*n_seen)++], 72, "%s", val);
    struct json_value item;
    json_init(&item);
    json_set_str(&item, val);
    bool ok = json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

static const char *aor_tcp_endpoint(const struct zcl_app_offer_row *row)
{
    if (!row || !row->has_v2 || strcmp(row->offer_v2.route.transport, "tcp") != 0)
        return NULL;
    return row->offer_v2.route.endpoint[0] ? row->offer_v2.route.endpoint : NULL;
}

static bool aor_append_swarm_peer(const struct zcl_app_offer_row *primary,
                                  const struct zcl_app_offer_row *row,
                                  char seen[8][72], size_t *n_seen,
                                  char ep_seen[8][72], size_t *n_ep,
                                  struct json_value *arr,
                                  struct json_value *ep_arr)
{
    if (!aor_same_carrier(&primary->offer, &row->offer))
        return true;
    char cbuf[72];
    const char *cand = zcl_app_offer_peer_selector(row, cbuf);
    size_t before = *n_seen;
    if (!aor_append_str(seen, n_seen, cand, arr))
        return false;
    if (*n_seen == before)
        return true;
    const char *ep = aor_tcp_endpoint(row);
    return !ep || aor_append_str(ep_seen, n_ep, ep, ep_arr);
}

static bool aor_push_if_nonempty(struct json_value *in, const char *key,
                                 const struct json_value *arr)
{
    return json_size(arr) == 0 || json_push_kv(in, key, arr);
}

bool zcl_app_offer_push_swarm_peers(const struct zcl_app_offer_row *primary,
                                    const struct zcl_app_offer_row *rows,
                                    size_t count, struct json_value *in)
{
    if (!primary || !rows || count < 2u || !in)
        return true;
    char pbuf[72], seen[8][72], ep_seen[8][72];
    const char *p0 = zcl_app_offer_peer_selector(primary, pbuf);
    if (!p0 || !p0[0])
        return true;
    (void)snprintf(seen[0], sizeof(seen[0]), "%s", p0);
    size_t n_seen = 1u, n_ep = 0u;
    const char *ep0 = aor_tcp_endpoint(primary);
    if (ep0)
        (void)snprintf(ep_seen[n_ep++], sizeof(ep_seen[0]), "%s", ep0);
    struct json_value arr, ep_arr;
    json_init(&arr); json_set_array(&arr);
    json_init(&ep_arr); json_set_array(&ep_arr);
    bool ok = true;
    for (size_t i = 0; ok && i < count && n_seen < 8u; i++) {
        ok = aor_append_swarm_peer(primary, &rows[i], seen, &n_seen,
                                   ep_seen, &n_ep, &arr, &ep_arr);
    }
    ok = ok && aor_push_if_nonempty(in, "peers", &arr) &&
         aor_push_if_nonempty(in, "endpoints", &ep_arr);
    json_free(&arr);
    json_free(&ep_arr);
    return ok;
}
