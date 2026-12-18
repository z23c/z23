/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: accept a fleet.board.list envelope as a contrib next board. */
#include "native_contrib_next_priv.h"

#include <string.h>

static bool cn_eq(const struct json_value *v, const char *lit)
{
    return v && v->type == JSON_STR && v->val.s && strcmp(v->val.s, lit) == 0;
}

bool zcl_contrib_next_is_live(const struct json_value *doc)
{
    if (!doc || doc->type != JSON_OBJ) return false;
    return cn_eq(json_get(doc, "schema"), "zcl.result.v1");
}

static bool cn_author(const struct json_value *obj, const char **author)
{
    const struct json_value *pub = json_get(obj, "author_pubkey");
    if (pub) return cn_req(pub, author);
    return cn_req(json_get(obj, "host"), author);
}

static bool cn_live_ids(const struct json_value *obj, const char **id,
                        const char **kind, const char **author,
                        const char **ref, int64_t *created)
{
    const struct json_value *at;
    if (!obj || obj->type != JSON_OBJ) return false;
    if (!cn_req(json_get(obj, "id"), id)) return false;
    if (!cn_req(json_get(obj, "kind"), kind)) return false;
    if (!cn_author(obj, author)) return false;
    at = json_get(obj, "created_at");
    if (!at || at->type != JSON_INT) return false;
    if (!cn_ref_of(obj, ref)) return false;
    *created = at->val.i;
    return true;
}

static int cn_text_slot(struct json_value *pool, const char *text, int *slot)
{
    struct json_value parsed;
    int read_ok;
    if (!pool || pool->type != JSON_ARR) return -1;
    json_init(&parsed);
    read_ok = text && json_read(&parsed, text, strlen(text)) &&
              parsed.type == JSON_OBJ;
    if (!read_ok) {
        json_free(&parsed);
        return 0;
    }
    if (!json_push_back(pool, &parsed)) {
        json_free(&parsed);
        return -1;
    }
    json_free(&parsed);
    if (pool->num_children == 0 ||
        pool->num_children > ZCL_CONTRIB_NEXT_POSTS_MAX)
        return -1;
    *slot = (int)pool->num_children - 1;
    return 1;
}

static int cn_payload(struct json_value *pool, const struct json_value *obj,
                      const struct json_value **body, int *slot)
{
    const struct json_value *have = json_get(obj, "body");
    const struct json_value *text = json_get(obj, "text");
    *slot = -1;
    if (have) {
        if (have->type != JSON_OBJ) return -1;
        *body = have;
        return 1;
    }
    if (!text || text->type != JSON_STR || !text->val.s) return -1;
    *body = NULL;
    return cn_text_slot(pool, text->val.s, slot);
}

static int cn_live_one(struct json_value *pool, const struct json_value *obj,
                       struct cn_post *out, int *slot)
{
    const char *id, *kind, *author, *ref;
    const struct json_value *body = NULL;
    int64_t created = 0;
    int pay;
    *slot = -1;
    if (!cn_live_ids(obj, &id, &kind, &author, &ref, &created)) return -1;
    if (!cn_kind(kind)) return 0;
    pay = cn_payload(pool, obj, &body, slot);
    if (pay <= 0) return pay;
    out->id = id;
    out->kind = kind;
    out->author = author;
    out->ref = ref;
    out->created = created;
    out->body = body;
    return 1;
}

static bool cn_bind_bodies(struct cn_post *out, const int *slot, size_t n,
                           struct json_value *pool)
{
    size_t i;
    for (i = 0; i < n; i++) {
        const struct json_value *body;
        if (slot[i] < 0) continue;
        body = json_at(pool, (size_t)slot[i]);
        if (!body || body->type != JSON_OBJ) return false;
        out[i].body = body;
    }
    return true;
}

static bool cn_live_fill(struct json_value *pool, const struct json_value *posts,
                         struct cn_post *out, int *slots, size_t count,
                         size_t *n_out)
{
    size_t i, got = 0;
    for (i = 0; i < count; i++) {
        int rc = cn_live_one(pool, json_at(posts, i), &out[got], &slots[got]);
        if (rc < 0) return false;
        if (rc > 0) got++;
    }
    if (!cn_bind_bodies(out, slots, got, pool)) return false;
    *n_out = got;
    return true;
}

static bool cn_ok_true(const struct json_value *doc)
{
    const struct json_value *ok = json_get(doc, "ok");
    return ok && ok->type == JSON_BOOL && ok->val.b;
}

static const struct json_value *cn_live_array(const struct json_value *doc,
                                              const struct json_value **data)
{
    const struct json_value *posts;
    *data = json_get(doc, "data");
    if (!cn_ok_true(doc)) return NULL;
    if (!cn_eq(json_get(doc, "data_schema"), "zcl.fleet_board_list.v1"))
        return NULL;
    if (!*data || (*data)->type != JSON_OBJ) return NULL;
    posts = json_get(*data, "posts");
    if (!posts || posts->type != JSON_ARR) return NULL;
    return posts;
}

static bool cn_now_field(const struct json_value *obj, int *present,
                         int64_t *value)
{
    const struct json_value *v = json_get(obj, "now");
    *present = 0;
    if (!v) return true;
    if (v->type != JSON_INT) return false;
    *present = 1;
    *value = v->val.i;
    return true;
}

static bool cn_live_now(const struct json_value *doc,
                        const struct json_value *data, int64_t *now)
{
    int top_set = 0, data_set = 0;
    int64_t top = 0, inner = 0;
    *now = 0;
    if (!cn_now_field(doc, &top_set, &top)) return false;
    if (!cn_now_field(data, &data_set, &inner)) return false;
    if (top_set && top > 0) {
        *now = top;
        return true;
    }
    if (data_set && inner > 0) *now = inner;
    return true;
}

static bool cn_live_args(const struct json_value *doc, struct cn_post *out,
                         size_t cap, size_t *n_out, int64_t *now,
                         const struct json_value *bodies)
{
    if (!doc || doc->type != JSON_OBJ || !out || !n_out || !now) return false;
    if (!bodies || bodies->type != JSON_ARR) return false;
    return cap <= ZCL_CONTRIB_NEXT_POSTS_MAX;
}

bool zcl_contrib_next_live_posts(const struct json_value *doc,
                                 struct cn_post *out, size_t cap, size_t *n_out,
                                 int64_t *now, struct json_value *text_bodies)
{
    const struct json_value *data = NULL;
    const struct json_value *posts;
    int slots[ZCL_CONTRIB_NEXT_POSTS_MAX];
    if (!cn_live_args(doc, out, cap, n_out, now, text_bodies)) return false;
    posts = cn_live_array(doc, &data);
    if (!posts || !cn_live_now(doc, data, now)) return false;
    if (posts->num_children > cap) return false;
    return cn_live_fill(text_bodies, posts, out, slots, posts->num_children,
                        n_out);
}
