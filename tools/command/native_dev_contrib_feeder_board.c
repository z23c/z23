/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse a board snapshot into feeder scratch posts. */
#include "command/native_dev_contrib_feeder_parse.h"

#include <string.h>

static const char *const k_post_keys[] = {
    "id", "kind", "author_pubkey", "created_at", "ref", "body"
};
static const char *const k_board_keys[] = { "now", "posts", "schema" };

static bool feed_copy_paths(const struct json_value *body, struct feed_post *p)
{
    const struct json_value *arr = json_get(body, "owned_paths");
    size_t i;
    if (!arr || arr->type != JSON_ARR) return false;
    if (arr->num_children > ZCL_CONTRIB_PATHS_MAX) return false;
    for (i = 0; i < arr->num_children; i++) {
        const struct json_value *c = &arr->children[i];
        size_t n;
        if (!c || c->type != JSON_STR || !c->val.s) return false;
        n = strlen(c->val.s);
        if (n == 0 || n > ZCL_CONTRIB_PATH_MAX) return false;
        memcpy(p->paths[i], c->val.s, n + 1);
    }
    p->npaths = (int)arr->num_children;
    return true;
}

static bool feed_need_body(const struct json_value *body, struct feed_post *p)
{
    const struct json_value *id = json_get(body, "card_id");
    const struct json_value *exp = json_get(body, "expires_at");
    const struct json_value *area = json_get(body, "area");
    if (!body || body->type != JSON_OBJ) return false;
    if (!id || id->type != JSON_STR || !id->val.s) return false;
    if (strlen(id->val.s) == 0 || strlen(id->val.s) > ZCL_CONTRIB_ID_MAX)
        return false;
    memcpy(p->card_id, id->val.s, strlen(id->val.s) + 1);
    if (!exp || exp->type != JSON_INT) return false;
    p->expires_at = exp->val.i;
    p->area = -1;
    if (!area) return feed_copy_paths(body, p);
    if (area->type != JSON_STR || !area->val.s) return false;
    p->area = feed_area_index(area->val.s);
    return feed_copy_paths(body, p);
}

static bool feed_result_body(const struct json_value *body, struct feed_post *p)
{
    const struct json_value *id = json_get(body, "card_id");
    const struct json_value *st = json_get(body, "status");
    size_t n;
    if (!body || body->type != JSON_OBJ) return false;
    if (!id || id->type != JSON_STR || !id->val.s) return false;
    if (strlen(id->val.s) == 0 || strlen(id->val.s) > ZCL_CONTRIB_ID_MAX)
        return false;
    memcpy(p->card_id, id->val.s, strlen(id->val.s) + 1);
    if (!st || st->type != JSON_STR || !st->val.s) return false;
    n = strlen(st->val.s);
    if (n == 0 || n >= sizeof p->status) return false;
    memcpy(p->status, st->val.s, n + 1);
    return true;
}

static bool feed_kind_ok(const char *s)
{
    if (!s) return false;
    if (strcmp(s, "need") == 0) return true;
    if (strcmp(s, "claim") == 0) return true;
    if (strcmp(s, "result") == 0) return true;
    return false;
}

static bool feed_body(const struct json_value *post, struct feed_post *p)
{
    const struct json_value *body = json_get(post, "body");
    if (strcmp(p->kind, "need") == 0) return feed_need_body(body, p);
    if (strcmp(p->kind, "result") == 0) return feed_result_body(body, p);
    return body && body->type == JSON_OBJ;
}

static bool feed_ref_ok(const struct json_value *post)
{
    const struct json_value *v = json_get(post, "ref");
    if (!v) return true;
    if (v->type != JSON_STR) return false;
    return feed_hex64(v->val.s, NULL);
}

static bool feed_one_post(struct feed_mem *m, const struct json_value *post)
{
    struct feed_post *p;
    const struct json_value *kind;
    const struct json_value *author;
    const struct json_value *created;
    if (m->nposts >= FEED_POSTS_MAX) return false;
    if (!feed_keys_exact(post, k_post_keys, 6)) return false;
    if (!feed_hex64(json_get_str(json_get(post, "id")), NULL)) return false;
    kind = json_get(post, "kind");
    if (!kind || kind->type != JSON_STR || !feed_kind_ok(kind->val.s)) return false;
    author = json_get(post, "author_pubkey");
    if (!author || author->type != JSON_STR) return false;
    created = json_get(post, "created_at");
    if (!created || created->type != JSON_INT) return false;
    if (!feed_ref_ok(post)) return false;
    p = &m->posts[m->nposts];
    memset(p, 0, sizeof *p);
    p->area = -1;
    memcpy(p->kind, kind->val.s, strlen(kind->val.s) + 1);
    if (!feed_hex64(author->val.s, p->author)) return false;
    if (!feed_body(post, p)) return false;
    m->nposts++;
    return true;
}

static const struct json_value *feed_board_posts(struct feed_mem *m,
                                                 struct zcl_dev_contrib_feeder_out *out,
                                                 bool *bad)
{
    const struct json_value *posts;
    const struct json_value *schema;
    const struct json_value *now;
    *bad = true;
    if (!feed_keys_exact(&m->doc, k_board_keys, 3)) {
        feed_fail(out, "bad_board");
        return NULL;
    }
    schema = json_get(&m->doc, "schema");
    if (schema && schema->type != JSON_STR) {
        feed_fail(out, "bad_board");
        return NULL;
    }
    now = json_get(&m->doc, "now");
    if (now && now->type != JSON_INT) {
        feed_fail(out, "bad_board");
        return NULL;
    }
    posts = json_get(&m->doc, "posts");
    if (posts && posts->type != JSON_ARR) {
        feed_fail(out, "bad_board");
        return NULL;
    }
    if (posts && posts->num_children > FEED_POSTS_MAX) {
        feed_fail(out, "bad_board");
        return NULL;
    }
    *bad = false;
    return posts;
}

bool zcl_dev_contrib_feeder_load_board(struct feed_mem *m,
                                       const struct zcl_dev_contrib_feeder_in *req,
                                       struct zcl_dev_contrib_feeder_out *out)
{
    const struct json_value *posts;
    bool bad = false;
    size_t i;
    if (!req->board || req->board_len == 0) return true;
    if (memchr(req->board, '\0', req->board_len))
        return feed_fail(out, "embedded_nul");
    if (!feed_parse(m, req->board, req->board_len))
        return feed_fail(out, "bad_board");
    posts = feed_board_posts(m, out, &bad);
    if (bad) return false;
    if (!posts) return true;
    for (i = 0; i < posts->num_children; i++)
        if (!feed_one_post(m, &posts->children[i]))
            return feed_fail(out, "bad_board");
    return true;
}
