/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared post list and pick types for contrib next. */
#ifndef ZCL_NATIVE_CONTRIB_NEXT_PRIV_H
#define ZCL_NATIVE_CONTRIB_NEXT_PRIV_H

#include "base/hex.h"
#include "command/native_contrib_area_router.h"
#include "command/native_contrib_schema.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { ZCL_CONTRIB_NEXT_POSTS_MAX = 128 };

struct cn_post {
    const char *id;
    const char *kind;
    const char *author;
    const char *ref;
    int64_t created;
    const struct json_value *body;
};

struct cn_counts {
    int scanned;
    int unpinned;
    int policy;
    int claimed;
    int completed;
};

struct cn_pick {
    bool set;
    bool reserved_us;
    int64_t created_at;
    char need_id[65];
    struct zcl_contrib_job job;
    struct zcl_contrib_router_choice choice;
};

/* Additive selection_reason and routing on zcl.contrib_next.v1. */
bool zcl_contrib_next_push_route(struct json_value *data,
                                 const struct cn_pick *pick);

static inline bool cn_hex64(const char *text)
{
    uint8_t raw[32];
    return text && zcl_hex_decode_lower(text, raw, 32);
}

static inline bool cn_req(const struct json_value *value, const char **out)
{
    if (!value || value->type != JSON_STR || !value->val.s || !value->val.s[0])
        return false;
    *out = value->val.s;
    return true;
}

static inline bool cn_kind(const char *kind)
{
    if (strcmp(kind, "need") == 0) return true;
    if (strcmp(kind, "claim") == 0) return true;
    if (strcmp(kind, "result") == 0) return true;
    return false;
}

static inline bool cn_ref_of(const struct json_value *obj, const char **ref)
{
    const struct json_value *value = json_get(obj, "ref");
    if (!value) {
        *ref = "";
        return true;
    }
    if (value->type != JSON_STR || !value->val.s) return false;
    *ref = value->val.s;
    return true;
}

/* text_bodies is a caller-owned JSON array. Parsed live "text" objects are
 * copied into it and cn_post.body may point at those children until the
 * caller json_frees text_bodies. Free it on every path once posts are unused.
 * Offline snapshots leave the array empty. A live envelope with no positive
 * "now" sets *now to 0; an offline snapshot with now <= 0 still fails. */
bool zcl_contrib_next_posts(const struct json_value *doc, struct cn_post *out,
                            size_t cap, size_t *n_out, int64_t *now,
                            struct json_value *text_bodies);
/* One public/contrib page from the local node, sealed as a live envelope.
 * On failure doc is empty and the caller still json_frees it. The board
 * call may already have failed the reply; the caller overwrites that. */
int zcl_contrib_board_live_doc(struct zcl_command_reply *reply,
                               struct json_value *doc);
/* BAD_BOARD_EXCL and BAD_BOARD_NODE are internal. The wire code is BAD_BOARD. */
const char *zcl_contrib_board_fail_wire(const char *code);
bool zcl_contrib_next_is_live(const struct json_value *doc);
bool zcl_contrib_next_live_posts(const struct json_value *doc,
                                 struct cn_post *out, size_t cap, size_t *n_out,
                                 int64_t *now, struct json_value *text_bodies);
int zcl_contrib_next_scan(struct zcl_command_reply *reply,
                          const struct zcl_contrib_worker_policy *policy,
                          const struct cn_post *posts, size_t n, int64_t now,
                          const char *claimant, struct cn_counts *counts,
                          struct cn_pick *pick);

#endif
