/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared post list and pick types for contrib next. */
#ifndef ZCL_NATIVE_CONTRIB_NEXT_PRIV_H
#define ZCL_NATIVE_CONTRIB_NEXT_PRIV_H

#include "base/hex.h"
#include "command/native_contrib_schema.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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
};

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

bool zcl_contrib_next_posts(const struct json_value *doc, struct cn_post *out,
                            size_t cap, size_t *n_out, int64_t *now);
int zcl_contrib_next_scan(struct zcl_command_reply *reply,
                          const struct zcl_contrib_worker_policy *policy,
                          const struct cn_post *posts, size_t n, int64_t now,
                          const char *claimant, struct cn_counts *counts,
                          struct cn_pick *pick);

#endif
