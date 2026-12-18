/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: offline board fixtures for the contrib init tests. */
#ifndef ZCL_CONTRIB_INIT_BOARD_H
#define ZCL_CONTRIB_INIT_BOARD_H
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

struct cboard {
    char text[16384];
    size_t n;
    int count;
    bool ok;
};

static inline void hid(char *dst, int n)
{
    size_t i;
    for (i = 0; i < 64; i++) dst[i] = 'a';
    dst[62] = "0123456789abcdef"[(n >> 4) & 15];
    dst[63] = "0123456789abcdef"[n & 15];
    dst[64] = '\0';
}

static inline void board_begin(struct cboard *b, long long now)
{
    int k = snprintf(b->text, sizeof b->text, "{\"now\":%lld,\"posts\":[", now);
    b->ok = k > 0 && (size_t)k < sizeof b->text;
    b->n = b->ok ? (size_t)k : 0;
    b->count = 0;
}

static inline void board_add(struct cboard *b, const char *post)
{
    int k;
    if (!b->ok) return;
    k = snprintf(b->text + b->n, sizeof b->text - b->n, "%s%s",
                 b->count ? "," : "", post);
    if (k <= 0 || (size_t)k >= sizeof b->text - b->n) {
        b->ok = false;
        return;
    }
    b->n += (size_t)k;
    b->count++;
}

static inline void board_end(struct cboard *b)
{
    int k;
    if (!b->ok) return;
    k = snprintf(b->text + b->n, sizeof b->text - b->n, "]}");
    if (k <= 0 || (size_t)k >= sizeof b->text - b->n) {
        b->ok = false;
        return;
    }
    b->n += (size_t)k;
}

static inline void add_need(struct cboard *b, int tag, const char *author,
                     long long created, const char *card, const char *area,
                     const char *diff, const char *path, const char *off,
                     int tokens, const char *reserved, long long exp,
                     const char *summary, const char *focus)
{
    char id[65], body[1400], post[1800];
    int n, m;
    if (!b->ok) return;
    hid(id, tag);
    n = snprintf(body, sizeof body,
                 "{\"card_id\":\"%s\",\"area\":\"%s\",\"difficulty\":\"%s\","
                 "\"base_commit\":\"" BASE "\",\"owned_paths\":[\"%s\"],"
                 "\"test_group\":\"contrib_init\",\"offload_ok\":%s,"
                 "\"lease_ttl_s\":600,\"max_attempts\":2,\"est_tokens\":%d,"
                 "\"reserved_for\":\"%s\",\"summary\":\"%s\","
                 "\"focus_ranges\":[\"%s\"],\"expires_at\":%lld}",
                 card, area, diff, path, off, tokens, reserved, summary, focus,
                 exp);
    m = n > 0 ? snprintf(post, sizeof post,
                         "{\"id\":\"%s\",\"kind\":\"need\","
                         "\"author_pubkey\":\"%s\",\"created_at\":%lld,"
                         "\"body\":%s}",
                         id, author, created, body)
              : -1;
    if (n <= 0 || m <= 0 || (size_t)n >= sizeof body || (size_t)m >= sizeof post)
        b->ok = false;
    else
        board_add(b, post);
}

static inline void add_claim(struct cboard *b, int tag, const char *author,
                      const char *need, const char *card, long long created)
{
    char id[65], post[1600];
    int n;
    if (!b->ok) return;
    hid(id, tag);
    n = snprintf(post, sizeof post,
                 "{\"id\":\"%s\",\"kind\":\"claim\",\"author_pubkey\":\"%s\","
                 "\"created_at\":%lld,\"ref\":\"%s\",\"body\":{"
                 "\"card_id\":\"%s\",\"need_post_id\":\"%s\",\"claim_seq\":1,"
                 "\"base_commit\":\"" BASE "\","
                 "\"execution_mode\":\"patch-only-offload\","
                 "\"agent_family\":\"grok\",\"grant_sha256\":\"" GRANT "\","
                 "\"progress_diff_sha256\":\"\",\"lease_until\":4000000000}}",
                 id, author, created, need, card, need);
    if (n <= 0 || (size_t)n >= sizeof post) b->ok = false;
    else board_add(b, post);
}

static inline void add_landed_by(struct cboard *b, int tag, const char *author,
                                 const char *need)
{
    char id[65], post[2200];
    int n;
    if (!b->ok) return;
    hid(id, tag);
    n = snprintf(post, sizeof post,
                 "{\"id\":\"%s\",\"kind\":\"result\",\"author_pubkey\":\"%s\","
                 "\"created_at\":3000,\"ref\":\"%s\",\"body\":%s}",
                 id, author, need, k_landed_body);
    if (n <= 0 || (size_t)n >= sizeof post) b->ok = false;
    else board_add(b, post);
}

static inline void add_landed(struct cboard *b, int tag, const char *need)
{
    add_landed_by(b, tag, PIN, need);
}

#endif
