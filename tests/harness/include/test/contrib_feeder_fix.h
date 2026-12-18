/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared fixtures for the disjoint volunteer-job feeder proofs. */
#ifndef ZCL_TEST_CONTRIB_FEEDER_FIX_H
#define ZCL_TEST_CONTRIB_FEEDER_FIX_H
#include "command/native_contrib_schema.h"
#include "command/native_dev_contrib_feeder.h"
#include "json/json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char H40[] = "0123456789abcdef0123456789abcdef01234567";
static const char PUBA[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char PUBB[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char IDC[] =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static const char IDD[] =
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
static const char IDE[] =
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

struct tf_opt {
    const char *backlog;
    size_t backlog_len;
    const char *board;
    const char *commit;
    int64_t now;
    int ttl;
    int target;
    const char *area;
    const char *pins;
};

static inline int tf_bad(int *bad, int cond)
{
    if (!*bad && cond) *bad = 1;
    return *bad;
}

static inline struct zcl_dev_contrib_feeder_out *tf_new(void)
{
    return calloc(1, sizeof(struct zcl_dev_contrib_feeder_out));
}

static inline int tf_exec(const struct tf_opt *o, struct zcl_dev_contrib_feeder_out *out)
{
    size_t n = zcl_dev_contrib_feeder_scratch_size();
    void *scratch = calloc(1, n);
    struct zcl_dev_contrib_feeder_in in;
    int rc;
    if (!scratch) return 1;
    memset(&in, 0, sizeof in);
    in.backlog = o->backlog;
    in.backlog_len = o->backlog_len ? o->backlog_len : strlen(o->backlog);
    in.board = o->board;
    in.board_len = o->board ? strlen(o->board) : 0;
    in.base_commit = o->commit ? o->commit : H40;
    in.now = o->now;
    in.ttl_s = o->ttl;
    in.target_open = o->target;
    in.area = o->area;
    in.pinned = o->pins;
    rc = zcl_dev_contrib_feeder_run(&in, out, scratch, n) ? 0 : 1;
    free(scratch);
    if (rc && out->error[0]) return 0;
    return rc;
}

static inline int tf_card(char *dst, size_t cap, const char *id, const char *area,
                   const char *diff, int pri, const char *path)
{
    int n = snprintf(dst, cap,
                     "{\"card_id\":\"%s\",\"area\":\"%s\",\"difficulty\":\"%s\","
                     "\"est_tokens\":12000,\"owned_paths\":[\"%s\"],"
                     "\"test_group\":\"unit_group\",\"focus_ranges\":[\"%s:1-20\"],"
                     "\"summary\":\"Add a bounded volunteer case\","
                     "\"offload_ok\":true,\"lease_ttl_s\":1800,\"priority\":%d}",
                     id, area, diff, path, path, pri);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static inline int tf_wrap(char *dst, size_t cap, const char *cards)
{
    int n = snprintf(dst, cap,
                     "{\"schema\":\"zcl.contrib_backlog.v1\",\"cards\":[%s]}", cards);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static inline int tf_add(char *dst, size_t cap, size_t *used, const char *s, int comma)
{
    size_t n = strlen(s);
    if (comma && *used + 1 >= cap) return 1;
    if (*used + n + 1 >= cap) return 1;
    if (comma) dst[(*used)++] = ',';
    memcpy(dst + *used, s, n);
    *used += n;
    dst[*used] = '\0';
    return 0;
}

static inline int tf_job(const struct zcl_contrib_job *job, int64_t expires)
{
    struct json_value v;
    struct zcl_contrib_job back;
    char err[64];
    char buf[16384];
    size_t n;
    int bad = 0;
    json_init(&v);
    if (!zcl_contrib_job_to_json(job, &v)) bad = 1;
    n = json_write(&v, buf, sizeof buf);
    json_free(&v);
    json_init(&v);
    if (!bad && (n == 0 || n >= sizeof buf || !json_read(&v, buf, n))) bad = 1;
    if (!bad && !zcl_contrib_job_parse(&v, &back, err, sizeof err)) bad = 1;
    if (!bad && strcmp(back.card_id, job->card_id) != 0) bad = 1;
    if (!bad && back.expires_at != expires) bad = 1;
    json_free(&v);
    return bad;
}

static inline int tf_need(char *dst, size_t cap, const char *id, const char *author,
                   const char *card, const char *path, const char *area, long long exp)
{
    int n = snprintf(dst, cap,
                     "{\"id\":\"%s\",\"kind\":\"need\",\"author_pubkey\":\"%s\","
                     "\"created_at\":1,\"body\":{\"card_id\":\"%s\",\"expires_at\":%lld,"
                     "\"owned_paths\":[\"%s\"],\"area\":\"%s\"}}",
                     id, author, card, exp, path, area);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static inline int tf_landed(char *dst, size_t cap, const char *id, const char *author,
                     const char *card)
{
    int n = snprintf(dst, cap,
                     "{\"id\":\"%s\",\"kind\":\"result\",\"author_pubkey\":\"%s\","
                     "\"created_at\":1,\"body\":{\"card_id\":\"%s\",\"status\":\"landed\"}}",
                     id, author, card);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static inline int tf_board(char *dst, size_t cap, const char *posts)
{
    int n = snprintf(dst, cap, "{\"posts\":[%s]}", posts);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static inline int tf_neq(const char *got, const char *want)
{
    if (strcmp(got, want) != 0) return 1;
    return 0;
}

#endif
