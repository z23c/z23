/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: dev.fleet.contrib.sync copies landed volunteer git trailers. */
#include "command/native_dev_contrib_sync_cmd.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_verdict.h"
#include "json/json.h"
#include "platform/private_file.h"
#include "util/spawn.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { SY_FILE_MAX = 256 * 1024, SY_GIT_MAX = 4 * 1024 * 1024 };

struct sy_cnt {
    int scanned;
    int matched;
    int appended;
    int dups;
};

static void sy_fail(struct zcl_command_reply *reply, int mutated)
{
    const char *code = mutated ? "SYNC_UNREADABLE" : "INVALID_INPUT";
    const char *msg = mutated ? "The verdict log could not be updated."
                              : "The sync input is not valid.";
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, mutated != 0, msg, NULL);
}

static int sy_same_land(const struct json_value *obj, const char *sha)
{
    const struct json_value *st = json_get(obj, "status");
    const struct json_value *got = json_get(obj, "landed_commit");
    const char *status;
    const char *commit;
    if (!st || !got) return 0;
    if (st->type != JSON_STR || got->type != JSON_STR) return 0;
    status = json_get_str(st);
    commit = json_get_str(got);
    if (!status || !commit) return 0;
    if (strcmp(status, "landed") != 0) return 0;
    return strcmp(commit, sha) == 0;
}

static int sy_hit(const char *line, const char *sha)
{
    struct json_value v;
    int parsed;
    int hit;
    json_init(&v);
    parsed = json_read(&v, line, strlen(line)) ? 1 : 0;
    if (!parsed || v.type != JSON_OBJ) {
        json_free(&v);
        return -1;
    }
    hit = sy_same_land(&v, sha);
    json_free(&v);
    return hit;
}

static int sy_seen(const char *text, size_t len, const char *sha, int *dup)
{
    size_t i = 0;
    *dup = 0;
    if (!text || len == 0) return 1;
    while (i < len) {
        char buf[8192];
        const char *nl = memchr(text + i, '\n', len - i);
        size_t n = nl ? (size_t)(nl - (text + i)) : len - i;
        int hit;
        if (memchr(text + i, '\0', n) != NULL || n >= sizeof buf) return 0;
        if (n > 0 && text[i + n - 1] == '\r') n--;
        if (n > 0) {
            memcpy(buf, text + i, n);
            buf[n] = '\0';
            hit = sy_hit(buf, sha);
            if (hit < 0) return 0;
            if (hit) *dup = 1;
        }
        i = nl ? (size_t)(nl - text) + 1 : len;
    }
    return 1;
}

static int sy_load(struct zcl_command_reply *reply,
                   const struct zcl_dev_contrib_sync_req *q,
                   char **out, size_t *len)
{
    struct platform_private_file file;
    uint64_t size = 0;
    char *buf;
    *out = NULL;
    *len = 0;
    if (platform_private_path_absent(q->path)) return 1;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(q->path, &file)) {
        platform_private_file_close(&file);
        return 0;
    }
    if (!platform_private_file_size(&file, &size) || size > (uint64_t)SY_FILE_MAX) {
        platform_private_file_close(&file);
        return 0;
    }
    buf = zcl_reply_alloc(reply, (size_t)size + 1, "contrib_sync_scan");
    if (!buf) {
        platform_private_file_close(&file);
        return 0;
    }
    if (size > 0 && !platform_private_file_read_at(&file, buf, (size_t)size, 0)) {
        platform_private_file_close(&file);
        return 0;
    }
    platform_private_file_close(&file);
    buf[size] = '\0';
    *out = buf;
    *len = (size_t)size;
    return 1;
}

static int sy_git(const struct zcl_dev_contrib_sync_req *q, char *buf, size_t cap)
{
    char nbuf[16];
    const char *argv[10];
    int n;
    int rc;
    n = snprintf(nbuf, sizeof nbuf, "%d", q->max_commits);
    if (n < 1 || (size_t)n >= sizeof nbuf) return 0;
    argv[0] = "git";
    argv[1] = "-C";
    argv[2] = q->root;
    argv[3] = "log";
    argv[4] = "-n";
    argv[5] = nbuf;
    argv[6] = "--format=%H%x1f%ct%x1f%B%x1e";
    argv[7] = q->ref;
    argv[8] = "--";
    argv[9] = NULL;
    buf[0] = '\0';
    rc = zcl_spawn_capture(argv, buf, cap, 30000);
    if (rc != 0) return 0;
    if (strlen(buf) + 1 >= cap) return 0;
    return 1;
}

static int sy_when(const char *s, size_t n, int64_t *out)
{
    size_t i;
    int64_t v = 0;
    if (n == 0 || n > 18) return 0;
    for (i = 0; i < n; i++) {
        int d;
        if (s[i] < '0' || s[i] > '9') return 0;
        d = s[i] - '0';
        if (v > (INT64_MAX - d) / 10) return 0;
        v = v * 10 + d;
    }
    if (v <= 0) return 0;
    *out = v;
    return 1;
}

static int sy_rec(const char *rec, size_t n, char *sha, int64_t *when,
                  const char **body, size_t *bn)
{
    const char *a;
    const char *b;
    size_t i;
    if (n < 43) return 0;
    a = memchr(rec, 0x1f, n);
    if (!a || (size_t)(a - rec) != 40) return 0;
    for (i = 0; i < 40; i++) {
        char c = rec[i];
        if (c >= '0' && c <= '9') continue;
        if (c >= 'a' && c <= 'f') continue;
        return 0;
    }
    b = memchr(a + 1, 0x1f, n - (size_t)(a + 1 - rec));
    if (!b || !sy_when(a + 1, (size_t)(b - (a + 1)), when)) return 0;
    memcpy(sha, rec, 40);
    sha[40] = '\0';
    *body = b + 1;
    *bn = n - (size_t)(b + 1 - rec);
    return 1;
}

static int sy_one(const struct zcl_dev_contrib_sync_req *q, const char *text,
                  size_t len, const char *sha, int64_t when, const char *body,
                  size_t bn, struct sy_cnt *c, int *mut)
{
    struct zcl_dev_contrib_sync_row row;
    char line[4096];
    char err[64];
    int dup = 0;
    memset(&row, 0, sizeof row);
    zcl_dev_contrib_sync_row_read(&row, body, bn);
    c->scanned++;
    if (!zcl_dev_contrib_sync_row_ready(&row)) return 1;
    c->matched++;
    if (!sy_seen(text, len, sha, &dup)) return 0;
    if (dup) {
        c->dups++;
        return 1;
    }
    if (q->dry) return 1;
    if (!zcl_dev_contrib_sync_row_emit(&row, sha, when, line, sizeof line)) return 0;
    if (!zcl_dev_contrib_append_raw_jsonl(q->path, line, err, sizeof err)) return 0;
    *mut = 1;
    c->appended++;
    return 1;
}

static int sy_walk(const struct zcl_dev_contrib_sync_req *q, const char *git,
                   const char *text, size_t len, struct sy_cnt *c, int *mut)
{
    const char *p = git;
    while (*p == '\n' || *p == '\r') p++;
    while (*p) {
        const char *end = strchr(p, 0x1e);
        char sha[41];
        int64_t when = 0;
        const char *body = NULL;
        size_t bn = 0;
        if (!end) return 0;
        if (!sy_rec(p, (size_t)(end - p), sha, &when, &body, &bn)) return 0;
        if (!sy_one(q, text, len, sha, when, body, bn, c, mut)) return 0;
        p = end + 1;
        while (*p == '\n' || *p == '\r') p++;
    }
    return 1;
}

static int sy_out(struct zcl_command_reply *reply,
                  const struct zcl_dev_contrib_sync_req *q,
                  const struct sy_cnt *c)
{
    if (!json_push_kv_str(&reply->data, "schema", "zcl.contrib_sync_cmd.v1")) return 0;
    if (!json_push_kv_bool(&reply->data, "ok", true)) return 0;
    if (!json_push_kv_int(&reply->data, "scanned_commits", c->scanned)) return 0;
    if (!json_push_kv_int(&reply->data, "matched_commits", c->matched)) return 0;
    if (!json_push_kv_int(&reply->data, "appended", c->appended)) return 0;
    if (!json_push_kv_int(&reply->data, "skipped_duplicate", c->dups)) return 0;
    if (!json_push_kv_bool(&reply->data, "dry_run", q->dry != 0)) return 0;
    if (!json_push_kv_str(&reply->data, "verdicts_file", q->path)) return 0;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    return 1;
}

void zcl_native_handle_dev_fleet_contrib_sync(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_dev_contrib_sync_req q;
    struct sy_cnt c;
    char *text = NULL;
    char *git;
    size_t len = 0;
    int mutated = 0;
    if (!reply) return;
    memset(&q, 0, sizeof q);
    memset(&c, 0, sizeof c);
    if (!request || !zcl_dev_contrib_sync_bind(request->input, &q) ||
        !zcl_dev_contrib_sync_repo_ok(q.root)) {
        sy_fail(reply, 0);
        return;
    }
    if (!sy_load(reply, &q, &text, &len)) {
        sy_fail(reply, 0);
        return;
    }
    git = zcl_reply_alloc(reply, SY_GIT_MAX, "contrib_sync_git");
    if (!git || !sy_git(&q, git, SY_GIT_MAX) ||
        !sy_walk(&q, git, text, len, &c, &mutated) || !sy_out(reply, &q, &c))
        sy_fail(reply, mutated);
}
