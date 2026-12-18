/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Read-only dev.fleet.contrib.digest command. Writes nothing. */
#include "command/native_command.h"
#include "command/native_dev_contrib_digest.h"
#include "command/native_contrib_schema.h"
#include "command/native_contrib_init_priv.h"

#include "json/json.h"
#include "platform/clock.h"
#include "platform/private_file.h"

#include <string.h>

enum { DG_FILE_MAX = 256 * 1024, DG_PATH_MAX = 4096, DG_TEXT_MAX = 4096 };

struct dg_req {
    char verd[DG_PATH_MAX];
    char jobs[DG_PATH_MAX];
    int days;
    int64_t now;
};

struct dg_tally {
    char name[24];
    int open_count;
};

static void dg_fail(struct zcl_command_reply *reply, int unread)
{
    const char *code = unread ? "DIGEST_UNREADABLE" : "INVALID_INPUT";
    const char *msg = unread ? "The digest input could not be read."
                             : "The digest input is not valid.";
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, false, msg, NULL);
}

static int dg_sep(char c)
{
    return c == '/' || c == '\\';
}

static int dg_ctrl(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (*p < 0x20u || *p == 0x7fu) return 1;
        p++;
    }
    return 0;
}

static int dg_dotdot(const char *s)
{
    const char *p = s;
    if (dg_sep(*p)) p++;
    while (*p) {
        const char *e = p;
        size_t n;
        while (*e && !dg_sep(*e)) e++;
        n = (size_t)(e - p);
        if (n == 0 || (n == 2 && p[0] == '.' && p[1] == '.')) return 1;
        if (!*e) return 0;
        p = e + 1;
    }
    return 0;
}

static int dg_path_ok(const char *s)
{
    if (!s || !s[0] || strlen(s) > 4095) return 0;
    if (dg_ctrl(s) || dg_dotdot(s)) return 0;
    return 1;
}

static int dg_take_path(const struct json_value *v, char *dst, size_t cap,
                        int *present)
{
    const char *s;
    size_t n;
    *present = 0;
    dst[0] = '\0';
    if (!v) return 1;
    *present = 1;
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!dg_path_ok(s)) return 0;
    n = strlen(s);
    if (n + 1 > cap) return 0;
    memcpy(dst, s, n + 1);
    return 1;
}

static int dg_days(const struct json_value *v, int *out)
{
    if (!v) {
        *out = 7;
        return 1;
    }
    if (v->type != JSON_INT || v->val.i < 1 || v->val.i > 90) return 0;
    *out = (int)v->val.i;
    return 1;
}

static int dg_now(const struct json_value *v, int64_t *out)
{
    int64_t ms;
    if (v && (v->type != JSON_INT || v->val.i < 0)) return 0;
    if (v && v->val.i > 0) {
        *out = v->val.i;
        return 1;
    }
    ms = clock_now_wall_ms();
    if (ms < 1000) return 0;
    *out = ms / 1000;
    return 1;
}

static int dg_join(char *dst, size_t cap, const char *dir, const char *leaf)
{
    size_t n = strlen(dir);
    size_t m = strlen(leaf);
    if (n + 1 + m + 1 > cap) return 0;
    memcpy(dst, dir, n);
    dst[n] = '/';
    memcpy(dst + n + 1, leaf, m + 1);
    return dg_path_ok(dst);
}

static int dg_bind(const struct json_value *verdicts,
                   const struct json_value *jobs,
                   const struct json_value *days,
                   const struct json_value *now,
                   const struct json_value *state, struct dg_req *r)
{
    char dir[DG_PATH_MAX];
    int have_v = 0;
    int have_j = 0;
    int have_s = 0;
    if (!dg_take_path(verdicts, r->verd, sizeof r->verd, &have_v)) return 0;
    if (!dg_take_path(jobs, r->jobs, sizeof r->jobs, &have_j)) return 0;
    if (!dg_take_path(state, dir, sizeof dir, &have_s)) return 0;
    if (!dg_days(days, &r->days)) return 0;
    if (!dg_now(now, &r->now)) return 0;
    if (!have_v && have_s &&
        !dg_join(r->verd, sizeof r->verd, dir, "contrib-verdicts.jsonl"))
        return 0;
    if (!have_j && have_s &&
        !dg_join(r->jobs, sizeof r->jobs, dir, "jobs.jsonl"))
        return 0;
    return 1;
}

static int dg_load(struct zcl_command_reply *reply, const char *path,
                   char **out, size_t *len)
{
    struct platform_private_file file;
    uint64_t size = 0;
    char *buf;
    *out = NULL;
    *len = 0;
    if (!path || !path[0]) return 1;
    if (platform_private_path_absent(path)) return 1;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file) ||
        !platform_private_file_size(&file, &size) || size > DG_FILE_MAX) {
        platform_private_file_close(&file);
        return 0;
    }
    buf = zcl_reply_alloc(reply, (size_t)size + 1, "contrib_digest_file");
    if (!buf) {
        platform_private_file_close(&file);
        return 0;
    }
    if (size > 0 &&
        !platform_private_file_read_at(&file, buf, (size_t)size, 0)) {
        platform_private_file_close(&file);
        return 0;
    }
    platform_private_file_close(&file);
    if (size > 0 && memchr(buf, '\0', (size_t)size) != NULL) return 0;
    buf[size] = '\0';
    *out = buf;
    *len = (size_t)size;
    return 1;
}

static int dg_add_area(struct dg_tally *rows, int *n, const char *name)
{
    int i;
    size_t len;
    if (!name || !name[0] || strlen(name) >= sizeof rows[0].name) return 1;
    for (i = 0; i < *n; i++) {
        if (strcmp(rows[i].name, name) != 0) continue;
        if (rows[i].open_count < 1000000) rows[i].open_count++;
        return 1;
    }
    if (*n >= 8) return 1;
    len = strlen(name);
    memset(&rows[*n], 0, sizeof rows[*n]);
    memcpy(rows[*n].name, name, len + 1);
    rows[*n].open_count = 1;
    *n += 1;
    return 1;
}

static int dg_job_line(const char *p, size_t n, int64_t now,
                       struct dg_tally *rows, int *count)
{
    struct json_value obj;
    struct zcl_contrib_job job;
    char err[64];
    char line[4096];
    const char *name;
    int ok;
    if (n == 0 || n >= sizeof line) return 1;
    memcpy(line, p, n);
    line[n] = '\0';
    json_init(&obj);
    memset(&job, 0, sizeof job);
    ok = json_read(&obj, line, n) && obj.type == JSON_OBJ &&
         zcl_contrib_job_parse(&obj, &job, err, sizeof err);
    json_free(&obj);
    if (!ok) return 1;
    if (job.expires_at > 0 && job.expires_at < now) return 1;
    name = zcl_contrib_init_area_name(job.area);
    return dg_add_area(rows, count, name);
}

static void dg_copy_areas(const struct dg_tally *rows, int n,
                          struct zcl_contrib_open_area *out)
{
    int i;
    for (i = 0; i < n; i++) {
        size_t len = strlen(rows[i].name);
        memset(&out[i], 0, sizeof out[i]);
        memcpy(out[i].area, rows[i].name, len + 1);
        out[i].open_count = rows[i].open_count;
    }
}

static int dg_jobs(const char *text, size_t len, int64_t now,
                   struct zcl_contrib_open_area *out, size_t *n)
{
    struct dg_tally rows[8];
    int count = 0;
    size_t i = 0;
    memset(rows, 0, sizeof rows);
    *n = 0;
    if (!text || len == 0) return 1;
    while (i < len) {
        size_t start = i;
        size_t nlen;
        while (i < len && text[i] != '\n') i++;
        nlen = i - start;
        if (nlen && text[start + nlen - 1] == '\r') nlen--;
        if (!dg_job_line(text + start, nlen, now, rows, &count)) return 0;
        if (i < len) i++;
    }
    dg_copy_areas(rows, count, out);
    *n = (size_t)count;
    return 1;
}

static int dg_emit(struct zcl_command_reply *reply, int days,
                   const struct zcl_contrib_digest_summary *sum,
                   const char *text)
{
    if (!json_push_kv_str(&reply->data, "schema", "zcl.contrib_digest_cmd.v1"))
        return 0;
    if (!json_push_kv_int(&reply->data, "days", days)) return 0;
    if (!json_push_kv_int(&reply->data, "landed_slices", sum->landed_window))
        return 0;
    if (!json_push_kv_int(&reply->data, "active_contributors",
                          sum->active_contributors))
        return 0;
    if (!json_push_kv_int(&reply->data, "new_contributors", sum->first_timers))
        return 0;
    if (!json_push_kv_str(&reply->data, "digest", text)) return 0;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    return 1;
}

static int dg_build(struct zcl_command_reply *reply, const char *vtext,
                    size_t vlen, const char *jtext, size_t jlen, int days,
                    int64_t now)
{
    struct zcl_contrib_stats_ledger *ledger;
    struct zcl_contrib_open_area areas[8];
    struct zcl_contrib_digest_summary sum;
    char *digest;
    size_t nareas = 0;
    size_t wrote;
    ledger = zcl_reply_alloc(reply, sizeof *ledger, "contrib_digest_ledger");
    digest = zcl_reply_alloc(reply, DG_TEXT_MAX, "contrib_digest_text");
    if (!ledger || !digest) return 0;
    zcl_contrib_stats_ledger_reset(ledger);
    if (vtext && vlen > 0 &&
        !zcl_contrib_stats_ingest_jsonl(ledger, vtext, vlen))
        return 0;
    if (!zcl_contrib_stats_finalize(ledger)) return 0;
    if (!dg_jobs(jtext, jlen, now, areas, &nareas)) return 0;
    if (!zcl_dev_contrib_digest_compute(ledger, nareas ? areas : NULL, nareas,
                                        now, days, &sum))
        return 0;
    wrote = zcl_dev_contrib_digest_format(&sum, digest, DG_TEXT_MAX);
    if (wrote == 0) return 0;
    return dg_emit(reply, sum.window_days, &sum, digest);
}

static int dg_one(struct zcl_command_reply *reply, const char *path,
                  char **text, size_t *len)
{
    if (dg_load(reply, path, text, len)) return 1;
    dg_fail(reply, 1);
    return 0;
}

void zcl_native_handle_dev_fleet_contrib_digest(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct dg_req req;
    const struct json_value *in;
    char *vtext = NULL;
    char *jtext = NULL;
    size_t vlen = 0;
    size_t jlen = 0;
    if (!reply) return;
    if (!request) {
        dg_fail(reply, 0);
        return;
    }
    in = request->input;
    if (!dg_bind(json_get(in, "verdicts_file"), json_get(in, "jobs_file"),
                 json_get(in, "days"), json_get(in, "now_unix"),
                 json_get(in, "state_dir"), &req)) {
        dg_fail(reply, 0);
        return;
    }
    if (!dg_one(reply, req.verd, &vtext, &vlen)) return;
    if (!dg_one(reply, req.jobs, &jtext, &jlen)) return;
    if (!dg_build(reply, vtext, vlen, jtext, jlen, req.days, req.now))
        dg_fail(reply, 1);
}
