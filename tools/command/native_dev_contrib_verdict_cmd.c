/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: dev.fleet.contrib.verdict records one verified volunteer verdict. */
#include "command/native_dev_contrib_verdict_cmd.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_verdict.h"
#include "command/native_contrib_stats.h"

#include "json/json.h"
#include "platform/private_file.h"

#include <string.h>

enum { VC_FILE_MAX = 256 * 1024, VC_LINE_MAX = 4096 };

static void vc_fail(struct zcl_command_reply *reply, int mutated)
{
    const char *code = mutated ? "VERDICT_UNREADABLE" : "INVALID_INPUT";
    const char *msg = mutated ? "The verdict log could not be updated."
                              : "The verdict input is not valid.";
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, mutated != 0, msg, NULL);
}

static enum zcl_contrib_status vc_st(const char *s)
{
    if (strcmp(s, "rejected") == 0) return ZCL_CONTRIB_STATUS_REJECTED;
    if (strcmp(s, "landed") == 0) return ZCL_CONTRIB_STATUS_LANDED;
    return ZCL_CONTRIB_STATUS_NEEDS_REPAIR;
}

static enum zcl_contrib_review vc_rv(enum zcl_contrib_status s)
{
    if (s == ZCL_CONTRIB_STATUS_LANDED) return ZCL_CONTRIB_REVIEW_APPROVE;
    if (s == ZCL_CONTRIB_STATUS_REJECTED) return ZCL_CONTRIB_REVIEW_REJECT;
    return ZCL_CONTRIB_REVIEW_SKIPPED;
}

static void vc_fill(const struct zcl_dev_contrib_verdict_req *r, struct zcl_contrib_verdict *v)
{
    memset(v, 0, sizeof *v);
    memcpy(v->card_id, r->card, strlen(r->card) + 1);
    memcpy(v->claimant_pubkey, r->key, 65);
    memset(v->submission_sha256, '0', 64);
    v->submission_sha256[64] = '\0';
    v->attempt = r->attempt;
    v->status = vc_st(r->status);
    v->review_verdict = vc_rv(v->status);
    memcpy(v->reviewer_model, r->reviewer, strlen(r->reviewer) + 1);
    memcpy(v->landed_commit, r->commit, strlen(r->commit) + 1);
    v->land_seq = r->land_seq;
    v->turnaround_s = r->turnaround;
    v->assertions_added = r->assertions;
    v->defects_resolved = r->defects;
    v->commons_repros = r->repros;
    v->warnings_delta = r->warnings;
}

static const char *vc_outcome(const struct zcl_dev_contrib_verdict_req *r)
{
    if (r->landed) return "landed";
    if (strcmp(r->status, "rejected") == 0) return "rejected";
    return "needs_changes";
}

static int vc_push_meta(struct json_value *doc, const struct zcl_dev_contrib_verdict_req *r)
{
    if (!json_push_kv_str(doc, "schema", ZCL_CONTRIB_VERDICT_SCHEMA)) return 0;
    if (!json_push_kv_str(doc, "contributor_key", r->key)) return 0;
    if (!json_push_kv_str(doc, "handle", r->handle)) return 0;
    if (!json_push_kv_str(doc, "area", r->area)) return 0;
    if (!json_push_kv_int(doc, "landed_at", r->decided)) return 0;
    if (!json_push_kv_int(doc, "decided_at_unix", r->decided)) return 0;
    if (!json_push_kv_str(doc, "reason_code", r->reason)) return 0;
    if (!json_push_kv_str(doc, "outcome", vc_outcome(r))) return 0;
    return 1;
}

static int vc_push_driver(struct json_value *doc, const struct zcl_dev_contrib_verdict_req *r)
{
    if (r->driver[0] == '\0') return 1;
    return json_push_kv_str(doc, "driver", r->driver) ? 1 : 0;
}

static int vc_line(const struct zcl_dev_contrib_verdict_req *r, const struct zcl_contrib_verdict *v,
                   char *buf, size_t cap)
{
    struct json_value doc;
    struct zcl_contrib_verdict back;
    char err[64];
    size_t n;
    json_init(&doc);
    if (!zcl_contrib_verdict_to_json(v, &doc)) goto bad;
    if (!vc_push_meta(&doc, r) || !vc_push_driver(&doc, r)) goto bad;
    if (!zcl_contrib_verdict_parse(&doc, &back, err, sizeof err)) goto bad;
    n = json_write(&doc, buf, cap);
    json_free(&doc);
    if (n == 0 || n + 2 > cap) return 0;
    if (memchr(buf, '\n', n) != NULL) return 0;
    if (memchr(buf, '\r', n) != NULL) return 0;
    buf[n] = '\n';
    buf[n + 1] = '\0';
    return 1;
bad:
    json_free(&doc);
    return 0;
}

static int vc_load(struct zcl_command_reply *reply, const char *path,
                   char **out, size_t *len)
{
    struct platform_private_file file;
    uint64_t size = 0;
    char *buf;
    *out = NULL;
    *len = 0;
    if (platform_private_path_absent(path)) return 1;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) {
        platform_private_file_close(&file);
        return 0;
    }
    if (!platform_private_file_size(&file, &size) || size > (uint64_t)VC_FILE_MAX) {
        platform_private_file_close(&file);
        return 0;
    }
    buf = zcl_reply_alloc(reply, (size_t)size + 1, "contrib_verdict_scan");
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

static int vc_one(const char *line, const char *commit)
{
    struct json_value v;
    const char *st;
    const char *sha;
    int hit;
    json_init(&v);
    if (!json_read(&v, line, strlen(line)) || v.type != JSON_OBJ) {
        json_free(&v);
        return -1;
    }
    st = json_get_str(json_get(&v, "status"));
    sha = json_get_str(json_get(&v, "landed_commit"));
    hit = st && sha && strcmp(st, "landed") == 0 && strcmp(sha, commit) == 0;
    json_free(&v);
    return hit;
}

static int vc_scan(const char *text, size_t len, const char *commit, int *dup)
{
    char buf[8192];
    size_t i = 0;
    *dup = 0;
    while (i < len) {
        size_t n;
        const char *nl = memchr(text + i, '\n', len - i);
        int hit;
        n = nl ? (size_t)(nl - (text + i)) : len - i;
        if (memchr(text + i, '\0', n) != NULL) return 0;
        if (n >= sizeof buf) return 0;
        if (n > 0 && text[i + n - 1] == '\r') n--;
        if (n > 0) {
            memcpy(buf, text + i, n);
            buf[n] = '\0';
            hit = vc_one(buf, commit);
            if (hit < 0) return 0;
            if (hit) *dup = 1;
        }
        i = nl ? (size_t)(nl - text) + 1 : len;
    }
    return 1;
}

static int vc_probe(struct zcl_command_reply *reply, const struct zcl_dev_contrib_verdict_req *r, int *dup)
{
    char *text = NULL;
    size_t len = 0;
    *dup = 0;
    if (!vc_load(reply, r->path, &text, &len)) return 0;
    if (!r->landed || !text || len == 0) return 1;
    return vc_scan(text, len, r->commit, dup);
}

static int vc_trailers(const struct zcl_contrib_verdict *v, char *out, size_t cap)
{
    out[0] = '\0';
    if (v->status != ZCL_CONTRIB_STATUS_LANDED) return 1;
    return zcl_dev_contrib_format_commit_trailers(v, NULL, out, cap) ? 1 : 0;
}

static int vc_doc(const char *line, struct json_value *doc)
{
    size_t n = strlen(line);
    json_init(doc);
    if (n < 2 || line[n - 1] != '\n') return 0;
    if (!json_read(doc, line, n - 1) || doc->type != JSON_OBJ) {
        json_free(doc);
        json_init(doc);
        return 0;
    }
    return 1;
}

static int vc_reply(struct zcl_command_reply *reply, const struct zcl_dev_contrib_verdict_req *r,
                    struct json_value *verdict, int wrote, int dup,
                    const char *trailers)
{
    if (!json_push_kv_str(&reply->data, "schema", "zcl.contrib_verdict_cmd.v1"))
        return 0;
    if (!json_push_kv_bool(&reply->data, "ok", true)) return 0;
    if (!json_push_kv_bool(&reply->data, "written", wrote != 0)) return 0;
    if (!json_push_kv_bool(&reply->data, "duplicate", dup != 0)) return 0;
    if (!json_push_kv_bool(&reply->data, "dry_run", r->dry_run != 0)) return 0;
    if (!json_push_kv_str(&reply->data, "verdicts_file", r->path)) return 0;
    if (!json_push_kv(&reply->data, "verdict", verdict)) return 0;
    if (!json_push_kv_str(&reply->data, "trailers", trailers)) return 0;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    return 1;
}

void zcl_native_handle_dev_fleet_contrib_verdict(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_dev_contrib_verdict_req got;
    struct zcl_contrib_verdict verdict;
    struct json_value doc;
    char line[VC_LINE_MAX];
    char trailers[512];
    char err[64];
    const struct json_value *in;
    int dup = 0;
    int wrote = 0;
    if (!reply) return;
    if (!request) {
        vc_fail(reply, 0);
        return;
    }
    in = request->input;
    memset(&got, 0, sizeof got);
    if (!zcl_dev_contrib_verdict_bind(in, &got)) {
        vc_fail(reply, 0);
        return;
    }
    vc_fill(&got, &verdict);
    if (!vc_line(&got, &verdict, line, sizeof line)) {
        vc_fail(reply, 0);
        return;
    }
    if (!vc_probe(reply, &got, &dup)) {
        vc_fail(reply, 1);
        return;
    }
    if (!dup && !got.dry_run) {
        if (!zcl_dev_contrib_append_raw_jsonl(got.path, line, err, sizeof err)) {
            vc_fail(reply, 1);
            return;
        }
        wrote = 1;
    }
    if (!vc_trailers(&verdict, trailers, sizeof trailers)) {
        vc_fail(reply, wrote);
        return;
    }
    if (!vc_doc(line, &doc) || !vc_reply(reply, &got, &doc, wrote, dup, trailers)) {
        json_free(&doc);
        vc_fail(reply, wrote);
        return;
    }
    json_free(&doc);
}
