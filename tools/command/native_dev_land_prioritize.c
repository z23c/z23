/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: audited operator reprioritization of queued dev.land rows under
 *          queue.lock; refuses unknown, inflight, fenced, sealed, and
 *          train-bound rows. */

#include "command/native_dev_land_prioritize.h"
#include "command/native_dev_land_internal.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>

struct dl_prioritize_ctx {
    const struct dl_dirs *d;
    long long seq;
    long long priority;
    long long old_priority;
    struct zcl_command_reply *reply;
    struct dl_row after;
    bool changed;
    bool failed;
};

static bool dl_prioritize_sealed(const struct dl_row *r)
{
    return r->publication_signature[0] || r->publication_bundle[0] ||
           r->pushed[0] || r->push_diagnostic_pending || r->fence_peer ||
           strcmp(r->phase, "push") == 0;
}

static struct dl_row *dl_prioritize_find(struct dl_row *rows, size_t n,
                                         struct dl_prioritize_ctx *ctx)
{
    struct dl_row *hit = NULL;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seq != ctx->seq) continue;
        if (hit) {
            dl_fail(ctx->reply, "QUEUE_READ_FAILED", "prioritize",
                    "duplicate sequence", "locked queue");
            ctx->failed = true;
            return NULL;
        }
        hit = &rows[i];
    }
    if (!hit) {
        dl_fail(ctx->reply, "UNKNOWN_SEQUENCE", "prioritize",
                "sequence is not in the active queue", "input.seq");
        ctx->failed = true;
    }
    return hit;
}

static bool dl_prioritize_admit(struct dl_row *rows, size_t n,
                                struct dl_row *hit,
                                struct dl_prioritize_ctx *ctx)
{
    if (strcmp(hit->state, "queued") != 0) {
        dl_fail(ctx->reply, "ROW_NOT_QUEUED", "prioritize",
                "only queued rows may be reprioritized", "locked queue");
        ctx->failed = true;
        return false;
    }
    if (dl_prioritize_sealed(hit)) {
        dl_fail(ctx->reply, "PUBLICATION_ALREADY_SEALED", "prioritize",
                "prioritize refuses sealed or dispatch-checkpoint rows",
                "locked queue");
        ctx->failed = true;
        return false;
    }
    if (dl_train_refuse_bound(ctx->d, rows, n, hit, "prioritize", ctx->reply)) {
        ctx->failed = true;
        return false;
    }
    return true;
}

static int dl_prioritize_edit(struct dl_row *rows, size_t n, void *context)
{
    struct dl_prioritize_ctx *ctx = context;
    if (dl_fence_blocks(ctx->d, ctx->seq)) {
        dl_fail(ctx->reply, "PUBLICATION_FENCED", "prioritize",
                "sequence is owned by a retained fence", "input.seq");
        ctx->failed = true;
        return -1;
    }
    struct dl_row *hit = dl_prioritize_find(rows, n, ctx);
    if (!hit || !dl_prioritize_admit(rows, n, hit, ctx))
        return -1;
    ctx->old_priority = hit->priority_seq;
    if (hit->priority_seq == ctx->priority) {
        ctx->after = *hit;
        ctx->changed = false;
        return 0;
    }
    dl_train_forget_group(rows, n, hit);
    hit->priority_seq = ctx->priority;
    ctx->after = *hit;
    ctx->changed = true;
    return 1;
}

bool dl_prioritize_in(const struct zcl_command_request *req,
                      long long seq, long long *priority_out)
{
    if (!req || !req->input || !priority_out || seq < 1)
        return false;
    const struct json_value *v = json_get(req->input, "priority");
    if (!v || v->type != JSON_INT || v->val.i < 1 || v->val.i > seq)
        return false;
    *priority_out = v->val.i;
    return true;
}

void dl_prioritize_row(const struct dl_dirs *d, long long seq,
                       long long priority, struct zcl_command_reply *reply)
{
    if (!d || !reply || seq < 1 || priority < 1 || priority > seq) {
        if (reply)
            dl_fail(reply, "BAD_INPUT", "prioritize",
                    "prioritize requires seq >= 1 and priority in 1..seq",
                    "input.priority");
        return;
    }
    struct dl_prioritize_ctx ctx = {
        .d = d,
        .seq = seq,
        .priority = priority,
        .reply = reply,
    };
    bool ok = dl_rows_edit(d, dl_prioritize_edit, &ctx);
    if (ctx.failed)
        return;
    if (!ok) {
        dl_fail(reply, "QUEUE_WRITE_FAILED", "prioritize",
                "cannot durably update row priority", d->land);
        return;
    }
    if (ctx.changed) {
        char note[128];
        if (!ctx.after.log_path[0])
            dl_log_path(d, &ctx.after);
        (void)snprintf(note, sizeof(note),
                       "priority: seq=%lld priority_seq=%lld->%lld\n",
                       seq, ctx.old_priority, priority);
        dl_log(&ctx.after, note);
    }
    dl_step_reply(reply, &ctx.after, ctx.changed ? "prioritized" : "unchanged");
    (void)json_push_kv_int(&reply->data, "old_priority_seq", ctx.old_priority);
    (void)json_push_kv_int(&reply->data, "priority_seq", ctx.after.priority_seq);
    (void)json_push_kv_bool(&reply->data, "changed", ctx.changed);
}
