/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the dev.land.submit leaf entry. Over MCP (plan_first) a submit
 *          without confirm answers with a plan and queues nothing; the same
 *          call with the plan_id and confirm:true queues exactly as the CLI
 *          does. The CLI leaves plan_first false and queues at once. */

#include "command/native_command.h"
#include "command/native_dev_land_internal.h"
#include "command/native_dev_land_precheck.h"

#include "json/json.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The plan binds every input the submit forwards plus the worktree HEAD, so
 * a moved HEAD or any changed input makes an old plan_id stale. */
static void dlp_plan_id(const struct json_value *in, const char *head, const char *refs,
                        char out[65])
{
    static const char tag[] = "z23.dev_land_submit.plan.v1";
    static const char *const keys[] = {"tip", "worktree", "note", "precheck"};
    static const char *const flags[] = {"qualify", "json"};
    struct sha3_256_ctx ctx;
    unsigned char d[32];
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)tag, sizeof(tag));
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const char *s = json_get_str(json_get(in, keys[i]));
        sha3_256_write(&ctx, (const unsigned char *)s, strlen(s) + 1);
    }
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        unsigned char b = json_get_bool(json_get(in, flags[i])) ? 1 : 0;
        sha3_256_write(&ctx, &b, 1);
    }
    const struct json_value *budget = json_get(in, "precheck_budget_ms");
    if (budget && budget->type == JSON_INT) {
        char text[40];
        int n = snprintf(text, sizeof(text), "budget:%lld",
                         (long long)json_get_int(budget));
        if (n > 0 && (size_t)n < sizeof(text))
            sha3_256_write(&ctx, (const unsigned char *)text, strlen(text) + 1);
    }
    if (refs[0]) sha3_256_write(&ctx, (const unsigned char *)refs, strlen(refs) + 1);
    sha3_256_write(&ctx, (const unsigned char *)head, strlen(head) + 1);
    sha3_256_finalize(&ctx, d);
    for (size_t i = 0; i < 32; i++)
        (void)snprintf(out + 2 * i, 3, "%02x", d[i]);
}

/* One git line from the worktree, trailing newline stripped. */
static bool dlp_git_line(const char *wt, const char *const *args, char *out,
                         size_t cap)
{
    if (!wt || !args || !out || cap == 0)
        return false;
    out[0] = '\0';
    if (dl_git(wt, args, out, cap, DL_GIT_TIMEOUT_MS) != 0)
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return out[0] != '\0';
}

static void dlp_report(const struct json_value *in, const char *wt,
                       const char *head, const char *plan_id,
                       struct zcl_command_reply *reply)
{
    const char *branch_args[] = {"rev-parse", "--abbrev-ref", "HEAD", NULL};
    const char *ahead_args[] = {"rev-list", "--count", "origin/main..HEAD",
                                NULL};
    char branch[256] = "", ahead[32] = "";
    const char *precheck = json_get_str(json_get(in, "precheck"));
    (void)dlp_git_line(wt, branch_args, branch, sizeof(branch));
    (void)json_push_kv_str(&reply->data, "plan_id", plan_id);
    (void)json_push_kv_str(&reply->data, "worktree", wt);
    (void)json_push_kv_str(&reply->data, "branch", branch);
    (void)json_push_kv_str(&reply->data, "head", head);
    if (dlp_git_line(wt, ahead_args, ahead, sizeof(ahead))) {
        errno = 0;
        char *end = NULL;
        long long v = strtoll(ahead, &end, 10);
        if (errno == 0 && end != ahead && *end == '\0' && v >= 0)
            (void)json_push_kv_int(&reply->data, "commits_ahead", (int64_t)v);
    }
    (void)json_push_kv_str(&reply->data, "precheck",
                           precheck[0] ? precheck : "run");
    const struct json_value *budget = json_get(in, "precheck_budget_ms");
    if (budget && budget->type == JSON_INT)
        (void)json_push_kv_int(&reply->data, "precheck_budget_ms", json_get_int(budget));
    (void)json_push_kv_bool(&reply->data, "qualify",
                            json_get_bool(json_get(in, "qualify")));
    (void)json_push_kv_bool(&reply->data, "mutated", false);
    (void)json_push_kv_str(&reply->data, "next",
        "repeat the same call with this plan_id and confirm:true to queue");
}

/* Both ids are exactly 64 chars. Mismatch bytes mix into one volatile
 * accumulator so a difference cannot end the compare early. */
static bool dlp_ct_hex_eq(const char *a, const char *b)
{
    if (!a || !b || strnlen(a, 65) != 64 || strnlen(b, 65) != 64)
        return false;
    volatile unsigned char acc = 0;
    for (size_t i = 0; i < 64; i++)
        acc = (unsigned char)(acc | ((unsigned char)a[i] ^ (unsigned char)b[i]));
    return acc == 0;
}

/* MCP only. Returns true when the submit may proceed. */
static bool dlp_authorised(const struct zcl_command_request *request, const char *refs,
                           struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    const char *wt = json_get_str(json_get(in, "worktree"));
    const char *given = json_get_str(json_get(in, "plan_id"));
    const char *head_args[] = {"rev-parse", "HEAD", NULL};
    char head[80] = "", want[65];
    if (!request->context || !request->context->plan_first)
        return true;
    if (!wt[0] || !dlp_git_line(wt, head_args, head, sizeof(head))) {
        dl_fail(reply, "BAD_INPUT", "submit",
                "a planned submit needs worktree to name a git checkout",
                "input.worktree missing or has no HEAD");
        return false;
    }
    dlp_plan_id(in, head, refs, want);
    if (!json_get_bool(json_get(in, "confirm"))) {
        if (given[0]) {
            dl_fail(reply, "CONFIRM_REQUIRED", "submit",
                    "a plan_id commits only with confirm:true",
                    "input.confirm missing");
            return false;
        }
        dlp_report(in, wt, head, want, reply);
        (void)dl_engine_refs_render(&reply->data, refs);
        return false;
    }
    if (!dlp_ct_hex_eq(given, want)) {
        dl_fail(reply, "PLAN_MISMATCH", "submit",
                "plan_id is missing or stale for these inputs or this HEAD; "
                "request a new plan without confirm",
                "input.plan_id");
        return false;
    }
    return true;
}

/* The submit leaf. It reaches the submit path directly, never the shared verb
 * dispatch, so an `action` input cannot steer it to another verb. */
void zcl_native_handle_dev_land_submit(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    if (!request || !request->input) {
        dl_fail(reply, "BAD_INPUT", "route", "dev.land.submit needs input",
                "request.input was missing");
        return;
    }
    char refs[DL_ENGINE_REFS_CAP];
    const struct json_value *field = json_get(request->input, "engine_attempts");
    if (!dl_engine_refs_pack(field, refs) ||
        (field && !dl_sha_ok(json_get_str(json_get(request->input, "tip"))))) {
        dl_fail(reply, "BAD_INPUT", "submit", "engine_attempts needs an exact offered tip and valid receipt references",
                "input.engine_attempts");
        return;
    }
    if (!zcl_dev_land_precheck_input_valid(request->input, false, reply) ||
        !dlp_authorised(request, refs, reply))
        return;
    zcl_native_dev_land_submit_local(request, refs, reply);
}
