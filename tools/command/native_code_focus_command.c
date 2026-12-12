/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Native handler for `code focus` — where a specialist works next.
 *
 * Answers from recorded evidence only. `--list` / no specialist renders the
 * X-macro catalog. An unknown name is a typed refusal. Ranking is delegated
 * to cognition/modules/codeindex; this file supplies the impact-rule router
 * and renders JSON plus `lines` like the sibling `code` leaves. */

#define _GNU_SOURCE
#include "command/native_code_priv.h"

#include "codeindex/codeindex.h"
#include "codeindex/codeindex_focus.h"
#include "controllers/agent_impact_rules.h"
#include "json/json.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CF_TAG "native.code.focus"

static void focus_push_obj(struct json_value *arr, struct json_value *obj)
{
    (void)json_push_back(arr, obj);
    json_free(obj);
}

static void focus_push_str(struct json_value *arr, const char *s)
{
    struct json_value item;
    json_init(&item);
    json_set_str(&item, s);
    (void)json_push_back(arr, &item);
    json_free(&item);
}

struct focus_route_context {
    const char *root;
    bool has_failed_groups;
    struct zcl_command_reply *reply;
    struct agent_impact_acc *page;
    bool risks[SPECIALIST_FOCUS_PAGE];
    size_t next, count;
};

/* Keep one page of accumulators per request. A failed batch can have
 * partial results. Publish none of it and route this page individually. */
static void focus_prepare(const char *const *paths, size_t count, void *user)
{
    struct focus_route_context *ctx = user;
    ctx->next = ctx->count = 0;
    if (count < 2 || count > SPECIALIST_FOCUS_PAGE)
        return;
    if (!ctx->page)
        ctx->page = zcl_frame_calloc(&ctx->reply->scratch, SPECIALIST_FOCUS_PAGE,
                                      sizeof(*ctx->page), "code_focus_routes");
    const char *routes[SPECIALIST_FOCUS_PAGE];
    if (ctx->page && zcl_native_code_routes_many_at(
            ctx->root, paths, count, ctx->page, routes, ctx->risks))
        ctx->count = count;
}

static size_t focus_groups(const struct agent_impact_acc *acc, bool crisk,
                           char (*out)[SPECIALIST_GROUP_MAX], size_t cap)
{
    if (acc->shared_rule_hits == 0 && !crisk)
        return 0;
    size_t n = 0;
    if (crisk && n < cap)
        (void)snprintf(out[n++], SPECIALIST_GROUP_MAX, "%s",
                       "consensus_parity");
    for (size_t i = 0; i < acc->groups_len && n < cap; i++) {
        bool dup = false;
        for (size_t j = 0; j < n; j++) {
            if (strcmp(out[j], acc->groups[i]) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup)
            (void)snprintf(out[n++], SPECIALIST_GROUP_MAX, "%s",
                           acc->groups[i]);
    }
    return n;
}

static size_t focus_route(const char *path,
                          char (*out)[SPECIALIST_GROUP_MAX], size_t cap,
                          void *user)
{
    struct focus_route_context *ctx = user;
    if (ctx->next < ctx->count) {
        size_t i = ctx->next++;
        return focus_groups(&ctx->page[i], ctx->risks[i], out, cap);
    }
    struct agent_impact_acc acc;
    bool crisk = zcl_native_code_collect_at(ctx->root, path, &acc,
                                            !ctx->has_failed_groups);
    return focus_groups(&acc, crisk, out, cap);
}

static void focus_append(char *dst, size_t cap, size_t *off,
                         const char *text)
{
    if (!dst || !off || *off >= cap - 1)
        return;
    int w = snprintf(dst + *off, cap - *off, "%s", text);
    if (w <= 0)
        return;
    *off = ((size_t)w < cap - *off) ? *off + (size_t)w : cap - 1;
}

static const char *focus_input_specialist(const struct json_value *input)
{
    const char *name = json_get_str(json_get(input, "specialist"));
    if (name && !name[0])
        name = NULL;
    return name;
}

static bool focus_load_evidence(const char *root,
                                struct specialist_focus_evidence *ev)
{
    return specialist_focus_load_failed_groups(root, ev) &&
           specialist_focus_load_failed_gates(root, ev) &&
           specialist_focus_load_notes(root, ev) &&
           specialist_focus_load_issues(root, ev) &&
           specialist_focus_load_churn(root, ev);
}

static void focus_render_list(struct zcl_command_reply *reply)
{
    size_t n = 0;
    const struct specialist *rows = specialist_table(&n);
    struct json_value arr, lines;
    json_init(&arr);
    json_set_array(&arr);
    json_init(&lines);
    json_set_array(&lines);
    for (size_t i = 0; i < n; i++) {
        struct json_value o;
        json_init(&o);
        json_set_object(&o);
        (void)json_push_kv_str(&o, "name", rows[i].name);
        (void)json_push_kv_str(&o, "territories", rows[i].territories);
        (void)json_push_kv_str(&o, "gates", rows[i].gates);
        (void)json_push_kv_str(&o, "test_groups", rows[i].test_groups);
        (void)json_push_kv_str(&o, "fact_kinds", rows[i].fact_kinds);
        focus_push_obj(&arr, &o);
        focus_push_str(&lines, rows[i].name);
    }
    (void)json_push_kv_str(&reply->data, "scope", "list");
    (void)json_push_kv(&reply->data, "specialists", &arr);
    (void)json_push_kv(&reply->data, "lines", &lines);
    (void)json_push_kv_int(&reply->data, "count", (int64_t)n);
    char summary[160];
    (void)snprintf(summary, sizeof summary,
                   "%zu specialists; run `code focus <name>` for a ranked file list",
                   n);
    (void)json_push_kv_str(&reply->data, "summary", summary);
    json_free(&arr);
    json_free(&lines);
}

static void focus_render_hits(struct json_value *files,
                              struct json_value *lines,
                              const struct specialist_focus_hit *hits, int n)
{
    for (int i = 0; i < n; i++) {
        struct json_value o;
        json_init(&o);
        json_set_object(&o);
        (void)json_push_kv_str(&o, "path", hits[i].path);
        (void)json_push_kv_int(&o, "score", hits[i].score);
        (void)json_push_kv_str(&o, "reason", hits[i].reason);
        focus_push_obj(files, &o);
        char line[640];
        (void)snprintf(line, sizeof line, "%d  %s  %s", hits[i].score,
                       hits[i].path, hits[i].reason);
        focus_push_str(lines, line);
    }
}

static void focus_render_coverage(struct zcl_command_reply *reply,
                                  const struct specialist *spec,
                                  struct specialist_focus_evidence *ev)
{
    struct json_value tests;
    json_init(&tests);
    json_set_object(&tests);
    (void)json_push_kv_str(&tests, "source",
                           ".cache/test-timing/last-run.json");
    if (ev->tests_run == SPECIALIST_FOCUS_ARTIFACT_MISSING) {
        (void)json_push_kv_str(&tests, "status", "no run recorded");
    } else {
        (void)json_push_kv_str(&tests, "status", "recorded");
        (void)json_push_kv_int(&tests, "failed_count",
                               (int64_t)ev->failed_count);
    }
    (void)json_push_kv(&reply->data, "tests", &tests);
    json_free(&tests);

    struct json_value gates;
    json_init(&gates);
    json_set_object(&gates);
    (void)json_push_kv_str(&gates, "source",
                           ".cache/lint-timing/last-run.json");
    if (ev->gates_run == SPECIALIST_FOCUS_ARTIFACT_MISSING) {
        (void)json_push_kv_str(&gates, "status", "no run recorded");
    } else {
        char owned[4][SPECIALIST_GROUP_MAX];
        size_t nog = specialist_focus_owned_failed_gates(spec, ev, owned, 4);
        (void)json_push_kv_str(&gates, "status", "recorded");
        (void)json_push_kv_int(&gates, "failed_count", (int64_t)nog);
        if (nog > 0) {
            struct json_value names;
            json_init(&names);
            json_set_array(&names);
            for (size_t i = 0; i < nog && i < 4; i++)
                focus_push_str(&names, owned[i]);
            (void)json_push_kv(&gates, "failed", &names);
            json_free(&names);
        }
    }
    (void)json_push_kv(&reply->data, "gates", &gates);
    json_free(&gates);
}

static void focus_render_summary(struct zcl_command_reply *reply,
                                 const char *spec_name, int n,
                                 const struct specialist_focus_evidence *ev,
                                 bool truncated)
{
    char summary[240];
    size_t soff = 0;
    char head[96];
    int w = snprintf(head, sizeof head, "%s: %d file%s ranked", spec_name, n,
                     n == 1 ? "" : "s");
    if (w > 0)
        focus_append(summary, sizeof summary, &soff, head);
    if (ev->tests_run == SPECIALIST_FOCUS_ARTIFACT_MISSING) {
        focus_append(summary, sizeof summary, &soff, "; tests: no run recorded");
    }
    if (ev->gates_run == SPECIALIST_FOCUS_ARTIFACT_MISSING) {
        focus_append(summary, sizeof summary, &soff,
                     "; gates: no run recorded");
    }
    focus_append(summary, sizeof summary, &soff,
                 truncated ? " (truncated)" : "");
    (void)json_push_kv_str(&reply->data, "summary", summary);
}

void zcl_native_handle_code_focus(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    if (!request || !request->input || request->input->type != JSON_OBJ) {
        LOG_ERROR(CF_TAG, "BAD_CODE_FOCUS_INPUT: input must be one object");
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID,
                               "BAD_CODE_FOCUS_INPUT", "validate", false,
                               false, "Provide code focus input as one JSON object; "
                               "use {\"list\":true} to see available specialists.",
                               "code.focus");
        return;
    }

    bool list = json_get_bool_or(request->input, "list", false);
    const char *name = focus_input_specialist(request->input);
    if (list || !name) {
        focus_render_list(reply);
        return;
    }

    const struct specialist *spec = specialist_find(name);
    if (!spec) {
        LOG_ERROR(CF_TAG, "UNKNOWN_SPECIALIST: %s", name);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID,
                               "UNKNOWN_SPECIALIST", "validate", false, false,
                               "That specialist name was not found. "
                               "Run z23 code focus --list to choose an available specialist.",
                               name);
        return;
    }

    const char *root = zcl_native_source_root(request);
    struct codeindex *ci = codeindex_open_source_view(root);
    if (!ci) {
        LOG_ERROR(CF_TAG, "CODEINDEX_OPEN: %s", root);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "CODEINDEX_OPEN",
                               "dispatch", true, false,
                               "The code index could not be opened or rebuilt. "
                               "Check that the source folder is readable and writable, then retry.",
                               root);
        return;
    }

    struct specialist_focus_evidence ev;
    specialist_focus_evidence_clear(&ev);
    bool loaded = focus_load_evidence(root, &ev);
    if (!loaded) {
        codeindex_close(ci);
        LOG_ERROR(CF_TAG, "FOCUS_EVIDENCE: could not read recorded evidence");
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "FOCUS_EVIDENCE",
                               "dispatch", true, false,
                               "The recorded focus evidence could not be read. "
                               "Check the logs for details and confirm that the recorded "
                               "evidence files are readable and valid.",
                               root);
        return;
    }

    struct specialist_focus_hit hits[SPECIALIST_FOCUS_HIT_CAP];
    bool truncated = false;
    struct focus_route_context route_ctx = {
        .root = root, .has_failed_groups = ev.failed_count > 0, .reply = reply,
    };
    const struct specialist_focus_router router = {
        .route = focus_route, .user = &route_ctx,
        .prepare = route_ctx.has_failed_groups ? focus_prepare : NULL,
    };
    int n = specialist_focus_rank_with_router(ci, spec, &ev, &router, hits,
                                              SPECIALIST_FOCUS_HIT_CAP, &truncated);
    codeindex_close(ci);
    if (n < 0) {
        LOG_ERROR(CF_TAG, "FOCUS_RANK: ranking failed for %s", name);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "FOCUS_RANK",
                               "dispatch", true, false,
                               "The files for this specialist could not be ranked. "
                               "Check the logs for details, then retry.",
                               name);
        return;
    }

    struct json_value files, lines;
    json_init(&files);
    json_set_array(&files);
    json_init(&lines);
    json_set_array(&lines);
    focus_render_hits(&files, &lines, hits, n);
    (void)json_push_kv_str(&reply->data, "scope", "focus");
    (void)json_push_kv_str(&reply->data, "specialist", spec->name);
    (void)json_push_kv(&reply->data, "files", &files);
    (void)json_push_kv(&reply->data, "lines", &lines);
    (void)json_push_kv_int(&reply->data, "count", n);
    (void)json_push_kv_bool(&reply->data, "truncated", truncated);

    focus_render_coverage(reply, spec, &ev);
    focus_render_summary(reply, spec->name, n, &ev, truncated);
    json_free(&files);
    json_free(&lines);
}
