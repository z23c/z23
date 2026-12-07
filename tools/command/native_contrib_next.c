/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.next picks one open pinned job and a verified brief. */
#include "native_contrib_init.h"
#include "native_contrib_next_priv.h"
#include "native_command.h"

#include "platform/clock.h"

#include <stdio.h>
#include <string.h>

enum { CN_POLICY_CAP = 65536, CN_BOARD_CAP = 262144, CN_BRIEF_CAP = 8192,
       CN_JOIN_CAP = 4096 };

struct cn_args {
    const char *config;
    const char *board;
    const char *claimant;
    int leases;
    int from_node;
};


static const char *cn_area(enum zcl_contrib_area area)
{
    static const char *const names[] = {
        "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
        "rest-api", "docs-claims", "win32-portability", "review-audit"
    };
    if ((unsigned)area >= sizeof names / sizeof names[0]) return NULL;
    return names[area];
}

static const char *cn_diff(enum zcl_contrib_difficulty difficulty)
{
    if (difficulty == ZCL_CONTRIB_DIFF_S) return "S";
    if (difficulty == ZCL_CONTRIB_DIFF_M) return "M";
    if (difficulty == ZCL_CONTRIB_DIFF_L) return "L";
    return NULL;
}

static const char *cn_how(enum zcl_contrib_exec mode)
{
    if (mode == ZCL_CONTRIB_EXEC_OFFLOAD)
        return "Produce a patch against base_commit. Do not run a full local build.";
    if (mode == ZCL_CONTRIB_EXEC_FULL_LOCAL)
        return "Build and test locally. Run the named test_group.";
    return NULL;
}

static bool cn_join(char *dst, size_t cap, const char *rows, size_t stride,
                    size_t count)
{
    size_t i, used = 0;
    dst[0] = '\0';
    for (i = 0; i < count; i++) {
        const char *text = rows + i * stride;
        size_t n = strlen(text);
        size_t extra = i ? 2 : 0;
        if (used + n + extra >= cap) return false;
        if (i) {
            dst[used++] = ',';
            dst[used++] = ' ';
        }
        memcpy(dst + used, text, n);
        used += n;
        dst[used] = '\0';
    }
    return true;
}

static bool cn_brief(const struct zcl_contrib_worker_policy *policy,
                     const struct zcl_contrib_job *job, char *dst, size_t cap)
{
    char paths[CN_JOIN_CAP], ranges[CN_JOIN_CAP];
    const char *how = cn_how(policy->execution_mode);
    int n;
    if (!how) return false;
    if (!cn_join(paths, sizeof paths, &job->owned_paths[0][0],
                 sizeof job->owned_paths[0], job->owned_path_count))
        return false;
    if (!cn_join(ranges, sizeof ranges, &job->focus_ranges[0][0],
                 sizeof job->focus_ranges[0], job->focus_count))
        return false;
    n = snprintf(dst, cap,
                 "card_id: %s\nbase_commit: %s\nowned_paths: %s\n"
                 "focus_ranges: %s\nsummary: %s\ntest_group: %s\n%s\n",
                 job->card_id, job->base_commit, paths, ranges, job->summary,
                 job->test_group, how);
    return n > 0 && (size_t)n < cap;
}

static bool cn_push_str(struct json_value *arr, const char *text)
{
    struct json_value value;
    bool ok;
    json_init(&value);
    json_set_str(&value, text);
    ok = json_push_back(arr, &value);
    json_free(&value);
    return ok;
}

static bool cn_push_rows(struct json_value *data, const char *key,
                         const char *rows, size_t stride, size_t count)
{
    struct json_value arr;
    size_t i;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < count; i++)
        if (!cn_push_str(&arr, rows + i * stride)) ok = false;
    if (ok) ok = json_push_kv(data, key, &arr);
    json_free(&arr);
    return ok;
}

static bool cn_counts_push(struct json_value *data, const struct cn_counts *c)
{
    if (!json_push_kv_int(data, "scanned_needs", c->scanned)) return false;
    if (!json_push_kv_int(data, "rejected_unpinned", c->unpinned)) return false;
    if (!json_push_kv_int(data, "rejected_policy", c->policy)) return false;
    if (!json_push_kv_int(data, "skipped_claimed", c->claimed)) return false;
    return json_push_kv_int(data, "skipped_completed", c->completed);
}

static bool cn_reply_ids(struct json_value *data, const struct cn_pick *pick)
{
    const char *area = cn_area(pick->job.area);
    const char *diff = cn_diff(pick->job.difficulty);
    if (!area || !diff) return false;
    if (!json_push_kv_str(data, "schema", "zcl.contrib_next.v1")) return false;
    if (!json_push_kv_bool(data, "selected", true)) return false;
    if (!json_push_kv_str(data, "need_post_id", pick->need_id)) return false;
    if (!json_push_kv_str(data, "card_id", pick->job.card_id)) return false;
    if (!json_push_kv_str(data, "area", area)) return false;
    if (!json_push_kv_str(data, "difficulty", diff)) return false;
    return json_push_kv_str(data, "base_commit", pick->job.base_commit);
}

static bool cn_reply_hit(struct zcl_command_reply *reply,
                         const struct zcl_contrib_worker_policy *policy,
                         const struct cn_pick *pick, const struct cn_counts *counts)
{
    struct json_value *data = &reply->data;
    char *brief = zcl_reply_alloc(reply, CN_BRIEF_CAP, "contrib.next.brief");
    const struct zcl_contrib_job *job = &pick->job;
    if (!brief || !cn_brief(policy, job, brief, CN_BRIEF_CAP)) return false;
    if (!cn_reply_ids(data, pick)) return false;
    if (!cn_push_rows(data, "owned_paths", &job->owned_paths[0][0],
                      sizeof job->owned_paths[0], job->owned_path_count))
        return false;
    if (!json_push_kv_str(data, "test_group", job->test_group)) return false;
    if (!json_push_kv_bool(data, "offload_ok", job->offload_ok)) return false;
    if (!json_push_kv_int(data, "est_tokens", job->est_tokens)) return false;
    if (!json_push_kv_int(data, "lease_ttl_s", job->lease_ttl_s)) return false;
    if (!json_push_kv_str(data, "brief_prompt", brief)) return false;
    if (!cn_counts_push(data, counts)) return false;
    return zcl_contrib_next_push_route(data, pick);
}

static bool cn_reply_miss(struct zcl_command_reply *reply, const char *reason,
                          const struct cn_counts *counts,
                          const struct cn_pick *pick)
{
    struct json_value *data = &reply->data;
    if (!json_push_kv_str(data, "schema", "zcl.contrib_next.v1")) return false;
    if (!json_push_kv_bool(data, "selected", false)) return false;
    if (!json_push_kv_str(data, "reason", reason)) return false;
    if (!cn_counts_push(data, counts)) return false;
    return zcl_contrib_next_push_route(data, pick);
}

static const char *cn_msg(const char *code)
{
    static const struct {
        const char *code;
        const char *msg;
    } rows[] = {
        { "BAD_CONFIG", "config must be a private worker policy that parses" },
        { "BAD_BOARD", "board_file must be a bounded offline post list" },
        { "BAD_BOARD_EXCL", "from_node and board_file cannot both be set" },
        { "BAD_BOARD_NODE",
          "the local node did not return a public contrib board page" },
        { "BAD_FROM_NODE", "from_node must be a boolean" },
        { "BAD_LEASES", "active_leases must be an integer from 0 to 16" },
        { "BAD_CLAIMANT", "claimant_pubkey must be a 64-digit lowercase hex key" },
    };
    size_t i;
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (strcmp(rows[i].code, code) == 0) return rows[i].msg;
    return "contributor next refused the request";
}

static void cn_fail(struct zcl_command_reply *reply, const char *code)
{
    const char *wire = zcl_contrib_board_fail_wire(code);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, wire, "execute", false,
                           false, cn_msg(code), wire);
}

static bool cn_claimant(const struct json_value *value, const char **out)
{
    if (!value) {
        *out = "";
        return true;
    }
    if (!cn_req(value, out) || !cn_hex64(*out)) return false;
    return true;
}

static bool cn_leases(const struct json_value *value, int *out)
{
    if (!value) {
        *out = 0;
        return true;
    }
    if (value->type != JSON_INT) return false;
    if (value->val.i < 0 || value->val.i > 16) return false;
    *out = (int)value->val.i;
    return true;
}

static const char *cn_from_node(const struct json_value *input,
                                struct cn_args *out)
{
    const struct json_value *node = json_get(input, "from_node");
    const struct json_value *board = json_get(input, "board_file");
    if (!node) {
        if (!cn_req(board, &out->board)) return "BAD_BOARD";
        return NULL;
    }
    if (node->type != JSON_BOOL) return "BAD_FROM_NODE";
    out->from_node = json_get_bool(node) ? 1 : 0;
    if (!out->from_node) {
        if (!cn_req(board, &out->board)) return "BAD_BOARD";
        return NULL;
    }
    if (board) return "BAD_BOARD_EXCL";
    return NULL;
}

static const char *cn_take(const struct zcl_command_request *request,
                           struct cn_args *out)
{
    const struct json_value *input =
        request && request->input ? request->input : NULL;
    const char *code;
    memset(out, 0, sizeof *out);
    if (!input || input->type != JSON_OBJ) return "BAD_CONFIG";
    if (!cn_req(json_get(input, "config"), &out->config)) return "BAD_CONFIG";
    code = cn_from_node(input, out);
    if (code) return code;
    if (!cn_claimant(json_get(input, "claimant_pubkey"), &out->claimant))
        return "BAD_CLAIMANT";
    if (!cn_leases(json_get(input, "active_leases"), &out->leases))
        return "BAD_LEASES";
    return NULL;
}

static bool cn_policy(struct zcl_command_reply *reply, const char *path,
                      struct zcl_contrib_worker_policy *out)
{
    char *raw = zcl_reply_alloc(reply, CN_POLICY_CAP, "contrib.next.policy");
    struct json_value doc;
    char err[64];
    size_t n = 0;
    bool ok;
    if (!raw || !zcl_contrib_init_read(path, raw, CN_POLICY_CAP, &n, true))
        return false;
    json_init(&doc);
    ok = json_read(&doc, raw, n) &&
         zcl_contrib_worker_policy_parse(&doc, out, err, sizeof err);
    json_free(&doc);
    return ok;
}

static bool cn_board(struct zcl_command_reply *reply, const char *path,
                     struct json_value *doc)
{
    char *raw = zcl_reply_alloc(reply, CN_BOARD_CAP, "contrib.next.board");
    size_t n = 0;
    if (!raw || !zcl_contrib_init_read(path, raw, CN_BOARD_CAP, &n, false))
        return false;
    return json_read(doc, raw, n);
}

static void cn_release(struct json_value *board, struct json_value *bodies)
{
    json_free(bodies);
    json_free(board);
}

/* Offline boards already failed closed when now <= 0. A live envelope may
 * report no clock; expiry and leases then use the wall clock. */
static bool cn_resolve_now(int64_t *now)
{
    int64_t ms;
    if (*now > 0) return true;
    ms = clock_now_wall_ms();
    if (ms < 1000) return false;
    *now = ms / 1000;
    return *now > 0;
}

static const char *cn_fill_posts(struct zcl_command_reply *reply,
                                 const struct cn_args *args,
                                 struct json_value *board,
                                 struct json_value *bodies,
                                 struct cn_post *posts, size_t *n,
                                 int64_t *now)
{
    const char *code;
    json_init(bodies);
    json_set_array(bodies);
    if (args->from_node)
        code = zcl_contrib_board_live_doc(reply, board) ? NULL
                                                        : "BAD_BOARD_NODE";
    else {
        json_init(board);
        code = cn_board(reply, args->board, board) ? NULL : "BAD_BOARD";
    }
    if (code) return code;
    if (!zcl_contrib_next_posts(board, posts, ZCL_CONTRIB_NEXT_POSTS_MAX, n,
                                now, bodies) ||
        !cn_resolve_now(now))
        return args->from_node ? "BAD_BOARD_NODE" : "BAD_BOARD";
    return NULL;
}

void zcl_native_handle_fleet_contrib_next(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct cn_args args;
    struct zcl_contrib_worker_policy policy;
    struct json_value board;
    struct json_value bodies;
    struct cn_post posts[ZCL_CONTRIB_NEXT_POSTS_MAX];
    struct cn_counts counts;
    struct cn_pick pick;
    const char *code;
    size_t n = 0;
    int64_t now = 0;
    if (!reply) return;
    code = cn_take(request, &args);
    if (code) {
        cn_fail(reply, code);
        return;
    }
    if (!cn_policy(reply, args.config, &policy)) {
        cn_fail(reply, "BAD_CONFIG");
        return;
    }
    memset(&counts, 0, sizeof counts);
    memset(&pick, 0, sizeof pick);
    if (args.leases >= policy.max_concurrency) {
        if (!cn_reply_miss(reply, "at_concurrency_cap", &counts, &pick))
            cn_fail(reply, "BAD_BOARD");
        return;
    }
    code = cn_fill_posts(reply, &args, &board, &bodies, posts, &n, &now);
    if (code) {
        cn_release(&board, &bodies);
        cn_fail(reply, code);
        return;
    }
    if (zcl_contrib_next_scan(reply, &policy, posts, n, now, args.claimant,
                              &counts, &pick) < 0) {
        cn_release(&board, &bodies);
        cn_fail(reply, "BAD_BOARD");
        return;
    }
    if (pick.set)
        code = cn_reply_hit(reply, &policy, &pick, &counts) ? NULL : "BAD_BOARD";
    else
        code = cn_reply_miss(reply, "no_matching_open_jobs", &counts, &pick)
                   ? NULL
                   : "BAD_BOARD";
    cn_release(&board, &bodies);
    if (code) cn_fail(reply, code);
}
