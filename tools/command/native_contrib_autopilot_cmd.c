/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.autopilot validates a worker and ticks it. */
#include "native_contrib_autopilot_cmd.h"
#include "native_contrib_autopilot_cmd_priv.h"

#include "command/native_contrib_driver.h"
#include "platform/clock.h"
#include "util/log_macros.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

struct apc_in {
    const char *config;
    const char *board;
    const char *repo;
    const char *claimant;
    const char *state_dir;
    const char *scratch;
    const char *driver;
    const char *driver_bin;
    const char *model;
    int max_ticks;
    bool dry_run;
    int64_t now_unix;
    int now_set;
};

struct apc_hold {
    char config[1024];
    char board[1024];
};

static const char *apc_msg(const char *code)
{
    static const struct {
        const char *code;
        const char *msg;
    } rows[] = {
        { "BAD_CONFIG", "config must be a private worker policy that parses" },
        { "BAD_BOARD", "board_file must be a bounded offline post list" },
        { "BAD_REPO", "repo_root must be a local path without traversal" },
        { "BAD_CLAIMANT", "claimant_pubkey must be 64 lowercase hex characters" },
        { "BAD_KEY", "Z23_CONTRIB_PUBKEY must be 64 lowercase hex characters" },
        { "BAD_STATE", "state_dir must be a local path without traversal" },
        { "BAD_SCRATCH", "scratch_parent must be a local path without traversal" },
        { "BAD_DRIVER", "driver must be an allowlisted driver id" },
        { "BAD_DRIVER_BIN", "driver_bin must be a local path without traversal" },
        { "BAD_MODEL", "model must not start with a dash" },
        { "BAD_TICKS", "max_ticks must be an integer from 1 to 100" },
        { "BAD_NOW", "now must be a nonnegative integer unix time" },
        { "BAD_DRY_RUN", "dry_run must be a boolean" },
        { "BAD_REPLY", "contributor autopilot could not build its reply" },
    };
    size_t i;
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (strcmp(rows[i].code, code) == 0) return rows[i].msg;
    return "contributor autopilot refused the request";
}

static void apc_fail(struct zcl_command_reply *reply, const char *code)
{
    LOG_WARN("contrib.autopilot", "%s", code);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute", false,
                           false, apc_msg(code), code);
}

static int apc_str(const struct json_value *value, const char **out)
{
    const char *text;
    if (!value || value->type != JSON_STR) return 0;
    text = json_get_str(value);
    if (!text || !text[0]) return 0;
    *out = text;
    return 1;
}

static int apc_opt(const struct json_value *value, const char **out)
{
    if (!value) {
        *out = NULL;
        return 1;
    }
    return apc_str(value, out);
}

static int apc_i64(const struct json_value *value, int64_t lo, int64_t hi,
                   int64_t fallback, int *present, int64_t *out)
{
    if (!value) {
        *present = 0;
        *out = fallback;
        return 1;
    }
    if (value->type != JSON_INT) return 0;
    if (value->val.i < lo || value->val.i > hi) return 0;
    *present = 1;
    *out = value->val.i;
    return 1;
}

static int apc_bool(const struct json_value *value, bool *out)
{
    if (!value) {
        *out = false;
        return 1;
    }
    if (value->type != JSON_BOOL) return 0;
    *out = json_get_bool(value);
    return 1;
}

static int apc_model_ctrl(unsigned char c)
{
    return c < 0x20 || c == 0x7f;
}

static int apc_model_ok(const char *model)
{
    size_t i;
    size_t n;
    if (!model) return 1;
    if (model[0] == '\0' || model[0] == '-') return 0;
    n = strlen(model);
    if (n > 64) return 0;
    for (i = 0; i < n; i++)
        if (apc_model_ctrl((unsigned char)model[i])) return 0;
    return 1;
}

static int apc_driver_known(const char *id)
{
    size_t i;
    size_t n;
    if (!id) return 1;
    n = zcl_contrib_driver_count();
    for (i = 0; i < n; i++) {
        const char *known = zcl_contrib_driver_id_at(i);
        if (known && strcmp(known, id) == 0) return 1;
    }
    return 0;
}

static const char *apc_take_req(const struct json_value *input, struct apc_in *out)
{
    if (!apc_opt(json_get(input, "config"), &out->config)) return "BAD_CONFIG";
    if (!apc_opt(json_get(input, "board_file"), &out->board)) return "BAD_BOARD";
    if (!apc_opt(json_get(input, "repo_root"), &out->repo)) return "BAD_REPO";
    if (!apc_opt(json_get(input, "claimant_pubkey"), &out->claimant))
        return "BAD_CLAIMANT";
    return NULL;
}

static const char *apc_one(const char *path, int allow, const char *code)
{
    if (path && !apc_path_ok(path, allow)) return code;
    return NULL;
}

static const char *apc_paths_given(const struct apc_in *in)
{
    const char *code = apc_one(in->config, 1, "BAD_CONFIG");
    if (!code) code = apc_one(in->board, 1, "BAD_BOARD");
    if (!code) code = apc_one(in->repo, 1, "BAD_REPO");
    if (!code) code = apc_one(in->state_dir, 0, "BAD_STATE");
    if (!code) code = apc_one(in->scratch, 0, "BAD_SCRATCH");
    if (!code) code = apc_one(in->driver_bin, 1, "BAD_DRIVER_BIN");
    return code;
}

static const char *apc_fill(struct apc_in *in, struct apc_hold *hold)
{
    if (!in->config) {
        if (!apc_default_config(hold->config, sizeof hold->config))
            return "BAD_CONFIG";
        in->config = hold->config;
    }
    if (!in->board) {
        if (!apc_default_board(hold->board, sizeof hold->board, in->state_dir))
            return "BAD_BOARD";
        in->board = hold->board;
    }
    if (!in->repo) in->repo = ".";
    if (in->claimant) return NULL;
    if (!apc_env_pubkey(&in->claimant)) return "BAD_KEY";
    return NULL;
}

static const char *apc_take_opt(const struct json_value *input, struct apc_in *out)
{
    if (!apc_opt(json_get(input, "state_dir"), &out->state_dir))
        return "BAD_STATE";
    if (!apc_opt(json_get(input, "scratch_parent"), &out->scratch))
        return "BAD_SCRATCH";
    if (!apc_opt(json_get(input, "driver"), &out->driver)) return "BAD_DRIVER";
    if (!apc_opt(json_get(input, "driver_bin"), &out->driver_bin))
        return "BAD_DRIVER_BIN";
    if (!apc_opt(json_get(input, "model"), &out->model)) return "BAD_MODEL";
    return NULL;
}

static const char *apc_take_nums(const struct json_value *input, struct apc_in *out)
{
    int64_t ticks = 1;
    int seen = 0;
    if (!apc_i64(json_get(input, "max_ticks"), 1, 100, 1, &seen, &ticks))
        return "BAD_TICKS";
    out->max_ticks = (int)ticks;
    if (!apc_i64(json_get(input, "now"), 0, INT64_MAX, 0, &out->now_set,
                 &out->now_unix))
        return "BAD_NOW";
    if (!apc_bool(json_get(input, "dry_run"), &out->dry_run))
        return "BAD_DRY_RUN";
    return NULL;
}

static const char *apc_paths(const struct apc_in *in)
{
    if (!apc_path_ok(in->config, 1)) return "BAD_CONFIG";
    if (!apc_path_ok(in->board, 1)) return "BAD_BOARD";
    if (!apc_path_ok(in->repo, 1)) return "BAD_REPO";
    if (in->state_dir && !apc_path_ok(in->state_dir, 0)) return "BAD_STATE";
    if (in->scratch && !apc_path_ok(in->scratch, 0)) return "BAD_SCRATCH";
    if (in->driver_bin && !apc_path_ok(in->driver_bin, 1)) return "BAD_DRIVER_BIN";
    return NULL;
}

static const char *apc_driver_pair(const struct apc_in *in)
{
    if (in->driver_bin && !in->driver) return "BAD_DRIVER";
    if (!apc_driver_known(in->driver)) return "BAD_DRIVER";
    return NULL;
}

static const char *apc_clock(struct apc_in *in)
{
    int64_t ms;
    if (in->now_set) return NULL;
    ms = clock_now_wall_ms();
    if (ms < 0) return "BAD_NOW";
    in->now_unix = ms / 1000;
    return NULL;
}

static const char *apc_take_rest(struct apc_in *in, struct apc_hold *hold)
{
    const char *code;
    if (in->claimant && !apc_hex64(in->claimant)) return "BAD_CLAIMANT";
    code = apc_paths_given(in);
    if (code) return code;
    code = apc_fill(in, hold);
    if (code) return code;
    code = apc_paths(in);
    if (code) return code;
    code = apc_driver_pair(in);
    if (code) return code;
    if (!apc_model_ok(in->model)) return "BAD_MODEL";
    return apc_clock(in);
}

static const char *apc_take(const struct zcl_command_request *req,
                            struct apc_in *out, struct apc_hold *hold)
{
    const struct json_value *input;
    const char *code;
    memset(out, 0, sizeof *out);
    input = req && req->input ? req->input : NULL;
    if (!input || input->type != JSON_OBJ) return "BAD_CONFIG";
    code = apc_take_req(input, out);
    if (code) return code;
    code = apc_take_opt(input, out);
    if (code) return code;
    code = apc_take_nums(input, out);
    if (code) return code;
    return apc_take_rest(out, hold);
}

static const char *apc_text(const char *text)
{
    return text ? text : "";
}

static void apc_bind(struct zcl_contrib_autopilot_cfg *cfg,
                     const struct apc_in *in, const char *state,
                     const struct zcl_contrib_worker_policy *policy,
                     const struct zcl_contrib_budget_limits *limits)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->repo_root = in->repo;
    cfg->state_dir = state;
    cfg->scratch_parent = in->scratch;
    cfg->claimant_pubkey = in->claimant;
    cfg->policy = policy;
    cfg->limits = limits;
    cfg->driver_override = apc_text(in->driver);
    cfg->driver_bin_override = in->driver_bin;
    cfg->model_opt = apc_text(in->model);
    cfg->timeout_ms = APC_TIMEOUT_MS;
    cfg->now_unix = in->now_unix;
    cfg->dry_run = in->dry_run;
}

static const char *apc_state_of(const struct apc_in *in, char *buf, size_t cap)
{
    if (in->state_dir) return in->state_dir;
    if (!apc_default_state(buf, cap)) return NULL;
    return buf;
}

static const char *apc_prepare(struct zcl_command_reply *reply,
                               const struct apc_in *in, char *state,
                               size_t state_cap,
                               struct zcl_contrib_worker_policy *policy,
                               struct zcl_contrib_budget_limits *limits,
                               struct zcl_contrib_autopilot_candidate **cands,
                               size_t *count,
                               struct zcl_contrib_autopilot_cfg *cfg)
{
    const char *used;
    if (!apc_load_policy(reply, in->config, policy)) return "BAD_CONFIG";
    if (!apc_load_board(reply, in->board, cands, count)) return "BAD_BOARD";
    used = apc_state_of(in, state, state_cap);
    if (!used) return "BAD_STATE";
    apc_limits(policy, limits);
    apc_bind(cfg, in, used, policy, limits);
    return NULL;
}

static const char *apc_outcome(enum zcl_contrib_tick_outcome outcome)
{
    static const char *const names[] = {
        "submitted", "idle_no_job", "yielded_tiebreak", "paused",
        "budget_cooldown", "circuit_breaker", "no_driver", "exec_failed",
        "error"
    };
    static_assert(sizeof names / sizeof names[0] ==
                      (size_t)ZCL_AP_TICK_ERROR + 1,
                  "outcome names");
    if ((unsigned)outcome >= sizeof names / sizeof names[0]) return "error";
    return names[outcome];
}

static int apc_stop(enum zcl_contrib_tick_outcome outcome)
{
    switch (outcome) {
    case ZCL_AP_TICK_PAUSED:
    case ZCL_AP_TICK_CIRCUIT_BREAKER:
    case ZCL_AP_TICK_BUDGET_COOLDOWN:
    case ZCL_AP_TICK_IDLE_NO_JOB:
    case ZCL_AP_TICK_NO_DRIVER:
    case ZCL_AP_TICK_ERROR:
        return 1;
    default:
        return 0;
    }
}

static void apc_run(const struct zcl_contrib_autopilot_cfg *cfg,
                    const struct zcl_contrib_autopilot_candidate *cands,
                    size_t count, int max_ticks,
                    struct zcl_contrib_autopilot_result *last, int *ticks)
{
    int i;
    memset(last, 0, sizeof *last);
    *ticks = 0;
    for (i = 0; i < max_ticks; i++) {
        (void)zcl_contrib_autopilot_tick(cfg, cands, count, last);
        *ticks = i + 1;
        if (apc_stop(last->outcome)) return;
    }
}

static int apc_reply_head(struct json_value *data, int ticks,
                          const struct zcl_contrib_autopilot_result *result)
{
    if (!json_push_kv_str(data, "schema", "zcl.contrib_autopilot.v1")) return 0;
    if (!json_push_kv_int(data, "ticks_run", ticks)) return 0;
    if (!json_push_kv_str(data, "outcome", apc_outcome(result->outcome)))
        return 0;
    if (!json_push_kv_str(data, "final_state",
                          zcl_contrib_fsm_name(result->final_state)))
        return 0;
    if (!json_push_kv_str(data, "card_id", result->card_id)) return 0;
    if (!json_push_kv_str(data, "driver_used", result->driver_used)) return 0;
    return 1;
}

static int apc_reply_tail(struct json_value *data,
                          const struct zcl_contrib_autopilot_result *result)
{
    if (!json_push_kv_str(data, "bundle_path", result->bundle_path)) return 0;
    if (!json_push_kv_str(data, "bundle_sha256", result->bundle_sha256))
        return 0;
    if (!json_push_kv_int(data, "attempts_used", result->attempts_used))
        return 0;
    if (!json_push_kv_bool(data, "preflight_repaired", result->preflight_repaired))
        return 0;
    if (!json_push_kv_int(data, "cooldown_s", result->cooldown_s)) return 0;
    if (!json_push_kv_str(data, "reason", result->reason)) return 0;
    return 1;
}

static int apc_emit(struct zcl_command_reply *reply, int ticks,
                    const struct zcl_contrib_autopilot_result *result)
{
    if (!apc_reply_head(&reply->data, ticks, result)) return 0;
    return apc_reply_tail(&reply->data, result);
}

static void apc_clear_data(struct zcl_command_reply *reply)
{
    json_free(&reply->data);
    json_init(&reply->data);
    json_set_object(&reply->data);
}

void zcl_native_handle_fleet_contrib_autopilot(
    const struct zcl_command_request *req, struct zcl_command_reply *reply)
{
    struct apc_in in;
    struct apc_hold hold;
    struct zcl_contrib_worker_policy policy;
    struct zcl_contrib_budget_limits limits;
    struct zcl_contrib_autopilot_cfg cfg;
    struct zcl_contrib_autopilot_candidate *cands = NULL;
    struct zcl_contrib_autopilot_result got;
    char state[1024];
    const char *code;
    size_t count = 0;
    int ticks = 0;
    if (!reply) return;
    code = apc_take(req, &in, &hold);
    if (!code)
        code = apc_prepare(reply, &in, state, sizeof state, &policy, &limits,
                           &cands, &count, &cfg);
    if (code) {
        apc_fail(reply, code);
        return;
    }
    apc_run(&cfg, cands, count, in.max_ticks, &got, &ticks);
    if (!apc_emit(reply, ticks, &got)) {
        apc_clear_data(reply);
        apc_fail(reply, "BAD_REPLY");
    }
}
