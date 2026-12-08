/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.policy shows, writes, pauses, and simulates the
 *          private volunteer mission policy. */
#include "native_contrib_cli_priv.h"
#include "native_contrib_policy_io.h"
#include "native_contrib_policy_sim.h"
#include <string.h>
enum { POL_PATH = 4096, POL_JOBS = 32768, POL_SUM = 2048 };
struct pol_q {
    const char *action;
    const char *preset;
    const char *mission;
    const char *deny;
    const char *role_tier;
    const char *state_dir;
    const char *jobs_file;
    int dry_run;
};
static const char *pol_why(const char *tok)
{
    static const struct { const char *t, *m; } rows[] = {
        {"bad_action", "action must be show, preset, mission, pause, resume, or simulate"},
        {"unknown_preset", "preset must be cpu-only, night-owl, light-review, balanced, or max-frontier"},
        {"share_sum", "mission percents must be 1..100 and sum to 100"},
        {"unknown_mission", "mission id is not in the catalog"},
        {"bad_spec", "mission spec must be id or id:percent, comma-separated"},
        {"control_char", "mission spec refuses control characters"},
        {"dup_mission", "mission spec repeats an id"},
        {"mixed_share", "mission spec mixes bare ids and percents"},
        {"unknown_area", "deny lists an unknown area"},
        {"bad_deny", "deny must be comma-separated area names"},
        {"dup_area", "deny repeats an area"},
        {"bad_tier", "role_tier must be cpu, fast, frontier, or all"},
        {"exclusive", "preset and mission cannot be combined"},
        {"need_preset", "preset action needs a preset name"},
        {"need_mission", "mission action needs a mission spec"},
        {"path", "path refuses '..' and control characters"},
        {"symlink", "symlink refused"},
        {"missing", "policy.json is missing"},
        {"missing_dir", "state directory is missing"},
        {"missing_jobs", "jobs file is missing"},
        {"bad_job", "jobs file has a card that failed validation"},
        {"too_many", "jobs file has too many cards"},
        {"dup_card", "jobs file repeats a card_id"},
        {"drift", "policy.json does not match its compiled plan"},
        {"bad_json", "policy.json is not the private policy document"},
        {"empty_policy", "policy.json has neither a preset nor a mission"},
        {"io", "could not read or write policy.json"}
    };
    size_t i;
    if (!tok || !tok[0]) return "policy input was refused";
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (strcmp(rows[i].t, tok) == 0) return rows[i].m;
    return "policy input was refused";
}

static int pol_one(const struct json_value *in, const char *key, const char **out)
{
    return ccl_opt_str(in, key, out);
}

static int pol_take(const struct json_value *in, struct pol_q *q, char *tok, size_t cap)
{
    memset(q, 0, sizeof *q);
    if (in && in->type != JSON_OBJ) {
        zcl_contrib_policy_tok(tok, cap, "bad_action");
        return 1;
    }
    if (!pol_one(in, "action", &q->action)) return 1;
    if (!pol_one(in, "preset", &q->preset)) return 1;
    if (!pol_one(in, "mission", &q->mission)) return 1;
    if (!pol_one(in, "deny", &q->deny)) return 1;
    if (!pol_one(in, "role_tier", &q->role_tier)) return 1;
    if (!pol_one(in, "state_dir", &q->state_dir)) return 1;
    if (!pol_one(in, "jobs_file", &q->jobs_file)) return 1;
    if (!ccl_flag(in, "dry_run", &q->dry_run, 0)) return 1;
    return 0;
}

static int pol_act(const char *action)
{
    if (!action || strcmp(action, "show") == 0) return 1;
    if (strcmp(action, "preset") == 0) return 2;
    if (strcmp(action, "mission") == 0) return 3;
    if (strcmp(action, "pause") == 0) return 4;
    if (strcmp(action, "resume") == 0) return 5;
    if (strcmp(action, "simulate") == 0) return 6;
    return 0;
}

static int pol_show(struct zcl_command_reply *reply, const char *dir, char *tok,
                    size_t cap)
{
    struct zcl_contrib_policy_doc doc;
    char summary[POL_SUM];
    int absent = 0;
    const char *source = "file";
    memset(&doc, 0, sizeof doc);
    if (zcl_contrib_policy_dir_gate(dir, 1, tok, cap)) return 1;
    if (zcl_contrib_policy_load(dir, &doc, &absent, tok, cap)) return 1;
    if (absent) {
        source = "default";
        if (!zcl_contrib_policy_default_doc(&doc, tok, cap)) return 1;
    }
    if (!zcl_contrib_policy_weight_summary(&doc, source, summary, sizeof summary)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    if (zcl_contrib_policy_emit(reply, "show", source, 0, 0, &doc, summary)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    return 0;
}

static int pol_apply(struct zcl_command_reply *reply, const struct pol_q *q,
                     const char *dir, struct zcl_contrib_policy_doc *doc,
                     const char *source, char *tok, size_t cap)
{
    char summary[POL_SUM];
    int wrote = 0;
    if (zcl_contrib_policy_dir_gate(dir, q->dry_run, tok, cap)) return 1;
    if (!q->dry_run) {
        if (zcl_contrib_policy_store(dir, doc, tok, cap)) return 1;
        wrote = 1;
    }
    if (!zcl_contrib_policy_weight_summary(doc, source, summary, sizeof summary) ||
        zcl_contrib_policy_emit(reply, q->action ? q->action : source, source,
                                q->dry_run, wrote, doc, summary)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    return 0;
}

static int pol_preset(struct zcl_command_reply *reply, const struct pol_q *q,
                      const char *dir, char *tok, size_t cap)
{
    struct zcl_contrib_policy_doc doc;
    memset(&doc, 0, sizeof doc);
    if (!q->preset) {
        zcl_contrib_policy_tok(tok, cap, "need_preset");
        return 1;
    }
    if (q->mission || q->role_tier) {
        zcl_contrib_policy_tok(tok, cap, "exclusive");
        return 1;
    }
    if (!zcl_contrib_policy_compile_preset(q->preset, q->deny ? q->deny : "", &doc,
                                           tok, cap))
        return 1;
    return pol_apply(reply, q, dir, &doc, "preset", tok, cap);
}

static int pol_mission(struct zcl_command_reply *reply, const struct pol_q *q,
                       const char *dir, char *tok, size_t cap)
{
    struct zcl_contrib_policy_doc doc;
    memset(&doc, 0, sizeof doc);
    if (!q->mission) {
        zcl_contrib_policy_tok(tok, cap, "need_mission");
        return 1;
    }
    if (q->preset) {
        zcl_contrib_policy_tok(tok, cap, "exclusive");
        return 1;
    }
    if (!zcl_contrib_policy_compile_mission(q->mission, q->deny ? q->deny : "",
                                            q->role_tier, &doc, tok, cap))
        return 1;
    return pol_apply(reply, q, dir, &doc, "mission", tok, cap);
}

static int pol_toggle(struct zcl_command_reply *reply, const struct pol_q *q,
                      const char *dir, int pause, char *tok, size_t cap)
{
    struct zcl_contrib_policy_doc doc;
    char summary[POL_SUM];
    int absent = 0, wrote = 0;
    const char *action = pause ? "pause" : "resume";
    memset(&doc, 0, sizeof doc);
    if (zcl_contrib_policy_dir_gate(dir, 0, tok, cap)) return 1;
    if (zcl_contrib_policy_load(dir, &doc, &absent, tok, cap)) return 1;
    if (absent) {
        zcl_contrib_policy_tok(tok, cap, "missing");
        return 1;
    }
    doc.paused = pause ? 1 : 0;
    if (!q->dry_run) {
        if (zcl_contrib_policy_store(dir, &doc, tok, cap)) return 1;
        wrote = 1;
    }
    if (!zcl_contrib_policy_weight_summary(&doc, "file", summary, sizeof summary) ||
        zcl_contrib_policy_emit(reply, action, "file", q->dry_run, wrote, &doc,
                                summary)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    return 0;
}

static int pol_jobs_path(const struct pol_q *q, const char *dir, char *dst,
                         size_t cap, char *tok, size_t tcap)
{
    if (q->jobs_file) {
        if (!ccl_store_path(dst, cap, q->jobs_file)) {
            zcl_contrib_policy_tok(tok, tcap, "path");
            return 1;
        }
        return 0;
    }
    if (!dir || !dir[0] || !ccl_join(dst, cap, dir, "jobs.jsonl")) {
        zcl_contrib_policy_tok(tok, tcap, "missing_jobs");
        return 1;
    }
    return 0;
}

static int pol_from_args(const struct pol_q *q, struct zcl_contrib_policy_doc *doc,
                         char *tok, size_t cap)
{
    if (q->mission && q->preset) {
        zcl_contrib_policy_tok(tok, cap, "exclusive");
        return 1;
    }
    if (q->mission)
        return zcl_contrib_policy_compile_mission(q->mission, q->deny ? q->deny : "",
                                                  q->role_tier, doc, tok, cap)
                   ? 0 : 1;
    if (!q->preset) return 0;
    if (q->role_tier) {
        zcl_contrib_policy_tok(tok, cap, "exclusive");
        return 1;
    }
    return zcl_contrib_policy_compile_preset(q->preset, q->deny ? q->deny : "",
                                             doc, tok, cap) ? 0 : 1;
}

static int pol_plan(const struct pol_q *q, const char *dir,
                    struct zcl_contrib_policy_doc *doc, char *tok, size_t cap)
{
    int absent = 0;
    memset(doc, 0, sizeof *doc);
    if (pol_from_args(q, doc, tok, cap)) return 1;
    if (q->mission || q->preset) return 0;
    if (q->deny || q->role_tier) {
        zcl_contrib_policy_tok(tok, cap, "exclusive");
        return 1;
    }
    if (zcl_contrib_policy_load(dir, doc, &absent, tok, cap)) return 1;
    if (absent) {
        zcl_contrib_policy_tok(tok, cap, "missing");
        return 1;
    }
    return 0;
}

static void pol_as_plan(const struct zcl_contrib_policy_doc *doc,
                        struct zcl_contrib_compiled_mission_plan *plan)
{
    size_t i;
    memset(plan, 0, sizeof *plan);
    plan->effective_role_mask = doc->role_mask;
    plan->effective_difficulty_mask = doc->difficulty_mask;
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++)
        plan->area_weights_bps[i] = doc->weights[i];
}

static const char *pol_source(const struct pol_q *q)
{
    if (q->mission) return "mission";
    if (q->preset) return "preset";
    return "file";
}
static int pol_have_spec(const struct pol_q *q)
{
    return q->mission != NULL || q->preset != NULL;
}

static int pol_simulate(struct zcl_command_reply *reply, const struct pol_q *q,
                        const char *dir, char *tok, size_t cap)
{
    struct zcl_contrib_policy_doc doc;
    struct zcl_contrib_compiled_mission_plan plan;
    struct zcl_contrib_policy_job *jobs;
    struct zcl_contrib_policy_pick picks[ZCL_CONTRIB_POLICY_TOP];
    char path[POL_PATH], summary[POL_SUM];
    char *raw;
    size_t nraw = 0, njobs = 0, npicks = 0;
    int kind;
    if (zcl_contrib_policy_dir_gate(dir, pol_have_spec(q), tok, cap))
        return 1;
    if (pol_plan(q, dir, &doc, tok, cap)) return 1;
    if (pol_jobs_path(q, dir, path, sizeof path, tok, cap)) return 1;
    kind = ccl_kind(path);
    if (kind == CCL_KIND_ABSENT) {
        zcl_contrib_policy_tok(tok, cap, "missing_jobs");
        return 1;
    }
    if (kind != CCL_KIND_FILE) {
        zcl_contrib_policy_tok(tok, cap, "symlink");
        return 1;
    }
    raw = zcl_reply_alloc(reply, POL_JOBS, "contrib.policy.jobs");
    jobs = zcl_reply_alloc(reply, sizeof *jobs * ZCL_CONTRIB_POLICY_JOBS_MAX,
                           "contrib.policy.rank");
    if (!raw || !jobs) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    if (!zcl_contrib_policy_read(path, raw, POL_JOBS, &nraw) ||
        !zcl_contrib_policy_parse_jobs(raw, nraw, jobs, ZCL_CONTRIB_POLICY_JOBS_MAX,
                                       &njobs, tok, cap)) {
        if (!tok[0]) zcl_contrib_policy_tok(tok, cap, "bad_job");
        return 1;
    }
    pol_as_plan(&doc, &plan);
    if (!zcl_contrib_policy_rank(&plan, jobs, njobs, picks, ZCL_CONTRIB_POLICY_TOP,
                                 &npicks) ||
        !zcl_contrib_policy_card_summary(picks, npicks, summary, sizeof summary)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    if (zcl_contrib_policy_emit(reply, "simulate", pol_source(q), q->dry_run, 0,
                                &doc, summary) ||
        zcl_contrib_policy_emit_cards(&reply->data, picks, npicks)) {
        zcl_contrib_policy_tok(tok, cap, "io");
        return 1;
    }
    return 0;
}

static int pol_run(struct zcl_command_reply *reply, const struct json_value *in,
                   char *tok, size_t cap)
{
    struct pol_q q;
    char dir[POL_PATH];
    int act;
    tok[0] = '\0';
    dir[0] = '\0';
    memset(&q, 0, sizeof q);
    if (pol_take(in, &q, tok, cap)) {
        if (!tok[0]) zcl_contrib_policy_tok(tok, cap, "bad_action");
        return 1;
    }
    act = pol_act(q.action);
    if (!act) {
        zcl_contrib_policy_tok(tok, cap, "bad_action");
        return 1;
    }
    if (zcl_contrib_policy_resolve_dir(q.state_dir, dir, sizeof dir, tok, cap))
        return 1;
    if (act == 1) return pol_show(reply, dir, tok, cap);
    if (act == 2) return pol_preset(reply, &q, dir, tok, cap);
    if (act == 3) return pol_mission(reply, &q, dir, tok, cap);
    if (act == 4) return pol_toggle(reply, &q, dir, 1, tok, cap);
    if (act == 5) return pol_toggle(reply, &q, dir, 0, tok, cap);
    return pol_simulate(reply, &q, dir, tok, cap);
}

static const char *pol_code(const char *tok)
{
    if (!tok) return "INVALID_INPUT";
    if (strcmp(tok, "symlink") == 0 || strcmp(tok, "io") == 0 ||
        strcmp(tok, "missing") == 0 || strcmp(tok, "missing_dir") == 0 ||
        strcmp(tok, "missing_jobs") == 0)
        return "CONTRIB_POLICY_REFUSED";
    return "INVALID_INPUT";
}

void zcl_native_handle_fleet_contrib_policy(const struct zcl_command_request *request,
                                            struct zcl_command_reply *reply)
{
    char tok[64];
    if (!request || !reply) return;
    reply->data_schema = "zcl.fleet_contrib_policy.v1";
    tok[0] = '\0';
    if (pol_run(reply, request->input, tok, sizeof tok))
        ccl_fail(reply, pol_code(tok), pol_why(tok));
}
