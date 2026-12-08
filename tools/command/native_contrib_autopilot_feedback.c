/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: guardrails, auto-lesson capture, and the verified-impact
 *          receipt for one autopilot tick. */
#include "command/native_contrib_autopilot_feedback.h"
#include "command/native_contrib_autopilot_priv.h"

#include "command/native_contrib_lesson_store.h"
#include "command/native_contrib_receipt.h"
#include "base/hex.h"
#include "json/json.h"
#include "util/log_macros.h"

#include <stdint.h>
#include <string.h>

static int fb_take_lesson(enum zcl_contrib_lesson_code code,
                          struct zcl_contrib_lesson_v1 *out)
{
    struct zcl_contrib_lesson_v1 cat[ZCL_LESSON_COUNT];
    size_t i;
    size_t n = zcl_contrib_lesson_builtin_catalog(cat, ZCL_LESSON_COUNT);
    if (n == 0) return 0;
    for (i = 0; i < n; i++) {
        if (cat[i].code != code) continue;
        *out = cat[i];
        out->hits_7d = 1;
        return 1;
    }
    return 0;
}

void ap_feedback_guardrails(struct ap_ctx *c)
{
    char path[AP_PATH];
    const char *area;
    size_t n = 0;
    if (!c || !c->out || !c->cfg || !c->chosen) return;
    c->out->guardrails[0] = '\0';
    area = ap_area_name(c->chosen->job.area);
    if (!area || !area[0]) return;
    if (ap_join(path, sizeof path, c->cfg->state_dir, "lessons.jsonl") != 0)
        return;
    if (!zcl_contrib_lesson_store_top3_for_area(path, area, c->cfg->now_unix,
                                               c->out->guardrails,
                                               sizeof c->out->guardrails, &n)) {
        c->out->guardrails[0] = '\0';
        LOG_WARN("contrib.autopilot", "guardrail load skipped");
    }
}

void ap_feedback_on_fail(struct ap_ctx *c,
                         const struct zcl_contrib_run_result *res)
{
    struct zcl_contrib_lesson_v1 lesson;
    enum zcl_contrib_lesson_code code;
    char path[AP_PATH];
    if (!c || !c->out || !c->cfg || !res) return;
    if (c->cfg->dry_run) return;
    if (!res->error_detail[0]) return;
    code = zcl_contrib_lesson_fingerprint(res->error_detail,
                                          strlen(res->error_detail));
    if (code == ZCL_LESSON_UNKNOWN) return;
    if (!fb_take_lesson(code, &lesson)) return;
    if (ap_join(path, sizeof path, c->cfg->state_dir, "lessons.jsonl") != 0)
        return;
    if (!zcl_contrib_lesson_store_record(path, &lesson)) {
        LOG_WARN("contrib.autopilot", "lesson record refused");
        return;
    }
    c->out->lesson_recorded = true;
}

static int fb_fill_receipt(const struct ap_ctx *c,
                           struct zcl_contrib_receipt_input *in)
{
    const char *pub = c->cfg->claimant_pubkey;
    const char *oid = c->chosen->job.base_commit;
    const char *mission = ap_area_name(c->chosen->job.area);
    uint8_t raw[32];
    size_t mission_n;
    int attempt = c->out->attempts_used;
    if (!zcl_hex_decode_lower(pub, raw, 32)) return 0;
    if (!zcl_hex_decode_lower(oid, raw, 20) &&
        !zcl_hex_decode_lower(oid, raw, 4))
        return 0;
    if (!mission || !mission[0]) return 0;
    mission_n = strlen(mission);
    if (mission_n > 31) return 0;
    memset(in, 0, sizeof *in);
    memcpy(in->author_pubkey, pub, 65);
    memcpy(in->commit_oid, oid, strlen(oid) + 1);
    memcpy(in->mission_id, mission, mission_n + 1);
    if (attempt < 1 || attempt > 255) attempt = 1;
    in->attempt_number = (uint8_t)attempt;
    in->first_try_land_bps = c->out->attempts_used <= 1 ? 10000u : 0u;
    if (c->chosen->job.est_tokens > 0)
        in->effective_tokens = (uint32_t)c->chosen->job.est_tokens;
    return 1;
}

void ap_feedback_on_success(struct ap_ctx *c)
{
    struct zcl_contrib_receipt_input in;
    const char *mission;
    size_t n = 0;
    if (!c || !c->out || !c->cfg || !c->chosen) return;
    c->out->receipt_ascii[0] = '\0';
    c->out->badge_markdown[0] = '\0';
    if (!fb_fill_receipt(c, &in)) return;
    mission = ap_area_name(c->chosen->job.area);
    if (!zcl_contrib_receipt_format_ascii(&in, c->out->receipt_ascii,
                                         sizeof c->out->receipt_ascii, &n))
        c->out->receipt_ascii[0] = '\0';
    if (!zcl_contrib_badge_markdown(in.author_pubkey, mission,
                                   c->out->badge_markdown,
                                   sizeof c->out->badge_markdown, &n))
        c->out->badge_markdown[0] = '\0';
}

static const char *fb_outcome(enum zcl_contrib_tick_outcome outcome)
{
    static const char *const names[] = {
        "submitted", "idle_no_job", "yielded_tiebreak", "paused",
        "budget_cooldown", "circuit_breaker", "no_driver", "exec_failed",
        "yielded", "error"
    };
    static_assert(sizeof names / sizeof names[0] ==
                      (size_t)ZCL_AP_TICK_ERROR + 1,
                  "outcome names");
    if ((unsigned)outcome >= sizeof names / sizeof names[0]) return "error";
    return names[outcome];
}

static int fb_head(struct json_value *data, int ticks,
                   const struct zcl_contrib_autopilot_result *result)
{
    if (!json_push_kv_str(data, "schema", "zcl.contrib_autopilot.v1")) return 0;
    if (!json_push_kv_int(data, "ticks_run", ticks)) return 0;
    if (!json_push_kv_str(data, "outcome", fb_outcome(result->outcome)))
        return 0;
    if (!json_push_kv_str(data, "final_state",
                          zcl_contrib_fsm_name(result->final_state)))
        return 0;
    if (!json_push_kv_str(data, "card_id", result->card_id)) return 0;
    if (!json_push_kv_str(data, "driver_used", result->driver_used)) return 0;
    return 1;
}

static int fb_tail(struct json_value *data,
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

static int fb_opt_str(struct json_value *data, const char *key, const char *val)
{
    if (!val || !val[0]) return 1;
    return json_push_kv_str(data, key, val) ? 1 : 0;
}

static int fb_extra(struct json_value *data,
                    const struct zcl_contrib_autopilot_result *result)
{
    if (!fb_opt_str(data, "guardrails", result->guardrails)) return 0;
    if (result->lesson_recorded &&
        !json_push_kv_bool(data, "lesson_recorded", true))
        return 0;
    if (!fb_opt_str(data, "receipt_ascii", result->receipt_ascii)) return 0;
    if (!fb_opt_str(data, "badge_markdown", result->badge_markdown)) return 0;
    return 1;
}

void ap_feedback_reset(struct zcl_command_reply *reply)
{
    json_free(&reply->data);
    json_init(&reply->data);
    json_set_object(&reply->data);
}

int ap_feedback_emit(struct zcl_command_reply *reply, int ticks,
                     const struct zcl_contrib_autopilot_result *result)
{
    if (!reply || !result) return 0;
    if (!fb_head(&reply->data, ticks, result)) return 0;
    if (!fb_tail(&reply->data, result)) return 0;
    return fb_extra(&reply->data, result);
}
