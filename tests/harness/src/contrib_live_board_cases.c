/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.board.list envelopes feed contrib next and autopilot. */
#include "test/test_core.h"

#include "command/native_contrib_init.h"
#include "command/native_contrib_schema.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#define LB_PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define LB_ME "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define LB_OTHER "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
#define LB_BASE "0123456789abcdef0123456789abcdef01234567"
#define LB_GRANT "2222222222222222222222222222222222222222222222222222222222222222"
#define LB_NOW 1700000000LL

enum { LB_NOW_NONE = 0, LB_NOW_TOP = 1, LB_NOW_DATA = 2, LB_TEXT = 4096 };

int contrib_live_board_direct(const char *text, const char *held);
int contrib_live_board_offline(void);

static void lb_hid(char *dst, int n)
{
    size_t i;
    for (i = 0; i < 64; i++) dst[i] = 'd';
    dst[62] = "0123456789abcdef"[(n >> 4) & 15];
    dst[63] = "0123456789abcdef"[n & 15];
    dst[64] = '\0';
}

static int lb_exec(const char *command, const char *raw, struct json_value *answer)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(catalog, command, NULL);
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    char wire[32768];
    enum zcl_command_exit exit_code;
    size_t len;
    if (!spec) return 0;
    json_init(&input);
    json_free(answer);
    json_init(answer);
    if (!json_read(&input, raw, strlen(raw))) {
        json_free(&input);
        return 0;
    }
    len = zcl_command_registry_execute_json(
        catalog, spec, &context, &input, false, command, "normal", 0, 0, NULL,
        wire, sizeof wire, &exit_code);
    json_free(&input);
    if (len == 0 || len >= sizeof wire) return 0;
    return json_read(answer, wire, len);
}

static int lb_ok(const struct json_value *answer)
{
    const struct json_value *ok = json_get(answer, "ok");
    return ok && ok->type == JSON_BOOL && ok->val.b;
}

static const char *lb_code(const struct json_value *answer)
{
    return json_get_str(json_get(json_get(answer, "error"), "code"));
}

static const char *lb_data(const struct json_value *answer, const char *key)
{
    return json_get_str(json_get(json_get(answer, "data"), key));
}

static int64_t lb_int(const struct json_value *answer, const char *key)
{
    return json_get_int(json_get(json_get(answer, "data"), key));
}

static int lb_put(const char *path, const char *text, size_t n)
{
    char resolved[4096];
    bool occupied = false;
    return zcl_contrib_init_write(path, text, n, true, &occupied, resolved,
                                  sizeof resolved);
}

static int lb_write_doc(const char *path, const struct json_value *doc,
                        char *buf, size_t cap)
{
    size_t n = json_write(doc, buf, cap);
    if (n == 0 || n >= cap) return 0;
    return lb_put(path, buf, n);
}

static int lb_job(struct zcl_contrib_job *job, const char *card, const char *path,
                  const char *focus)
{
    memset(job, 0, sizeof *job);
    if (strlen(card) >= sizeof job->card_id) return 0;
    memcpy(job->card_id, card, strlen(card) + 1);
    job->area = ZCL_CONTRIB_AREA_CRYPTO_TESTS;
    job->difficulty = ZCL_CONTRIB_DIFF_S;
    memcpy(job->base_commit, LB_BASE, sizeof job->base_commit);
    memcpy(job->owned_paths[0], path, strlen(path) + 1);
    job->owned_path_count = 1;
    memcpy(job->test_group, "contrib_init", 13);
    job->offload_ok = true;
    job->lease_ttl_s = 600;
    job->max_attempts = 2;
    job->est_tokens = 1000;
    memcpy(job->summary, "Live board job.", 16);
    memcpy(job->focus_ranges[0], focus, strlen(focus) + 1);
    job->focus_count = 1;
    job->expires_at = 2000000000LL;
    return 1;
}

static int lb_job_text(char *buf, size_t cap, const char *card, const char *path,
                       const char *focus)
{
    struct zcl_contrib_job job;
    struct json_value doc;
    size_t n;
    int ok;
    if (!lb_job(&job, card, path, focus)) return 0;
    json_init(&doc);
    ok = zcl_contrib_job_to_json(&job, &doc);
    n = ok ? json_write(&doc, buf, cap) : 0;
    json_free(&doc);
    return ok && n > 0 && n < cap;
}

static int lb_claim_text(char *buf, size_t cap, const char *card, const char *need)
{
    struct zcl_contrib_claim claim;
    struct json_value doc;
    size_t n;
    int ok;
    memset(&claim, 0, sizeof claim);
    memcpy(claim.card_id, card, strlen(card) + 1);
    memcpy(claim.need_post_id, need, 65);
    claim.claim_seq = 1;
    memcpy(claim.base_commit, LB_BASE, sizeof claim.base_commit);
    claim.execution_mode = ZCL_CONTRIB_EXEC_OFFLOAD;
    memcpy(claim.agent_family, "grok", 5);
    memcpy(claim.grant_sha256, LB_GRANT, 65);
    claim.lease_until = 4000000000LL;
    json_init(&doc);
    ok = zcl_contrib_claim_to_json(&claim, &doc);
    n = ok ? json_write(&doc, buf, cap) : 0;
    json_free(&doc);
    return ok && n > 0 && n < cap;
}

static int lb_post(struct json_value *posts, const char *id, const char *kind,
                   const char *host, long long created, const char *ref,
                   const char *text)
{
    struct json_value post;
    int ok;
    json_init(&post);
    json_set_object(&post);
    ok = json_push_kv_str(&post, "id", id);
    if (ok) ok = json_push_kv_str(&post, "kind", kind);
    if (ok) ok = json_push_kv_str(&post, "host", host);
    if (ok) ok = json_push_kv_int(&post, "created_at", created);
    if (ok && ref) ok = json_push_kv_str(&post, "ref", ref);
    if (ok) ok = json_push_kv_str(&post, "text", text);
    if (ok) ok = json_push_back(posts, &post);
    json_free(&post);
    return ok;
}

static int lb_seal(struct json_value *doc, struct json_value *posts, int where)
{
    struct json_value data;
    int ok;
    json_free(doc);
    json_init(doc);
    json_init(&data);
    json_set_object(doc);
    json_set_object(&data);
    ok = json_push_kv_str(doc, "schema", "zcl.result.v1");
    if (ok) ok = json_push_kv_str(doc, "command", "fleet.board.list");
    if (ok) ok = json_push_kv_bool(doc, "ok", true);
    if (ok) ok = json_push_kv_str(doc, "data_schema", "zcl.fleet_board_list.v1");
    if (ok && where == LB_NOW_TOP) ok = json_push_kv_int(doc, "now", LB_NOW);
    if (ok && where == LB_NOW_DATA) ok = json_push_kv_int(&data, "now", LB_NOW);
    if (ok) ok = json_push_kv(&data, "posts", posts);
    if (ok) ok = json_push_kv(doc, "data", &data);
    json_free(&data);
    json_free(posts);
    return ok;
}

static int lb_policy(const char *cfg, struct json_value *answer)
{
    char raw[512];
    int n = snprintf(raw, sizeof raw,
                     "{\"handle\":\"ada\",\"pinned_maintainer\":\"" LB_PIN
                     "\",\"out\":\"%s\",\"mode\":\"patch-only-offload\"}",
                     cfg);
    if (n <= 0 || (size_t)n >= sizeof raw) return 0;
    return lb_exec("contrib.init", raw, answer) && lb_ok(answer);
}

static int lb_next(const char *cfg, const char *board, struct json_value *answer)
{
    char raw[4600];
    int n = snprintf(raw, sizeof raw,
                     "{\"config\":\"%s\",\"board_file\":\"%s\","
                     "\"claimant_pubkey\":\"" LB_ME "\",\"active_leases\":0}",
                     cfg, board);
    if (n <= 0 || (size_t)n >= sizeof raw) return 0;
    return lb_exec("contrib.next", raw, answer);
}

static int lb_auto(const char *cfg, const char *board, const char *repo,
                   const char *bin, struct json_value *answer)
{
    char raw[5000];
    int n = snprintf(raw, sizeof raw,
                     "{\"config\":\"%s\",\"board_file\":\"%s\",\"repo_root\":\"%s\","
                     "\"claimant_pubkey\":\"" LB_ME "\",\"state_dir\":\"%s\","
                     "\"driver\":\"grok\",\"driver_bin\":\"%s\",\"dry_run\":true,"
                     "\"now\":%lld}",
                     cfg, board, repo, repo, bin, LB_NOW);
    if (n <= 0 || (size_t)n >= sizeof raw) return 0;
    return lb_exec("contrib.autopilot", raw, answer);
}

static int lb_bad_code(const struct json_value *answer)
{
    const char *code = lb_code(answer);
    return !lb_ok(answer) && code && strcmp(code, "BAD_BOARD") == 0;
}

static int lb_select_posts(struct json_value *posts, const char *held,
                           const char *good)
{
    char held_body[LB_TEXT], good_body[LB_TEXT], claim_body[LB_TEXT];
    char id_claim[65], id_note[65], id_prose[65], id_skip[65];
    int ok;
    lb_hid(id_claim, 3);
    lb_hid(id_prose, 4);
    lb_hid(id_note, 5);
    lb_hid(id_skip, 8);
    ok = lb_job_text(held_body, sizeof held_body, "card-held", "tests/held.c",
                     "held.c:1-2");
    if (ok) ok = lb_job_text(good_body, sizeof good_body, "card-good",
                             "tests/good.c", "good.c:1-9");
    if (ok) ok = lb_claim_text(claim_body, sizeof claim_body, "card-held", held);
    if (ok) ok = lb_post(posts, held, "need", LB_PIN, 1000, NULL, held_body);
    if (ok) ok = lb_post(posts, id_prose, "result", LB_PIN, 1500, held,
                         "thanks, landed on my machine");
    if (ok) ok = lb_post(posts, id_note, "note", LB_OTHER, 1600, NULL,
                         "hello from the public room");
    if (ok) ok = lb_post(posts, id_claim, "claim", LB_OTHER, 1000, held,
                         claim_body);
    if (ok) ok = lb_post(posts, good, "need", LB_PIN, 1200, NULL, good_body);
    if (ok) ok = lb_post(posts, id_skip, "need", LB_PIN, 1300, NULL, "[]");
    return ok;
}

static int lb_one_bad(const char *cfg, const char *path, const char *text,
                      struct json_value *answer)
{
    if (!lb_put(path, text, strlen(text))) return 0;
    if (!lb_next(cfg, path, answer) || !lb_bad_code(answer)) return 0;
    return 1;
}

static int lb_is(const struct json_value *answer, const char *key,
                 const char *want)
{
    const char *got = lb_data(answer, key);
    return got && strcmp(got, want) == 0;
}

static int lb_picked(const struct json_value *answer, int claimed)
{
    if (!lb_ok(answer) || !lb_is(answer, "card_id", "card-good")) return 0;
    if (lb_int(answer, "scanned_needs") != 2) return 0;
    return lb_int(answer, "skipped_claimed") == claimed;
}

static int lb_dry_good(const struct json_value *answer)
{
    if (!lb_ok(answer) || !lb_is(answer, "outcome", "submitted")) return 0;
    if (!lb_is(answer, "reason", "dry_run")) return 0;
    return lb_is(answer, "card_id", "card-good");
}

struct lb_fix {
    char dir[4096];
    char cfg[4200];
    char board[4200];
    char bin[4200];
    char held[65];
    char good[65];
    char solo[65];
    char claim[65];
    struct json_value answer;
};

static int lb_open(struct lb_fix *f)
{
    memset(f, 0, sizeof *f);
    if (!test_mkdtemp(f->dir, sizeof f->dir, "contrib_live")) return 0;
    snprintf(f->cfg, sizeof f->cfg, "%s/worker.json", f->dir);
    snprintf(f->board, sizeof f->board, "%s/board.json", f->dir);
    snprintf(f->bin, sizeof f->bin, "%s/grok", f->dir);
    json_init(&f->answer);
    lb_hid(f->held, 1);
    lb_hid(f->good, 2);
    lb_hid(f->solo, 6);
    lb_hid(f->claim, 7);
    return 1;
}

static int lb_clock_board(struct lb_fix *f)
{
    struct json_value doc, posts;
    char text[LB_TEXT];
    int ok;
    json_init(&doc);
    json_init(&posts);
    json_set_array(&posts);
    ok = lb_job_text(text, sizeof text, "card-good", "tests/good.c", "good.c:1-9");
    if (ok) ok = lb_post(&posts, f->good, "need", LB_PIN, 1200, NULL, text);
    if (ok) ok = lb_seal(&doc, &posts, LB_NOW_NONE);
    if (ok) ok = lb_write_doc(f->board, &doc, text, sizeof text);
    if (ok) ok = lb_next(f->cfg, f->board, &f->answer);
    if (ok) ok = lb_ok(&f->answer) && lb_is(&f->answer, "card_id", "card-good");
    json_free(&doc);
    json_free(&posts);
    return ok;
}

static int lb_case_select(struct lb_fix *f)
{
    struct json_value doc, posts;
    char text[16384];
    int failures = 0;
    json_init(&doc);
    json_init(&posts);
    TEST_CASE("a fleet.board.list envelope selects the unclaimed pinned job") {
        ASSERT(lb_policy(f->cfg, &f->answer));
        ASSERT(lb_put(f->bin, "probe\n", 6));
        json_set_array(&posts);
        ASSERT(lb_select_posts(&posts, f->held, f->good));
        ASSERT(lb_seal(&doc, &posts, LB_NOW_DATA));
        ASSERT(lb_write_doc(f->board, &doc, text, sizeof text));
        ASSERT(contrib_live_board_direct(text, f->held));
        ASSERT(contrib_live_board_offline());
        ASSERT(lb_next(f->cfg, f->board, &f->answer));
        ASSERT(lb_picked(&f->answer, 1));
        ASSERT(lb_auto(f->cfg, f->board, f->dir, f->bin, &f->answer));
        ASSERT(lb_dry_good(&f->answer));
        ASSERT(lb_clock_board(f));
    } TEST_END
    json_free(&doc);
    json_free(&posts);
    return failures;
}

static int lb_blocked(const struct json_value *answer)
{
    const struct json_value *sel =
        json_get(json_get(answer, "data"), "selected");
    if (!lb_ok(answer) || !sel || json_get_bool(sel)) return 0;
    if (!lb_is(answer, "reason", "no_matching_open_jobs")) return 0;
    return lb_int(answer, "skipped_claimed") == 1;
}

static int lb_case_yield(struct lb_fix *f)
{
    struct json_value doc, posts;
    char text[16384], body[LB_TEXT], claim_body[LB_TEXT];
    int failures = 0;
    json_init(&doc);
    json_init(&posts);
    json_set_array(&posts);
    TEST_CASE("a settled foreign claim yields autopilot and blocks next") {
        ASSERT(lb_job_text(body, sizeof body, "card-solo", "tests/solo.c",
                           "solo.c:1-2"));
        ASSERT(lb_claim_text(claim_body, sizeof claim_body, "card-solo", f->solo));
        ASSERT(lb_post(&posts, f->solo, "need", LB_PIN, 1000, NULL, body));
        ASSERT(lb_post(&posts, f->claim, "claim", LB_OTHER, 1000, f->solo,
                       claim_body));
        ASSERT(lb_seal(&doc, &posts, LB_NOW_TOP));
        ASSERT(lb_write_doc(f->board, &doc, text, sizeof text));
        ASSERT(lb_next(f->cfg, f->board, &f->answer));
        ASSERT(lb_blocked(&f->answer));
        ASSERT(lb_auto(f->cfg, f->board, f->dir, f->bin, &f->answer));
        ASSERT(lb_is(&f->answer, "outcome", "yielded_tiebreak"));
        ASSERT(lb_is(&f->answer, "reason", "tie_break"));
    } TEST_END
    json_free(&doc);
    json_free(&posts);
    return failures;
}

static int lb_case_bad(struct lb_fix *f)
{
    static const char *const bad[] = {
        "{\"schema\":\"zcl.result.v1\",\"ok\":false,"
        "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"posts\":[]}}",
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"nope\","
        "\"data\":{\"posts\":[]}}",
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
        "\"data_schema\":\"zcl.fleet_board_list.v1\",\"data\":{\"posts\":[1]}}",
        "{\"posts\":[]}",
        "{\"now\":0,\"posts\":[]}",
        "{\"now\":-3,\"posts\":[]}"
    };
    int failures = 0;
    size_t i;
    TEST_CASE("live and legacy boards still fail closed") {
        ASSERT(lb_one_bad(f->cfg, f->board, bad[0], &f->answer));
        ASSERT(lb_auto(f->cfg, f->board, f->dir, f->bin, &f->answer));
        ASSERT(lb_bad_code(&f->answer));
        for (i = 1; i < sizeof bad / sizeof bad[0]; i++)
            ASSERT(lb_one_bad(f->cfg, f->board, bad[i], &f->answer));
        ASSERT(lb_auto(f->cfg, f->board, f->dir, f->bin, &f->answer));
        ASSERT(lb_bad_code(&f->answer));
    } TEST_END
    return failures;
}

int contrib_live_board_cases(void)
{
    struct lb_fix fix;
    int failures;
    if (!lb_open(&fix)) return 1;
    failures = lb_case_select(&fix) + lb_case_yield(&fix) + lb_case_bad(&fix);
    json_free(&fix.answer);
    test_rm_rf(fix.dir);
    return failures;
}
