/* Copyright 2026 Rhett Creighton - Apache License 2.0.
 * Direct proofs for contrib probe, me, pause, and resume. Fixtures stay under test-tmp. */
#include "command/native_contrib_cli.h"
#include "command/native_contrib_telemetry.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static int g_fail;
#define CK(name, cond) do { if (!(cond)) { printf("contrib_cli FAIL %s\n", (name)); g_fail++; } } while (0)
static void finish(struct zcl_command_reply *reply, struct json_value *in)
{
    zcl_command_reply_free(reply);
    json_free(in);
}
static void call(void (*fn)(const struct zcl_command_request *,
                             struct zcl_command_reply *),
                 struct json_value *in, struct zcl_command_reply *reply)
{
    struct zcl_command_request req;
    memset(&req, 0, sizeof req);
    req.input = in;
    zcl_command_reply_init(reply, NULL);
    fn(&req, reply);
}
static void obj(struct json_value *v)
{
    json_init(v);
    json_set_object(v);
}
static int passed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}
static int failed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_FAILED && reply->error.code[0] &&
           reply->error.message[0];
}
static const char *jstr(const struct json_value *o, const char *key)
{
    const char *s = json_get_str(json_get(o, key));
    return s ? s : "";
}
static int64_t jint(const struct json_value *o, const char *key)
{
    const struct json_value *v = json_get(o, key);
    if (!v || v->type != JSON_INT) return -1;
    return json_get_int(v);
}
static int jbool(const struct json_value *o, const char *key)
{
    const struct json_value *v = json_get(o, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}
static int ascii_text(const char *s)
{
    if (!s) return 0;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c != '\n' && (c < 0x20 || c > 0x7e)) return 0;
    }
    return 1;
}
static int versions_empty(const struct json_value *drivers)
{
    size_t i;
    if (!drivers || drivers->type != JSON_ARR) return 0;
    for (i = 0; i < drivers->num_children; i++) {
        const char *v = json_get_str(json_get(json_at(drivers, i), "version"));
        if (!v || v[0]) return 0;
    }
    return drivers->num_children == 7;
}
static int absent(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}
static int mode0600(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600;
}
static int is_link(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}
static int tmpdir(char *dst, size_t cap)
{
    if (mkdir("test-tmp", 0700) != 0 && errno != EEXIST) return 0;
    if (cap < 24) return 0;
    snprintf(dst, cap, "test-tmp/ccliXXXXXX");
    return mkdtemp(dst) != NULL;
}
static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n = strlen(text);
    int ok;
    if (!fp) return 0;
    ok = fwrite(text, 1, n, fp) == n;
    fclose(fp);
    return ok;
}
static int join2(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n = snprintf(dst, cap, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < cap;
}
static void key_fill(char *dst, char c)
{
    memset(dst, c, 64);
    dst[64] = '\0';
}
static int add_ev(const char *path, int64_t ts, const char *outcome,
                  int64_t tokens)
{
    struct zcl_contrib_telemetry_event ev;
    memset(&ev, 0, sizeof ev);
    ev.ts_unix = ts;
    ev.state = ZCL_CFSM_DONE;
    snprintf(ev.outcome, sizeof ev.outcome, "%s", outcome);
    snprintf(ev.card_id, sizeof ev.card_id, "card");
    snprintf(ev.area, sizeof ev.area, "cli");
    snprintf(ev.driver, sizeof ev.driver, "grok");
    ev.turnaround_s = 1;
    ev.tokens_used = tokens;
    ev.elapsed_s = 1;
    snprintf(ev.landed_commit, sizeof ev.landed_commit, "%s",
             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    snprintf(ev.reason, sizeof ev.reason, "ok");
    return zcl_contrib_telemetry_append(path, &ev) ? 1 : 0;
}
static void case_probe(void)
{
    struct json_value in;
    struct zcl_command_reply reply;
    const struct json_value *data, *drivers;
    const char *mode, *summary;
    int cores, ram, c23;
    obj(&in);
    CK("probe-flag", json_push_kv_bool(&in, "versions", false));
    call(zcl_native_handle_fleet_contrib_probe, &in, &reply);
    data = &reply.data;
    drivers = json_get(data, "drivers");
    mode = jstr(data, "recommended_mode");
    summary = jstr(data, "summary");
    cores = (int)jint(data, "cpu_logical_cores");
    ram = (int)jint(data, "ram_avail_mb");
    c23 = jbool(data, "c23_compiler_ok");
    CK("probe-ok", passed(&reply));
    CK("probe-schema", strcmp(jstr(data, "schema"), "zcl.contrib_probe.v1") == 0);
    CK("probe-cores", cores > 0);
    CK("probe-mode",
       strcmp(mode, cores < 8 || ram < 8192 || !c23 ? "PATCH_ONLY_OFFLOAD"
                                                    : "LOCAL_VERIFY") == 0);
    CK("probe-drivers", versions_empty(drivers) && jint(data, "driver_count") == 7);
    CK("probe-summary", ascii_text(summary) && strstr(summary, "mode=") != NULL);
    CK("probe-fast", strstr(summary, "version=") == NULL);
    finish(&reply, &in);
}
static void case_zero(void)
{
    struct json_value in;
    struct zcl_command_reply reply;
    const struct json_value *data;
    const char *card;
    char parent[64], dir[96];
    CK("zero-parent", tmpdir(parent, sizeof parent) &&
                          join2(dir, sizeof dir, parent, "missing"));
    obj(&in);
    CK("zero-in", json_push_kv_str(&in, "state_dir", dir));
    call(zcl_native_handle_fleet_contrib_me, &in, &reply);
    data = &reply.data;
    card = jstr(data, "scorecard_ascii");
    CK("zero-ok", passed(&reply));
    CK("zero-schema", strcmp(jstr(data, "schema"), "zcl.contrib_me.v1") == 0);
    CK("zero-status", strcmp(jstr(data, "status"), "ok") == 0);
    CK("zero-paused", !jbool(data, "paused") && jstr(data, "pause_reason")[0] == 0);
    CK("zero-counts", jint(data, "jobs_24h") == 0 && jint(data, "tokens_24h") == 0 &&
                          jint(data, "landed_commits") == 0 && jint(data, "tier") == 0 &&
                          jint(data, "rank") == 0 && jint(data, "recent_count") == 0);
    CK("zero-budget", jbool(json_get(data, "budget"), "allowed"));
    CK("zero-card", strstr(card, "TIER 0") && strstr(card, "T0->T1") &&
                        strstr(card, "0/3") && strstr(card, "Pause: running"));
    CK("zero-ascii", ascii_text(card));
    CK("zero-nowrite", absent(dir));
    finish(&reply, &in);
}
static int pause_once(const char *dir, int immediate, const char *reason,
                      struct zcl_command_reply *reply)
{
    struct json_value in;
    int ok;
    obj(&in);
    ok = json_push_kv_str(&in, "state_dir", dir) &&
         json_push_kv_bool(&in, "immediate", immediate != 0) &&
         (!reason || json_push_kv_str(&in, "reason", reason));
    if (!ok) {
        json_free(&in);
        zcl_command_reply_init(reply, NULL);
        return 0;
    }
    call(zcl_native_handle_fleet_contrib_pause, &in, reply);
    json_free(&in);
    return passed(reply);
}
static int me_dir(const char *dir, struct zcl_command_reply *reply)
{
    struct json_value in;
    obj(&in);
    if (!json_push_kv_str(&in, "state_dir", dir)) {
        json_free(&in);
        zcl_command_reply_init(reply, NULL);
        return 0;
    }
    call(zcl_native_handle_fleet_contrib_me, &in, reply);
    json_free(&in);
    return passed(reply);
}
static int resume_dir(const char *dir, struct zcl_command_reply *reply)
{
    struct json_value in;
    obj(&in);
    if (!json_push_kv_str(&in, "state_dir", dir)) {
        json_free(&in);
        zcl_command_reply_init(reply, NULL);
        return 0;
    }
    call(zcl_native_handle_fleet_contrib_resume, &in, reply);
    json_free(&in);
    return passed(reply);
}
static void case_pause_link(const char *dir, const char *path)
{
    struct zcl_command_reply reply;
    struct json_value in;
    unlink(path);
    CK("link", symlink("missing", path) == 0 && is_link(path));
    obj(&in);
    json_push_kv_str(&in, "state_dir", dir);
    call(zcl_native_handle_fleet_contrib_pause, &in, &reply);
    CK("link-fail", failed(&reply) && is_link(path));
    finish(&reply, &in);
    unlink(path);
}
static void case_pause(void)
{
    char dir[64], path[96];
    struct zcl_command_reply reply;
    const char *card;
    CK("pause-dir", tmpdir(dir, sizeof dir) &&
                        join2(path, sizeof path, dir, "pause.sentinel"));
    CK("pause-drain", pause_once(dir, 0, NULL, &reply));
    CK("pause-json", passed(&reply) && jbool(&reply.data, "paused") &&
                         !jbool(&reply.data, "immediate") &&
                         strcmp(jstr(&reply.data, "reason"), "operator_pause") == 0 &&
                         strcmp(jstr(&reply.data, "schema"), "zcl.contrib_pause.v1") == 0);
    zcl_command_reply_free(&reply);
    CK("pause-mode", mode0600(path));
    CK("pause-me", me_dir(dir, &reply));
    card = jstr(&reply.data, "scorecard_ascii");
    CK("pause-seen", jbool(&reply.data, "paused") &&
                         strcmp(jstr(&reply.data, "status"), "paused") == 0 &&
                         strcmp(jstr(&reply.data, "pause_reason"), "operator_pause") == 0 &&
                         strstr(card, "Pause: paused reason=operator_pause") != NULL);
    zcl_command_reply_free(&reply);
    CK("resume", resume_dir(dir, &reply));
    CK("resume-json", passed(&reply) && !jbool(&reply.data, "paused") &&
                          strcmp(jstr(&reply.data, "schema"), "zcl.contrib_resume.v1") == 0);
    zcl_command_reply_free(&reply);
    CK("resume-gone", absent(path));
    CK("resume-me", me_dir(dir, &reply));
    CK("resume-clear", passed(&reply) && !jbool(&reply.data, "paused") &&
                           strstr(jstr(&reply.data, "scorecard_ascii"), "Pause: running"));
    zcl_command_reply_free(&reply);
    CK("pause-now", pause_once(dir, 1, "hold", &reply));
    CK("pause-imm", jbool(&reply.data, "immediate") &&
                        strcmp(jstr(&reply.data, "reason"), "hold") == 0);
    zcl_command_reply_free(&reply);
    case_pause_link(dir, path);
}
static int verdict_add(char *dst, size_t cap, const char *key, const char *handle,
                       char mark, int n)
{
    char sha[41], line[512];
    int wrote;
    size_t used = strlen(dst);
    memset(sha, mark, 40);
    sha[39] = (char)('0' + n);
    sha[40] = '\0';
    wrote = snprintf(line, sizeof line,
                     "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
                     "\"contributor_key\":\"%s\",\"handle\":\"%s\",\"card_id\":\"card-%c%d\","
                     "\"area\":\"cli-ux\",\"landed_commit\":\"%s\",\"landed_at\":1700000000,"
                     "\"attempt\":1,\"turnaround_s\":3,\"assertions_added\":1,"
                     "\"defects_resolved\":0,\"commons_repros\":0}\n",
                     key, handle, mark, n, sha);
    if (wrote < 0 || (size_t)wrote >= sizeof line || used + (size_t)wrote >= cap)
        return 0;
    memcpy(dst + used, line, (size_t)wrote + 1);
    return 1;
}
static void case_rank(void)
{
    char dir[64], tel[96], verd[96], cfg[96], key_a[65], key_b[65], body[4096];
    struct json_value in;
    struct zcl_command_reply reply;
    const struct json_value *data, *budget;
    int64_t now = (int64_t)time(NULL);
    int i;
    const char *overlay =
        "{\"max_jobs_per_day\":24,\"max_tokens_per_day\":1000,"
        "\"max_driver_minutes_per_day\":240,\"max_submissions_per_hour\":8,"
        "\"circuit_breaker_fails\":5}\n";
    memset(body, 0, sizeof body);
    key_fill(key_a, 'a');
    key_fill(key_b, 'b');
    CK("rank-dir", tmpdir(dir, sizeof dir));
    CK("rank-paths", join2(tel, sizeof tel, dir, "telemetry.jsonl") &&
                         join2(verd, sizeof verd, dir, "verdicts.jsonl") &&
                         join2(cfg, sizeof cfg, dir, "contrib-worker.json"));
    CK("rank-old", add_ev(tel, now - 90000, "landed", 1000));
    CK("rank-new", add_ev(tel, now - 30, "landed", 10) &&
                       add_ev(tel, now - 10, "landed", 15));
    for (i = 1; i <= 3; i++)
        CK("rank-a", verdict_add(body, sizeof body, key_a, "ada", 'a', i));
    for (i = 1; i <= 4; i++)
        CK("rank-b", verdict_add(body, sizeof body, key_b, "bea", 'b', i));
    CK("rank-files", write_text(verd, body) && write_text(cfg, overlay));
    obj(&in);
    CK("rank-in", json_push_kv_str(&in, "state_dir", dir) &&
                      json_push_kv_str(&in, "verdicts_file", verd) &&
                      json_push_kv_str(&in, "config", cfg) &&
                      json_push_kv_str(&in, "key", key_a) &&
                      json_push_kv_str(&in, "handle", "ada"));
    call(zcl_native_handle_fleet_contrib_me, &in, &reply);
    data = &reply.data;
    budget = json_get(data, "budget");
    CK("rank-ok", passed(&reply));
    CK("rank-jobs", jint(data, "jobs_24h") == 2 && jint(data, "tokens_24h") == 25);
    CK("rank-land", jint(data, "landed_commits") == 3 && jint(data, "tier") == 1 &&
                        jint(data, "rank") == 2);
    CK("rank-budget", jbool(budget, "allowed") && strcmp(jstr(data, "status"), "ok") == 0);
    CK("rank-card", strstr(jstr(data, "scorecard_ascii"), "TIER 1") != NULL);
    finish(&reply, &in);
}
static void case_refuse(void)
{
    char dir[64], tel[96], pause[96];
    struct json_value in;
    struct zcl_command_reply reply;
    CK("ref-dir", tmpdir(dir, sizeof dir) &&
                      join2(tel, sizeof tel, dir, "telemetry.jsonl") &&
                      join2(pause, sizeof pause, dir, "pause.sentinel"));
    obj(&in);
    CK("ref-key-in", json_push_kv_str(&in, "state_dir", dir) &&
                         json_push_kv_str(&in, "key", "abcd"));
    call(zcl_native_handle_fleet_contrib_me, &in, &reply);
    CK("ref-key", failed(&reply) && strstr(reply.error.message, "hex") != NULL);
    CK("ref-nowrite", absent(tel));
    finish(&reply, &in);
    obj(&in);
    CK("ref-dot-in", json_push_kv_str(&in, "state_dir", "../ccli_escape"));
    call(zcl_native_handle_fleet_contrib_me, &in, &reply);
    CK("ref-dot", failed(&reply) && strstr(reply.error.message, "..") != NULL);
    CK("ref-absent", absent("../ccli_escape"));
    finish(&reply, &in);
    obj(&in);
    CK("ref-reason", json_push_kv_str(&in, "state_dir", dir) &&
                         json_push_kv_str(&in, "reason",
                                          "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                                          "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));
    call(zcl_native_handle_fleet_contrib_pause, &in, &reply);
    CK("ref-long", failed(&reply) && strstr(reply.error.message, "63") != NULL);
    CK("ref-nopause", absent(pause) && absent(tel) && absent("../ccli_escape"));
    finish(&reply, &in);
}
static void wire_found(const struct zcl_command_spec *a, const struct zcl_command_spec *b,
                       const struct zcl_command_spec *c, const struct zcl_command_spec *d)
{ CK("wire-found", a && b && c && d); }
static void wire_read(const struct zcl_command_spec *p, const struct zcl_command_spec *m)
{
    CK("wire-read", p && m && p->effect == ZCL_COMMAND_EFFECT_READ &&
                        m->effect == ZCL_COMMAND_EFFECT_READ);
    CK("wire-keys", p && m && p->input_keys && m->input_keys &&
                        !strstr(p->input_keys, "datadir") && !strstr(m->input_keys, "datadir"));
}
static void wire_mut(const struct zcl_command_spec *pause, const struct zcl_command_spec *resume,
                     const struct zcl_command_spec *probe, const struct zcl_command_spec *me)
{
    CK("wire-mut", pause && resume && pause->effect == ZCL_COMMAND_EFFECT_MUTATE &&
                       resume->effect == ZCL_COMMAND_EFFECT_MUTATE);
    CK("wire-bool", probe && pause &&
                        zcl_command_registry_input_key_is_boolean(probe, "versions") &&
                        zcl_command_registry_input_key_is_boolean(pause, "immediate"));
    CK("wire-str", me && !zcl_command_registry_input_key_is_boolean(me, "state_dir"));
}
static void case_wire(void)
{
    const struct zcl_command_registry *cat = zcl_command_catalog();
    const struct zcl_command_spec *probe, *me, *pause, *resume;
    probe = zcl_command_registry_find(cat, "fleet.contrib.probe", NULL);
    me = zcl_command_registry_find(cat, "fleet.contrib.me", NULL);
    pause = zcl_command_registry_find(cat, "fleet.contrib.pause", NULL);
    resume = zcl_command_registry_find(cat, "fleet.contrib.resume", NULL);
    wire_found(probe, me, pause, resume);
    wire_read(probe, me);
    wire_mut(pause, resume, probe, me);
}
int contrib_cli_cases(void)
{
    g_fail = 0;
    case_probe();
    case_zero();
    case_pause();
    case_rank();
    case_refuse();
    case_wire();
    if (g_fail) printf("contrib_cli: FAIL (%d)\n", g_fail);
    else printf("contrib_cli: OK (0)\n");
    return g_fail;
}
