/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove contributor stats ingestion, tiers, ranking, and the stats command. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"
#include "command/native_command.h"
#include "command/native_contrib_stats.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
static char t_raw[73728];
static int t_jsonl(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    struct t_ev a1 = t_ev('a', "ada", "crypto-tests", 1, 1700000000LL, 1, 100);
    struct t_ev a2 = t_ev('a', "ada", "cli-ux", 2, 1700604800LL, 1, 40);
    struct t_ev dup, bob, repair, rejected, bad;
    const struct zcl_contrib_stats_row *b;
    TEST_CASE("jsonl ingestion dedupes commits and skips malformed lines") {
        ASSERT(ledger);
        a1.assertions = 4; a1.defects = 1; a1.warnings = -2; a1.warn_on = 1; a1.upper_key = 1;
        a2.assertions = 1; a2.repros = 1; a2.warnings = 5; a2.warn_on = 1; a2.upper_key = 1;
        dup = a1; dup.assertions = 99;
        bob = t_ev('b', "bob", "rest-api", 3, 1700000000LL, 2, 5);
        repair = t_ev('c', "cy", "cli-ux", 4, 1700000000LL, 1, 1);
        repair.status = "needs_repair";
        rejected = t_ev('c', "cy", "cli-ux", 5, 1700000000LL, 1, 1);
        rejected.status = "rejected";
        bad = t_ev('d', "dee", "not-an-area", 6, 1700000000LL, 1, 1);
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &a1) && t_json(csf_text, sizeof csf_text, &a2));
        ASSERT(t_json(csf_text, sizeof csf_text, &dup) && t_json(csf_text, sizeof csf_text, &bob));
        ASSERT(t_add(csf_text, sizeof csf_text, "\n"));
        ASSERT(t_json(csf_text, sizeof csf_text, &repair) && t_json(csf_text, sizeof csf_text, &rejected));
        ASSERT(t_add(csf_text, sizeof csf_text, "not-json\n") && t_json(csf_text, sizeof csf_text, &bad));
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text)));
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->skipped_invalid, 2);
        ASSERT_EQ(ledger->event_count, 3);
        ASSERT_EQ(ledger->row_count, 2);
        ASSERT(t_ada(t_row(ledger, 'a')));
        b = t_row(ledger, 'b');
        ASSERT(b && b->landed_slices == 1 && b->first_try_lands == 0 && b->first_try_pct == 0);
    } TEST_END
    free(ledger);
    return failures;
}
static int t_git_case(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *jsonl = t_ledger();
    struct zcl_contrib_stats_ledger *git = t_ledger();
    struct t_ev one = t_ev('a', "ada", "crypto-tests", 10, 1700000000LL, 1, 100);
    struct t_ev two = t_ev('b', NULL, "cli-ux", 20, 1700001000LL, 2, 50);
    const struct zcl_contrib_stats_row *ja, *ga, *jb, *jbp;
    TEST_CASE("git trailers match jsonl extraction") {
        ASSERT(jsonl && git);
        one.assertions = 4; one.defects = 1; one.repros = 2; two.card = "card-2";
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &one) && t_json(csf_text, sizeof csf_text, &two));
        ASSERT(zcl_contrib_stats_ingest_jsonl(jsonl, csf_text, strlen(csf_text)));
        ASSERT(zcl_contrib_stats_finalize(jsonl));
        csf_text[0] = '\0';
        ASSERT(t_git(csf_text, sizeof csf_text, &one, 1) && t_git(csf_text, sizeof csf_text, &two, 0));
        ASSERT(zcl_contrib_stats_ingest_git_trailers(git, csf_text, strlen(csf_text)));
        ASSERT(zcl_contrib_stats_finalize(git));
        ja = t_row(jsonl, 'a'); ga = t_row(git, 'a');
        jbp = t_row(jsonl, 'b'); jb = t_row(git, 'b');
        ASSERT(ja && ga && jbp && jb);
        ASSERT(t_eq_id(ja, ga) && t_eq_num(ja, ga));
        ASSERT(t_eq_id(jbp, jb) && t_eq_num(jbp, jb));
        ASSERT_STR_EQ(jb->display_name, "bbbbbbbb@bbbbbbbb");
        ASSERT_EQ(git->skipped_invalid, 0);
        ASSERT_EQ(jb->warnings_delta, 0);
    } TEST_END
    free(jsonl);
    free(git);
    return failures;
}
static int t_tiers(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    const struct zcl_contrib_stats_row *row;
    TEST_CASE("tier boundaries") {
        ASSERT(ledger);
        ASSERT(t_many(ledger, 'a', 2, 2, 1, 1000));
        ASSERT(t_many(ledger, 'b', 3, 3, 1, 2000));
        ASSERT(t_many(ledger, 'c', 15, 12, 2, 3000));
        ASSERT(t_many(ledger, 'd', 15, 15, 1, 4000));
        ASSERT(t_many(ledger, 'e', 15, 11, 2, 5000));
        ASSERT(zcl_contrib_stats_finalize(ledger));
        row = t_row(ledger, 'a');
        ASSERT(row && row->tier == 0 && row->landed_slices == 2);
        row = t_row(ledger, 'b');
        ASSERT(row && row->tier == 1 && row->landed_slices == 3);
        row = t_row(ledger, 'c');
        ASSERT(row && row->tier == 2 && row->distinct_areas == 2 && row->first_try_pct == 80);
        ASSERT_STR_EQ(zcl_contrib_stats_tier_name(row->tier), "Trusted Builder");
        row = t_row(ledger, 'd');
        ASSERT(row && row->tier == 1 && row->distinct_areas == 1 && row->first_try_pct == 100);
        row = t_row(ledger, 'e');
        ASSERT(row && row->tier == 1 && row->distinct_areas == 2 && row->first_try_pct == 73);
    } TEST_END
    free(ledger);
    return failures;
}
static int t_median(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    TEST_CASE("median and deterministic tie break") {
        ASSERT(ledger);
        csf_text[0] = '\0';
        ASSERT(t_one('d', "d", 100, 40, 1, 1) && t_one('d', "d", 101, 10, 1, 1));
        ASSERT(t_one('d', "d", 102, 30, 1, 1) && t_one('d', "d", 103, 20, 1, 1));
        ASSERT(t_one('c', "c", 110, 100, 1, 1) && t_one('c', "c", 111, 10, 1, 1));
        ASSERT(t_one('c', "c", 112, 30, 1, 1));
        ASSERT(t_one('a', "a", 120, 10, 1, 5) && t_one('a', "a", 121, 10, 1, 5));
        ASSERT(t_one('b', "b", 130, 10, 1, 5) && t_one('b', "b", 131, 10, 1, 5));
        ASSERT(t_one('0', "z0", 140, 10, 1, 10) && t_one('0', "z0", 141, 10, 2, 0));
        ASSERT(t_one('f', "f", 150, 10, 1, 1) && t_one('f', "f", 151, 10, 1, 0));
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text)));
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->row_count, 6);
        ASSERT_EQ(ledger->rows[0].contributor_key[0], 'd');
        ASSERT_EQ(ledger->rows[0].median_turnaround_s, 25);
        ASSERT_EQ(ledger->rows[1].contributor_key[0], 'c');
        ASSERT_EQ(ledger->rows[1].median_turnaround_s, 30);
        ASSERT_EQ(ledger->rows[2].contributor_key[0], 'a');
        ASSERT_EQ(ledger->rows[3].contributor_key[0], 'b');
        ASSERT_EQ(ledger->rows[4].contributor_key[0], '0');
        ASSERT_EQ(ledger->rows[4].first_try_pct, 50);
        ASSERT_EQ(ledger->rows[5].contributor_key[0], 'f');
    } TEST_END
    free(ledger);
    return failures;
}
static bool t_exec(const char *command, const struct json_value *input,
                   struct json_value *out)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, command, NULL);
    struct zcl_command_context context = {
        .registry = catalog,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_INVALID;
    size_t len;
    json_free(out);
    json_init(out);
    if (!spec) return false;
    len = zcl_command_registry_execute_json(
        catalog, spec, &context, input, false, command, "normal",
        0, 0, NULL, t_raw, sizeof t_raw, &exit_code);
    if (len == 0 || len >= sizeof t_raw) return false;
    return json_read(out, t_raw, len);
}
static bool t_input(struct json_value *in, const char *path, const char *handle,
                    const char *key, int limit, int with_limit)
{
    json_free(in);
    json_init(in);
    json_set_object(in);
    if (path && !json_push_kv_str(in, "verdicts_file", path)) return false;
    if (handle && !json_push_kv_str(in, "handle", handle)) return false;
    if (key && !json_push_kv_str(in, "key", key)) return false;
    if (with_limit && !json_push_kv_int(in, "limit", limit)) return false;
    return true;
}
static bool t_run(struct json_value *in, struct json_value *ans, const char *path,
                  const char *handle, const char *key, int limit, int with_limit)
{
    return t_input(in, path, handle, key, limit, with_limit) &&
           t_exec("fleet.contrib.stats", in, ans);
}
static bool t_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n = strlen(text);
    bool ok;
    if (!fp) return false;
    ok = fwrite(text, 1, n, fp) == n;
    fclose(fp);
    return ok;
}
static int64_t t_num(const struct json_value *ans, const char *key)
{
    return json_get_int(json_get(json_get(ans, "data"), key));
}
static int t_narr(const struct json_value *ans)
{
    const struct json_value *arr = json_get(json_get(ans, "data"), "contributors");
    if (!arr || arr->type != JSON_ARR) return -1;
    return (int)arr->num_children;
}
static void t_copy(char *dst, size_t cap, const char *src)
{
    snprintf(dst, cap, "%s", src ? src : "");
}
static const char *t_code(const struct json_value *ans)
{
    return json_get_str(json_get(json_get(ans, "error"), "code"));
}
static const char *t_ckey(const struct json_value *ans)
{
    const struct json_value *arr = json_get(json_get(ans, "data"), "contributors");
    const char *key;
    if (!arr || arr->num_children == 0) return "";
    key = json_get_str(json_get(json_at(arr, 0), "contributor_key"));
    return key ? key : "";
}
static int t_xdg_put(const char *val)
{
#ifdef _WIN32
    return _putenv_s("XDG_STATE_HOME", val ? val : "");
#else
    if (!val || !val[0]) return unsetenv("XDG_STATE_HOME");
    return setenv("XDG_STATE_HOME", val, 1);
#endif
}
static int t_xdg_begin(char *saved, size_t cap, const char *dir)
{
    const char *old = getenv("XDG_STATE_HOME");
    saved[0] = '\0';
    if (old && old[0]) snprintf(saved, cap, "%s", old);
    return t_xdg_put(dir);
}
static void t_xdg_end(const char *saved)
{
    (void)t_xdg_put(saved[0] ? saved : NULL);
}
static int t_command(void)
{
    int failures = 0;
    struct json_value in, ans;
    char dir[512], file[640], saved[4096], key[80];
    struct t_ev ada = t_ev('a', "ada", "crypto-tests", 70, 1700000000LL, 1, 10);
    struct t_ev bob = t_ev('b', "bob", "cli-ux", 71, 1700000000LL, 1, 10);
    int env_rc, empty_narr = 0;
    int64_t empty_n = 0;
    bool empty_ok = false, empty_passed = false;
    json_init(&in);
    json_init(&ans);
    TEST_CASE("command filters, missing file, and empty default") {
        const struct zcl_command_registry *catalog = zcl_command_catalog();
        bool was = false;
        const struct zcl_command_spec *full =
            zcl_command_registry_find(catalog, "fleet.contrib.stats", NULL);
        const struct zcl_command_spec *alias =
            zcl_command_registry_find(catalog, "contrib.stats", &was);
        ASSERT(full && alias && full == alias && was);
        ASSERT_STR_EQ(full->output_schema, "zcl.contrib_stats.v1");
        ASSERT_EQ(full->budget_bytes, 65536);
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_stats"));
        snprintf(file, sizeof file, "%s/verdicts.jsonl", dir);
        ada.assertions = 4; bob.assertions = 6;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &ada) && t_json(csf_text, sizeof csf_text, &bob));
        ASSERT(t_write(file, csf_text));
        ASSERT(t_run(&in, &ans, file, NULL, NULL, 1, 1));
        ASSERT(json_get_bool(json_get(&ans, "ok")));
        ASSERT_EQ(t_num(&ans, "total_contributors"), 2);
        ASSERT_EQ(t_num(&ans, "total_landed"), 2);
        ASSERT_EQ(t_num(&ans, "total_assertions"), 10);
        ASSERT_EQ(t_narr(&ans), 1);
        t_copy(key, sizeof key, t_ckey(&ans));
        ASSERT(t_is_key(key, 'b'));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&ans, "data"), "schema")),
                      "zcl.contrib_stats.v1");
        ASSERT(t_run(&in, &ans, file, "ada", NULL, 0, 0));
        ASSERT_EQ(t_num(&ans, "total_contributors"), 1);
        ASSERT_EQ(t_num(&ans, "total_assertions"), 4);
        ASSERT(t_run(&in, &ans, file, NULL, "BBBBBBBB", 0, 0));
        t_copy(key, sizeof key, t_ckey(&ans));
        ASSERT(t_is_key(key, 'b'));
        ASSERT_EQ(t_num(&ans, "total_contributors"), 1);
        snprintf(file, sizeof file, "%s/missing.jsonl", dir);
        ASSERT(t_run(&in, &ans, file, NULL, NULL, 0, 0));
        ASSERT(!json_get_bool(json_get(&ans, "ok")));
        ASSERT_STR_EQ(t_code(&ans), "CONTRIB_STATS_UNREADABLE");
        snprintf(file, sizeof file, "%s/verdicts.jsonl", dir);
        ASSERT(t_run(&in, &ans, file, NULL, "zzzzzzzz", 0, 0));
        ASSERT_STR_EQ(t_code(&ans), "CONTRIB_STATS_BAD_FILTER");
        env_rc = t_xdg_begin(saved, sizeof saved, dir);
        empty_ok = t_input(&in, NULL, NULL, NULL, 0, 0) &&
                   t_exec("fleet.contrib.stats", &in, &ans);
        if (empty_ok) {
            empty_passed = json_get_bool(json_get(&ans, "ok"));
            empty_n = t_num(&ans, "total_contributors");
            empty_narr = t_narr(&ans);
        }
        t_xdg_end(saved);
        ASSERT_EQ(env_rc, 0);
        ASSERT(empty_ok && empty_passed);
        ASSERT_EQ(empty_n, 0);
        ASSERT_EQ(empty_narr, 0);
    } TEST_END
    json_free(&in);
    json_free(&ans);
    return failures;
}
static int t_table(void)
{
    int failures = 0;
    struct zcl_contrib_stats_row row;
    char out[2048], tiny[16];
    int i;
    TEST_CASE("ascii table sanitizes controls and honors the buffer") {
        memset(&row, 0, sizeof row);
        memcpy(row.display_name, "bad\n\001\177name", sizeof "bad\n\001\177name");
        row.tier = 2; row.landed_slices = 15; row.first_try_pct = 80;
        row.median_turnaround_s = 600; row.distinct_areas = 2;
        ASSERT(zcl_contrib_stats_format_table(&row, 1, out, sizeof out) < sizeof out);
        ASSERT(strstr(out, "RANK  CONTRIBUTOR       TIER  LANDED  1ST%  "
                           "ASSERT  DEFECTS  REPROS  MED_MIN  AREAS"));
        ASSERT(strstr(out, "Trusted Builder") && strstr(out, "bad...name") && strstr(out, "10"));
        for (i = 0; out[i]; i++) {
            unsigned char c = (unsigned char)out[i];
            ASSERT(c >= 0x20 || out[i] == '\n');
        }
        memset(tiny, 0x5a, sizeof tiny);
        zcl_contrib_stats_format_table(&row, 1, tiny, 0);
        ASSERT_EQ(tiny[0], 0x5a);
        memset(tiny, 0x5a, sizeof tiny);
        zcl_contrib_stats_format_table(&row, 1, tiny, 8);
        ASSERT_EQ(tiny[7], '\0');
        ASSERT_EQ(tiny[8], 0x5a);
    } TEST_END
    return failures;
}
static size_t t_nul_line(char *buf, size_t cap)
{
    struct t_ev ev = t_ev('a', "ada", "crypto-tests", 9, 1700000000LL, 1, 10);
    size_t n;
    ev.assertions = 1;
    buf[0] = '\0';
    if (!t_json(buf, cap, &ev)) return 0;
    n = strlen(buf);
    if (n < 2 || n + 1 >= cap || buf[n - 1] != '\n') return 0;
    buf[n - 1] = '\0';
    buf[n] = '\n';
    return n + 1;
}
static int t_nul(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    char buf[2048];
    size_t n;
    TEST_CASE("embedded NUL in a verdict line is rejected") {
        ASSERT(ledger);
        n = t_nul_line(buf, sizeof buf);
        ASSERT(n > 0);
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, buf, n));
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->skipped_invalid, 1);
        ASSERT_EQ(ledger->event_count, 0);
    } TEST_END
    free(ledger);
    return failures;
}
static void t_plant(struct zcl_contrib_stat_event *e, char c,
                    int64_t assertions, int64_t defects)
{
    memset(e, 0, sizeof *e);
    memset(e->contributor_key, c, 64);
    e->handle[0] = c;
    memcpy(e->card_id, "card-1", 7);
    memcpy(e->area, "crypto-tests", 13);
    memset(e->landed_commit, c, 40);
    e->attempt = 1;
    e->landed_at = 1700000000LL;
    e->turnaround_s = 10;
    e->assertions_added = assertions;
    e->defects_resolved = defects;
}
static int t_wide(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    struct t_ev big = t_ev('c', "cy", "cli-ux", 21, 1700000000LL, 1, 10);
    struct t_ev ok = t_ev('d', "dee", "cli-ux", 22, 1700000000LL, 1, 10);
    TEST_CASE("oversized metrics stay inside signed range") {
        ASSERT(ledger);
        big.assertions = 1000000001LL;
        ok.assertions = 1000000000LL;
        ok.warnings = -1000000000;
        ok.warn_on = 1;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &big));
        ASSERT(t_json(csf_text, sizeof csf_text, &ok));
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text)));
        t_plant(&ledger->events[ledger->event_count], 'b', INT64_MAX, INT64_MAX);
        ledger->events[ledger->event_count].landed_commit[0] = '1';
        ledger->event_count++;
        t_plant(&ledger->events[ledger->event_count], 'b', INT64_MAX, 0);
        ledger->events[ledger->event_count].landed_commit[0] = '2';
        ledger->event_count++;
        t_plant(&ledger->events[ledger->event_count], 'a', 1, 0);
        ledger->events[ledger->event_count].landed_commit[0] = '3';
        ledger->event_count++;
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->skipped_invalid, 1);
        ASSERT_EQ(ledger->total_assertions, INT64_MAX);
        ASSERT(t_is_key(ledger->rows[0].contributor_key, 'b'));
        ASSERT_EQ(ledger->rows[0].assertions_added, INT64_MAX);
        ASSERT_EQ(ledger->rows[0].defects_resolved, INT64_MAX);
        ASSERT_EQ(ledger->rows[0].landed_slices, 2);
        ASSERT_EQ(ledger->rows[1].assertions_added, 1000000000LL);
        ASSERT_EQ(ledger->rows[1].warnings_delta, -1000000000LL);
    } TEST_END
    free(ledger);
    return failures;
}
int test_contrib_stats(void)
{
    int failures = 0;
    extern int contrib_verify_cases(void);
    extern int contrib_stats_verify_cases(void);
    extern int contrib_stats_breakdown_cases(void);
    failures += t_jsonl();
    failures += t_git_case();
    failures += t_tiers();
    failures += t_median();
    failures += t_command();
    failures += t_table();
    failures += t_nul();
    failures += t_wide();
    failures += contrib_verify_cases();
    failures += contrib_stats_verify_cases();
    failures += contrib_stats_breakdown_cases();
    return failures;
}
