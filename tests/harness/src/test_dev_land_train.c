/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land acceptance tests: stacked-train landing.
 * Part of the test_dev_land group; shared fixtures live in
 * test/test_dev_land_common.h. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_dev_land_common.h"
#include "command/native_dev_land_observation.h"
#include "command/native_dev_land_internal.h"
#include <utime.h>

#if !defined(_WIN32)



/* The watcher checks every published main against an exact proof pair. */
struct dlx_tr_watch {
    const struct dlx_rig *rig;
    char proven[16][64];
    size_t nproven;
    char main_tip[64];
    int unproven;
};

static void dlx_tr_watch_beat(struct dlx_tr_watch *w)
{
    struct dlx_call c;
    char main_tip[64];
    if (!w || !w->rig)
        return;
    if (dlx_status_json(&c)) {
        const struct json_value *f = json_get(&c.reply.data, "in_flight");
        const char *local = f ? dlx_jstr(f, "local") : "";
        bool known = false;
        for (size_t i = 0; i < w->nproven; i++)
            known = known || strcmp(w->proven[i], local) == 0;
        if (local[0] && !known && w->nproven < 16)
            (void)snprintf(w->proven[w->nproven++], 64, "%s", local);
        dlx_end(&c);
    }
    if (!dlx_origin_main(w->rig, main_tip) ||
        strcmp(main_tip, w->main_tip) == 0)
        return;
    bool known = false;
    for (size_t i = 0; i < w->nproven; i++)
        known = known || strcmp(w->proven[i], main_tip) == 0;
    w->unproven += !known;
    (void)snprintf(w->main_tip, sizeof(w->main_tip), "%s", main_tip);
}

static bool dlx_tr_watch_start(struct dlx_tr_watch *w,
                               const struct dlx_rig *rig)
{
    memset(w, 0, sizeof(*w));
    w->rig = rig;
    return dlx_origin_main(rig, w->main_tip);
}

/* Drain at most cap beats, counting requested proofs and landed rows. */
static bool dlx_tr_drain(int cap, struct dlx_tr_watch *w, int *started,
                         int *landed, char *states, size_t states_cap)
{
    *started = 0;
    *landed = 0;
    states[0] = '\0';
    for (int i = 0; i < cap; i++) {
        struct dlx_call c;
        dlx_begin(&c, "step");
        bool ok = dlx_run(&c) && dlx_ok(&c);
        const char *s = ok ? dlx_str(&c, "state") : dlx_err_code(&c);
        size_t used = strlen(states);
        (void)snprintf(states + used, states_cap - used, "%s%s",
                       used ? "," : "", s);
        bool empty = strcmp(s, "empty") == 0;
        *started += strcmp(s, "started") == 0;
        *landed += strcmp(s, "landed") == 0;
        dlx_end(&c);
        dlx_tr_watch_beat(w);
        if (!ok)
            return false;
        if (empty)
            return true;
    }
    return false;
}

static bool dlx_tr_rig(struct dlx_rig *rig, const char *tag, const char *stub,
                       const char *b_path, char b[64], char c[64])
{
    if (!dlx_rig_make(rig, tag) ||
        !dlx_qp_branch(rig, "tr-b", b_path, "b\n", NULL, NULL, b) ||
        !dlx_qp_branch(rig, "tr-c", "c.txt", "c\n", NULL, NULL, c))
        return false;
    setenv("ZCL_LAND_PROOF_STUB", stub, 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    return dlx_qp_submit(rig, rig->tip, 1) && dlx_qp_submit(rig, b, 2) &&
           dlx_qp_submit(rig, c, 3);
}

static bool dlx_tr_beat(const char *state, int64_t members, int64_t attempt)
{
    struct dlx_call c;
    dlx_begin(&c, "step");
    bool ok = dlx_run(&c) && dlx_ok(&c) &&
              strcmp(dlx_str(&c, "state"), state) == 0 &&
              dlx_int(&c, "train_members") == (members ? members : -1) &&
              (attempt < 0 || dlx_int(&c, "attempt") == attempt);
    if (!ok)
        printf("[step state=%s train_members=%lld attempt=%lld code=%s "
               "detail=%s] ", dlx_str(&c, "state"),
               (long long)dlx_int(&c, "train_members"),
               (long long)dlx_int(&c, "attempt"), dlx_err_code(&c),
               dlx_str(&c, "detail"));
    dlx_end(&c);
    return ok;
}

/* The queued row `seq`: its attempt and train_intent ("" when unbound). */
static bool dlx_tr_queued(long long seq, int64_t *attempt, char *intent,
                          size_t cap)
{
    struct dlx_call c;
    bool found = false;
    if (!dlx_status_json(&c))
        return false;
    const struct json_value *rows = dlx_arr(&c, "queued");
    for (size_t i = 0; rows && i < rows->num_children; i++) {
        const struct json_value *r = &rows->children[i];
        if (json_get_int(json_get(r, "seq")) != seq)
            continue;
        *attempt = json_get_int(json_get(r, "attempt"));
        (void)snprintf(intent, cap, "%s", dlx_jstr(r, "train_intent"));
        found = true;
    }
    dlx_end(&c);
    return found;
}

static bool dlx_tr_inflight_intent(char *out, size_t cap)
{
    struct dlx_call c;
    if (!dlx_status_json(&c))
        return false;
    const struct json_value *f = json_get(&c.reply.data, "in_flight");
    (void)snprintf(out, cap, "%s", f ? dlx_jstr(f, "proof_intent") : "");
    dlx_end(&c);
    return out[0] != '\0';
}

/* The seqs the in-flight row's train carries, in status order. */
static size_t dlx_tr_members(int64_t out[], size_t cap)
{
    struct dlx_call c;
    size_t n = 0;
    if (!dlx_status_json(&c))
        return 0;
    const struct json_value *f = json_get(&c.reply.data, "in_flight");
    const struct json_value *m = f ? json_get(f, "train_members") : NULL;
    if (m && m->num_children <= cap)
        for (size_t i = 0; i < m->num_children; i++)
            out[n++] = json_get_int(&m->children[i]);
    dlx_end(&c);
    return n;
}

static bool dlx_tr_member_fields(const struct json_value *m,
                                 const struct json_value *f, bool member)
{
    const struct json_value *head = m ? json_get(m, "train_head_seq") : NULL;
    const struct json_value *phase = m ? json_get(m, "train_phase") : NULL;
    if (!member) return !head && !phase;
    return head && phase && json_get_int(head) == json_get_int(json_get(f, "seq")) &&
           strcmp(json_get_str(phase), dlx_jstr(f, "phase")) == 0 &&
           strstr(dlx_jstr(m, "hint"), "in_flight") != NULL;
}

static bool dlx_tr_mine(const char *tip, int64_t seq, bool member)
{
    struct dlx_call c;
    dlx_begin_status(&c);
    bool ok = tip ? json_push_kv_str(&c.input, "tip", tip)
                  : json_push_kv_int(&c.input, "seq", seq);
    ok = ok && dlx_run(&c) && dlx_ok(&c);
    const struct json_value *m = json_get(&c.reply.data, "mine");
    const struct json_value *f = json_get(&c.reply.data, "in_flight");
    ok = ok && m && f && json_get_int(json_get(m, "seq")) == seq &&
         strcmp(dlx_jstr(m, "where"), "queued") == 0 &&
         strcmp(dlx_jstr(m, "state"), "queued") == 0 &&
         dlx_tr_member_fields(m, f, member);
    dlx_end(&c);
    return ok;
}

/* The scalar value of key on the last matching ledger row. */
static bool dlx_tr_file_field(const char *file, long long seq, const char *key,
                              char *out, size_t cap)
{
    static char text[262144];
    char land[1200], path[1400], anchor[48], quoted[64];
    size_t len = 0;
    bool found = false;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/%s", land, file);
    if (!dlx_slurp(path, text, sizeof(text) - 1, &len))
        return false;
    text[len] = '\0';
    (void)snprintf(anchor, sizeof(anchor), "{\"seq\":%lld,", seq);
    (void)snprintf(quoted, sizeof(quoted), "\"%s\":", key);
    for (char *line = text; line && *line;) {
        char *end = strchr(line, '\n');
        if (end)
            *end = '\0';
        const char *at = strncmp(line, anchor, strlen(anchor)) == 0
                             ? strstr(line, quoted) : NULL;
        if (at) {
            at += strlen(quoted);
            size_t n = *at == '"' ? strcspn(++at, "\"") : strspn(at, "0123456789");
            found = n > 0 && n < cap;
            if (found)
                (void)snprintf(out, cap, "%.*s", (int)n, at);
        }
        line = end ? end + 1 : NULL;
    }
    return found;
}

static bool dlx_tr_outcome_field(long long seq, const char *key, char *out,
                                 size_t cap)
{
    return dlx_tr_file_field("outcomes.jsonl", seq, key, out, cap);
}

/* origin main holds `path`. */
static bool dlx_tr_main_has(const struct dlx_rig *rig, const char *path)
{
    char spec[128];
    (void)snprintf(spec, sizeof(spec), "main:%s", path);
    const char *args[] = { "cat-file", "-e", spec, NULL };
    return dlx_git(rig->bare, args) == 0;
}

/* All three rows landed and share one pushed tip when one_push is set. */
static bool dlx_tr_all_landed(const struct dlx_rig *rig, bool one_push)
{
    char main_tip[64], state[32] = "", pushed[64] = "";
    if (!dlx_origin_main(rig, main_tip))
        return false;
    for (long long seq = 1; seq <= 3; seq++) {
        if (!dlx_tr_outcome_field(seq, "state", state, sizeof(state)) ||
            strcmp(state, "landed") != 0 ||
            !dlx_tr_outcome_field(seq, "tip_pushed", pushed, sizeof(pushed)) ||
            (one_push && strcmp(pushed, main_tip) != 0)) {
            printf("[seq=%lld state=%s pushed=%s main=%s] ", seq, state,
                   pushed, main_tip);
            return false;
        }
    }
    return dlx_tr_main_has(rig, "change.txt") &&
           dlx_tr_main_has(rig, "b.txt") && dlx_tr_main_has(rig, "c.txt");
}

/* Count proofs and time a three-row queue while tracking published tips. */
static bool dlx_tr_measure(const char *tag, const char *width, int *proofs,
                           struct dlx_rig *rig)
{
    char b[64], c[64], states[256], rig_tag[64];
    struct dlx_tr_watch w;
    int landed = 0;
    (void)snprintf(rig_tag, sizeof(rig_tag), "%s_rig", tag);
    if (!dlx_tr_rig(rig, rig_tag, "pass", "b.txt", b, c) ||
        !dlx_tr_watch_start(&w, rig))
        return false;
    if (width)
        setenv("ZCL_LAND_TRAIN_WIDTH", width, 1);
    int64_t started = platform_time_monotonic_us();
    bool ok = dlx_tr_drain(12, &w, proofs, &landed, states, sizeof(states));
    long long ms = (long long)((platform_time_monotonic_us() - started) / 1000);
    printf("[measure width=%s rows=3 proofs=%d landed=%d wall_ms=%lld "
           "unproven=%d beats=%s] ", width ? width : "off", *proofs, landed,
           ms, w.unproven, states);
    return ok && landed == 3 && w.unproven == 0 &&
           dlx_tr_all_landed(rig, *proofs == 1);
}

static bool dlx_tr_shared_pair(const struct dlx_rig *rig)
{
    char local[3][64], base[3][64], commit[3][64];
    for (long long seq = 1; seq <= 3; seq++) {
        size_t i = (size_t)seq - 1;
        const char *args[] = { "merge-base", "--is-ancestor", commit[i],
                               "main", NULL };
        if (!dlx_tr_outcome_field(seq, "local", local[i], sizeof(local[i])) ||
            !dlx_tr_outcome_field(seq, "base", base[i], sizeof(base[i])) ||
            !dlx_tr_outcome_field(seq, "train_commit", commit[i],
                                  sizeof(commit[i])) ||
            dlx_git(rig->bare, args) != 0) {
            printf("[seq=%lld local=%s commit=%s] ", seq, local[i],
                   commit[i]);
            return false;
        }
    }
    return strcmp(local[0], local[1]) == 0 && strcmp(local[1], local[2]) == 0 &&
           strcmp(base[0], base[1]) == 0 && strcmp(base[1], base[2]) == 0 &&
           strcmp(commit[0], commit[1]) != 0 &&
           strcmp(commit[1], commit[2]) != 0 &&
           strcmp(commit[0], commit[2]) != 0 &&
           strcmp(commit[2], local[2]) == 0;
}

static int test_dev_land_train_three_rows_one_proof(void)
{
    int failures = 0;
    TEST("land: a train of three rows lands all three from one exact proof") {
        struct dlx_rig rig;
        int proofs = 0;
        dlx_isolate("train_three");
        ASSERT(dlx_tr_measure("train_three", "3", &proofs, &rig));
        ASSERT_EQ(proofs, 1);
        ASSERT(dlx_tr_shared_pair(&rig));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_width_parse(void)
{
    int failures = 0;
    TEST("land: train width is a whole bounded decimal") {
        const struct { const char *text; size_t width; } cases[] = {
            {"24", 8}, {"16", 8}, {"2", 2}, {"8", 8}, {"9", 8},
            {"0", 1}, {"1", 1}, {"02", 1}, {"0002", 1}, {"", 1},
            {"25", 1}, {"99", 1}, {"16x", 1}, {" 16", 1}, {"16 ", 1},
            {"+2", 1}, {"-2", 1}, {"0x10", 1}, {"@", 1},
            {"99999999999999999999", 1}
        };
        dlx_isolate("train_width_parse");
        ASSERT_EQ(unsetenv("ZCL_LAND_TRAIN_BISECT"), 0);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ASSERT_EQ(setenv("ZCL_LAND_TRAIN_WIDTH", cases[i].text, 1), 0);
            ASSERT_EQ(dl_train_width(), cases[i].width);
        }
        ASSERT_EQ(unsetenv("ZCL_LAND_TRAIN_WIDTH"), 0);
        ASSERT_EQ(dl_train_width(), 1u);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_descriptor_width(void)
{
    int failures = 0;
    TEST("land: split descriptors refuse a twenty-fifth row") {
        struct dl_row row = {.seq = 1, .train_solo = 1};
        memset(row.tip, 'a', 40);
        int header = snprintf(row.train_group, sizeof(row.train_group), "1:%064u:", 0u);
        ASSERT(header > 0 && (size_t)header < sizeof(row.train_group));
        size_t used = (size_t)header;
        for (long long seq = 1; seq <= 25; seq++) {
            size_t left = sizeof(row.train_group) - used;
            int n = snprintf(row.train_group + used, left, "%s%lld=%s",
                             seq == 1 ? "" : ",", seq, row.tip);
            ASSERT(n > 0 && (size_t)n < left);
            used += (size_t)n;
            if (seq == 24) ASSERT(dl_train_group_valid(&row));
        }
        ASSERT(!dl_train_group_valid(&row));
        PASS();
    }
_test_next:;
    return failures;
}

static const long long dlx_wide_seq_base = 1000000000000000000LL;

static int dlx_tr_wide_seqs(struct dl_row *rows, size_t n, void *context)
{
    (void)context;
    /* Exercise persisted descriptors and member lists with 19-digit IDs. */
    for (size_t i = 0; i < n; i++) {
        rows[i].seq += dlx_wide_seq_base;
        rows[i].priority_seq = rows[i].seq;
    }
    return 1;
}

static bool dlx_tr_many_rows(struct dlx_rig *rig, const char *tag,
                             const char *stub, int count)
{
    char path[32], branch[32], tip[64];
    if (!dlx_rig_make(rig, tag)) return false;
    setenv("ZCL_LAND_PROOF_STUB", stub, 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    if (!dlx_qp_submit(rig, rig->tip, 1)) return false;
    for (int i = 2; i <= count; i++) {
        (void)snprintf(path, sizeof(path), "row%d.txt", i);
        (void)snprintf(branch, sizeof(branch), "many-%d", i);
        if (!dlx_qp_branch(rig, branch, path, "row\n", NULL, NULL, tip) ||
            !dlx_qp_submit(rig, tip, i)) return false;
    }
    struct dl_dirs dirs = {0};
    dlx_landdir(dirs.land, sizeof(dirs.land));
    return dl_rows_edit(&dirs, dlx_tr_wide_seqs, NULL);
}

static bool dlx_tr_width_outcomes(int count, int width, const char *intent)
{
    char state[32], recorded[176], actual[8];
    for (int i = 0; i < count; i++) {
        long long seq = dlx_wide_seq_base + i + 1;
        int remaining = count - i / width * width;
        if (!dlx_tr_outcome_field(seq, "state", state, sizeof(state)) || strcmp(state, "landed") ||
            !dlx_tr_outcome_field(seq, "proof_intent", recorded, sizeof(recorded)) ||
            (strcmp(recorded, intent) == 0) != (i < width) ||
            !dlx_tr_outcome_field(seq, "train_width", actual, sizeof(actual)) ||
            atoi(actual) != (remaining < width ? remaining : width)) return false;
    }
    return true;
}

static bool dlx_tr_width_case(const char *configured, int count, int width)
{
    struct dlx_rig rig;
    struct dlx_tr_watch w;
    char tag[64], rig_tag[72], states[512], intent[176];
    int64_t members[DL_TRAIN_MAX - 1];
    int proofs = 0, landed = 0;
    (void)snprintf(tag, sizeof(tag), "train_width_%s_%d", configured, count);
    (void)snprintf(rig_tag, sizeof(rig_tag), "%s_rig", tag);
    dlx_isolate(tag);
    if (!dlx_tr_many_rows(&rig, rig_tag, "pass", count) || !dlx_tr_watch_start(&w, &rig) ||
        setenv("ZCL_LAND_TRAIN_WIDTH", configured, 1) ||
        !dlx_tr_beat("started", width - 1, 1) ||
        !dlx_tr_inflight_intent(intent, sizeof(intent)) ||
        dlx_tr_members(members, DL_TRAIN_MAX - 1) != (size_t)(width - 1)) return false;
    for (int i = 0; i < width - 1; i++)
        if (members[i] != dlx_wide_seq_base + i + 2) return false;
    dlx_tr_watch_beat(&w);
    return dlx_tr_drain(32, &w, &proofs, &landed, states, sizeof(states)) &&
           proofs == (count - 1) / width && landed == count && !w.unproven &&
           dlx_tr_width_outcomes(count, width, intent);
}

static int test_dev_land_train_adaptive_width(void)
{
    int failures = 0;
    TEST("land: available rows start immediately and share a proof up to the bisect cap") {
        ASSERT_EQ(unsetenv("ZCL_LAND_TRAIN_BISECT"), 0);
        ASSERT(dlx_tr_width_case("8", 1, 1)); dlx_restore();
        ASSERT(dlx_tr_width_case("4", 5, 4)); dlx_restore();
        ASSERT(dlx_tr_width_case("8", 8, 8)); dlx_restore();
        ASSERT(dlx_tr_width_case("24", 9, 8)); dlx_restore();
        ASSERT_EQ(setenv("ZCL_LAND_TRAIN_BISECT", "0", 1), 0);
        ASSERT(dlx_tr_width_case("24", 25, 24));
        PASS();
    }
_test_next:;
    unsetenv("ZCL_LAND_TRAIN_BISECT");
    dlx_restore();
    return failures;
}

static int test_dev_land_train_default_off(void)
{
    int failures = 0;
    TEST("land: without ZCL_LAND_TRAIN_WIDTH every row pays its own proof") {
        struct dlx_rig rig;
        char none[64], above[32];
        int proofs = 0;
        dlx_isolate("train_off");
        ASSERT(dlx_tr_measure("train_off", NULL, &proofs, &rig));
        for (long long seq = 1; seq <= 3; seq++) {
            ASSERT(!dlx_tr_outcome_field(seq, "train_commit", none,
                                         sizeof(none)));
        }
        ASSERT_EQ(proofs, 3);
        dlx_restore();
        /* One above the limit is off, never clamped. */
        (void)snprintf(above, sizeof(above), "%d", DL_TRAIN_MAX + 1);
        dlx_isolate("train_above");
        ASSERT(dlx_tr_measure("train_above", above, &proofs, &rig));
        ASSERT_EQ(proofs, 3);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

extern unsigned zcl_dev_land_solo_preparations(void);
extern unsigned zcl_dev_land_train_preparations(void);
extern unsigned zcl_dev_land_deps_calls(void);
extern const char *zcl_dev_land_deps_source(void);
extern void zcl_dev_land_lint_helper_for_test(const char *);

static bool dlx_train_lint_script(char *helper, size_t cap, char *log, size_t logcap, bool red)
{
    char body[2600];
    if (snprintf(helper, cap, "%s/train-lint-helper", g_dlx_state) >= (int)cap ||
        snprintf(log, logcap, "%s/train-lint-calls", g_dlx_state) >= (int)logcap ||
        snprintf(body, sizeof(body), "#!/bin/sh\ngit -C \"$1\" rev-parse HEAD >> '%s' || exit 1\n%s\n", log,
                 red ? "(git -C \"$1\" cat-file -e HEAD:b.txt 2>/dev/null || "
                       "git -C \"$1\" cat-file -e HEAD:c.txt 2>/dev/null) && exit 1\nexit 0"
                     : "exit 0") >= (int)sizeof(body)) return false;
    if (!dlx_write(helper, body) || chmod(helper, 0700) != 0) return false;
    zcl_dev_land_lint_helper_for_test(helper); return true;
}

static bool dlx_train_lint_once(const char *log, const char *source)
{
    char text[160], expected[100]; size_t n = 0;
    if (!dlx_slurp(log, text, sizeof(text) - 1, &n)) return false;
    text[n] = '\0';
    (void)snprintf(expected, sizeof(expected), "%s\n", source);
    return strcmp(text, expected) == 0;
}

static bool dlx_train_lint_fallback(const char *log, const char *source)
{
    char text[512], tail[100]; size_t n = 0;
    if (!dlx_slurp(log, text, sizeof(text) - 1, &n)) return false;
    text[n] = '\0';
    (void)snprintf(tail, sizeof(tail), "%s\n", source);
    char *first = strchr(text, '\n');
    return first && (size_t)(first - text) == strlen(source) &&
           strncmp(text, source, strlen(source)) != 0 && n >= strlen(tail) &&
           strcmp(text + n - strlen(tail), tail) == 0;
}

static int test_dev_land_train_conflict_skipped(void)
{
    int failures = 0;
    TEST("land: a train skips a row that conflicts with the stacked tip") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char b[64], c[64], intent[200], head[200], detail[512], states[256], helper[1200], lintlog[1200];
        int64_t attempt = 0, members[8];
        int proofs = 0, landed = 0;
        dlx_isolate("train_conflict");
        /* B adds change.txt too, with other bytes: it cannot stack on A. */
        ASSERT(dlx_tr_rig(&rig, "train_conflict_rig", "running", "change.txt",
                          b, c));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_train_lint_script(helper, sizeof(helper), lintlog, sizeof(lintlog), false));
        unsigned solo_before = zcl_dev_land_solo_preparations();
        unsigned train_before = zcl_dev_land_train_preparations();
        unsigned deps_before = zcl_dev_land_deps_calls();
        ASSERT(dlx_tr_beat("started", 1, 1));
        ASSERT_EQ(zcl_dev_land_solo_preparations(), solo_before);
        ASSERT_EQ(zcl_dev_land_train_preparations(), train_before + 1u);
        ASSERT_EQ(zcl_dev_land_deps_calls(), deps_before + 1u);
        char prepared[80];
        ASSERT(dlx_tr_file_field("queue.jsonl", 1, "local", prepared, sizeof(prepared)));
        ASSERT_STR_EQ(zcl_dev_land_deps_source(), prepared);
        ASSERT(dlx_train_lint_once(lintlog, prepared));
        zcl_dev_land_lint_helper_for_test(NULL);
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_inflight_intent(head, sizeof(head)));
        ASSERT_EQ(dlx_tr_members(members, 8), 1u);
        ASSERT_EQ(members[0], 3);
        ASSERT(dlx_tr_mine(NULL, 3, true));
        ASSERT(dlx_tr_mine(c, 3, true));
        ASSERT(dlx_tr_mine(NULL, 2, false));
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)));
        ASSERT_EQ(attempt, 1);
        ASSERT_STR_EQ(intent, "");
        ASSERT(dlx_tr_queued(3, &attempt, intent, sizeof(intent)));
        ASSERT_STR_EQ(intent, head);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_drain(8, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 0);
        ASSERT_EQ(landed, 2);
        ASSERT_EQ(w.unproven, 0);
        ASSERT(dlx_qp_outcome(b, "conflict", detail, sizeof(detail)));
        ASSERT(dlx_tr_main_has(&rig, "c.txt"));
        PASS();
    }
_test_next:;
    zcl_dev_land_lint_helper_for_test(NULL);
    dlx_restore();
    return failures;
}

static int test_dev_land_train_red_falls_back_to_singles(void)
{
    int failures = 0;
    TEST("land: a red train fails nobody; every member proves alone and "
         "fails alone") {
        struct dlx_rig rig;
        char b[64], c[64], intent[200], before[64], after[64];
        int64_t attempt = 0;
        dlx_isolate("train_red");
        setenv("ZCL_LAND_TRAIN_BISECT", "0", 1);
        ASSERT(dlx_tr_rig(&rig, "train_red_rig", "fail", "b.txt", b, c));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        /* The stacked proof is red: the head is requeued, not failed. */
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        /* The members are released, unbound and still queued at attempt 1. */
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)));
        ASSERT_EQ(attempt, 1);
        ASSERT_STR_EQ(intent, "");
        ASSERT(dlx_tr_queued(3, &attempt, intent, sizeof(intent)));
        ASSERT_STR_EQ(intent, "");
        /* Marked rows never re-enter a train, even with width 3 and
         * joinable rows behind them: each starts alone, in queue order,
         * and each fails on its own proof. */
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_beat("failed", 0, 1));
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_beat("failed", 0, 1));
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_beat("failed", 0, 1));
        ASSERT(dlx_tr_beat("empty", 0, -1));
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT_STR_EQ(after, before);
        PASS();
    }
_test_next:;
    unsetenv("ZCL_LAND_TRAIN_BISECT");
    dlx_restore();
    return failures;
}

static int test_dev_land_train_red_bisects(void)
{
    int failures = 0;
    TEST("land: red train retries its first bounded half") {
        struct dlx_rig rig;
        char b[64], c[64];
        dlx_isolate("train_bisect_red");
        ASSERT(dlx_tr_rig(&rig, "train_bisect_red_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_beat("started", 1, 1));
        PASS();
    }
_test_next:;
    unsetenv("ZCL_LAND_TRAIN_BISECT");
    dlx_restore();
    return failures;
}

static bool dlx_train_failed_pair(char local[64], char base[64], const char *name)
{
    struct dlx_call call;
    char wt[1300], real_wt[PATH_MAX], dir[1200], script[1300], body[1024], why[256];
    if (!dlx_status_json(&call)) return false;
    const struct json_value *f = json_get(&call.reply.data, "in_flight");
    (void)snprintf(local, 64, "%s", f ? dlx_jstr(f, "local") : "");
    (void)snprintf(base, 64, "%s", f ? dlx_jstr(f, "base") : "");
    dlx_end(&call);
    dlx_land_wt(wt, sizeof(wt));
    dlx_landdir(dir, sizeof(dir));
    (void)snprintf(script, sizeof(script), "%s/train-proof-child.sh", dir);
    (void)snprintf(body, sizeof(body),
        "printf '%%s\\n' '==================== %s (FAIL, 3s) ====================' "
        "'FAIL at tests/harness/src/%s.c:42 (fixture assertion)' "
        "'SOME TESTS FAILED - 1/1 groups failed' 'Failed groups:' "
        "'  - %s: exit code=1 log=./test-tmp/failure.log'\nexit 1\n",
        name, name, name);
    const char *argv[] = { "/bin/sh", script, NULL };
    return local[0] && base[0] && realpath(wt, real_wt) &&
           dlx_write(script, body) &&
           zcl_dev_proof_test_settle_child(real_wt, local, base,
               ZCL_DEV_PROOF_TEST, argv, why, sizeof(why)) &&
           dlx_eq_str(why, "child_proof_failed_exit_1");
}

static int test_dev_land_train_failed_evidence(void)
{
    int failures = 0;
    TEST("land: each failed train pair retains its own bound proof evidence") {
        struct dlx_rig rig;
        char b[64], c[64], local1[64], base1[64], local2[64], base2[64];
        char dir[1200], path[1400], label1[200], label2[200], text[32768];
        size_t n = 0;
        dlx_isolate("train_pair_evidence");
        ASSERT(dlx_tr_rig(&rig, "train_pair_evidence_rig", "running", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_train_failed_pair(local1, base1, "test_train_first"));
        setenv("ZCL_LAND_PROOF_STUB", "status", 1);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        ASSERT(dlx_tr_beat("started", 1, 1));
        ASSERT(dlx_train_failed_pair(local2, base2, "test_train_second"));
        ASSERT(strcmp(local1, local2) != 0);
        ASSERT_STR_EQ(base1, base2);
        setenv("ZCL_LAND_PROOF_STUB", "status", 1);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        dlx_landdir(dir, sizeof(dir));
        (void)snprintf(path, sizeof(path), "%s/logs/land-1-a1.log", dir);
        ASSERT(dlx_slurp(path, text, sizeof(text) - 1, &n));
        text[n] = '\0';
        (void)snprintf(label1, sizeof(label1), "train proof evidence local=%s base=%s", local1, base1);
        (void)snprintf(label2, sizeof(label2), "train proof evidence local=%s base=%s", local2, base2);
        const char *first = strstr(text, label1), *second = strstr(text, label2);
        ASSERT(first && second && first < second);
        const char *first_failure = strstr(first, "FAIL at tests/harness/src/test_train_first.c:42");
        const char *second_failure = strstr(second, "FAIL at tests/harness/src/test_train_second.c:42");
        ASSERT(first_failure && first_failure < second && second_failure);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_split_cancel(void)
{
    int failures = 0;
    TEST("land: cancelling a released subgroup member leaves survivors solo") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], tip_c[64];
        dlx_isolate("train_split_cancel");
        ASSERT(dlx_tr_rig(&rig, "train_split_cancel_rig", "fail", "b.txt", b, tip_c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        dlx_begin(&c, "cancel");
        (void)json_push_kv_int(&c.input, "seq", 2);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        ASSERT(dlx_tr_beat("started", 0, 1));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* The simulated proof fails precisely when the candidate contains bad_path. */
static int dlx_tr_split_beat(struct dlx_tr_watch *w, const char *wt,
                             const char *bad_path, int *red, int *green)
{
    struct dlx_call c;
    const char *args[] = { "cat-file", "-e", bad_path, NULL };
    dlx_begin(&c, "step");
    bool ok = dlx_run(&c) && dlx_ok(&c), bad = false;
    if (ok && strcmp(dlx_str(&c, "state"), "started") == 0) {
        bad = dlx_git(wt, args) == 0;
        ok = setenv("ZCL_LAND_PROOF_STUB", bad ? "fail" : "pass", 1) == 0;
        *(bad ? red : green) += 1;
    }
    bool active = ok && strcmp(dlx_str(&c, "state"), "empty") != 0;
    dlx_end(&c);
    if (!bad) dlx_tr_watch_beat(w);
    return ok ? active : -1;
}

static bool dlx_tr_split_outcomes(const struct dlx_rig *rig, int bad)
{
    char path[32], outcome[32];
    for (int i = 1; i <= 8; i++) {
        (void)snprintf(path, sizeof(path), i == 1 ? "change.txt" : "row%d.txt", i);
        if (!dlx_tr_outcome_field(dlx_wide_seq_base + i, "state", outcome, sizeof(outcome)) ||
            strcmp(outcome, i == bad ? "failed" : "landed") ||
            dlx_tr_main_has(rig, path) != (i != bad)) return false;
    }
    return true;
}

static bool dlx_tr_split_eight_at(int bad)
{
    struct dlx_rig rig;
    struct dlx_tr_watch w;
    char tag[64], rig_tag[72], wt[1300], bad_path[32];
    int red = 1, green = 0;
    (void)snprintf(tag, sizeof(tag), "train_split_eight_%d", bad);
    (void)snprintf(rig_tag, sizeof(rig_tag), "%s_rig", tag);
    dlx_isolate(tag);
    dlx_land_wt(wt, sizeof(wt));
    if (!dlx_tr_many_rows(&rig, rig_tag, "fail", 8) || !dlx_tr_watch_start(&w, &rig) ||
        setenv("ZCL_LAND_TRAIN_WIDTH", "8", 1) || !dlx_tr_beat("started", 7, 1)) return false;
    (void)snprintf(bad_path, sizeof(bad_path), "HEAD:row%d.txt", bad);
    if (bad == 1) (void)snprintf(bad_path, sizeof(bad_path), "HEAD:change.txt");
    const char *args[] = { "cat-file", "-e", bad_path, NULL };
    if (dlx_git(wt, args) != 0) return false;
    int active = 1;
    for (int i = 0; i < 32 && active > 0; i++)
        active = dlx_tr_split_beat(&w, wt, bad_path, &red, &green);
    return !active && red == 4 && green == 3 && !w.unproven && dlx_tr_split_outcomes(&rig, bad) &&
        dlx_tr_outcome_field(dlx_wide_seq_base + 1, "log_path", wt, sizeof(wt)) &&
        dlx_qp_file_has(wt, "train: train_width=8 result=red");
}

static int test_dev_land_train_split_eight(void)
{
    int failures = 0;
    TEST("land: an eight-row train isolates a red member at the head, middle or tail") {
        ASSERT(dlx_tr_split_eight_at(1)); dlx_restore();
        ASSERT(dlx_tr_split_eight_at(4)); dlx_restore();
        ASSERT(dlx_tr_split_eight_at(8));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static bool dlx_tr_wide_halves(void)
{
    char first[DL_TRAIN_GROUP_CAP], second[DL_TRAIN_GROUP_CAP];
    char group[DL_TRAIN_GROUP_CAP];
    if (!dlx_tr_file_field("queue.jsonl", dlx_wide_seq_base + 1,
                           "train_group", first, sizeof(first)) ||
        !dlx_tr_file_field("queue.jsonl", dlx_wide_seq_base + 13,
                           "train_group", second, sizeof(second)) ||
        strcmp(first, second) == 0)
        return false;
    for (long long i = 1; i <= 24; i++) {
        if (!dlx_tr_file_field("queue.jsonl", dlx_wide_seq_base + i,
                               "train_group", group, sizeof(group)) ||
            strcmp(group, i <= 12 ? first : second) != 0)
            return false;
    }
    return true;
}

static int test_dev_land_train_split_twenty_four(void)
{
    int failures = 0;
    TEST("land: twenty-four red rows halve to a solo proof in five splits") {
        struct dlx_rig rig;
        const int64_t members[] = {23, 11, 5, 2, 1};
        char before[64], after[64], local[64], base[64];
        dlx_isolate("train_split_twenty_four");
        ASSERT(dlx_tr_many_rows(&rig, "train_split_twenty_four_rig", "running", 24));
        ASSERT(dlx_origin_main(&rig, before));
        ASSERT_EQ(setenv("ZCL_LAND_TRAIN_WIDTH", "24", 1), 0);
        ASSERT_EQ(setenv("ZCL_LAND_TRAIN_BISECT", "0", 1), 0);
        ASSERT(dlx_tr_beat("started", members[0], 1));
        /* A newer driver must still recover an exact legacy cohort. */
        ASSERT_EQ(unsetenv("ZCL_LAND_TRAIN_BISECT"), 0);
        ASSERT(dlx_train_failed_pair(local, base, "test_train_wide"));
        ASSERT_EQ(setenv("ZCL_LAND_PROOF_STUB", "status", 1), 0);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_wide_halves());
        ASSERT_EQ(setenv("ZCL_LAND_PROOF_STUB", "fail", 1), 0);
        for (size_t i = 1; i < sizeof(members) / sizeof(members[0]); i++) {
            ASSERT(dlx_tr_beat("started", members[i], 1));
            ASSERT(dlx_tr_beat("rebased", 0, 1));
        }
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT_STR_EQ(after, before);
        PASS();
    }
_test_next:;
    unsetenv("ZCL_LAND_TRAIN_BISECT");
    dlx_restore();
    return failures;
}

static int test_dev_land_train_split_crash(void)
{
    int failures = 0;
    TEST("land: a crash before or after split rewrite preserves exact retry") {
        struct dlx_rig rig;
        char b[64], c[64];
        int status = 0;
        dlx_isolate("train_split_crash");
        ASSERT(dlx_tr_rig(&rig, "train_split_crash_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        for (int i = 0; i < 2; i++) {
            pid_t child = fork();
            ASSERT(child >= 0);
            if (child == 0) {
                struct dlx_call cc;
                setenv(i ? "ZCL_LAND_TEST_DIE_AFTER_TRAIN_SPLIT" :
                           "ZCL_LAND_TEST_DIE_BEFORE_TRAIN_SPLIT", "1", 1);
                dlx_begin(&cc, "step");
                (void)dlx_run(&cc);
                _exit(90);
            }
            ASSERT(waitpid(child, &status, 0) == child);
            ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == (i ? 84 : 85));
        }
        ASSERT(dlx_tr_beat("started", 1, 1));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Model an older queue writer dropping the unknown subgroup field. */
static bool dlx_tr_rewrite_group(long long seq, bool comma)
{
    static char text[262144];
    char land[1200], path[1400], anchor[48];
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    if (!dlx_slurp(path, text, sizeof(text) - 1, &len)) return false;
    text[len] = '\0';
    (void)snprintf(anchor, sizeof(anchor), "{\"seq\":%lld,", seq);
    char *line = strstr(text, anchor);
    if (!line) return false;
    char *end = strchr(line, '\n');
    char *solo = strstr(line, "\"train_solo\":1");
    char *field = strstr(line, "\"train_group\":\"");
    if (!end || !solo || solo >= end || !field || field >= end) return false;
    char *value = field + strlen("\"train_group\":\"");
    char *close = strchr(value, '"');
    if (!close || close >= end || close == value) return false;
    if (comma) {
        if (len + 1 >= sizeof(text)) return false;
        memmove(close + 1, close, strlen(close) + 1);
        *close = ',';
    } else {
        memmove(value, close, strlen(close) + 1);
    }
    return dlx_write(path, text);
}

static int test_dev_land_train_split_old_writer(void)
{
    int failures = 0;
    TEST("land: old writer drops cohort but solo marker prevents mixing") {
        struct dlx_rig rig;
        char b[64], c[64];
        dlx_isolate("train_split_old");
        ASSERT(dlx_tr_rig(&rig, "train_split_old_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_rewrite_group(2, false));
        ASSERT(dlx_tr_beat("started", 0, 1));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_split_then_land(void)
{
    int failures = 0;
    TEST("land: successful split halves each land under an exact proof") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char b[64], c[64], states[256];
        int proofs = 0, landed = 0;
        dlx_isolate("train_split_land");
        ASSERT(dlx_tr_rig(&rig, "train_split_land_rig", "fail", "b.txt", b, c));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        dlx_tr_watch_beat(&w);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_drain(12, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 2);
        ASSERT_EQ(landed, 3);
        ASSERT_EQ(w.unproven, 0);
        ASSERT(dlx_tr_all_landed(&rig, false));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_split_excludes_unrelated(void)
{
    int failures = 0;
    TEST("land: a split half never absorbs an unrelated queued row") {
        struct dlx_rig rig;
        char b[64], c[64], extra[64];
        dlx_isolate("train_split_unrelated");
        ASSERT(dlx_tr_rig(&rig, "train_split_unrelated_rig", "fail", "b.txt", b, c));
        ASSERT(dlx_qp_branch(&rig, "extra", "extra.txt", "extra\n", NULL, NULL, extra));
        ASSERT(dlx_qp_submit(&rig, extra, 4));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_beat("started", 1, 1));
        int64_t members[8];
        ASSERT_EQ(dlx_tr_members(members, 8), 1u);
        ASSERT_EQ(members[0], 2);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_unknown_proof(void)
{
    int failures = 0;
    TEST("land: missing proof requeues its existing pair without splitting") {
        struct dlx_rig rig;
        char b[64], c[64], before[200], after[200], member[200];
        int64_t attempt = 0;
        dlx_isolate("train_unknown_proof");
        ASSERT(dlx_tr_rig(&rig, "train_unknown_proof_rig", "missing", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_inflight_intent(before, sizeof(before)));
        ASSERT(dlx_tr_beat("proving", 0, 1));
        ASSERT(dlx_tr_inflight_intent(after, sizeof(after)));
        ASSERT_STR_EQ(before, after);
        ASSERT(dlx_tr_queued(2, &attempt, member, sizeof(member)));
        ASSERT_STR_EQ(member, before);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static bool dlx_tr_change_tip(long long seq, const char *tip)
{
    static char text[262144];
    char land[1200], path[1400], anchor[48];
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    if (strlen(tip) != 40 || !dlx_slurp(path, text, sizeof(text) - 1, &len)) return false;
    text[len] = '\0';
    (void)snprintf(anchor, sizeof(anchor), "{\"seq\":%lld,", seq);
    char *line = strstr(text, anchor);
    if (!line) return false;
    char *end = strchr(line, '\n'), *field = strstr(line, "\"tip\":\"");
    if (!end || !field || field >= end) return false;
    field += strlen("\"tip\":\"");
    if (field + 40 >= end || field[40] != '"') return false;
    memcpy(field, tip, 40);
    return dlx_write(path, text);
}

static int test_dev_land_train_split_changed_tip(void)
{
    int failures = 0;
    TEST("land: a changed split member tip refuses subgroup reuse") {
        struct dlx_rig rig;
        struct dlx_call call;
        char b[64], c[64];
        dlx_isolate("train_split_changed_tip");
        ASSERT(dlx_tr_rig(&rig, "train_split_changed_tip_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_change_tip(2, c));
        dlx_begin(&call, "step");
        ASSERT(dlx_run(&call) && !dlx_ok(&call));
        ASSERT_STR_EQ(dlx_err_code(&call), "QUEUE_READ_FAILED");
        dlx_end(&call);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_unavailable_proof(void)
{
    int failures = 0;
    TEST("land: unavailable proof requests and reads fall back without splitting") {
        struct dlx_rig rig;
        char b[64], c[64];
        dlx_isolate("train_unavailable_request");
        ASSERT(dlx_tr_rig(&rig, "train_unavailable_request_rig", "unavailable", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        ASSERT(dlx_tr_beat("started", 0, 1));
        dlx_restore();
        dlx_isolate("train_unavailable_read");
        ASSERT(dlx_tr_rig(&rig, "train_unavailable_read_rig", "running", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        setenv("ZCL_LAND_PROOF_STUB", "unavailable", 1);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        ASSERT(dlx_tr_beat("started", 0, 1));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static bool dlx_tr_mark_uncertain_push(void)
{
    static char text[262144];
    char land[1200], path[1400];
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    if (!dlx_slurp(path, text, sizeof(text) - 1, &len)) return false;
    text[len] = '\0';
    char *head = strstr(text, "{\"seq\":1,");
    if (!head) return false;
    char *end = strchr(head, '\n');
    char *field = strstr(head, "\"push_diagnostic_pending\":0");
    if (!end || !field || field >= end) return false;
    field[strlen("\"push_diagnostic_pending\":")] = '1';
    return dlx_write(path, text);
}

static int test_dev_land_train_split_uncertain_push(void)
{
    int failures = 0;
    TEST("land: uncertain push refuses splitting and retains the pair") {
        struct dlx_rig rig;
        struct dlx_call call;
        char b[64], c[64], before[200], after[200];
        dlx_isolate("train_split_uncertain");
        ASSERT(dlx_tr_rig(&rig, "train_split_uncertain_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_inflight_intent(before, sizeof(before)));
        ASSERT(dlx_tr_mark_uncertain_push());
        dlx_begin(&call, "step");
        ASSERT(dlx_run(&call) && !dlx_ok(&call));
        ASSERT_STR_EQ(dlx_err_code(&call), "TRAIN_SPLIT_FAILED");
        dlx_end(&call);
        ASSERT(dlx_tr_inflight_intent(after, sizeof(after)));
        ASSERT_STR_EQ(before, after);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_failed_held_head(void)
{
    int failures = 0;
    TEST("land: failed train splits while preserving a held head") {
        struct dlx_rig rig; struct dlx_call call;
        char b[64], c[64], intent[200]; int64_t attempt = 0;
        dlx_isolate("train_failed_held_head");
        ASSERT(dlx_tr_rig(&rig, "train_failed_held_head_rig", "running", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        dlx_begin(&call, "hold"); (void)json_push_kv_int(&call.input, "seq", 1);
        ASSERT(dlx_run(&call) && dlx_ok(&call)); dlx_end(&call);
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        dlx_begin(&call, "step");
        bool ok = dlx_run(&call) && dlx_ok(&call);
        if (!ok) printf("[failed held train: code=%s] ", dlx_err_code(&call));
        ASSERT(ok); ASSERT_STR_EQ(dlx_str(&call, "state"), "rebased"); dlx_end(&call);
        ASSERT(dlx_status_json(&call));
        const struct json_value *queued = dlx_arr(&call, "queued");
        bool held = false;
        for (size_t i = 0; queued && i < queued->num_children; ++i) {
            const struct json_value *row = &queued->children[i];
            if (json_get_int(json_get(row, "seq")) == 1)
                held = json_get_bool(json_get(row, "publication_hold"));
        }
        ASSERT(held); dlx_end(&call);
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)) && !intent[0]);
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static bool dlx_tr_force_member_hold(void)
{
    static char text[262144]; char land[1200], path[1400]; size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    if (!dlx_slurp(path, text, sizeof(text) - 1, &len)) return false;
    text[len] = '\0';
    char *row = strstr(text, "{\"seq\":2,");
    char *end = row ? strchr(row, '\n') : NULL;
    char *field = row ? strstr(row, "\"publication_hold\":false") : NULL;
    if (!end || !field || field >= end) return false;
    char *value = field + strlen("\"publication_hold\":");
    memcpy(value, "true", 4); memmove(value + 4, value + 5, strlen(value + 5) + 1);
    return dlx_write(path, text);
}

static int test_dev_land_train_failed_held_member(void)
{
    int failures = 0;
    TEST("land: failed train refuses a held non-head member") {
        struct dlx_rig rig; struct dlx_call call; char b[64], c[64], before[200], after[200];
        dlx_isolate("train_failed_held_member");
        ASSERT(dlx_tr_rig(&rig, "train_failed_held_member_rig", "running", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_inflight_intent(before, sizeof(before)) && before[0]);
        ASSERT(dlx_tr_force_member_hold());
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        dlx_begin(&call, "step"); ASSERT(dlx_run(&call) && !dlx_ok(&call));
        ASSERT_STR_EQ(dlx_err_code(&call), "TRAIN_SPLIT_FAILED"); dlx_end(&call);
        ASSERT(dlx_tr_inflight_intent(after, sizeof(after))); ASSERT_STR_EQ(after, before);
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static int test_dev_land_train_red_then_singles_land(void)
{
    int failures = 0;
    TEST("land: after a red train each member lands from its own proof and "
         "no tip is published unproven") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char b[64], c[64], states[256], before[64], after[64];
        int proofs = 0, landed = 0;
        dlx_isolate("train_red_green");
        setenv("ZCL_LAND_TRAIN_BISECT", "0", 1);
        ASSERT(dlx_tr_rig(&rig, "train_red_green_rig", "fail", "b.txt", b, c));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT_STR_EQ(after, before);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_drain(12, &w, &proofs, &landed, states, sizeof(states)));
        printf("[beats=%s unproven=%d] ", states, w.unproven);
        ASSERT_EQ(proofs, 3);
        ASSERT_EQ(landed, 3);
        ASSERT_EQ(w.unproven, 0);
        ASSERT(dlx_tr_all_landed(&rig, false));
        PASS();
    }
_test_next:;
    unsetenv("ZCL_LAND_TRAIN_BISECT");
    dlx_restore();
    return failures;
}

static int test_dev_land_train_held_row_skipped(void)
{
    int failures = 0;
    TEST("land: a held row is never stacked into a train") {
        struct dlx_rig rig;
        struct dlx_call h;
        char b[64], c[64], intent[200], head[200];
        int64_t attempt = 0, members[8];
        dlx_isolate("train_held");
        ASSERT(dlx_tr_rig(&rig, "train_held_rig", "running", "b.txt", b, c));
        dlx_begin(&h, "hold");
        (void)json_push_kv_int(&h.input, "seq", 2);
        ASSERT(dlx_run(&h) && dlx_ok(&h));
        dlx_end(&h);
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 1, 1));
        ASSERT(dlx_tr_inflight_intent(head, sizeof(head)));
        ASSERT_EQ(dlx_tr_members(members, 8), 1u);
        ASSERT_EQ(members[0], 3);
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)));
        ASSERT_STR_EQ(intent, "");
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_beat("landed", 0, -1));
        /* The head landed; the held row was left queued, unbound and
         * unpublished, and C still rides in the head's pair. */
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)));
        ASSERT_STR_EQ(intent, "");
        ASSERT(dlx_tr_queued(3, &attempt, intent, sizeof(intent)));
        ASSERT_STR_EQ(intent, head);
        ASSERT(dlx_tr_main_has(&rig, "change.txt"));
        ASSERT(!dlx_tr_main_has(&rig, "b.txt"));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_cancelled_row_skipped(void)
{
    int failures = 0;
    TEST("land: a cancelled row is never stacked and the train still lands") {
        struct dlx_rig rig;
        struct dlx_call x;
        struct dlx_tr_watch w;
        char b[64], c[64], states[256];
        int proofs = 0, landed = 0;
        dlx_isolate("train_cancelled");
        ASSERT(dlx_tr_rig(&rig, "train_cancelled_rig", "pass", "b.txt", b, c));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        dlx_begin(&x, "cancel");
        (void)json_push_kv_int(&x.input, "seq", 2);
        ASSERT(dlx_run(&x) && dlx_ok(&x));
        dlx_end(&x);
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_drain(12, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(landed, 2);
        ASSERT_EQ(w.unproven, 0);
        ASSERT(dlx_tr_main_has(&rig, "change.txt"));
        ASSERT(dlx_tr_main_has(&rig, "c.txt"));
        ASSERT(!dlx_tr_main_has(&rig, "b.txt"));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static bool dlx_tr_refused(const char *action, long long seq)
{
    struct dlx_call c;
    dlx_begin(&c, action);
    (void)json_push_kv_int(&c.input, "seq", seq);
    bool ok = dlx_run(&c) && !dlx_ok(&c) &&
              strcmp(dlx_err_code(&c), "TRAIN_MEMBER_BOUND") == 0;
    if (!ok)
        printf("[%s seq=%lld code=%s] ", action, seq, dlx_err_code(&c));
    dlx_end(&c);
    return ok;
}

static int test_dev_land_train_split_bound_head(void)
{
    int failures = 0;
    TEST("land: a bound subgroup head cannot be held or cancelled") {
        struct dlx_rig rig;
        char b[64], c[64];
        dlx_isolate("train_split_bound_head");
        ASSERT(dlx_tr_rig(&rig, "train_split_bound_head_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_beat("started", 1, 1));
        ASSERT(dlx_tr_refused("hold", 1));
        ASSERT(dlx_tr_refused("cancel", 1));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_split_malformed(void)
{
    int failures = 0;
    TEST("land: malformed split descriptor refuses the queue") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], tip_c[64];
        dlx_isolate("train_split_malformed");
        ASSERT(dlx_tr_rig(&rig, "train_split_malformed_rig", "fail", "b.txt", b, tip_c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        ASSERT(dlx_tr_rewrite_group(2, true));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && !dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_READ_FAILED");
        dlx_end(&c);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_member_bound(void)
{
    int failures = 0;
    TEST("land: cancel and hold refuse a bound train member") {
        struct dlx_rig rig;
        char b[64], c[64], intent[200], head[200];
        int64_t attempt = 0;
        dlx_isolate("train_bound");
        ASSERT(dlx_tr_rig(&rig, "train_bound_rig", "running", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_inflight_intent(head, sizeof(head)));
        ASSERT(dlx_tr_refused("cancel", 2));
        ASSERT(dlx_tr_refused("hold", 3));
        ASSERT(dlx_tr_refused("release", 3));
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)));
        ASSERT_STR_EQ(intent, head);
        /* Landed with its head, a member still refuses until it records
         * its own landing. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_beat("landed", 0, -1));
        ASSERT(dlx_tr_refused("cancel", 2));
        ASSERT(dlx_tr_beat("landed", 0, -1));
        ASSERT(dlx_tr_beat("landed", 0, -1));
        ASSERT(dlx_tr_all_landed(&rig, true));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int dlx_tr_proof_log_count(const char *path)
{
    char line[2048];
    int count = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
        count += strncmp(line, "proof stub: ", 12) == 0;
    bool ok = !ferror(f);
    return fclose(f) == 0 && ok ? count : -1;
}

static int dlx_tr_proof_count(void)
{
    char land[1200], dir[1400], path[1700];
    long long seq, attempt;
    int count = 0;
    dlx_landdir(land, sizeof(land));
    if (snprintf(dir, sizeof(dir), "%s/logs", land) >= (int)sizeof(dir))
        return -1;
    DIR *d = opendir(dir);
    if (!d)
        return -1;
    struct dirent *e;
    for (;;) {
        errno = 0;
        e = readdir(d);
        if (!e)
            break;
        int used = 0;
        if (sscanf(e->d_name, "land-%lld-a%lld.log%n", &seq, &attempt,
                   &used) != 2 || !used || e->d_name[used])
            continue;
        if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >=
            (int)sizeof(path)) { count = -1; break; }
        int n = dlx_tr_proof_log_count(path);
        if (n < 0) { count = -1; break; }
        count += n;
    }
    /* readdir reports a read error through errno, not through its result. */
    bool ok = errno == 0 && count >= 0;
    return closedir(d) == 0 && ok ? count : -1;
}

static int dlx_tr_observation_count(void)
{
    int count = 0;
    char path[1400], line[2048];
    for (long long seq = 1; seq <= 3; seq++) {
        if (!dlx_tr_outcome_field(seq, "log_path", path, sizeof(path)))
            return -1;
        FILE *f = fopen(path, "r");
        if (!f)
            return -1;
        while (fgets(line, sizeof(line), f))
            count += strstr(line, "beat=fresh_observation ") != NULL;
        bool ok = !ferror(f);
        if (fclose(f) != 0 || !ok)
            return -1;
    }
    return count;
}

static bool dlx_tr_receipt_verifies(long long seq)
{
    const char *fields[] = { "publication_target", "publication_signature",
        "base", "local", "tree", "remote_tip", "remote_source" };
    char v[7][160], signer_hex[65], sig_hex[129], message[1024];
    uint8_t signer[32], sig[64];
    const char *why = NULL;
    for (size_t i = 0; i < 7; i++)
        if (!dlx_tr_outcome_field(seq, fields[i], v[i], sizeof(v[i])))
            return false;
    if (!dlx_tr_outcome_field(seq, "remote_signer", signer_hex,
                              sizeof(signer_hex)) ||
        !dlx_tr_outcome_field(seq, "remote_signature", sig_hex,
                              sizeof(sig_hex)) ||
        !zcl_hex_decode_lower(signer_hex, signer, sizeof(signer)) ||
        !zcl_hex_decode_lower(sig_hex, sig, sizeof(sig)))
        return false;
    int n = snprintf(message, sizeof(message),
        "zcl.dev_land.remote_receipt.v1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
        v[0], v[1], v[2], v[3], v[4], v[5], v[6]);
    return n > 0 && (size_t)n < sizeof(message) &&
           zcl_dev_proof_signer_verify((const uint8_t *)message, (size_t)n,
                                       signer, sig, &why);
}

static int test_dev_land_train_signed_drive(void)
{
    int failures = 0;
    TEST("land: drive --seq lands a signed train, each row under its own "
         "intent and remote receipt") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], c_tip[64], sig[3][160], receipt[3][160];
        dlx_isolate("train_signed");
        ASSERT(dlx_tr_rig(&rig, "train_signed_rig", "running", "b.txt", b,
                          c_tip));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        for (int seq = 1; seq <= 3; seq++) {
            ASSERT(dlx_drive_seq(&c, seq) && dlx_ok(&c));
            ASSERT_STR_EQ(dlx_str(&c, "outcome"), "landed");
            ASSERT_EQ(dlx_int(&c, "rounds"), seq == 1 ? 2 : 1);
            dlx_end(&c);
            ASSERT(dlx_tr_outcome_field(seq, "publication_signature",
                                        sig[seq - 1], sizeof(sig[0])));
            ASSERT(dlx_tr_outcome_field(seq, "remote_signature",
                                        receipt[seq - 1],
                                        sizeof(receipt[0])));
        }
        ASSERT(strcmp(sig[0], sig[1]) != 0 && strcmp(sig[0], sig[2]) != 0 &&
               strcmp(sig[1], sig[2]) != 0);
        ASSERT(strcmp(receipt[0], receipt[1]) != 0 &&
               strcmp(receipt[1], receipt[2]) != 0);
        ASSERT(dlx_tr_all_landed(&rig, true));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Toggle one hex digit in a disposable ledger, retaining its shape. */
static bool dlx_tr_toggle_field(const char *file, long long seq, const char *key)
{
    static char text[262144];
    char land[1200], path[1400], anchor[48], field[80];
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/%s", land, file);
    if (!dlx_slurp(path, text, sizeof(text) - 1, &len)) return false;
    text[len] = '\0';
    (void)snprintf(anchor, sizeof(anchor), "{\"seq\":%lld,", seq);
    (void)snprintf(field, sizeof(field), "\"%s\":\"", key);
    char *line = strstr(text, anchor);
    char *end = line ? strchr(line, '\n') : NULL;
    char *value = line ? strstr(line, field) : NULL;
    if (!end || !value || value >= end) return false;
    value += strlen(field);
    while (value < end && *value != '"' && *value != '0' && *value != '1') value++;
    if (value >= end || *value == '"') return false;
    *value = *value == '0' ? '1' : '0';
    return dlx_write(path, text);
}

static bool dlx_tr_batch_publication(struct dlx_call *c, bool published)
{
    const char input[] = "{\"seqs\":[2,4,1],\"poll\":true}";
    dlx_begin(c, "status");
    bool ok = json_read(&c->input, input, sizeof(input) - 1) && dlx_run(c) && dlx_ok(c);
    const struct json_value *rows = dlx_arr(c, "submissions");
    if (ok && rows && rows->num_children == 3) {
        const struct json_value *member = &rows->children[0];
        const struct json_value *pub = json_get(member, "train_publication");
        ok = !strcmp(dlx_jstr(member, "state"), "queued") &&
             !json_get(&rows->children[1], "train_publication") &&
             !strcmp(dlx_jstr(&rows->children[2], "state"), "landed") &&
             (published ? pub && !strcmp(dlx_jstr(pub, "member_receipt"), "pending") : !pub);
    } else {
        ok = false;
    }
    dlx_end(c);
    return ok;
}

static int test_dev_land_train_status_publication(void)
{
    int failures = 0;
    TEST("land: status distinguishes a published train from pending member receipts") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], tip[64], extra[64], member[80], main_tip[64];
        dlx_isolate("train_status_publication");
        ASSERT(dlx_tr_rig(&rig, "train_status_publication_rig", "running", "b.txt", b, tip));
        ASSERT(dlx_qp_branch(&rig, "extra", "extra.txt", "extra\n", NULL, NULL, extra));
        ASSERT(dlx_qp_submit(&rig, extra, 4));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_drive_seq(&c, 1) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "outcome"), "landed");
        dlx_end(&c);
        ASSERT(dlx_tr_receipt_verifies(1));
        ASSERT(dlx_origin_main(&rig, main_tip));
        ASSERT(dlx_tr_file_field("queue.jsonl", 2, "train_commit", member, sizeof(member)));
        dlx_begin(&c, "status");
        ASSERT(json_push_kv_int(&c.input, "seq", 2));
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        const struct json_value *mine = json_get(&c.reply.data, "mine");
        const struct json_value *pub = json_get(mine, "train_publication");
        ASSERT_STR_EQ(json_get_str(json_get(mine, "state")), "queued");
        ASSERT_STR_EQ(json_get_str(json_get(mine, "where")), "queued");
        ASSERT_STR_EQ(json_get_str(json_get(mine, "next_action")), "wait_for_outcome");
        ASSERT_STR_EQ(json_get_str(json_get(pub, "state")), "recorded_published");
        ASSERT_EQ(json_get_int(json_get(pub, "via_seq")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(pub, "published_tip")), main_tip);
        ASSERT(json_get(pub, "member_commit") == NULL);
        ASSERT(strstr(json_get_str(json_get(mine, "hint")), "receipt is pending"));
        ASSERT_STR_EQ(json_get_str(json_get(pub, "member_receipt")), "pending");
        dlx_end(&c);
        ASSERT(dlx_tr_batch_publication(&c, true));
        dlx_begin(&c, "status");
        ASSERT(json_push_kv_int(&c.input, "seq", 4));
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        mine = json_get(&c.reply.data, "mine");
        ASSERT_STR_EQ(json_get_str(json_get(mine, "state")), "queued");
        ASSERT(json_get(mine, "train_publication") == NULL);
        dlx_end(&c);
        const char *files[] = { "queue.jsonl", "outcomes.jsonl", "queue.jsonl" };
        const char *fields[] = { "publication_signature", "remote_signature", "publication_proof" };
        const long long seqs[] = { 2, 1, 2 };
        for (size_t i = 0; i < 3; i++) {
            ASSERT(dlx_tr_toggle_field(files[i], seqs[i], fields[i]));
            ASSERT(dlx_tr_batch_publication(&c, false));
            dlx_begin(&c, "status");
            ASSERT(json_push_kv_int(&c.input, "seq", 2));
            ASSERT(dlx_run(&c) && dlx_ok(&c));
            mine = json_get(&c.reply.data, "mine");
            ASSERT(json_get(mine, "train_publication") == NULL);
            dlx_end(&c);
            ASSERT(dlx_tr_toggle_field(files[i], seqs[i], fields[i]));
        }
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_observe_once(void)
{
    int failures = 0;
    TEST("land: one signed train drive observes the pushed head once") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], c_tip[64], main_tip[64], remote[65], signature[160];
        dlx_isolate("train_observe_once");
        dl_observation_test_clear();
        unsigned before = dl_observation_test_count();
        ASSERT(dlx_tr_rig(&rig, "train_observe_once_rig", "running", "b.txt",
                          b, c_tip));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "drive");
        ASSERT(json_push_kv_int(&c.input, "max_rows", 3));
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "outcome"), "landed");
        ASSERT_EQ(dlx_int(&c, "rows_landed"), 3);
        dlx_end(&c);
        ASSERT(dlx_tr_all_landed(&rig, true));
        ASSERT(dlx_origin_main(&rig, main_tip));
        for (long long seq = 1; seq <= 3; seq++) {
            ASSERT(dlx_tr_outcome_field(seq, "remote_tip", remote,
                                        sizeof(remote)));
            ASSERT_STR_EQ(remote, main_tip);
            ASSERT(dlx_tr_outcome_field(seq, "remote_signature", signature,
                                        sizeof(signature)));
            ASSERT_EQ(strlen(signature), 128);
            ASSERT(dlx_tr_receipt_verifies(seq));
        }
        int proofs = dlx_tr_proof_count();
        int observations = dlx_tr_observation_count();
        printf("[proofs=%d] [fresh_observations=%d] ", proofs, observations);
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(observations, 1);
        ASSERT_EQ(dl_observation_test_count() - before, 1);
        PASS();
    }
_test_next:;
    dl_observation_test_clear();
    dlx_restore();
    return failures;
}

/* Land a signed head and mutate its cached observation before the first member. */
static bool dlx_tr_drive_landed(int seq)
{
    struct dlx_call c;
    bool ok = dlx_drive_seq(&c, seq) && dlx_ok(&c) &&
              strcmp(dlx_str(&c, "outcome"), "landed") == 0;
    dlx_end(&c);
    return ok;
}

static bool dlx_tr_observation_inject(const struct dlx_rig *rig, int mode)
{
    struct dl_row row = {0};
    char base[65], tip[65], tree[65], rev[96];
    if (!dlx_tr_outcome_field(1, "base", base, sizeof(base)) ||
        !dlx_tr_outcome_field(1, "publication_target",
                              row.publication_target,
                              sizeof(row.publication_target)))
        return false;
    if (mode >= 3 && !dlx_origin_main(rig, tip))
        return false;
    if (snprintf(rev, sizeof(rev), "%s^{tree}",
                 mode == 4 ? tip : base) >= (int)sizeof(rev))
        return false;
    const char *args[] = { "rev-parse", "--verify", rev, NULL };
    if (dlx_git_out(rig->bare, args, tree, sizeof(tree)) != 0)
        return false;
    if (mode == 4)
        row.publication_target[0] = row.publication_target[0] == 'a' ? 'b' : 'a';
    dl_observation_remember(&row, mode == 2 ? base : tip, tree);
    return true;
}

static bool dlx_tr_observation_fallback(int mode)
{
    struct dlx_rig rig;
    char b[64], c[64];
    dl_observation_test_clear();
    if (!dlx_tr_rig(&rig, "train_observation_fallback_rig", "running",
                    "b.txt", b, c))
        return false;
    setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
    if (!dlx_tr_beat("started", 2, 1))
        return false;
    unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
    setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
    if (!dlx_tr_drive_landed(1))
        return false;
    if (mode == 0)
        dl_observation_test_clear();
    else if (mode == 1)
        dl_observation_test_expire();
    else if (!dlx_tr_observation_inject(&rig, mode))
        return false;
    unsigned before = dl_observation_test_count();
    return dlx_tr_drive_landed(2) &&
           dl_observation_test_count() == before + 1;
}

static int test_dev_land_train_observation_fallback(void)
{
    int failures = 0;
    TEST("land: an unusable observation fetches again") {
        for (int mode = 0; mode < 5; mode++) {
            dlx_isolate(mode == 0 ? "observe_clear" :
                        mode == 1 ? "observe_old" :
                        mode == 2 ? "observe_nonancestor" :
                        mode == 3 ? "observe_tree" : "observe_target");
            ASSERT(dlx_tr_observation_fallback(mode));
            dlx_restore();
        }
        PASS();
    }
_test_next:;
    dl_observation_test_clear();
    dlx_restore();
    return failures;
}

/* A solo row has proof_intent but no train_commit, so its gate skips train reads. */

static bool dlx_tr_has_solo_mark(void)
{
    char land[1200], path[1400];
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    if (dlx_qp_file_has(path, "\"train_solo\":1"))
        return true;
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
    return dlx_qp_file_has(path, "\"train_solo\":1");
}

static int test_dev_land_train_unset_resubmitted_tip(void)
{
    int failures = 0;
    TEST("land: width unset, a resubmitted tip sharing an earlier outcome's "
         "pair lands with no requeue and no train_solo mark") {
        struct dlx_rig rig;
        char b[64], moved[64], rebased[64], states[256], state[32] = "";
        int proofs = 0, landed = 0;
        dlx_isolate("train_unset_resub");
        ASSERT(dlx_rig_make(&rig, "train_unset_resub_rig"));
        ASSERT(dlx_qp_branch(&rig, "re-b", "b.txt", "b\n", NULL, NULL, b));
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        /* Row 1 rebases onto a moved main as B' and fails its proof: its
         * outcome names B' at that main as its pair. */
        ASSERT(dlx_qp_submit(&rig, b, 1));
        ASSERT(dlx_qp_push_main(&rig, "m.txt", "m\n", moved));
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_beat("failed", 0, 1));
        ASSERT(dlx_tr_outcome_field(1, "local", rebased, sizeof(rebased)));
        ASSERT(strcmp(rebased, b) != 0);
        /* B' resubmitted: another tip, the same local@base. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_qp_submit(&rig, rebased, 2));
        ASSERT(dlx_tr_drain(8, NULL, &proofs, &landed, states,
                            sizeof(states)));
        printf("[beats=%s] ", states);
        ASSERT_STR_EQ(states, "started,landed,empty");
        ASSERT_EQ(proofs, 1);
        ASSERT(dlx_tr_outcome_field(2, "state", state, sizeof(state)));
        ASSERT_STR_EQ(state, "landed");
        ASSERT(!dlx_tr_has_solo_mark());
        ASSERT(dlx_tr_main_has(&rig, "b.txt"));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Unreadable terminal history fails at slot replay, before publication. */
static int test_dev_land_train_unset_unreadable_outcomes(void)
{
    int failures = 0;
    TEST("land: width unset, an unreadable outcomes.jsonl is refused at the "
         "step slot as before trains, with nothing pushed or marked") {
        struct dlx_rig rig;
        struct dlx_call s;
        char b[64], c[64], land[1200], opath[1400], states[256];
        char before[64], after[64];
        int proofs = 0, landed = 0;
        bool slot_refusal = false, gate_refusal = false;
        dlx_isolate("train_unset_unreadable");
        ASSERT(dlx_tr_rig(&rig, "train_unset_unreadable_rig", "pass", "b.txt",
                          b, c));
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_beat("landed", 0, -1));
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_origin_main(&rig, before));
        dlx_landdir(land, sizeof(land));
        ASSERT(snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", land) <
               (int)sizeof(opath));
        ASSERT(chmod(opath, 0200) == 0);
        {
            FILE *f = fopen(opath, "r");
            ASSERT(f == NULL);
        }
        dlx_begin(&s, "step");
        ASSERT(dlx_run(&s));
        slot_refusal = !dlx_ok(&s) &&
                       strcmp(dlx_err_code(&s), "QUEUE_READ_FAILED") == 0 &&
                       strstr(dlx_err_evidence(&s),
                              "outcomes.jsonl unreadable or malformed") != NULL;
        gate_refusal = strstr(dlx_err_evidence(&s),
                              "queue.jsonl or outcomes.jsonl") != NULL;
        printf("[push beat ok=%d code=%s evidence=%s] ", dlx_ok(&s) ? 1 : 0,
               dlx_err_code(&s), dlx_err_evidence(&s));
        dlx_end(&s);
        ASSERT(chmod(opath, 0600) == 0);
        ASSERT(slot_refusal);
        ASSERT(!gate_refusal);
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT_STR_EQ(after, before);
        ASSERT(!dlx_tr_main_has(&rig, "b.txt"));
        ASSERT(!dlx_tr_has_solo_mark());
        /* Readable again, the same row lands on its own turn. */
        ASSERT(dlx_tr_drain(8, NULL, &proofs, &landed, states,
                            sizeof(states)));
        ASSERT_STR_EQ(states, "landed,started,landed,empty");
        ASSERT(dlx_tr_all_landed(&rig, false));
        ASSERT(!dlx_tr_has_solo_mark());
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_train_crash_after_bind(void)
{
    int failures = 0;
    TEST("land: a crash between the members' bind and the head's persist "
         "leaves stale members that re-prove alone, never published "
         "unproven") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char b[64], c[64], intent[200], stale[80], states[256], none[64];
        int64_t attempt = 0;
        int proofs = 0, landed = 0, child_status = 0;
        dlx_isolate("train_crash_bind");
        ASSERT(dlx_tr_rig(&rig, "train_crash_bind_rig", "running", "b.txt", b,
                          c));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            struct dlx_call cc;
            (void)setenv("ZCL_LAND_TEST_DIE_AFTER_TRAIN_BIND", "1", 1);
            dlx_begin(&cc, "step");
            (void)dlx_run(&cc);
            _exit(90);
        }
        ASSERT(waitpid(child, &child_status, 0) == child);
        ASSERT(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 83);
        /* The members are bound; the head never persisted the pair. */
        ASSERT(!dlx_tr_inflight_intent(intent, sizeof(intent)));
        ASSERT(dlx_tr_queued(2, &attempt, intent, sizeof(intent)));
        ASSERT(intent[0] != '\0');
        ASSERT(dlx_tr_queued(3, &attempt, intent, sizeof(intent)));
        ASSERT(intent[0] != '\0');
        ASSERT(dlx_tr_file_field("queue.jsonl", 3, "local", stale,
                                 sizeof(stale)));
        /* Restart with trains still on: the head and the stale members each
         * prove on their own turn, and every tip main takes began a proof. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_drain(16, &w, &proofs, &landed, states, sizeof(states)));
        printf("[beats=%s unproven=%d] ", states, w.unproven);
        ASSERT_EQ(proofs, 3);
        ASSERT_EQ(landed, 3);
        ASSERT_EQ(w.unproven, 0);
        ASSERT(dlx_tr_all_landed(&rig, false));
        for (long long seq = 1; seq <= 3; seq++) {
            ASSERT(!dlx_tr_outcome_field(seq, "train_commit", none,
                                         sizeof(none)));
        }
        ASSERT(!dlx_tr_has_solo_mark());
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Legacy regen would dirty tracked docs. Preserve the submitted commits and publish the proved tip. */
static int test_dev_land_train_never_amended(void)
{
    int failures = 0;
    TEST("land: a train of two rows is not amended; the landed commits are "
         "the stacked ones, no generator runs and no document changes") {
        struct dlx_rig rig;
        char b[64], m0[64], scratch[64], main_tip[64], pushed[2][64];
        char commit[2][64], local[2][64], names[128], count[16], range[200];
        char landwt[1300], marks[1400];
        int proofs = 0, landed = 0;
        char states[256];
        const char *names_args[] = { "diff", "--name-only", m0, "main",
                                     NULL };
        const char *count_args[] = { "rev-list", "--count", NULL, "main",
                                     NULL };
        dlx_isolate("train_noamend");
        ASSERT(dlx_rig_make(&rig, "train_noamend_rig"));
        ASSERT(dlx_qp_push_main(&rig, "Makefile",
            "docs-executor-routing:\n"
            "\t@mkdir -p build; echo routing >> build/regen-marks; "
            "echo drift >> docs/agent/EXECUTOR_HEURISTICS.md\n"
            "fix-doc-counts:\n"
            "\t@mkdir -p build; echo counts >> build/regen-marks; "
            "echo drift >> docs/dev/CODEBASE_MAP.md\n"
            "build/dev-proof/plan.env:\n"
            "\t@mkdir -p build/dev-proof; echo plan >> $@\n", scratch));
        ASSERT(dlx_qp_push_main(&rig, "docs/agent/EXECUTOR_HEURISTICS.md",
                                "orig\n", scratch));
        ASSERT(dlx_qp_push_main(&rig, "docs/dev/CODEBASE_MAP.md", "orig\n",
                                m0));
        ASSERT(dlx_qp_branch(&rig, "tr-b", "b.txt", "b\n", NULL, NULL, b));
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1) && dlx_qp_submit(&rig, b, 2));
        setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1);
        ASSERT(dlx_tr_drain(8, NULL, &proofs, &landed, states,
                            sizeof(states)));
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(landed, 2);
        ASSERT(dlx_origin_main(&rig, main_tip));
        /* Neither generator ran in the landing worktree. */
        dlx_land_wt(landwt, sizeof(landwt));
        /* names is 128 bytes: a long checkout path truncated the mark path
         * to a directory that exists, so the check read the wrong path. */
        ASSERT(snprintf(marks, sizeof(marks), "%s/build/regen-marks",
                        landwt) < (int)sizeof(marks));
        ASSERT(!dlx_file_exists(marks));
        /* Main gained exactly the two submitted changes, as two commits. */
        ASSERT(dlx_git_out(rig.bare, names_args, names, sizeof(names)) == 0);
        ASSERT_STR_EQ(names, "b.txt\nchange.txt");
        (void)snprintf(range, sizeof(range), "%s..main", m0);
        count_args[2] = range;
        ASSERT(dlx_git_out(rig.bare, count_args, count, sizeof(count)) == 0);
        ASSERT_STR_EQ(count, "2");
        /* Each outcome names the stacked commit that was proved; the last
         * member's commit is the pushed tip, unamended. */
        for (long long seq = 1; seq <= 2; seq++) {
            size_t i = (size_t)seq - 1;
            ASSERT(dlx_tr_outcome_field(seq, "tip_pushed", pushed[i],
                                        sizeof(pushed[i])));
            ASSERT(dlx_tr_outcome_field(seq, "train_commit", commit[i],
                                        sizeof(commit[i])));
            ASSERT(dlx_tr_outcome_field(seq, "local", local[i],
                                        sizeof(local[i])));
            ASSERT_STR_EQ(pushed[i], main_tip);
        }
        ASSERT_STR_EQ(commit[1], local[1]);
        ASSERT_STR_EQ(commit[1], main_tip);
        ASSERT(strcmp(commit[0], commit[1]) != 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Four rows: A, B, C from dlx_tr_rig, then D (d.txt). */
static bool dlx_tr_rig_four(struct dlx_rig *rig, const char *tag,
                            const char *stub)
{
    char b[64], c[64], d[64];
    return dlx_tr_rig(rig, tag, stub, "b.txt", b, c) &&
           dlx_qp_branch(rig, "tr-d", "d.txt", "d\n", NULL, NULL, d) &&
           dlx_qp_submit(rig, d, 4);
}

static bool dlx_tr_origin_has(const struct dlx_rig *rig, const char *path)
{
    char spec[256], out[64] = "";
    const char *args[] = { "cat-file", "-t", spec, NULL };
    if (snprintf(spec, sizeof(spec), "refs/heads/main:%s", path) >= (int)sizeof(spec))
        return false;
    return dlx_git_out(rig->bare, args, out, sizeof(out)) == 0 && out[0] != '\0';
}

/* Five rows: A, B, C from dlx_tr_rig, then D (d.txt) and E (e.txt). */
static bool dlx_tr_rig_five(struct dlx_rig *rig, const char *tag,
                            const char *stub)
{
    char b[64], c[64], d[64], e[64];
    return dlx_tr_rig(rig, tag, stub, "b.txt", b, c) &&
           dlx_qp_branch(rig, "tr-d", "d.txt", "d\n", NULL, NULL, d) &&
           dlx_qp_branch(rig, "tr-e", "e.txt", "e\n", NULL, NULL, e) &&
           dlx_qp_submit(rig, d, 4) && dlx_qp_submit(rig, e, 5);
}

/* Rows `from`..`to` are queued at attempt 1 and carry train_intent `intent`. */
static bool dlx_tr_queued_range(long long from, long long to,
                                const char *intent)
{
    for (long long seq = from; seq <= to; seq++) {
        char got[200];
        int64_t attempt = 0;
        if (!dlx_tr_queued(seq, &attempt, got, sizeof(got)) || attempt != 1 ||
            strcmp(got, intent) != 0) {
            printf("[seq=%lld attempt=%lld intent=%s] ", seq,
                   (long long)attempt, got);
            return false;
        }
    }
    return true;
}

/* A lint-red member is skipped untouched while all clean peers share a proof. */
static int test_dev_land_train_lint_red_keeps_prefix(void)
{
    int failures = 0;
    TEST("land: a lint-red member is skipped while clean peers share the train") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char head[200], intent[200], states[256];
        int proofs = 0, landed = 0;
        dlx_isolate("train_lint_prefix");
        ASSERT(dlx_tr_rig_five(&rig, "train_lint_prefix_rig", "running"));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "5", 1);
        setenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH", "d.txt", 1);
        ASSERT(dlx_tr_beat("started", 3, 1));
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_inflight_intent(head, sizeof(head)));
        ASSERT(dlx_tr_queued_range(2, 3, head));
        ASSERT(dlx_tr_queued_range(4, 4, ""));
        ASSERT(dlx_tr_queued_range(5, 5, head));
        ASSERT(!dlx_tr_has_solo_mark());
        /* The verdict was on the stack, not on D: alone it is judged anew
         * on its own beat. */
        unsetenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH");
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_drain(12, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(landed, 5);
        ASSERT_EQ(w.unproven, 0);
        /* The first proof covered exactly A, B, C and E; D landed alone next. */
        for (long long seq = 1; seq <= 5; seq++) {
            ASSERT(dlx_tr_outcome_field(seq, "proof_intent", intent,
                                        sizeof(intent)));
            ASSERT(seq != 4 ? strcmp(intent, head) == 0
                            : strcmp(intent, head) != 0);
        }
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* When every stacked member is lint-red, head falls back to solo with nobody marked. */
static int test_dev_land_train_lint_red_first_member(void)
{
    int failures = 0;
    TEST("land: all lint-red stacked members leave the head alone, nobody marked") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char b[64], c[64], states[256], helper[1200], lintlog[1200];
        int proofs = 0, landed = 0;
        dlx_isolate("train_lint_first");
        ASSERT(dlx_tr_rig(&rig, "train_lint_first_rig", "running", "b.txt", b, c));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_train_lint_script(helper, sizeof(helper), lintlog, sizeof(lintlog), true));
        unsigned solo_before = zcl_dev_land_solo_preparations();
        unsigned train_before = zcl_dev_land_train_preparations();
        unsigned deps_before = zcl_dev_land_deps_calls();
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT_EQ(zcl_dev_land_solo_preparations(), solo_before + 1u);
        ASSERT(zcl_dev_land_train_preparations() > train_before);
        ASSERT_EQ(zcl_dev_land_deps_calls(), deps_before + 1u);
        char prepared[80];
        ASSERT(dlx_tr_file_field("queue.jsonl", 1, "local", prepared, sizeof(prepared)));
        ASSERT_STR_EQ(zcl_dev_land_deps_source(), prepared);
        ASSERT(dlx_train_lint_fallback(lintlog, prepared));
        zcl_dev_land_lint_helper_for_test(NULL);
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_queued_range(2, 3, ""));
        ASSERT(!dlx_tr_has_solo_mark());
        unsetenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH");
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_drain(10, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(landed, 3);
        ASSERT_EQ(w.unproven, 0);
        PASS();
    }
_test_next:;
    zcl_dev_land_lint_helper_for_test(NULL);
    dlx_restore();
    return failures;
}

/* Case A: head + m_0(lint-red) + m_1(clean) + m_2(clean) skips m_0 and lands
 * [head, m_1, m_2] in one train while m_0 stays queued untouched. */
static int test_dev_land_train_lint_red_skips_first_member(void)
{
    int failures = 0;
    TEST("land: a lint-red first member is skipped and clean followers still train") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char head[200], intent[200], states[256];
        int64_t members[8];
        int proofs = 0, landed = 0;
        dlx_isolate("train_skip_first");
        ASSERT(dlx_tr_rig_four(&rig, "train_skip_first_rig", "running"));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "4", 1);
        setenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH", "b.txt", 1);
        unsigned solo_before = zcl_dev_land_solo_preparations();
        unsigned deps_before = zcl_dev_land_deps_calls();
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT_EQ(zcl_dev_land_solo_preparations(), solo_before);
        ASSERT_EQ(zcl_dev_land_deps_calls(), deps_before + 1u);
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_inflight_intent(head, sizeof(head)));
        ASSERT_EQ(dlx_tr_members(members, 8), 2u);
        ASSERT_EQ(members[0], 3);
        ASSERT_EQ(members[1], 4);
        ASSERT(dlx_tr_queued_range(2, 2, ""));
        ASSERT(dlx_tr_queued_range(3, 4, head));
        ASSERT(!dlx_tr_has_solo_mark());
        /* Land [head, m_1, m_2] and verify m_0 is still queued, not landed. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_beat("landed", 0, 1));
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_origin_has(&rig, "change.txt"));
        ASSERT(!dlx_tr_origin_has(&rig, "b.txt"));
        ASSERT(dlx_tr_origin_has(&rig, "c.txt"));
        ASSERT(dlx_tr_origin_has(&rig, "d.txt"));
        ASSERT(dlx_tr_queued_range(2, 2, ""));
        ASSERT(!dlx_tr_outcome_field(2, "proof_intent", intent, sizeof(intent)));
        /* Reconcile m_1 and m_2, then let m_0 prove and land on its own beat. */
        unsetenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH");
        ASSERT(dlx_tr_drain(12, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(landed, 3);
        ASSERT_EQ(w.unproven, 0);
        for (long long seq = 1; seq <= 4; seq++) {
            ASSERT(dlx_tr_outcome_field(seq, "proof_intent", intent,
                                        sizeof(intent)));
            ASSERT(seq != 2 ? strcmp(intent, head) == 0
                            : strcmp(intent, head) != 0);
        }
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Case B: head + m_0(clean) + m_1(lint-red) + m_2(clean) skips m_1 and lands
 * [head, m_0, m_2] in one train while m_1 stays queued untouched. */
static int test_dev_land_train_lint_red_skips_middle_member(void)
{
    int failures = 0;
    TEST("land: a lint-red middle member is skipped and clean peers still train") {
        struct dlx_rig rig;
        struct dlx_tr_watch w;
        char head[200], intent[200], states[256];
        int64_t members[8];
        int proofs = 0, landed = 0;
        dlx_isolate("train_skip_middle");
        ASSERT(dlx_tr_rig_four(&rig, "train_skip_middle_rig", "running"));
        ASSERT(dlx_tr_watch_start(&w, &rig));
        setenv("ZCL_LAND_TRAIN_WIDTH", "4", 1);
        setenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH", "c.txt", 1);
        unsigned solo_before = zcl_dev_land_solo_preparations();
        unsigned deps_before = zcl_dev_land_deps_calls();
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT_EQ(zcl_dev_land_solo_preparations(), solo_before);
        ASSERT_EQ(zcl_dev_land_deps_calls(), deps_before + 1u);
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_inflight_intent(head, sizeof(head)));
        ASSERT_EQ(dlx_tr_members(members, 8), 2u);
        ASSERT_EQ(members[0], 2);
        ASSERT_EQ(members[1], 4);
        ASSERT(dlx_tr_queued_range(2, 2, head));
        ASSERT(dlx_tr_queued_range(3, 3, ""));
        ASSERT(dlx_tr_queued_range(4, 4, head));
        ASSERT(!dlx_tr_has_solo_mark());
        /* Land [head, m_0, m_2] and verify m_1 is still queued, not landed. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_tr_beat("landed", 0, 1));
        dlx_tr_watch_beat(&w);
        ASSERT(dlx_tr_origin_has(&rig, "change.txt"));
        ASSERT(dlx_tr_origin_has(&rig, "b.txt"));
        ASSERT(!dlx_tr_origin_has(&rig, "c.txt"));
        ASSERT(dlx_tr_origin_has(&rig, "d.txt"));
        ASSERT(dlx_tr_queued_range(3, 3, ""));
        ASSERT(!dlx_tr_outcome_field(3, "proof_intent", intent, sizeof(intent)));
        /* Reconcile m_0 and m_2, then let m_1 prove and land on its own beat. */
        unsetenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH");
        ASSERT(dlx_tr_drain(12, &w, &proofs, &landed, states, sizeof(states)));
        ASSERT_EQ(proofs, 1);
        ASSERT_EQ(landed, 3);
        ASSERT_EQ(w.unproven, 0);
        for (long long seq = 1; seq <= 4; seq++) {
            ASSERT(dlx_tr_outcome_field(seq, "proof_intent", intent,
                                        sizeof(intent)));
            ASSERT(seq != 3 ? strcmp(intent, head) == 0
                            : strcmp(intent, head) != 0);
        }
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* Red lint on an exact split cohort releases its head to prove alone. */
static int test_dev_land_train_lint_red_cohort_exact(void)
{
    int failures = 0;
    TEST("land: a lint-red split cohort is never cut to a prefix") {
        struct dlx_rig rig;
        dlx_isolate("train_lint_cohort");
        ASSERT(dlx_tr_rig_five(&rig, "train_lint_cohort_rig", "fail"));
        setenv("ZCL_LAND_TRAIN_WIDTH", "5", 1);
        ASSERT(dlx_tr_beat("started", 4, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        setenv("ZCL_LAND_TEST_STACK_LINT_RED_PATH", "c.txt", 1);
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_queued_range(2, 3, ""));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

extern unsigned zcl_dev_land_train_observation_count(void);
extern void zcl_dev_land_train_observation_for_test(const char *);
static int test_dev_land_train_host_load_bounded(void)
{
    int failures = 0;
    TEST("land: stacked host load retries are bounded") {
        struct dlx_rig rig; char b[64], c[64];
        dlx_isolate("train_host_load_bounded");
        ASSERT(dlx_tr_rig(&rig, "train_host_load_rig", "fail", "b.txt", b, c));
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_tr_beat("started", 2, 1));
        ASSERT(dlx_tr_beat("rebased", 0, 1));
        zcl_dev_land_train_observation_for_test("host_load");
        ASSERT(dlx_tr_beat("rebased", 0, 2));
        ASSERT(dlx_tr_beat("rebased", 0, 3));
        ASSERT(dlx_tr_beat("failed", 0, 3));
        zcl_dev_land_train_observation_for_test(NULL);
        dlx_restore(); PASS();
    }
_test_next:;
    zcl_dev_land_train_observation_for_test(NULL); dlx_restore(); return failures;
}
static bool dlx_train_observation_case(const char *mode, const char *code)
{
    struct dlx_rig rig; struct dlx_call c; char tag[128], intent[200];
    dlx_isolate(mode);
    (void)snprintf(tag, sizeof(tag), "%s-rig", mode);
    bool ok = dlx_tr_rig_five(&rig, tag, "running");
    setenv("ZCL_LAND_TRAIN_WIDTH", "5", 1);
    zcl_dev_land_train_observation_for_test(mode);
    unsigned observed = zcl_dev_land_train_observation_count();
    dlx_begin(&c, "step");
    bool ran = dlx_run(&c);
    if (!ran || dlx_ok(&c) || strcmp(dlx_err_code(&c), code))
        printf("[train observation %s: ran=%d code=%s detail=%s] ", mode, ran, dlx_err_code(&c), dlx_str(&c, "detail"));
    ok = ok && ran && !dlx_ok(&c) && !strcmp(dlx_err_code(&c), code) &&
        zcl_dev_land_train_observation_count() == observed + 1u;
    dlx_end(&c);
    zcl_dev_land_train_observation_for_test(NULL);
    ok = ok && !dlx_tr_has_solo_mark() && !dlx_tr_inflight_intent(intent, sizeof(intent));
    dlx_restore(); return ok;
}

static int test_dev_land_train_observation_stop(void)
{
    int failures = 0;
    TEST("land: tentative train cancellation and read errors cannot fall back to solo proof") {
        ASSERT(dlx_train_observation_case("preparation_cancelled", "PREPARATION_CANCELLED"));
        ASSERT(dlx_train_observation_case("preparation_observation", "QUEUE_READ_FAILED"));
        PASS();
    }
_test_next:;
    return failures;
}

/* Speculation predicts the next pair on the current in-flight tip.
 * Pin committer time to compare commits as well as the production base and tree. */

#define DLX_SP_DATE "2026-01-02T03:04:05+0000"
/* width the tests give when they want a solo pair */
#define DLX_SP_SOLO 1

struct dlx_sp_pair {
    char status[16], reason[48], detail[512];
    char local[64], base[64], tree[64];
    char flight_local[64], flight_base[64];
    int64_t flight_seq, nrows, seq[8];
    char commit[8][64];
};

static bool dlx_sp_decide(struct dlx_call *c, int64_t width,
                          const char *bundle_out, int64_t budget_ms,
                          bool speculative)
{
    char why[256] = "";
    dlx_begin(c, speculative ? "speculate" : "decision");
    if (width)
        (void)json_push_kv_int(&c->input, "train_width", width);
    if (bundle_out)
        (void)json_push_kv_str(&c->input, "bundle_out", bundle_out);
    if (budget_ms)
        (void)json_push_kv_int(&c->input, "budget_ms", budget_ms);
    if (!c->request.spec ||
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why,
                                             sizeof(why))) {
        printf("[decision input rejected: %s] ", why);
        return false;
    }
    if (speculative)
        zcl_native_handle_dev_land_speculate(&c->request, &c->reply);
    else
        c->request.spec->handler(&c->request, &c->reply);
    return true;
}

static void dlx_sp_read(const struct dlx_call *c, struct dlx_sp_pair *p)
{
    const struct json_value *o = json_get(&c->reply.data, "speculative_pair");
    const struct json_value *f = o ? json_get(o, "in_flight") : NULL;
    const struct json_value *pair = o ? json_get(o, "pair") : NULL;
    const struct json_value *rows = pair ? json_get(pair, "rows") : NULL;
    memset(p, 0, sizeof(*p));
    (void)snprintf(p->status, sizeof(p->status), "%s", o ? dlx_jstr(o, "status") : "");
    (void)snprintf(p->reason, sizeof(p->reason), "%s", o ? dlx_jstr(o, "reason") : "");
    (void)snprintf(p->detail, sizeof(p->detail), "%s", o ? dlx_jstr(o, "detail") : "");
    if (f) {
        (void)snprintf(p->flight_local, sizeof(p->flight_local), "%s", dlx_jstr(f, "local"));
        (void)snprintf(p->flight_base, sizeof(p->flight_base), "%s", dlx_jstr(f, "base"));
        p->flight_seq = json_get_int(json_get(f, "seq"));
    }
    if (!pair)
        return;
    (void)snprintf(p->local, sizeof(p->local), "%s", dlx_jstr(pair, "local"));
    (void)snprintf(p->base, sizeof(p->base), "%s", dlx_jstr(pair, "base"));
    (void)snprintf(p->tree, sizeof(p->tree), "%s", dlx_jstr(pair, "tree"));
    for (size_t i = 0; rows && i < rows->num_children && i < 8; i++) {
        p->seq[i] = json_get_int(json_get(&rows->children[i], "seq"));
        (void)snprintf(p->commit[i], sizeof(p->commit[i]), "%s", dlx_jstr(&rows->children[i], "commit"));
        p->nrows++;
    }
}

/* Step until the reply names `state` (at most `cap` beats). */
static bool dlx_sp_beat_until(const char *state, int cap)
{
    for (int i = 0; i < cap; i++) {
        struct dlx_call c;
        dlx_begin(&c, "step");
        bool ok = dlx_run(&c) && dlx_ok(&c);
        bool hit = ok && strcmp(dlx_str(&c, "state"), state) == 0;
        dlx_end(&c);
        if (!ok)
            return false;
        if (hit)
            return true;
    }
    return false;
}

static bool dlx_sp_tree_of(const struct dlx_rig *rig, const char *commit,
                           char out[64])
{
    char spec[96];
    const char *args[] = { "rev-parse", spec, NULL };
    (void)snprintf(spec, sizeof(spec), "%s^{tree}", commit);
    return dlx_git_out(rig->clone, args, out, 64) == 0 && out[0];
}

static bool dlx_sp_append(char *out, size_t cap, size_t *used, const char *text)
{
    size_t n = strlen(text);
    if (*used + n + 1 >= cap)
        return false;
    memcpy(out + *used, text, n + 1);
    *used += n;
    return true;
}

/* Snapshot queue state, refs and landing worktree state around prediction. */
static bool dlx_sp_state(const struct dlx_rig *rig, char *out, size_t cap)
{
    static char text[200000];
    static const char *const files[] = { "queue.jsonl", "outcomes.jsonl",
                                         "fence.jsonl", "priority.jsonl" };
    char land[1200], path[1400], wt[1400], git[4096];
    size_t used = 0, len = 0;
    out[0] = '\0';
    dlx_landdir(land, sizeof(land));
    (void)snprintf(wt, sizeof(wt), "%s/wt", land);
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        (void)snprintf(path, sizeof(path), "%s/%s", land, files[i]);
        if (dlx_slurp(path, text, sizeof(text) - 1, &len))
            text[len] = '\0';
        else
            (void)snprintf(text, sizeof(text), "<absent>");
        if (!dlx_sp_append(out, cap, &used, files[i]) ||
            !dlx_sp_append(out, cap, &used, "\n") ||
            !dlx_sp_append(out, cap, &used, text))
            return false;
    }
    const char *refs[] = { "for-each-ref", NULL };
    const char *wts[] = { "worktree", "list", "--porcelain", NULL };
    const char *head[] = { "rev-parse", "HEAD", NULL };
    const char *status[] = { "status", "--porcelain", NULL };
    const char *const *calls[] = { refs, wts };
    for (size_t i = 0; i < 2; i++)
        if (dlx_git_out(rig->clone, calls[i], git, sizeof(git)) != 0 ||
            !dlx_sp_append(out, cap, &used, git))
            return false;
    return dlx_git_out(wt, head, git, sizeof(git)) == 0 &&
           dlx_sp_append(out, cap, &used, git) &&
           dlx_git_out(wt, status, git, sizeof(git)) == 0 &&
           dlx_sp_append(out, cap, &used, git);
}

/* A private TMPDIR for observing speculative worktree cleanup. */
static bool dlx_sp_tmpdir(char dir[1200])
{
    /* Beside the state root, which the driver creates on first use. */
    (void)snprintf(dir, 1200, "%s", g_dlx_state);
    char *slash = strrchr(dir, '/');
    if (!slash || (size_t)(slash - dir) + 10 >= 1200)
        return false;
    (void)snprintf(slash, 1200 - (size_t)(slash - dir), "/spec-tmp");
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return false;
    setenv("TMPDIR", dir, 1);
    return true;
}

static bool dlx_sp_dir_empty(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    bool empty = d != NULL;
    while (d && (e = readdir(d)) != NULL)
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            empty = false;
    if (d)
        (void)closedir(d);
    return empty;
}

static void dlx_sp_env_end(void)
{
    unsetenv("GIT_COMMITTER_DATE");
    unsetenv("TMPDIR");
    unsetenv("ZCL_LAND_TRAIN_WIDTH");
    dlx_restore();
}

/* A queue of A (in flight, seq 1) and B (seq 2); `extra` adds C and D. */
static bool dlx_sp_rig(struct dlx_rig *rig, const char *tag, bool extra,
                       char b[64], char c[64], char d[64])
{
    if (!dlx_tr_rig(rig, tag, "running", "b.txt", b, c))
        return false;
    if (extra && (!dlx_qp_branch(rig, "tr-d", "d.txt", "d\n", NULL, NULL, d) ||
                  !dlx_qp_submit(rig, d, 4)))
        return false;
    setenv("GIT_COMMITTER_DATE", DLX_SP_DATE, 1);
    return dlx_tr_beat("started", 0, 1);
}

/* Lands row 1 and starts row 2 under the same pinned time. */
static bool dlx_sp_advance(void)
{
    setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
    if (!dlx_sp_beat_until("landed", 6))
        return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    return dlx_sp_beat_until("started", 3);
}

static int test_dev_land_speculative_next_pair(void)
{
    int failures = 0;
    TEST("land: decision reports the pair the driver builds once the in-flight row lands") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], real[64], real_base[64], real_tree[64],
            want_tree[64], flight_local[80], flight_base[80], head[64];
        static char before[200000], after[200000];
        dlx_isolate("spec_next");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_next_rig", false, b, c3, d));
        ASSERT(dlx_tr_file_field("queue.jsonl", 1, "local", flight_local, sizeof(flight_local)));
        ASSERT(dlx_tr_file_field("queue.jsonl", 1, "base", flight_base, sizeof(flight_base)));
        /* The read-only decision is exactly what it was and no longer takes
         * the speculative pair's keys: those belong to dev land speculate. */
        {
            char why[256], elsewhere[1400];
            (void)snprintf(elsewhere, sizeof(elsewhere), "%s/x.bundle", g_dlx_state);
            dlx_begin(&c, "decision");
            (void)json_push_kv_str(&c.input, "bundle_out", elsewhere);
            ASSERT(c.request.spec != NULL && !zcl_command_registry_input_validate(c.request.spec, &c.input, why, sizeof(why)));
            dlx_end(&c);
        }
        ASSERT(dlx_sp_decide(&c, 0, NULL, 0, false) && dlx_ok(&c));
        ASSERT(json_get(&c.reply.data, "speculative_pair") == NULL);
        dlx_end(&c);
        ASSERT(dlx_sp_state(&rig, before, sizeof(before)));
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, NULL, 0, true) && dlx_ok(&c));
        ASSERT(json_get(json_get(&c.reply.data, "speculative_pair"), "tip_compatibility") == NULL);
        dlx_sp_read(&c, &p);
        dlx_end(&c);
        ASSERT(dlx_sp_state(&rig, after, sizeof(after)));
        ASSERT_STR_EQ(before, after);
        ASSERT(dlx_sp_dir_empty(tmp));
        ASSERT_STR_EQ(p.status, "pair");
        /* The prediction names the in-flight pair it was made from. */
        ASSERT_EQ(p.flight_seq, 1);
        ASSERT_STR_EQ(p.flight_local, flight_local);
        ASSERT_STR_EQ(p.flight_base, flight_base);
        ASSERT_STR_EQ(p.base, flight_local);
        ASSERT_EQ(p.nrows, 1);
        ASSERT_EQ(p.seq[0], 2);
        ASSERT(dlx_sp_tree_of(&rig, p.local, want_tree));
        ASSERT_STR_EQ(p.tree, want_tree);
        /* Land row 1, let the driver start row 2, and compare. */
        ASSERT(dlx_sp_advance());
        ASSERT(dlx_origin_main(&rig, head));
        ASSERT_STR_EQ(head, flight_local);
        ASSERT(dlx_tr_file_field("queue.jsonl", 2, "local", real, sizeof(real)));
        ASSERT(dlx_tr_file_field("queue.jsonl", 2, "base", real_base, sizeof(real_base)));
        ASSERT(dlx_sp_tree_of(&rig, real, real_tree));
        ASSERT_STR_EQ(real_base, p.base);
        ASSERT_STR_EQ(real_tree, p.tree);
        /* Commit ids equal only because this fixture is unsigned and the
         * committer time pinned; in production the driver's commits are
         * signed and carry their own time, so (base, tree) is the identity. */
        ASSERT_STR_EQ(real, p.local);
        ASSERT_STR_EQ(real, p.commit[0]);
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

static bool dlx_sp_tip_call(struct dlx_call *c, const char *tip)
{
    char why[256] = "";
    dlx_begin(c, "speculate");
    if (!json_push_kv_int(&c->input, "train_width", 1) ||
        !json_push_kv_str(&c->input, "tip", tip) || !c->request.spec ||
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why, sizeof(why)))
        return false;
    zcl_native_handle_dev_land_speculate(&c->request, &c->reply);
    return dlx_ok(c);
}

static bool dlx_sp_forecast_budget(struct dlx_call *c, const char *base,
    long long target, long long cursor, const char *snapshot, int64_t budget)
{
    char why[256] = "";
    dlx_begin(c, "speculate");
    if (!json_push_kv_int(&c->input, "forecast_seq", target) ||
        !json_push_kv_str(&c->input, "forecast_base", base) ||
        (budget && !json_push_kv_int(&c->input, "budget_ms", budget)) ||
        (cursor && !json_push_kv_int(&c->input, "forecast_cursor", cursor)) ||
        (snapshot && !json_push_kv_str(&c->input, "forecast_snapshot", snapshot)) ||
        !c->request.spec ||
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why, sizeof(why))) {
        printf("forecast input refused: %s\n", why);
        return false;
    }
    zcl_native_handle_dev_land_speculate(&c->request, &c->reply);
    if (!dlx_ok(c)) printf("forecast failed: %s %s\n", c->reply.error.code, c->reply.error.message);
    return dlx_ok(c);
}

static bool dlx_sp_forecast_call(struct dlx_call *c, const char *base,
                                  long long target, long long cursor, const char *snapshot)
{
    return dlx_sp_forecast_budget(c, base, target, cursor, snapshot, 0);
}

static int test_dev_land_forecast_schema(void)
{
    int failures = 0;
    TEST("land: speculate help reports the actual train width cap") {
        struct dlx_call c;
        char expected[80];
        dlx_begin(&c, "speculate");
        ASSERT(c.request.spec != NULL);
        (void)snprintf(expected, sizeof(expected), "Pass train_width (1 solo, 2..%d)", ZCL_LAND_TRAIN_MAX);
        ASSERT(strstr(c.request.spec->semantics, expected) != NULL);
        ASSERT(strstr(c.request.spec->semantics, "up to eight preceding rows") != NULL);
        dlx_end(&c);
        PASS();
    }
    TEST("land: decision advertises only seq and rejects forecast inputs") {
        struct dlx_call c;
        char why[256] = "";
        dlx_begin(&c, "decision");
        ASSERT(c.request.spec != NULL);
        ASSERT_STR_EQ(c.request.spec->input_keys, "seq");
        ASSERT(json_push_kv_int(&c.input, "forecast_seq", 1));
        ASSERT(!zcl_command_registry_input_validate(c.request.spec, &c.input, why, sizeof(why)));
        dlx_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

extern int zcl_dev_land_forecast_overlap_test(const char *, size_t, const char *,
                                              size_t, bool);
extern bool zcl_dev_land_forecast_bound_test(unsigned);
extern bool zcl_dev_land_forecast_snapshot_flag_test(unsigned);

static int test_dev_land_forecast_work_cap(void)
{
    int failures = 0;
    TEST("land: forecast path comparison stops at its work cap and deadline") {
        char a[4096], b[4096];
        size_t an = 0, bn = 0;
        for (int i = 0; i < 300; i++) {
            int x = snprintf(a + an, sizeof(a) - an, "a%03d", i);
            int y = snprintf(b + bn, sizeof(b) - bn, "b%03d", i);
            ASSERT(x == 4 && y == 4);
            an += (size_t)x + 1; bn += (size_t)y + 1;
        }
        ASSERT_EQ(zcl_dev_land_forecast_overlap_test(a, an, b, bn, false), -1);
        ASSERT_EQ(zcl_dev_land_forecast_overlap_test(a, 5, b, 5, true), -1);
        ASSERT_EQ(zcl_dev_land_forecast_overlap_test("dir\0", 4, "dir/file\0", 9, false), 1);
        ASSERT(!zcl_dev_land_forecast_bound_test(0));
        for (unsigned flag = 1; flag <= 3; flag++) {
            ASSERT(zcl_dev_land_forecast_bound_test(flag));
            ASSERT(zcl_dev_land_forecast_snapshot_flag_test(flag));
        }
        PASS();
    }
_test_next:;
    return failures;
}

static bool dlx_forecast_missing_tip(const char *tip)
{
    char land[1200], path[1400], text[200000];
    size_t n = 0;
    dlx_landdir(land, sizeof(land));
    if (snprintf(path, sizeof(path), "%s/queue.jsonl", land) >= (int)sizeof(path) ||
        !dlx_slurp(path, text, sizeof(text) - 1, &n)) return false;
    text[n] = '\0';
    char *p = strstr(text, tip);
    if (!p || strlen(tip) != 40) return false;
    memset(p, 'a', 40);
    return dlx_write(path, text);
}

static int test_dev_land_forecast_order(void)
{
    int failures = 0;
    TEST("land: forecast observes conflicting second predecessor after clean first") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], flight[64], clean[64], conflict[64], overlap[64], target[64], late[64], snapshot[65], moved[64];
        dlx_isolate("forecast_order");
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        ASSERT(dlx_rig_make(&rig, "forecast_order_rig"));
        ASSERT(dlx_qp_push_main(&rig, "shared.txt", "original\n", base));
        ASSERT(dlx_qp_branch(&rig, "forecast-flight", "flight.txt", "flight\n", NULL, NULL, flight));
        ASSERT(dlx_qp_branch(&rig, "forecast-clean", "other.txt", "ok\n", NULL, NULL, clean));
        ASSERT(dlx_qp_branch(&rig, "forecast-conflict", "shared.txt", "left\n", NULL, NULL, conflict));
        ASSERT(dlx_qp_branch(&rig, "forecast-overlap", "shared.txt", "right\n", NULL, NULL, overlap));
        ASSERT(dlx_qp_branch(&rig, "forecast-target", "shared.txt", "right\n", NULL, NULL, target));
        ASSERT(dlx_qp_push_main(&rig, "moved-main.txt", "unrelated\n", base));
        ASSERT(dlx_qp_branch(&rig, "forecast-late", "late.txt", "late\n", NULL, NULL, late));
        ASSERT(dlx_qp_submit(&rig, flight, 1) && dlx_qp_submit(&rig, clean, 2) &&
               dlx_qp_submit(&rig, conflict, 3) && dlx_qp_submit(&rig, overlap, 4) &&
               dlx_qp_submit(&rig, late, 5) && dlx_qp_submit(&rig, target, 6));
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_sp_forecast_call(&c, base, 6, 0, NULL));
        const struct json_value *page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        const struct json_value *rows = json_get(page, "rows");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "partial");
        ASSERT_STR_EQ(dlx_jstr(page, "base_compatibility"), "clean");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_status"), "unknown");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_reason"), "bound_or_split");
        ASSERT_EQ(json_size(rows), 5);
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 0), "seq")), 1);
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 0), "status"), "unknown");
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 1), "seq")), 2);
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 1), "status"), "disjoint");
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 2), "seq")), 3);
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 2), "status"), "conflict");
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 3), "seq")), 4);
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 3), "status"), "clean_overlap");
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 4), "seq")), 5);
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 4), "status"), "unknown");
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 4), "reason"), "different_merge_bases");
        ASSERT(snprintf(snapshot, sizeof(snapshot), "%s", dlx_jstr(page, "snapshot")) == 64);
        dlx_end(&c);
        ASSERT(dlx_sp_forecast_call(&c, base, 6, 2, snapshot));
        page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        rows = json_get(page, "rows");
        ASSERT_EQ(json_size(rows), 3);
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 0), "seq")), 3);
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 0), "status"), "conflict");
        dlx_end(&c);
        snapshot[0] = snapshot[0] == '0' ? '1' : '0';
        ASSERT(dlx_sp_forecast_call(&c, base, 6, 2, snapshot));
        page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "unknown");
        dlx_end(&c);
        ASSERT(dlx_sp_forecast_call(&c, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 6, 0, NULL));
        page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "unknown");
        dlx_end(&c);
        ASSERT(dlx_forecast_missing_tip(conflict));
        ASSERT(dlx_sp_forecast_call(&c, base, 6, 0, NULL));
        page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        rows = json_get(page, "rows");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "partial");
        ASSERT_STR_EQ(dlx_jstr(json_at(rows, 2), "status"), "unknown");
        dlx_end(&c);
        ASSERT(dlx_qp_push_main(&rig, "shared.txt", "main-conflict\n", moved));
        ASSERT(dlx_sp_forecast_call(&c, moved, 6, 0, NULL));
        page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        ASSERT_STR_EQ(dlx_jstr(page, "base_compatibility"), "conflict");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "unknown");
        dlx_end(&c);
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

static bool dlx_sp_locks(void);
static bool dlx_sp_fetch_tip(const struct dlx_rig *rig, const char *tip);

static int test_dev_land_forecast_cumulative(bool conflict)
{
    int failures = 0;
    TEST("land: ordered forecast rebases queued predecessor before target") {
        struct dlx_rig rig;
        struct dlx_call call;
        char base[64], prior[64], target[64];
        dlx_isolate(conflict ? "forecast_cumulative_conflict" : "forecast_cumulative_clean");
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        ASSERT(dlx_rig_make(&rig, conflict ? "forecast_cumulative_conflict_rig" : "forecast_cumulative_clean_rig"));
        ASSERT(dlx_qp_push_main(&rig, "shared.txt", "old\n", base));
        ASSERT(dlx_qp_branch(&rig, "cumulative-target", "shared.txt", "right\n",
                             NULL, NULL, target));
        ASSERT(dlx_qp_push_main(&rig, "unrelated.txt", "moved\n", base));
        ASSERT(dlx_qp_branch(&rig, "cumulative-prior", conflict ? "shared.txt" : "other.txt",
                             "left\n", NULL, NULL, prior));
        ASSERT(dlx_qp_submit(&rig, prior, 1) && dlx_qp_submit(&rig, target, 2));
        ASSERT(dlx_sp_locks());
        char land[1200], wt[1400];
        dlx_landdir(land, sizeof(land));
        ASSERT(snprintf(wt, sizeof(wt), "%s/wt", land) < (int)sizeof(wt));
        const char *clone[] = { "clone", "--quiet", "--no-hardlinks", rig.clone, wt, NULL };
        ASSERT(dlx_git(NULL, clone) == 0);
        ASSERT(dlx_sp_fetch_tip(&rig, prior) && dlx_sp_fetch_tip(&rig, target));
        ASSERT(dlx_sp_forecast_call(&call, base, 2, 0, NULL));
        const struct json_value *page = json_get(json_get(&call.reply.data,
            "speculative_pair"), "pending_forecast");
        const struct json_value *pair = json_at(json_get(page, "rows"), 0);
        ASSERT_STR_EQ(dlx_jstr(pair, "status"), "unknown");
        ASSERT_STR_EQ(dlx_jstr(pair, "reason"), "different_merge_bases");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_status"), conflict ? "conflict" : "clean");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_reason"),
                      conflict ? "ordered_rebase_conflict" : "ordered_rebase_clean");
        if (conflict)
            ASSERT(strstr(dlx_jstr(page, "cumulative_detail"), "shared.txt") != NULL);
        dlx_end(&call);
        if (conflict) {
            ASSERT(dlx_qp_push_main(&rig, "shared.txt", "on-main\n", base));
            ASSERT(dlx_sp_fetch_tip(&rig, base));
            ASSERT(dlx_sp_forecast_call(&call, base, 1, 0, NULL));
            page = json_get(json_get(&call.reply.data, "speculative_pair"), "pending_forecast");
            ASSERT_STR_EQ(dlx_jstr(page, "base_compatibility"), "conflict");
            ASSERT_STR_EQ(dlx_jstr(page, "status"), "unknown");
            ASSERT_STR_EQ(dlx_jstr(page, "cumulative_reason"), "ordered_rebase_conflict");
            ASSERT(strstr(dlx_jstr(page, "cumulative_detail"), "shared.txt") != NULL);
            dlx_end(&call);
            /* Main later incorporated the queued patch and edited it again.
             * A direct merge conflicts, while rebase skips the applied patch. */
            ASSERT(dlx_qp_push_main(&rig, "shared.txt", "old\n", base));
            ASSERT(dlx_qp_push_main(&rig, "shared.txt", "left\n", base));
            ASSERT(dlx_qp_push_main(&rig, "shared.txt", "after-left\n", base));
            ASSERT(dlx_sp_fetch_tip(&rig, base));
            ASSERT(dlx_sp_forecast_call(&call, base, 1, 0, NULL));
            page = json_get(json_get(&call.reply.data, "speculative_pair"), "pending_forecast");
            ASSERT_STR_EQ(dlx_jstr(page, "base_compatibility"), "conflict");
            ASSERT_STR_EQ(dlx_jstr(page, "status"), "unknown");
            ASSERT_STR_EQ(dlx_jstr(page, "cumulative_status"), "clean");
            ASSERT_STR_EQ(dlx_jstr(page, "cumulative_reason"), "ordered_rebase_clean");
            dlx_end(&call);
        }
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

static int test_dev_land_forecast_page(void)
{
    int failures = 0;
    TEST("land: forecast pages keep a stable snapshot and continue after eight rows") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], tip[64], name[64], path[64], snapshot[65];
        dlx_isolate("forecast_page");
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        ASSERT(dlx_rig_make(&rig, "forecast_page_rig"));
        ASSERT(dlx_qp_push_main(&rig, "anchor.txt", "base\n", base));
        for (int i = 1; i <= 11; i++) {
            snprintf(name, sizeof(name), "forecast-page-%d", i);
            snprintf(path, sizeof(path), "forecast-%d.txt", i);
            ASSERT(dlx_qp_branch(&rig, name, path, "value\n", NULL, NULL, tip));
            ASSERT(dlx_qp_submit(&rig, tip, i));
        }
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_sp_forecast_call(&c, base, 11, 0, NULL));
        const struct json_value *page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "partial");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_status"), "unknown");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_reason"), "predecessor_limit");
        ASSERT_EQ(json_size(json_get(page, "rows")), 8);
        ASSERT_EQ(json_get_int(json_get(page, "cursor")), 8);
        ASSERT(snprintf(snapshot, sizeof(snapshot), "%s", dlx_jstr(page, "snapshot")) == 64);
        dlx_end(&c);
        ASSERT(dlx_sp_forecast_call(&c, base, 11, 8, snapshot));
        page = json_get(json_get(&c.reply.data, "speculative_pair"), "pending_forecast");
        ASSERT_STR_EQ(dlx_jstr(page, "status"), "complete");
        ASSERT_EQ(json_get_int(json_get(page, "after_seq")), 8);
        ASSERT_STR_EQ(dlx_jstr(page, "status_scope"), "page_and_remaining_suffix");
        const struct json_value *rows = json_get(page, "rows");
        ASSERT_EQ(json_size(rows), 2);
        ASSERT_EQ(json_get_int(json_get(json_at(rows, 0), "seq")), 9);
        dlx_end(&c);
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

static bool dlx_sp_fetch_tip(const struct dlx_rig *rig, const char *tip)
{
    char land[1200], wt[1400];
    dlx_landdir(land, sizeof(land));
    if (snprintf(wt, sizeof(wt), "%s/wt", land) >= (int)sizeof(wt)) return false;
    const char *args[] = { "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                           rig->clone, tip, NULL };
    return dlx_git(wt, args) == 0;
}

static bool dlx_sp_tip_status(const struct dlx_call *c, const char *tip,
                               const char *status, bool expect_path)
{
    const struct json_value *outer = json_get(&c->reply.data, "speculative_pair");
    const struct json_value *pair = json_get(outer, "pair");
    const struct json_value *check = json_get(outer, "tip_compatibility");
    if (!pair || !check || strcmp(dlx_jstr(check, "tip"), tip) ||
        strcmp(dlx_jstr(check, "base"), dlx_jstr(pair, "base")) ||
        strcmp(dlx_jstr(check, "tree"), dlx_jstr(pair, "tree")) ||
        strcmp(dlx_jstr(check, "status"), status)) return false;
    if (!expect_path) return true;
    const struct json_value *paths = json_get(check, "conflicts");
    const struct json_value *path = paths ? json_at(paths, 0) : NULL;
    return paths && json_size(paths) == 1 && path && path->type == JSON_STR &&
           !strcmp(json_get_str(path), "semilla-ñ.txt");
}

static int test_dev_land_speculative_author_tip(void)
{
    int failures = 0;
    TEST("land: author tip checks endpoint trees, including same-file disjoint changes") {
        struct dlx_rig rig;
        struct dlx_call call;
        char b[64], clean[64], conflict[64], base[64], tmp[1200];
        const char *missing = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const char *common = "one\n2\n3\n4\n5\n6\n7\n8\n9\nten\n";
        const char *left = "LEFT\n2\n3\n4\n5\n6\n7\n8\n9\nten\n";
        const char *right = "one\n2\n3\n4\n5\n6\n7\n8\n9\nRIGHT\n";
        const char *bad = "OTHER\n2\n3\n4\n5\n6\n7\n8\n9\nten\n";
        dlx_isolate("spec_author_tip");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_rig_make(&rig, "spec_author_tip_rig"));
        ASSERT(dlx_qp_push_main(&rig, "semilla-ñ.txt", common, base));
        ASSERT(dlx_qp_branch(&rig, "tip-b", "semilla-ñ.txt", left, NULL, NULL, b));
        ASSERT(dlx_qp_branch(&rig, "tip-clean", "semilla-ñ.txt", right, NULL, NULL, clean));
        ASSERT(dlx_qp_branch(&rig, "tip-conflict", "semilla-ñ.txt", bad, NULL, NULL, conflict));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1) && dlx_qp_submit(&rig, b, 2));
        setenv("GIT_COMMITTER_DATE", DLX_SP_DATE, 1);
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_sp_fetch_tip(&rig, clean) && dlx_sp_fetch_tip(&rig, conflict));
        char land[1200], wt[1400], local[80];
        dlx_landdir(land, sizeof(land));
        ASSERT(snprintf(wt, sizeof(wt), "%s/wt", land) < (int)sizeof(wt));
        ASSERT(dlx_sp_tip_call(&call, clean));
        ASSERT(dlx_sp_tip_status(&call, clean, "clean", false));
        const struct json_value *outer = json_get(&call.reply.data, "speculative_pair");
        const struct json_value *pair = json_get(outer, "pair");
        ASSERT(snprintf(local, sizeof(local), "%s", dlx_jstr(pair, "local")) == 40);
        dlx_end(&call);
        const char *replace_pair[] = { "replace", local, conflict, NULL };
        const char *unreplace_pair[] = { "replace", "-d", local, NULL };
        ASSERT(dlx_git(wt, replace_pair) == 0);
        ASSERT(dlx_sp_tip_call(&call, clean));
        ASSERT(dlx_sp_tip_status(&call, clean, "unknown", false));
        dlx_end(&call);
        ASSERT(dlx_git(wt, unreplace_pair) == 0);
        const char *replace[] = { "replace", clean, conflict, NULL };
        ASSERT(dlx_git(wt, replace) == 0);
        ASSERT(dlx_sp_tip_call(&call, clean));
        ASSERT(dlx_sp_tip_status(&call, clean, "clean", false));
        dlx_end(&call);
        ASSERT(dlx_sp_tip_call(&call, conflict));
        ASSERT(dlx_sp_tip_status(&call, conflict, "conflict", true));
        dlx_end(&call);
        ASSERT(dlx_sp_tip_call(&call, missing));
        ASSERT(dlx_sp_tip_status(&call, missing, "unknown", false));
        dlx_end(&call);
        ASSERT(dlx_sp_dir_empty(tmp));
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

static int test_dev_land_speculative_train_pair(void)
{
    int failures = 0;
    TEST("land: decision reports the stacked tip and member rows a train would form") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], real[64], real_base[64],
            real_tree[64], member[64];
        dlx_isolate("spec_train");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_train_rig", true, b, c3, d));
        ASSERT(dlx_sp_decide(&c, 3, NULL, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        ASSERT_EQ(json_get_int(json_get(json_get(&c.reply.data, "speculative_pair"), "train_width")), 3);
        dlx_end(&c);
        ASSERT_STR_EQ(p.status, "pair");
        ASSERT_EQ(p.nrows, 3);
        ASSERT_EQ(p.seq[0], 2);
        ASSERT_EQ(p.seq[1], 3);
        ASSERT_EQ(p.seq[2], 4);
        ASSERT_STR_EQ(p.local, p.commit[2]);
        ASSERT(dlx_sp_dir_empty(tmp));
        /* The width the driver reads from its own environment is honoured
         * when none is given; width 2 stacks one member. */
        setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1);
        ASSERT(dlx_sp_decide(&c, 0, NULL, 0, true) && dlx_ok(&c));
        struct dlx_sp_pair narrow;
        dlx_sp_read(&c, &narrow);
        dlx_end(&c);
        ASSERT_EQ(narrow.nrows, 2);
        unsetenv("ZCL_LAND_TRAIN_WIDTH");
        /* The driver forms that train once row 1 has landed. */
        setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1);
        ASSERT(dlx_sp_advance());
        ASSERT(dlx_tr_file_field("queue.jsonl", 2, "local", real, sizeof(real)));
        ASSERT(dlx_tr_file_field("queue.jsonl", 2, "base", real_base, sizeof(real_base)));
        ASSERT(dlx_sp_tree_of(&rig, real, real_tree));
        ASSERT_STR_EQ(real_base, p.base);
        ASSERT_STR_EQ(real_tree, p.tree);
        ASSERT_STR_EQ(real, p.local);
        ASSERT(dlx_tr_file_field("queue.jsonl", 2, "train_commit", member, sizeof(member)));
        ASSERT_STR_EQ(member, p.commit[0]);
        ASSERT(dlx_tr_file_field("queue.jsonl", 3, "train_commit", member, sizeof(member)));
        ASSERT_STR_EQ(member, p.commit[1]);
        ASSERT(dlx_tr_file_field("queue.jsonl", 4, "train_commit", member, sizeof(member)));
        ASSERT_STR_EQ(member, p.commit[2]);
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

/* The read-only decision opens the step and queue lock files that exist; a
 * queue nobody has stepped yet has neither. */
static bool dlx_sp_locks(void)
{
    static const char *const names[] = { "step.lock", "queue.lock" };
    char land[1200], path[1400];
    dlx_landdir(land, sizeof(land));
    for (size_t i = 0; i < 2; i++) {
        (void)snprintf(path, sizeof(path), "%s/%s", land, names[i]);
        int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0 || close(fd) != 0)
            return false;
    }
    return true;
}

/* Change the persisted in-flight phase fixture. */
static bool dlx_sp_phase(const char *from, const char *to)
{
    static char text[131072];
    char land[1200], path[1400], want[64], with[64], *at;
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    (void)snprintf(want, sizeof(want), "\"phase\":\"%s\"", from);
    (void)snprintf(with, sizeof(with), "\"phase\":\"%s\"", to);
    if (!dlx_slurp(path, text, sizeof(text) - 64, &len))
        return false;
    text[len] = '\0';
    at = strstr(text, want);
    if (!at)
        return false;
    memmove(at + strlen(with), at + strlen(want), strlen(at + strlen(want)) + 1);
    memcpy(at, with, strlen(with));
    return dlx_write(path, text);
}

/* One speculative decision that must pass with no pair for `reason`. */
static bool dlx_sp_none_width(int64_t width, const char *reason,
                              const char *detail_part)
{
    struct dlx_call c;
    struct dlx_sp_pair p;
    bool ran = dlx_sp_decide(&c, width, NULL, 0, true), ok = ran && dlx_ok(&c);
    memset(&p, 0, sizeof(p));
    if (ok)
        dlx_sp_read(&c, &p);
    dlx_end(&c);
    ok = ok && strcmp(p.status, "none") == 0 && strcmp(p.reason, reason) == 0 &&
         p.local[0] == '\0' && (!detail_part || strstr(p.detail, detail_part));
    if (!ok)
        printf("[want none/%s got %s/%s: %s] ", reason, ok ? "" : p.status,
               p.reason, p.detail);
    return ok;
}

static bool dlx_sp_none(const char *reason, const char *detail_part)
{
    return dlx_sp_none_width(DLX_SP_SOLO, reason, detail_part);
}

static bool dlx_spec_plan_call(struct dlx_call *c, const char *out, const char *root)
{
    static const char hash[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static const char *const keys[] = {
        "source_id", "signer_pubkey", "source_root", "source_cas_root",
        "changed_set_root", "impact_policy_root"
    };
    struct json_value pins;
    char why[256] = {0};
    dlx_begin(c, "speculate");
    json_init(&pins);
    json_set_object(&pins);
    bool ok = json_push_kv_str(&pins, "repository", root) &&
        json_push_kv_str(&pins, "destination", root);
    for (size_t i = 0; ok && i < sizeof(keys) / sizeof(keys[0]); i++)
        ok = json_push_kv_str(&pins, keys[i], hash);
    ok = ok && json_push_kv_str(&c->input, "bundle_out", out) &&
        json_push_kv(&c->input, "remote_pins", &pins) &&
        zcl_command_registry_input_validate(c->request.spec, &c->input, why, sizeof(why));
    json_free(&pins);
    if (ok) {
        zcl_native_handle_dev_land_speculate(&c->request, &c->reply);
        if (!dlx_ok(c)) printf("[plan refused: %s] ", dlx_err_code(c));
    } else {
        printf("[plan input rejected: %s] ", why);
    }
    return ok && dlx_ok(c);
}

static bool dlx_sp_no_plan(const struct dlx_rig *rig, const char *reason)
{
    struct dlx_call c;
    char path[1400];
    (void)snprintf(path, sizeof(path), "%s/refused.bundle", g_dlx_state);
    bool ok = dlx_spec_plan_call(&c, path, rig->clone);
    const struct json_value *sp = json_get(&c.reply.data, "speculative_pair");
    ok = ok && strcmp(dlx_jstr(sp, "status"), "none") == 0 &&
        strcmp(dlx_jstr(sp, "reason"), reason) == 0 &&
        !json_get(sp, "remote_plan") && access(path, F_OK) != 0;
    dlx_end(&c);
    return ok;
}

static int test_dev_land_speculative_no_pair(void)
{
    int failures = 0;
    TEST("land: decision names why there is no speculative pair") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], c3[64], d[64], tmp[1200], flight[80];
        static char before[200000], after[200000];
        /* Rows queued, none in flight. */
        dlx_isolate("spec_none_idle");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_tr_rig(&rig, "spec_none_idle_rig", "running", "b.txt", b, c3));
        ASSERT(dlx_sp_locks() && dlx_sp_none("nothing_in_flight", NULL));
        ASSERT(dlx_sp_no_plan(&rig, "nothing_in_flight"));
        /* An empty queue after the rows landed. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        for (int i = 0; i < 12; i++) {
            dlx_begin(&c, "step");
            bool done = dlx_run(&c) && dlx_ok(&c) && strcmp(dlx_str(&c, "state"), "empty") == 0;
            dlx_end(&c);
            if (done)
                break;
        }
        ASSERT(dlx_sp_locks() && dlx_sp_none("nothing_in_flight", NULL));
        dlx_sp_env_end();
        /* In flight, with nothing queued behind it. */
        dlx_isolate("spec_none_alone");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_none_alone_rig", false, b, c3, d));
        {
            /* Drop rows 2 and 3 by cancelling them. */
            for (int seq = 2; seq <= 3; seq++) {
                dlx_begin(&c, "cancel");
                (void)json_push_kv_int(&c.input, "seq", seq);
                ASSERT(dlx_run(&c) && dlx_ok(&c));
                dlx_end(&c);
            }
        }
        ASSERT(dlx_sp_none("nothing_queued", NULL));
        ASSERT(dlx_sp_no_plan(&rig, "nothing_queued"));
        dlx_sp_env_end();
        /* The next row cannot start as a first attempt: it is held. */
        dlx_isolate("spec_none_held");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_none_held_rig", false, b, c3, d));
        dlx_begin(&c, "cancel");
        (void)json_push_kv_int(&c.input, "seq", 3);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "hold");
        (void)json_push_kv_int(&c.input, "seq", 2);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        ASSERT(dlx_sp_none("next_row_not_joinable", "seq=2"));
        dlx_sp_env_end();
        /* The next row conflicts with what the in-flight row adds. */
        dlx_isolate("spec_none_conflict");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_tr_rig(&rig, "spec_none_conflict_rig", "running", "change.txt", b, c3));
        setenv("GIT_COMMITTER_DATE", DLX_SP_DATE, 1);
        ASSERT(dlx_tr_beat("started", 0, 1));
        ASSERT(dlx_tr_file_field("queue.jsonl", 1, "local", flight, sizeof(flight)));
        ASSERT(dlx_sp_state(&rig, before, sizeof(before)));
        ASSERT(dlx_sp_none("rebase_conflict", "change.txt"));
        ASSERT(dlx_sp_state(&rig, after, sizeof(after)));
        ASSERT_STR_EQ(before, after);
        ASSERT(dlx_sp_dir_empty(tmp));
        /* An in-flight row still preparing has not fixed the pair it will
         * push, so nothing can be predicted from it. */
        dlx_sp_env_end();
        dlx_isolate("spec_none_prebuild");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_none_prebuild_rig", false, b, c3, d));
        ASSERT(dlx_sp_phase("prove", "prebuild"));
        ASSERT(dlx_sp_none("in_flight_pair_not_final", "rebasing or preparing"));
        ASSERT(dlx_sp_no_plan(&rig, "in_flight_not_proving"));
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

/* Save the caller's PATH and prepend the shim directory without a size limit. */
static bool dlx_sp_path_begin(const char *dir, char **saved)
{
    const char *old = getenv("PATH");
    if (!old)
        return false;
    *saved = strdup(old);
    if (!*saved)
        return false;
    int n = snprintf(NULL, 0, "%s:%s", dir, *saved);
    char *path = n >= 0 ? malloc((size_t)n + 1) : NULL;
    if (!path) {
        free(*saved);
        *saved = NULL;
        return false;
    }
    (void)snprintf(path, (size_t)n + 1, "%s:%s", dir, *saved);
    bool ok = setenv("PATH", path, 1) == 0;
    free(path);
    if (!ok) {
        free(*saved);
        *saved = NULL;
    }
    return ok;
}

static void dlx_sp_shim_end(char **saved)
{
    if (*saved) {
        (void)setenv("PATH", *saved, 1);
        free(*saved);
        *saved = NULL;
    }
    unsetenv("DLX_SP_QUEUE");
}

/* A `git` ahead of the real one that stalls only `worktree add`. */
static bool dlx_sp_slow_git(char **saved)
{
    char dir[1200], path[1400];
    const char *body =
        "#!/bin/sh\ncase \"$*\" in *'worktree add'*) exec sleep 30;; esac\n"
        "PATH=\"${PATH#*:}\"\nexport PATH\nexec git \"$@\"\n";
    (void)snprintf(dir, sizeof(dir), "%s/slow-git", g_dlx_state);
    if (mkdir(dir, 0700) != 0 ||
        snprintf(path, sizeof(path), "%s/git", dir) >= (int)sizeof(path) ||
        !dlx_write(path, body) ||
        chmod(path, 0700) != 0)
        return false;
    return dlx_sp_path_begin(dir, saved);
}

static int test_dev_land_speculative_budget(void)
{
    int failures = 0;
    char *saved = NULL;
    TEST("land: the speculative pair stops at its time budget and leaves nothing behind") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], base[80];
        static char before[200000], after[200000];
        dlx_isolate("spec_budget");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_budget_rig", false, b, c3, d));
        ASSERT(dlx_sp_state(&rig, before, sizeof(before)));
        ASSERT(dlx_tr_file_field("queue.jsonl", 1, "base", base, sizeof base));
        ASSERT(dlx_sp_slow_git(&saved));
        int64_t started = platform_time_monotonic_us();
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, NULL, 1000, true) && dlx_ok(&c));
        int64_t took_ms = (platform_time_monotonic_us() - started) / 1000;
        dlx_sp_read(&c, &p);
        dlx_end(&c);
        ASSERT_STR_EQ(p.status, "none");
        ASSERT_STR_EQ(p.reason, "budget_exhausted");
        ASSERT(took_ms < 15000);
        started = platform_time_monotonic_us();
        ASSERT(dlx_sp_forecast_budget(&c, base, 2, 0, NULL, 1000));
        took_ms = (platform_time_monotonic_us() - started) / 1000;
        const struct json_value *page = json_get(json_get(&c.reply.data,
            "speculative_pair"), "pending_forecast");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_status"), "unknown");
        ASSERT_STR_EQ(dlx_jstr(page, "cumulative_reason"), "budget_exhausted");
        ASSERT(took_ms < 15000);
        dlx_end(&c);
        dlx_sp_shim_end(&saved);
        ASSERT(dlx_sp_state(&rig, after, sizeof(after)));
        ASSERT_STR_EQ(before, after);
        ASSERT(dlx_sp_dir_empty(tmp));
        PASS();
    }
_test_next:;
    dlx_sp_shim_end(&saved);
    dlx_sp_env_end();
    return failures;
}

static bool dlx_sp_bundle_heads(const struct dlx_rig *rig, const char *bundle,
                                char tip[64])
{
    char out[1024];
    const char *args[] = { "bundle", "list-heads", bundle, NULL };
    if (dlx_git_out(rig->clone, args, out, sizeof(out)) != 0 ||
        strlen(out) < 41 || strchr(out, '\n'))
        return false;
    (void)snprintf(tip, 64, "%.40s", out);
    return true;
}

static int test_dev_land_speculative_bundle(void)
{
    int failures = 0;
    TEST("land: bundle_out writes the pair's bundle and offer and refuses an existing path") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], out[1400], offer[1500], tip[64],
            first[16384], second[16384], verify[1024];
        size_t first_len = 0, second_len = 0;
        dlx_isolate("spec_bundle");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_bundle_rig", false, b, c3, d));
        (void)snprintf(out, sizeof(out), "%s/pair.bundle", g_dlx_state);
        (void)snprintf(offer, sizeof(offer), "%s.offer.json", out);
        ASSERT(access(out, F_OK) != 0);
        /* No bundle_out, no file. */
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, NULL, 0, true) && dlx_ok(&c));
        dlx_end(&c);
        ASSERT(access(out, F_OK) != 0 && access(offer, F_OK) != 0);
        /* With it, the bundle's one head is the reported pair's local. */
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, out, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        const struct json_value *bundle = json_get(json_get(&c.reply.data, "speculative_pair"), "bundle");
        ASSERT_STR_EQ(dlx_jstr(bundle, "bundle"), out);
        ASSERT_STR_EQ(dlx_jstr(bundle, "offer"), offer);
        dlx_end(&c);
        ASSERT_STR_EQ(p.status, "pair");
        ASSERT(dlx_sp_bundle_heads(&rig, out, tip));
        ASSERT_STR_EQ(tip, p.local);
        const char *vfy[] = { "bundle", "verify", out, NULL };
        ASSERT(dlx_git_out(rig.clone, vfy, verify, sizeof(verify)) == 0);
        ASSERT(dlx_qp_file_has(offer, p.local) && dlx_qp_file_has(offer, p.base));
        ASSERT(dlx_slurp(out, first, sizeof(first), &first_len));
        /* An existing bundle_out or offer is refused before any work. */
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, out, 0, true));
        ASSERT_STR_EQ(dlx_err_code(&c), "SEND_BUNDLE_EXISTS");
        ASSERT(json_get(&c.reply.data, "speculative_pair") == NULL);
        dlx_end(&c);
        ASSERT(dlx_slurp(out, second, sizeof(second), &second_len));
        ASSERT(first_len == second_len && memcmp(first, second, first_len) == 0);
        ASSERT(remove(out) == 0);
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, out, 0, true));
        ASSERT_STR_EQ(dlx_err_code(&c), "SEND_OFFER_EXISTS");
        dlx_end(&c);
        ASSERT(access(out, F_OK) != 0);
        ASSERT(dlx_sp_dir_empty(tmp));
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

/* The git shim runs an action before calls matching its configured word. */
static bool dlx_sp_shim_git(char **saved, const char *match,
                            const char *action)
{
    char dir[1200], path[1400], body[2400];
    (void)snprintf(dir, sizeof(dir), "%s/shim-git", g_dlx_state);
    if ((mkdir(dir, 0700) != 0 && errno != EEXIST) ||
        snprintf(path, sizeof(path), "%s/git", dir) >= (int)sizeof(path) ||
        snprintf(body, sizeof(body),
                 "#!/bin/sh\ncase \" $* \" in *' %s '*) %s;; esac\n"
                 "PATH=\"${PATH#*:}\"\nexport PATH\nexec git \"$@\"\n", match, action) >=
            (int)sizeof(body) ||
        !dlx_write(path, body) ||
        chmod(path, 0700) != 0)
        return false;
    return dlx_sp_path_begin(dir, saved);
}

/* The queue file's path, in DLX_SP_QUEUE for a shim to edit. */
static void dlx_sp_queue_env(void)
{
    char land[1200], path[1400];
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    setenv("DLX_SP_QUEUE", path, 1);
}

/* Rebase timeout takes precedence over its interrupted conflict probe. */
static int test_dev_land_speculative_budget_in_rebase(void)
{
    int failures = 0;
    char *saved = NULL;
    TEST("land: a budget that runs out inside the head's rebase is no conflict") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200];
        dlx_isolate("spec_budget_rebase");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_budget_rebase_rig", false, b, c3, d));
        ASSERT(dlx_sp_shim_git(&saved, "rebase", "exec sleep 30"));
        int64_t started = platform_time_monotonic_us();
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, NULL, 4000, true) && dlx_ok(&c));
        int64_t took_ms = (platform_time_monotonic_us() - started) / 1000;
        dlx_sp_read(&c, &p);
        dlx_end(&c);
        dlx_sp_shim_end(&saved);
        if (strcmp(p.reason, "budget_exhausted") != 0)
            printf("[want none/budget_exhausted got %s/%s: %s] ", p.status,
                   p.reason, p.detail);
        ASSERT_STR_EQ(p.status, "none");
        ASSERT_STR_EQ(p.reason, "budget_exhausted");
        ASSERT(took_ms < 15000);
        ASSERT(dlx_sp_dir_empty(tmp));
        PASS();
    }
_test_next:;
    dlx_sp_shim_end(&saved);
    dlx_sp_env_end();
    return failures;
}

/* A pair goes stale if either source row leaves the queue. */
static int test_dev_land_speculative_row_leaves(void)
{
    int failures = 0;
    char *saved = NULL;
    TEST("land: a pair is dropped when the in-flight row or the next row leaves the queue") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200];
        static const char *const drops[] = {
            "grep -v '\"state\":\"inflight\"' \"$DLX_SP_QUEUE\" > \"$DLX_SP_QUEUE.new\"; mv \"$DLX_SP_QUEUE.new\" \"$DLX_SP_QUEUE\"",
            "grep -v '\"state\":\"queued\"' \"$DLX_SP_QUEUE\" > \"$DLX_SP_QUEUE.new\"; mv \"$DLX_SP_QUEUE.new\" \"$DLX_SP_QUEUE\"",
        };
        for (size_t i = 0; i < sizeof(drops) / sizeof(drops[0]); i++) {
            dlx_isolate(i ? "spec_leave_head" : "spec_leave_flight");
            ASSERT(dlx_sp_tmpdir(tmp));
            ASSERT(dlx_sp_rig(&rig, i ? "spec_leave_head_rig" : "spec_leave_flight_rig", false, b, c3, d));
            dlx_sp_queue_env();
            ASSERT(dlx_sp_shim_git(&saved, "rebase", drops[i]));
            ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, NULL, 0, true) && dlx_ok(&c));
            dlx_sp_read(&c, &p);
            dlx_end(&c);
            dlx_sp_shim_end(&saved);
            if (strcmp(p.reason, "queue_moved") != 0)
                printf("[want none/queue_moved got %s/%s] ", p.status, p.reason);
            ASSERT_STR_EQ(p.status, "none");
            ASSERT_STR_EQ(p.reason, "queue_moved");
            ASSERT(p.local[0] == '\0');
            ASSERT(dlx_sp_dir_empty(tmp));
            dlx_sp_env_end();
        }
        PASS();
    }
_test_next:;
    dlx_sp_shim_end(&saved);
    dlx_sp_env_end();
    return failures;
}

static int test_dev_land_speculative_persisted_plan(void)
{
    int failures = 0;
    TEST("land: the driver atomically persists width and speculation stages a pinned plan") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], land[1200], path[1400], out[1400], prior[1400];
        struct stat before, after;
        dlx_isolate("spec_config_plan");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT_EQ(unsetenv("ZCL_LAND_TRAIN_WIDTH"), 0);
        ASSERT(dlx_sp_rig(&rig, "spec_config_plan_rig", true, b, c3, d));
        dlx_landdir(land, sizeof(land));
        (void)snprintf(path, sizeof(path), "%s/config.json", land);
        (void)snprintf(out, sizeof(out), "%s/spec.bundle", land);
        (void)snprintf(prior, sizeof(prior), "%s/previous-config.json", land);
        ASSERT(dlx_qp_file_has(path, "{\"train_width\":1}"));
        ASSERT_EQ(stat(path, &before), 0);
        ASSERT_EQ(link(path, prior), 0);
        ASSERT_EQ(setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1), 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        ASSERT_EQ(stat(path, &after), 0);
        ASSERT(before.st_ino != after.st_ino);
        ASSERT(dlx_qp_file_has(prior, "{\"train_width\":1}"));
        ASSERT(dlx_qp_file_has(path, "{\"train_width\":2}"));
        ASSERT_EQ(unsetenv("ZCL_LAND_TRAIN_WIDTH"), 0);
        ASSERT(dlx_spec_plan_call(&c, out, rig.clone));
        dlx_sp_read(&c, &p);
        const struct json_value *sp = json_get(&c.reply.data, "speculative_pair");
        const struct json_value *plan = json_get(sp, "remote_plan");
        const struct json_value *input = json_get(plan, "input");
        ASSERT_STR_EQ(dlx_jstr(sp, "train_width_source"), "config");
        ASSERT_STR_EQ(dlx_jstr(plan, "command"), "dev.proof.remote");
        ASSERT_STR_EQ(dlx_jstr(input, "operation"), "execute");
        ASSERT_STR_EQ(dlx_jstr(input, "local_commit"), p.local);
        ASSERT_STR_EQ(dlx_jstr(input, "remote_base"), p.flight_local);
        ASSERT_STR_EQ(dlx_jstr(input, "git_tree"), p.tree);
        ASSERT_EQ(p.nrows, 2);
        ASSERT_EQ(p.seq[0], 2);
        ASSERT_EQ(p.seq[1], 3);
        dlx_end(&c);
        ASSERT(dlx_write(path, "{\"train_width\":24,\"train_width\":1}\n"));
        ASSERT(dlx_sp_none_width(0, "width_unknown", "train_width"));
        ASSERT(dlx_write(path, "{\"train_width\":25}\n"));
        ASSERT(dlx_sp_none_width(0, "width_unknown", "train_width"));
        ASSERT_EQ(unlink(path), 0);
        ASSERT_EQ(symlink(prior, path), 0);
        ASSERT(dlx_sp_none_width(0, "width_unknown", "train_width"));
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

/* Report the source of explicitly supplied widths. */
static int test_dev_land_speculative_width(void)
{
    int failures = 0;
    TEST("land: the prediction names its train width and refuses to guess one") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200];
        dlx_isolate("spec_width");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_width_rig", true, b, c3, d));
        char land[1200], config[1400];
        dlx_landdir(land, sizeof(land));
        (void)snprintf(config, sizeof(config), "%s/config.json", land);
        ASSERT(unlink(config) == 0);
        /* Simulate a queue that has never persisted its driver configuration. */
        unsetenv("ZCL_LAND_TRAIN_WIDTH");
        ASSERT(dlx_sp_none_width(0, "width_unknown", "train_width"));
        ASSERT(dlx_sp_dir_empty(tmp));
        /* Given: echoed with its source. */
        ASSERT(dlx_sp_decide(&c, 3, NULL, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        const struct json_value *sp = json_get(&c.reply.data, "speculative_pair");
        ASSERT_STR_EQ(dlx_jstr(sp, "train_width_source"), "input");
        dlx_end(&c);
        ASSERT_EQ(p.nrows, 3);
        /* The environment, when the caller really has the lander's. */
        setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1);
        ASSERT(dlx_sp_decide(&c, 0, NULL, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        sp = json_get(&c.reply.data, "speculative_pair");
        ASSERT_STR_EQ(dlx_jstr(sp, "train_width_source"), "environment");
        dlx_end(&c);
        ASSERT_EQ(p.nrows, 2);
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

static bool dlx_sp_row_edit(long long seq, const char *from, const char *to)
{
    static char text[131072];
    char land[1200], path[1400], anchor[48];
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    (void)snprintf(anchor, sizeof(anchor), "\n{\"seq\":%lld,", seq);
    if (!dlx_slurp(path, text, sizeof(text) - 64, &len))
        return false;
    text[len] = '\0';
    char *row = strstr(text, anchor);
    if (!row && strncmp(text, anchor + 1, strlen(anchor) - 1) == 0)
        row = text;
    char *at = row ? strstr(row + 1, from) : NULL, *eol = row ? strchr(row + 1, '\n') : NULL;
    if (!at || (eol && at > eol))
        return false;
    memmove(at + strlen(to), at + strlen(from), strlen(at + strlen(from)) + 1);
    memcpy(at, to, strlen(to));
    return dlx_write(path, text);
}

/* Retries and train_solo heads use a plain solo rebase. */
static int test_dev_land_speculative_solo_head(void)
{
    int failures = 0;
    TEST("land: a train_solo or retried next row predicts a solo pair") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200];
        static const char *const marks[][2] = {
            { "\"train_solo\":0", "\"train_solo\":1" },
            { "\"attempt\":1,", "\"attempt\":2," },
        };
        for (size_t i = 0; i < 2; i++) {
            dlx_isolate(i ? "spec_solo_retry" : "spec_solo_train");
            ASSERT(dlx_sp_tmpdir(tmp));
            ASSERT(dlx_sp_rig(&rig, i ? "spec_solo_retry_rig" : "spec_solo_train_rig", true, b, c3, d));
            ASSERT(dlx_sp_row_edit(2, marks[i][0], marks[i][1]));
            ASSERT(dlx_sp_decide(&c, 3, NULL, 0, true) && dlx_ok(&c));
            dlx_sp_read(&c, &p);
            dlx_end(&c);
            if (strcmp(p.status, "pair") != 0)
                printf("[want pair got %s/%s: %s] ", p.status, p.reason, p.detail);
            ASSERT_STR_EQ(p.status, "pair");
            ASSERT_EQ(p.nrows, 1);
            ASSERT_EQ(p.seq[0], 2);
            ASSERT(dlx_sp_dir_empty(tmp));
            dlx_sp_env_end();
        }
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

/* Speculation works with a disabled signer and produces unsigned commits. */
static int test_dev_land_speculative_unsigned(void)
{
    int failures = 0;
    struct dlx_rig rig = {0};
    bool configured = false;
    TEST("land: the speculative pair is built unsigned even when the repository signs") {
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], commit[8192];
        const char *on[] = { "config", "commit.gpgsign", "true", NULL };
        const char *prog[] = { "config", "gpg.program", "/bin/false", NULL };
        dlx_isolate("spec_unsigned");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_unsigned_rig", true, b, c3, d));
        ASSERT(dlx_git_out(rig.clone, on, commit, sizeof(commit)) == 0);
        configured = true;
        ASSERT(dlx_git_out(rig.clone, prog, commit, sizeof(commit)) == 0);
        ASSERT(dlx_sp_decide(&c, 3, NULL, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        {
            const struct json_value *pr = json_get(json_get(&c.reply.data, "speculative_pair"), "pair");
            const struct json_value *u = pr ? json_get(pr, "unsigned") : NULL;
            ASSERT(u != NULL && json_get_bool(u));
        }
        dlx_end(&c);
        if (strcmp(p.status, "pair") != 0)
            printf("[want pair got %s/%s: %s] ", p.status, p.reason, p.detail);
        ASSERT_STR_EQ(p.status, "pair");
        ASSERT_EQ(p.nrows, 3);
        for (int64_t i = 0; i < p.nrows; i++) {
            const char *show[] = { "cat-file", "commit", p.commit[i], NULL };
            ASSERT(dlx_git_out(rig.clone, show, commit, sizeof(commit)) == 0);
            ASSERT(strstr(commit, "gpgsig") == NULL);
        }
        ASSERT(dlx_sp_dir_empty(tmp));
        PASS();
    }
_test_next:;
    if (configured) {
        char out[256];
        const char *a[] = { "config", "--unset", "commit.gpgsign", NULL };
        const char *g[] = { "config", "--unset", "gpg.program", NULL };
        (void)dlx_git_out(rig.clone, a, out, sizeof(out));
        (void)dlx_git_out(rig.clone, g, out, sizeof(out));
    }
    dlx_sp_env_end();
    return failures;
}

/* Scratch cleanup retires crashed worktrees and retains recent worktrees. */
static int test_dev_land_speculative_stale_scratch(void)
{
    int failures = 0;
    TEST("land: the next speculative call clears a crashed call's scratch worktree") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], old_dir[1400], old_wt[1500],
            young_dir[1400], young_wt[1500], list[16384], out[512];
        dlx_isolate("spec_stale");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_stale_rig", false, b, c3, d));
        (void)snprintf(old_dir, sizeof(old_dir), "%s/z23-land-spec-0000000000000dead", tmp);
        (void)snprintf(old_wt, sizeof(old_wt), "%s/wt", old_dir);
        (void)snprintf(young_dir, sizeof(young_dir), "%s/z23-land-spec-0000000000000beef", tmp);
        (void)snprintf(young_wt, sizeof(young_wt), "%s/wt", young_dir);
        ASSERT(mkdir(old_dir, 0700) == 0 && mkdir(young_dir, 0700) == 0);
        const char *add_old[] = { "worktree", "add", "--quiet", "--detach", "--no-checkout", old_wt, "HEAD", NULL };
        const char *add_young[] = { "worktree", "add", "--quiet", "--detach", "--no-checkout", young_wt, "HEAD", NULL };
        ASSERT(dlx_git_out(rig.clone, add_old, out, sizeof(out)) == 0);
        ASSERT(dlx_git_out(rig.clone, add_young, out, sizeof(out)) == 0);
        struct utimbuf past = { time(NULL) - 3 * 3600, time(NULL) - 3 * 3600 };
        ASSERT(utime(old_dir, &past) == 0);
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, NULL, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        dlx_end(&c);
        ASSERT_STR_EQ(p.status, "pair");
        const char *wts[] = { "worktree", "list", "--porcelain", NULL };
        ASSERT(dlx_git_out(rig.clone, wts, list, sizeof(list)) == 0);
        if (access(old_dir, F_OK) == 0 || strstr(list, old_wt))
            printf("[stale scratch left: dir=%d registered=%d] ", access(old_dir, F_OK) == 0, strstr(list, old_wt) != NULL);
        ASSERT(access(old_dir, F_OK) != 0);
        ASSERT(strstr(list, old_wt) == NULL);
        ASSERT(access(young_wt, F_OK) == 0 && strstr(list, young_wt) != NULL);
        PASS();
    }
_test_next:;
    dlx_sp_env_end();
    return failures;
}

/* Exclusive bundle output preserves racing files and respects the budget. */
static int test_dev_land_speculative_bundle_exclusive(void)
{
    int failures = 0;
    char *saved = NULL;
    TEST("land: bundle_out never replaces or removes a file it did not create") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dlx_sp_pair p;
        char b[64], c3[64], d[64], tmp[1200], out[1400], offer[1500], text[256],
            action[1700];
        size_t len = 0;
        dlx_isolate("spec_bundle_race");
        ASSERT(dlx_sp_tmpdir(tmp));
        ASSERT(dlx_sp_rig(&rig, "spec_bundle_race_rig", false, b, c3, d));
        (void)snprintf(out, sizeof(out), "%s/raced.bundle", g_dlx_state);
        (void)snprintf(offer, sizeof(offer), "%s.offer.json", out);
        /* The file appears after the up-front check, before git writes. */
        (void)snprintf(action, sizeof(action), "echo precious > '%s'", out);
        ASSERT(dlx_sp_shim_git(&saved, "bundle", action));
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, out, 0, true) && dlx_ok(&c));
        dlx_sp_read(&c, &p);
        const struct json_value *bundle = json_get(json_get(&c.reply.data, "speculative_pair"), "bundle");
        ASSERT(bundle && json_get(bundle, "error") != NULL);
        dlx_end(&c);
        dlx_sp_shim_end(&saved);
        ASSERT(dlx_slurp(out, text, sizeof(text) - 1, &len));
        text[len] = '\0';
        if (strcmp(text, "precious\n") != 0)
            printf("[the raced file was changed: %s] ", text);
        ASSERT_STR_EQ(text, "precious\n");
        ASSERT(access(offer, F_OK) != 0);
        ASSERT(dlx_sp_dir_empty(tmp));
        /* A stalled bundle step is stopped by the budget. */
        ASSERT(remove(out) == 0);
        ASSERT(dlx_sp_shim_git(&saved, "bundle", "exec sleep 30"));
        int64_t started = platform_time_monotonic_us();
        ASSERT(dlx_sp_decide(&c, DLX_SP_SOLO, out, 4000, true) && dlx_ok(&c));
        int64_t took_ms = (platform_time_monotonic_us() - started) / 1000;
        dlx_end(&c);
        dlx_sp_shim_end(&saved);
        ASSERT(took_ms < 15000);
        ASSERT(access(out, F_OK) != 0 && access(offer, F_OK) != 0);
        ASSERT(dlx_sp_dir_empty(tmp));
        PASS();
    }
_test_next:;
    dlx_sp_shim_end(&saved);
    dlx_sp_env_end();
    return failures;
}

int test_dev_land_train_cases_01(void)
{
    int failures = 0;
    failures += test_dev_land_train_observation_stop();
    failures += test_dev_land_train_lint_red_keeps_prefix();
    failures += test_dev_land_train_lint_red_first_member();
    failures += test_dev_land_train_lint_red_skips_first_member();
    failures += test_dev_land_train_lint_red_skips_middle_member();
    failures += test_dev_land_train_lint_red_cohort_exact();
    failures += test_dev_land_train_host_load_bounded();
    failures += test_dev_land_train_three_rows_one_proof();
    failures += test_dev_land_train_width_parse();
    failures += test_dev_land_train_descriptor_width();
    failures += test_dev_land_train_adaptive_width();
    failures += test_dev_land_train_never_amended();
    failures += test_dev_land_train_default_off();
    failures += test_dev_land_train_conflict_skipped();
    failures += test_dev_land_train_red_falls_back_to_singles();
    failures += test_dev_land_train_red_bisects();
    failures += test_dev_land_train_failed_evidence();
    return failures;
}

int test_dev_land_train_cases_02(void)
{
    int failures = 0;
    failures += test_dev_land_train_split_cancel();
    failures += test_dev_land_train_split_eight();
    failures += test_dev_land_train_split_twenty_four();
    failures += test_dev_land_train_split_crash();
    failures += test_dev_land_train_split_old_writer();
    failures += test_dev_land_train_split_then_land();
    failures += test_dev_land_train_split_excludes_unrelated();
    failures += test_dev_land_train_split_bound_head();
    failures += test_dev_land_train_split_malformed();
    failures += test_dev_land_train_unknown_proof();
    failures += test_dev_land_train_unavailable_proof();
    failures += test_dev_land_train_split_changed_tip();
    failures += test_dev_land_train_split_uncertain_push();
    failures += test_dev_land_train_failed_held_head();
    failures += test_dev_land_train_failed_held_member();
    return failures;
}

int test_dev_land_train_cases_03(void)
{
    int failures = 0;
    failures += test_dev_land_train_red_then_singles_land();
    failures += test_dev_land_train_held_row_skipped();
    failures += test_dev_land_train_cancelled_row_skipped();
    failures += test_dev_land_train_member_bound();
    failures += test_dev_land_train_signed_drive();
    failures += test_dev_land_train_status_publication();
    failures += test_dev_land_train_observe_once();
    failures += test_dev_land_train_observation_fallback();
    failures += test_dev_land_train_unset_resubmitted_tip();
    failures += test_dev_land_train_unset_unreadable_outcomes();
    failures += test_dev_land_train_crash_after_bind();
    failures += test_dev_land_speculative_next_pair();
    failures += test_dev_land_speculative_author_tip();
    failures += test_dev_land_forecast_order();
    failures += test_dev_land_forecast_cumulative(false);
    return failures;
}

int test_dev_land_train_cases_04(void)
{
    int failures = 0;
    failures += test_dev_land_forecast_cumulative(true);
    failures += test_dev_land_forecast_page();
    failures += test_dev_land_forecast_work_cap();
    failures += test_dev_land_forecast_schema();
    failures += test_dev_land_speculative_train_pair();
    failures += test_dev_land_speculative_no_pair();
    failures += test_dev_land_speculative_budget();
    failures += test_dev_land_speculative_bundle();
    failures += test_dev_land_speculative_budget_in_rebase();
    failures += test_dev_land_speculative_row_leaves();
    failures += test_dev_land_speculative_width();
    failures += test_dev_land_speculative_persisted_plan();
    failures += test_dev_land_speculative_solo_head();
    failures += test_dev_land_speculative_unsigned();
    failures += test_dev_land_speculative_stale_scratch();
    failures += test_dev_land_speculative_bundle_exclusive();
    return failures;
}

int test_dev_land_train_cases(void)
{
    int failures = 0;
    failures += test_dev_land_train_cases_01();
    failures += test_dev_land_train_cases_02();
    failures += test_dev_land_train_cases_03();
    failures += test_dev_land_train_cases_04();
    return failures;
}

#endif /* !defined(_WIN32) */
