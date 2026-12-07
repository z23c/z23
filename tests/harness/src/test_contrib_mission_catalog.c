/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the volunteer mission catalog: seven canonical rows,
 * exact 10000 bps blends, denied-area renormalization, role caps,
 * presets, and fail-closed spec rejection. */
#include "test/test_core.h"
#include "command/native_contrib_mission_catalog.h"

#include <string.h>

static const char *const k_ids[] = {
    "windows-exe", "fresh-sync-2x", "fortress-node", "volunteer-ux",
    "zero-warnings", "cpu-verifier", "independent-reviewer"
};

/* Area enum order. 60/40 is exact; the 3-way split has remainder deficit 4. */
static const uint16_t k_blend_60[ZCL_CONTRIB_AREA_COUNT] = {
    800, 1500, 600, 1300, 1200, 400, 3600, 600
};
static const uint16_t k_blend_eq[ZCL_CONTRIB_AREA_COUNT] = {
    667, 1000, 500, 2500, 1333, 1167, 2000, 833
};
static const uint16_t k_deny_win[ZCL_CONTRIB_AREA_COUNT] = {
    0, 3750, 0, 3750, 2500, 0, 0, 0
};

static int ascii_text(const char *s, size_t cap)
{
    size_t n, i;
    if (!s) return 0;
    n = strlen(s);
    if (n == 0 || n >= cap) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    return 1;
}

static int slug_ok(const char *s)
{
    size_t n, i;
    if (!s) return 0;
    n = strlen(s);
    if (n == 0 || n > 31) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok) return 0;
    }
    return 1;
}

static void fill_spec(struct zcl_contrib_mission_spec *s, const char *id,
                      uint16_t bps)
{
    memset(s, 0, sizeof *s);
    memcpy(s->mission_id, id, strlen(id) + 1);
    s->share_bps = bps;
}

static int plan_zero(const struct zcl_contrib_compiled_mission_plan *p)
{
    struct zcl_contrib_compiled_mission_plan z;
    memset(&z, 0, sizeof z);
    return memcmp(p, &z, sizeof z) == 0;
}

static uint32_t bps_sum(const uint16_t *w, size_t n)
{
    uint32_t s = 0;
    size_t i;
    for (i = 0; i < n; i++) s += w[i];
    return s;
}

static int t_catalog(void)
{
    int failures = 0;
    TEST_CASE("seven canonical missions") {
        size_t i;
        ASSERT_EQ(zcl_contrib_mission_catalog_count(), sizeof k_ids / sizeof k_ids[0]);
        ASSERT_EQ(zcl_contrib_mission_catalog_at(7), NULL);
        ASSERT_EQ(zcl_contrib_mission_find(NULL), NULL);
        ASSERT_EQ(zcl_contrib_mission_find(""), NULL);
        ASSERT_EQ(zcl_contrib_mission_find("Windows-exe"), NULL);
        ASSERT_EQ(zcl_contrib_mission_find("windows_exe"), NULL);
        for (i = 0; i < sizeof k_ids / sizeof k_ids[0]; i++) {
            const struct zcl_contrib_mission_v1 *m =
                zcl_contrib_mission_catalog_at(i);
            uint32_t sum = 0;
            size_t a;
            uint8_t seen[ZCL_CONTRIB_AREA_COUNT];
            ASSERT(m != NULL);
            ASSERT_STR_EQ(m->mission_id, k_ids[i]);
            ASSERT(slug_ok(m->mission_id));
            ASSERT(ascii_text(m->title, sizeof m->title));
            ASSERT(ascii_text(m->summary, sizeof m->summary));
            ASSERT(m == zcl_contrib_mission_find(k_ids[i]));
            ASSERT(m->area_count > 0);
            ASSERT(m->area_count <= ZCL_CONTRIB_MISSION_AREAS_MAX);
            memset(seen, 0, sizeof seen);
            for (a = 0; a < m->area_count; a++) {
                ASSERT(m->areas[a].area < ZCL_CONTRIB_AREA_COUNT);
                ASSERT_EQ(seen[m->areas[a].area], 0);
                seen[m->areas[a].area] = 1;
                ASSERT(m->areas[a].weight_bps > 0);
                sum += m->areas[a].weight_bps;
            }
            ASSERT_EQ(sum, 10000u);
            for (a = m->area_count; a < ZCL_CONTRIB_MISSION_AREAS_MAX; a++)
                ASSERT_EQ(m->areas[a].weight_bps, 0);
        }
    } TEST_END
    return failures;
}

static int weights_match(const struct zcl_contrib_compiled_mission_plan *p,
                         const uint16_t *expect)
{
    size_t a;
    if (bps_sum(p->area_weights_bps, ZCL_CONTRIB_AREA_COUNT) != 10000u)
        return 0;
    for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++)
        if (p->area_weights_bps[a] != expect[a]) return 0;
    return 1;
}

static int t_blend(void)
{
    int failures = 0;
    TEST_CASE("60/40 and equal 3-way blends") {
        struct zcl_contrib_mission_spec specs[4];
        struct zcl_contrib_compiled_mission_plan a, b;
        size_t n = 0;
        char err[64];
        err[0] = '\0';
        ASSERT(zcl_contrib_mission_parse_spec(
            "windows-exe:60,fortress-node:40", specs, 4, &n, err, sizeof err));
        ASSERT_EQ(n, 2u);
        ASSERT_STR_EQ(specs[0].mission_id, "windows-exe");
        ASSERT_EQ(specs[0].share_bps, 6000);
        ASSERT_STR_EQ(specs[1].mission_id, "fortress-node");
        ASSERT_EQ(specs[1].share_bps, 4000);
        ASSERT(zcl_contrib_mission_compile(specs, n, ZCL_CONTRIB_ROLE_MASK_ALL,
                                           NULL, &a, err, sizeof err));
        ASSERT(zcl_contrib_mission_compile(specs, n, ZCL_CONTRIB_ROLE_MASK_ALL,
                                           NULL, &b, err, sizeof err));
        ASSERT(memcmp(&a, &b, sizeof a) == 0);
        ASSERT_EQ(a.mission_count, 2u);
        ASSERT_EQ(a.mission_shares_bps[0], 6000);
        ASSERT_EQ(a.mission_shares_bps[1], 4000);
        ASSERT(weights_match(&a, k_blend_60));

        n = 0;
        ASSERT(zcl_contrib_mission_parse_spec(
            "windows-exe,fortress-node,volunteer-ux", specs, 4, &n, err,
            sizeof err));
        ASSERT_EQ(n, 3u);
        ASSERT_EQ(specs[0].share_bps, 0);
        ASSERT_EQ(specs[1].share_bps, 0);
        ASSERT_EQ(specs[2].share_bps, 0);
        ASSERT(zcl_contrib_mission_compile(specs, n, ZCL_CONTRIB_ROLE_MASK_ALL,
                                           NULL, &a, err, sizeof err));
        ASSERT(zcl_contrib_mission_compile(specs, n, ZCL_CONTRIB_ROLE_MASK_ALL,
                                           NULL, &b, err, sizeof err));
        ASSERT(memcmp(&a, &b, sizeof a) == 0);
        ASSERT_EQ(a.mission_shares_bps[0], 3334);
        ASSERT_EQ(a.mission_shares_bps[1], 3333);
        ASSERT_EQ(a.mission_shares_bps[2], 3333);
        ASSERT_EQ(bps_sum(a.mission_shares_bps, a.mission_count), 10000u);
        ASSERT(weights_match(&a, k_blend_eq));
    } TEST_END
    return failures;
}

static int t_denied(void)
{
    int failures = 0;
    TEST_CASE("denied areas renormalize or fail closed") {
        struct zcl_contrib_mission_spec spec;
        struct zcl_contrib_compiled_mission_plan plan;
        const struct zcl_contrib_mission_v1 *win;
        uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
        size_t a;
        char err[64];
        fill_spec(&spec, "windows-exe", 0);
        memset(denied, 0, sizeof denied);
        denied[ZCL_CONTRIB_AREA_WIN32_PORTABILITY] = 1;
        err[0] = '\0';
        ASSERT(zcl_contrib_mission_compile(&spec, 1, ZCL_CONTRIB_ROLE_MASK_ALL,
                                           denied, &plan, err, sizeof err));
        ASSERT_EQ(plan.area_weights_bps[ZCL_CONTRIB_AREA_WIN32_PORTABILITY], 0);
        ASSERT(weights_match(&plan, k_deny_win));

        win = zcl_contrib_mission_find("windows-exe");
        ASSERT(win != NULL);
        memset(denied, 0, sizeof denied);
        for (a = 0; a < win->area_count; a++)
            denied[win->areas[a].area] = 1;
        memset(&plan, 0xA5, sizeof plan);
        err[0] = '\0';
        ASSERT(!zcl_contrib_mission_compile(&spec, 1, ZCL_CONTRIB_ROLE_MASK_ALL,
                                            denied, &plan, err, sizeof err));
        ASSERT_STR_EQ(err, "all_areas_denied");
        ASSERT(plan_zero(&plan));
    } TEST_END
    return failures;
}

static int t_roles(void)
{
    int failures = 0;
    TEST_CASE("host role cap intersection") {
        struct zcl_contrib_mission_spec spec;
        struct zcl_contrib_compiled_mission_plan plan;
        char err[64];
        const uint32_t llm = ZCL_CONTRIB_ROLE_MASK_FAST_LLM |
                             ZCL_CONTRIB_ROLE_MASK_FRONTIER;
        fill_spec(&spec, "windows-exe", 0);
        err[0] = '\0';
        ASSERT(zcl_contrib_mission_compile(&spec, 1, ZCL_CONTRIB_ROLE_MASK_PURE_CPU,
                                           NULL, &plan, err, sizeof err));
        ASSERT_EQ(plan.effective_role_mask,
                  ZCL_CONTRIB_ROLE_VERIFY_ONLY | ZCL_CONTRIB_ROLE_BUILD_VERIFY);
        ASSERT_EQ(plan.effective_role_mask & llm, 0u);
        ASSERT_EQ(bps_sum(plan.area_weights_bps, ZCL_CONTRIB_AREA_COUNT), 10000u);

        fill_spec(&spec, "independent-reviewer", 0);
        memset(&plan, 0xA5, sizeof plan);
        err[0] = '\0';
        ASSERT(!zcl_contrib_mission_compile(
            &spec, 1, ZCL_CONTRIB_ROLE_MASK_PURE_CPU, NULL, &plan, err,
            sizeof err));
        ASSERT_STR_EQ(err, "no_compatible_roles");
        ASSERT(plan_zero(&plan));
    } TEST_END
    return failures;
}

static int t_presets(void)
{
    static const struct {
        const char *name;
        uint32_t tokens;
        uint32_t roles;
        const char *ids[3];
        uint16_t bps[3];
        size_t n;
    } rows[] = {
        { "cpu-only", 0u, ZCL_CONTRIB_ROLE_MASK_PURE_CPU,
          { "cpu-verifier", NULL, NULL }, { 0, 0, 0 }, 1 },
        { "night-owl", 200000u,
          ZCL_CONTRIB_ROLE_MASK_PURE_CPU | ZCL_CONTRIB_ROLE_MASK_FAST_LLM |
              ZCL_CONTRIB_ROLE_PATCH_S | ZCL_CONTRIB_ROLE_PATCH_M |
              ZCL_CONTRIB_ROLE_PERF_BENCH,
          { "windows-exe", "fortress-node", NULL }, { 6000, 4000, 0 }, 2 },
        { "light-review", 40000u,
          ZCL_CONTRIB_ROLE_TRIAGE | ZCL_CONTRIB_ROLE_FIRST_PASS_REVIEW,
          { "independent-reviewer", NULL, NULL }, { 0, 0, 0 }, 1 },
        { "balanced", 150000u,
          ZCL_CONTRIB_ROLE_MASK_PURE_CPU | ZCL_CONTRIB_ROLE_MASK_FAST_LLM |
              ZCL_CONTRIB_ROLE_PATCH_S,
          { "windows-exe", "volunteer-ux", "zero-warnings" },
          { 5000, 3000, 2000 }, 3 },
        { "max-frontier", 500000u, ZCL_CONTRIB_ROLE_MASK_ALL,
          { "windows-exe", "fresh-sync-2x", "fortress-node" },
          { 4000, 4000, 2000 }, 3 },
    };
    int failures = 0;
    TEST_CASE("five presets") {
        size_t r;
        ASSERT_EQ(sizeof rows / sizeof rows[0], 5u);
        for (r = 0; r < sizeof rows / sizeof rows[0]; r++) {
            struct zcl_contrib_mission_spec specs[4];
            struct zcl_contrib_compiled_mission_plan plan;
            size_t n = 99;
            uint32_t roles = 1, tokens = 1;
            char err[64];
            size_t i;
            err[0] = '\0';
            ASSERT(zcl_contrib_preset_resolve(rows[r].name, specs, 4, &n,
                                              &roles, &tokens, err, sizeof err));
            ASSERT_EQ(n, rows[r].n);
            ASSERT_EQ(tokens, rows[r].tokens);
            ASSERT_EQ(roles, rows[r].roles);
            if (strcmp(rows[r].name, "cpu-only") == 0) {
                ASSERT_EQ(tokens, 0u);
                ASSERT_EQ(roles, ZCL_CONTRIB_ROLE_MASK_PURE_CPU);
            }
            for (i = 0; i < n; i++) {
                ASSERT_STR_EQ(specs[i].mission_id, rows[r].ids[i]);
                ASSERT_EQ(specs[i].share_bps, rows[r].bps[i]);
            }
            ASSERT(zcl_contrib_mission_compile(specs, n, roles, NULL, &plan,
                                              err, sizeof err));
            ASSERT_EQ(plan.effective_role_mask & ~roles, 0u);
            ASSERT(plan.effective_role_mask != 0u);
            ASSERT_EQ(bps_sum(plan.area_weights_bps, ZCL_CONTRIB_AREA_COUNT),
                      10000u);
        }
    } TEST_END
    return failures;
}

static int t_reject(void)
{
    static const struct {
        const char *spec;
        const char *err;
    } bad[] = {
        { "", "bad_spec" },
        { "no-such-mission", "unknown_mission" },
        { "Windows-exe", "bad_spec" },
        { "windows-exe:0", "bad_spec" },
        { "windows-exe:101", "bad_spec" },
        { "windows-exe:060", "bad_spec" },
        { "windows-exe,", "bad_spec" },
        { "windows-exe:60,fortress-node", "mixed_share" },
        { "windows-exe:60,fortress-node:30", "share_sum" },
        { "windows-exe,windows-exe", "dup_mission" },
        { "windows-exe,fresh-sync-2x,fortress-node,volunteer-ux,zero-warnings",
          "too_many" },
    };
    static const char *const bad_preset[] = { "", "CPU-ONLY", "not-a-preset" };
    int failures = 0;
    TEST_CASE("bad duplicate and mixed specs") {
        struct zcl_contrib_mission_spec specs[4];
        struct zcl_contrib_compiled_mission_plan plan;
        size_t i, n;
        char err[64];
        n = 7;
        err[0] = '\0';
        ASSERT(!zcl_contrib_mission_parse_spec(NULL, specs, 4, &n, err,
                                               sizeof err));
        ASSERT_STR_EQ(err, "bad_args");
        ASSERT_EQ(n, 0u);
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            n = 7;
            err[0] = '\0';
            ASSERT(!zcl_contrib_mission_parse_spec(bad[i].spec, specs, 4, &n,
                                                   err, sizeof err));
            ASSERT_STR_EQ(err, bad[i].err);
            ASSERT_EQ(n, 0u);
        }
        n = 7;
        ASSERT(!zcl_contrib_mission_parse_spec("windows-exe", specs, 0, &n,
                                               err, sizeof err));
        ASSERT_STR_EQ(err, "no_room");
        ASSERT_EQ(n, 0u);

        fill_spec(&specs[0], "windows-exe", 6000);
        fill_spec(&specs[1], "fortress-node", 0);
        memset(&plan, 0xA5, sizeof plan);
        err[0] = '\0';
        ASSERT(!zcl_contrib_mission_compile(specs, 2, ZCL_CONTRIB_ROLE_MASK_ALL,
                                            NULL, &plan, err, sizeof err));
        ASSERT_STR_EQ(err, "mixed_share");
        ASSERT(plan_zero(&plan));

        fill_spec(&specs[0], "windows-exe", 5000);
        fill_spec(&specs[1], "windows-exe", 5000);
        memset(&plan, 0xA5, sizeof plan);
        ASSERT(!zcl_contrib_mission_compile(specs, 2, ZCL_CONTRIB_ROLE_MASK_ALL,
                                            NULL, &plan, err, sizeof err));
        ASSERT_STR_EQ(err, "dup_mission");
        ASSERT(plan_zero(&plan));

        fill_spec(&specs[0], "windows-exe", 6000);
        fill_spec(&specs[1], "fortress-node", 3000);
        memset(&plan, 0xA5, sizeof plan);
        ASSERT(!zcl_contrib_mission_compile(specs, 2, ZCL_CONTRIB_ROLE_MASK_ALL,
                                            NULL, &plan, err, sizeof err));
        ASSERT_STR_EQ(err, "share_sum");
        ASSERT(plan_zero(&plan));

        memset(&plan, 0xA5, sizeof plan);
        ASSERT(!zcl_contrib_mission_compile(specs, 0, ZCL_CONTRIB_ROLE_MASK_ALL,
                                            NULL, &plan, err, sizeof err));
        ASSERT_STR_EQ(err, "bad_args");
        ASSERT(plan_zero(&plan));

        for (i = 0; i < sizeof bad_preset / sizeof bad_preset[0]; i++) {
            uint32_t roles = 0xFFFFFFFFu, tokens = 0xFFFFFFFFu;
            n = 9;
            err[0] = '\0';
            ASSERT(!zcl_contrib_preset_resolve(bad_preset[i], specs, 4, &n,
                                               &roles, &tokens, err, sizeof err));
            ASSERT_STR_EQ(err, "unknown_preset");
            ASSERT_EQ(n, 0u);
            ASSERT_EQ(roles, 0xFFFFFFFFu);
            ASSERT_EQ(tokens, 0xFFFFFFFFu);
        }
    } TEST_END
    return failures;
}

int test_contrib_mission_catalog(void)
{
    int failures = 0;
    failures += t_catalog();
    failures += t_blend();
    failures += t_denied();
    failures += t_roles();
    failures += t_presets();
    failures += t_reject();
    return failures;
}
