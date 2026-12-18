/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: volunteer mission catalog and multi-mission policy compiler:
 *          integer blending to exact 10000 bps, fail-closed role caps. */

#include "command/native_contrib_mission_catalog.h"

#include <stdint.h>
#include <string.h>

/* Shared role spans used by the mission table. */
enum {
    MC_ROLES_BUILD = ZCL_CONTRIB_ROLE_VERIFY_ONLY | ZCL_CONTRIB_ROLE_BUILD_VERIFY,
    MC_ROLES_FAST = ZCL_CONTRIB_ROLE_TRIAGE | ZCL_CONTRIB_ROLE_BRIEF_ENRICH |
        ZCL_CONTRIB_ROLE_FIRST_PASS_REVIEW | ZCL_CONTRIB_ROLE_PATCH_MICRO
};

/* The seven canonical missions; every areas[] table sums to exactly
 * 10000 bps over the enum zcl_contrib_area slugs. */
static const struct zcl_contrib_mission_v1 k_missions[] = {
    {"windows-exe", "Ship the native Windows executable",
     "Win32 cross-builds, portable C23 and installer proof",
     MC_ROLES_BUILD | ZCL_CONTRIB_ROLE_TRIAGE | ZCL_CONTRIB_ROLE_PATCH_S |
         ZCL_CONTRIB_ROLE_PATCH_M | ZCL_CONTRIB_ROLE_PATCH_L |
         ZCL_CONTRIB_ROLE_PERF_BENCH,
     ZCL_CONTRIB_DIFF_BITS_ALL, 4,
     {{ZCL_CONTRIB_AREA_WIN32_PORTABILITY, 6000},
      {ZCL_CONTRIB_AREA_CODECS_PARSERS, 1500},
      {ZCL_CONTRIB_AREA_CLI_UX, 1500}, {ZCL_CONTRIB_AREA_REST_API, 1000}}},
    {"fresh-sync-2x", "Double fresh-sync throughput",
     "Faster block download, decode and verify pipelines",
     ZCL_CONTRIB_ROLE_MASK_PURE_CPU | ZCL_CONTRIB_ROLE_PATCH_S |
         ZCL_CONTRIB_ROLE_PATCH_M | ZCL_CONTRIB_ROLE_PERF_BENCH,
     ZCL_CONTRIB_DIFF_BITS_ALL, 5,
     {{ZCL_CONTRIB_AREA_CRYPTO_TESTS, 3500},
      {ZCL_CONTRIB_AREA_CODECS_PARSERS, 3500},
      {ZCL_CONTRIB_AREA_CLI_UX, 1000}, {ZCL_CONTRIB_AREA_REST_API, 1000},
      {ZCL_CONTRIB_AREA_DOCS_CLAIMS, 1000}}},
    {"fortress-node", "Harden the sovereign public node",
     "Node health, defensive depth and review coverage",
     MC_ROLES_BUILD | ZCL_CONTRIB_ROLE_FUZZ_SHARD | ZCL_CONTRIB_ROLE_TRIAGE |
         ZCL_CONTRIB_ROLE_FIRST_PASS_REVIEW | ZCL_CONTRIB_ROLE_PATCH_M |
         ZCL_CONTRIB_ROLE_PATCH_L,
     ZCL_CONTRIB_DIFF_BITS_ALL, 7,
     {{ZCL_CONTRIB_AREA_CRYPTO_TESTS, 2000},
      {ZCL_CONTRIB_AREA_CODECS_PARSERS, 1500},
      {ZCL_CONTRIB_AREA_COMMONS_PACKAGES, 1500}, {ZCL_CONTRIB_AREA_CLI_UX, 1000},
      {ZCL_CONTRIB_AREA_REST_API, 1500}, {ZCL_CONTRIB_AREA_DOCS_CLAIMS, 1000},
      {ZCL_CONTRIB_AREA_REVIEW_AUDIT, 1500}}},
    {"volunteer-ux", "Polish the volunteer experience",
     "Init, autopilot and impact-card usability slices",
     MC_ROLES_BUILD | MC_ROLES_FAST | ZCL_CONTRIB_ROLE_PATCH_S,
     ZCL_CONTRIB_DIFF_BIT_S | ZCL_CONTRIB_DIFF_BIT_M, 4,
     {{ZCL_CONTRIB_AREA_CLI_UX, 5000}, {ZCL_CONTRIB_AREA_REST_API, 1500},
      {ZCL_CONTRIB_AREA_DOCS_CLAIMS, 2500}, {ZCL_CONTRIB_AREA_REVIEW_AUDIT, 1000}}},
    {"zero-warnings", "Drive compiler warnings to zero",
     "Whole-tree warning hygiene on every platform",
     MC_ROLES_BUILD | ZCL_CONTRIB_ROLE_TRIAGE | ZCL_CONTRIB_ROLE_BRIEF_ENRICH |
         ZCL_CONTRIB_ROLE_PATCH_MICRO | ZCL_CONTRIB_ROLE_PATCH_S,
     ZCL_CONTRIB_DIFF_BIT_S | ZCL_CONTRIB_DIFF_BIT_M, 8,
     {{ZCL_CONTRIB_AREA_CRYPTO_TESTS, 1250},
      {ZCL_CONTRIB_AREA_CODECS_PARSERS, 1250},
      {ZCL_CONTRIB_AREA_COMMONS_PACKAGES, 1250},
      {ZCL_CONTRIB_AREA_CLI_UX, 1250}, {ZCL_CONTRIB_AREA_REST_API, 1250},
      {ZCL_CONTRIB_AREA_DOCS_CLAIMS, 1250}, {ZCL_CONTRIB_AREA_REVIEW_AUDIT, 1250},
      {ZCL_CONTRIB_AREA_WIN32_PORTABILITY, 1250}}},
    {"cpu-verifier", "Verify and fuzz with spare CPU",
     "Pure-CPU verification shards, zero LLM tokens",
     ZCL_CONTRIB_ROLE_MASK_PURE_CPU,
     ZCL_CONTRIB_DIFF_BITS_ALL, 4,
     {{ZCL_CONTRIB_AREA_CRYPTO_TESTS, 4000}, {ZCL_CONTRIB_AREA_CODECS_PARSERS, 2000},
      {ZCL_CONTRIB_AREA_COMMONS_PACKAGES, 2000},
      {ZCL_CONTRIB_AREA_REVIEW_AUDIT, 2000}}},
    {"independent-reviewer", "Review landed slices independently",
     "First-pass review, triage and claims audits",
     MC_ROLES_FAST,
     ZCL_CONTRIB_DIFF_BIT_S | ZCL_CONTRIB_DIFF_BIT_M, 4,
     {{ZCL_CONTRIB_AREA_REVIEW_AUDIT, 5000}, {ZCL_CONTRIB_AREA_DOCS_CLAIMS, 2500},
      {ZCL_CONTRIB_AREA_CRYPTO_TESTS, 1250}, {ZCL_CONTRIB_AREA_CODECS_PARSERS, 1250}}},
};

/* The five canonical presets: fixed mission sets, role caps and daily token
 * budgets. night-owl runs everything but PATCH_L unattended; balanced keeps
 * CPU, fast LLMs and small frontier patches. */
struct mc_preset {
    const char *name;
    const char *ids[ZCL_CONTRIB_MISSION_SPEC_MAX];
    uint16_t bps[ZCL_CONTRIB_MISSION_SPEC_MAX];
    size_t count;
    uint32_t role_mask, max_tokens_day;
};

static const struct mc_preset k_presets[] = {
    {"cpu-only", {"cpu-verifier"}, {0}, 1, ZCL_CONTRIB_ROLE_MASK_PURE_CPU, 0},
    {"night-owl", {"windows-exe", "fortress-node"}, {6000, 4000}, 2,
     ZCL_CONTRIB_ROLE_MASK_PURE_CPU | ZCL_CONTRIB_ROLE_MASK_FAST_LLM |
         ZCL_CONTRIB_ROLE_PATCH_S | ZCL_CONTRIB_ROLE_PATCH_M |
         ZCL_CONTRIB_ROLE_PERF_BENCH, 200000},
    {"light-review", {"independent-reviewer"}, {0}, 1,
     ZCL_CONTRIB_ROLE_TRIAGE | ZCL_CONTRIB_ROLE_FIRST_PASS_REVIEW, 40000},
    {"balanced", {"windows-exe", "volunteer-ux", "zero-warnings"},
     {5000, 3000, 2000}, 3,
     ZCL_CONTRIB_ROLE_MASK_PURE_CPU | ZCL_CONTRIB_ROLE_MASK_FAST_LLM |
         ZCL_CONTRIB_ROLE_PATCH_S, 150000},
    {"max-frontier", {"windows-exe", "fresh-sync-2x", "fortress-node"},
     {4000, 4000, 2000}, 3, ZCL_CONTRIB_ROLE_MASK_ALL, 500000},
};

static bool mc_fail(char *err, size_t cap, const char *token)
{
    if (err && cap) {
        size_t n = strlen(token);
        if (n >= cap) n = cap - 1;
        memcpy(err, token, n);
        err[n] = '\0';
    }
    return false;
}

static bool mc_slug_n(const char *s, size_t n)
{
    size_t i;
    if (n == 0 || n > 31) return false;
    for (i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok) return false;
    }
    return true;
}

static bool mc_ctrl_free(const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] > 0x7e)
            return false;
    return true;
}

/* One "mission[:pct]" segment; share_bps is percent*100, or 0 for the
 * implicit equal split. Percent is strict: digits, 1..100, no leading 0. */
static bool mc_segment(const char *s, size_t n, struct zcl_contrib_mission_spec *dst)
{
    size_t c = 0, i;
    uint32_t v = 0;
    while (c < n && s[c] != ':') c++;
    if (!mc_slug_n(s, c)) return false;
    memcpy(dst->mission_id, s, c);
    dst->mission_id[c] = '\0';
    dst->share_bps = 0;
    if (c == n) return true;
    s += c + 1;
    n -= c + 1;
    if (n == 0 || n > 3) return false;
    if (n > 1 && s[0] == '0') return false;
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    if (v < 1u || v > 100u) return false;
    dst->share_bps = (uint16_t)(v * 100u);
    return true;
}

struct mc_parse_state {
    struct zcl_contrib_mission_spec *out;
    size_t max_out, n_specs;
    bool any_pct, all_pct;
    uint32_t pct_sum;
};

/* Split the CSV and validate, dedup and append each segment in order. */
static bool mc_segments(const char *csv, size_t n,
                        struct mc_parse_state *st, char *err, size_t cap)
{
    size_t i = 0, k;
    while (i < n) {
        struct zcl_contrib_mission_spec one = {0};
        size_t j = i;
        while (j < n && csv[j] != ',') j++;
        if (!mc_segment(csv + i, j - i, &one))
            return mc_fail(err, cap, "bad_spec");
        if (one.share_bps) {
            st->any_pct = true;
            st->pct_sum += one.share_bps;
        } else {
            st->all_pct = false;
        }
        if (!zcl_contrib_mission_find(one.mission_id))
            return mc_fail(err, cap, "unknown_mission");
        for (k = 0; k < st->n_specs; k++)
            if (strcmp(st->out[k].mission_id, one.mission_id) == 0)
                return mc_fail(err, cap, "dup_mission");
        if (st->n_specs >= ZCL_CONTRIB_MISSION_SPEC_MAX)
            return mc_fail(err, cap, "too_many");
        if (st->n_specs >= st->max_out) return mc_fail(err, cap, "no_room");
        st->out[st->n_specs++] = one;
        if (j >= n) return true;
        i = j + 1;
    }
    return true;
}

bool zcl_contrib_mission_parse_spec(const char *spec_csv,
                                    struct zcl_contrib_mission_spec *out,
                                    size_t max_out, size_t *out_count,
                                    char *err, size_t err_cap)
{
    struct mc_parse_state st = {0};
    size_t n;
    if (out_count) *out_count = 0;
    if (!spec_csv || !out || !out_count)
        return mc_fail(err, err_cap, "bad_args");
    n = strlen(spec_csv);
    if (n == 0 || n > 199) return mc_fail(err, err_cap, "bad_spec");
    if (!mc_ctrl_free(spec_csv, n))
        return mc_fail(err, err_cap, "control_char");
    if (spec_csv[n - 1] == ',') return mc_fail(err, err_cap, "bad_spec");
    st.out = out;
    st.max_out = max_out;
    st.all_pct = true;
    if (!mc_segments(spec_csv, n, &st, err, err_cap)) return false;
    if (st.any_pct) {
        if (!st.all_pct) return mc_fail(err, err_cap, "mixed_share");
        if (st.pct_sum != 10000u) return mc_fail(err, err_cap, "share_sum");
    }
    *out_count = st.n_specs;
    return true;
}

/* Effective shares: explicit bps as given, or an equal split where the
 * first listed specs carry the extra basis point (largest remainder). */
static bool mc_effective_shares(const struct zcl_contrib_mission_spec *specs,
                                size_t count, uint16_t *shares,
                                char *err, size_t cap)
{
    size_t i;
    uint32_t sum = 0;
    bool any = false, all = true;
    for (i = 0; i < count; i++) {
        if (specs[i].share_bps) {
            any = true;
            sum += specs[i].share_bps;
            shares[i] = specs[i].share_bps;
        } else {
            all = false;
            shares[i] = 0;
        }
    }
    if (any) {
        if (!all) return mc_fail(err, cap, "mixed_share");
        if (sum != 10000u) return mc_fail(err, cap, "share_sum");
        return true;
    }
    for (i = 0; i < count; i++) shares[i] = (uint16_t)(10000u / count);
    for (i = 0; i < 10000u % count; i++) shares[i]++;
    return true;
}

/* Validate the specs, union their roles and difficulties, and blend the
 * mission area weights by share into acc (pure integer arithmetic). */
static bool mc_blend(const struct zcl_contrib_mission_spec *specs,
                     size_t count, const uint16_t *shares,
                     uint32_t acc[ZCL_CONTRIB_AREA_COUNT], uint32_t *roles,
                     uint8_t *diffs, char *err, size_t cap)
{
    size_t m, a, i;
    for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++) acc[a] = 0;
    for (m = 0; m < count; m++) {
        const struct zcl_contrib_mission_v1 *ms =
            zcl_contrib_mission_find(specs[m].mission_id);
        if (!ms) return mc_fail(err, cap, "unknown_mission");
        for (i = 0; i < m; i++)
            if (strcmp(specs[i].mission_id, specs[m].mission_id) == 0)
                return mc_fail(err, cap, "dup_mission");
        *roles |= ms->role_mask;
        *diffs |= ms->difficulty_mask;
        for (i = 0; i < ms->area_count; i++)
            acc[ms->areas[i].area] +=
                (uint32_t)shares[m] * ms->areas[i].weight_bps;
    }
    return true;
}

/* Zero denied areas, then largest-remainder rounding to exactly 10000 bps:
 * quotients first, the deficit goes one unit each to the largest
 * remainders, and the ascending scan breaks ties to the lowest area index. */
static bool mc_normalize(const uint8_t denied[ZCL_CONTRIB_AREA_COUNT],
                         uint32_t acc[ZCL_CONTRIB_AREA_COUNT],
                         uint16_t out[ZCL_CONTRIB_AREA_COUNT],
                         char *err, size_t cap)
{
    uint64_t rem[ZCL_CONTRIB_AREA_COUNT], total = 0;
    uint8_t boost[ZCL_CONTRIB_AREA_COUNT] = {0};
    uint32_t deficit;
    size_t a, k;
    for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++) {
        if (denied && denied[a]) acc[a] = 0;
        total += acc[a];
    }
    if (total == 0) return mc_fail(err, cap, "all_areas_denied");
    for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++) {
        uint64_t scaled = (uint64_t)acc[a] * 10000u;
        out[a] = (uint16_t)(scaled / total);
        rem[a] = scaled % total;
    }
    deficit = 10000u;
    for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++) deficit -= out[a];
    for (k = 0; k < deficit; k++) {
        size_t best = ZCL_CONTRIB_AREA_COUNT;
        for (a = 0; a < ZCL_CONTRIB_AREA_COUNT; a++) {
            if (boost[a]) continue;
            if (best == ZCL_CONTRIB_AREA_COUNT || rem[a] > rem[best]) best = a;
        }
        out[best]++;
        boost[best] = 1;
    }
    return true;
}

bool zcl_contrib_mission_compile(
    const struct zcl_contrib_mission_spec *specs, size_t spec_count,
    uint32_t host_role_cap_mask,
    const uint8_t denied_areas[ZCL_CONTRIB_AREA_COUNT],
    struct zcl_contrib_compiled_mission_plan *out, char *err, size_t err_cap)
{
    uint16_t shares[ZCL_CONTRIB_MISSION_SPEC_MAX];
    uint32_t acc[ZCL_CONTRIB_AREA_COUNT], roles = 0;
    uint8_t diffs = 0;
    size_t m;
    if (out) memset(out, 0, sizeof *out);
    if (!specs || !out || spec_count == 0 ||
        spec_count > ZCL_CONTRIB_MISSION_SPEC_MAX)
        return mc_fail(err, err_cap, "bad_args");
    if (!mc_effective_shares(specs, spec_count, shares, err, err_cap))
        return false;
    if (!mc_blend(specs, spec_count, shares, acc, &roles, &diffs, err, err_cap))
        return false;
    roles &= host_role_cap_mask;
    if (roles == 0) return mc_fail(err, err_cap, "no_compatible_roles");
    if (!mc_normalize(denied_areas, acc, out->area_weights_bps, err, err_cap))
        return false;
    out->effective_role_mask = roles;
    out->effective_difficulty_mask = diffs;
    out->mission_count = spec_count;
    for (m = 0; m < spec_count; m++) {
        memcpy(out->mission_ids[m], specs[m].mission_id,
               strlen(specs[m].mission_id) + 1);
        out->mission_shares_bps[m] = shares[m];
    }
    return true;
}

size_t zcl_contrib_mission_catalog_count(void)
{
    return sizeof k_missions / sizeof k_missions[0];
}

const struct zcl_contrib_mission_v1 *zcl_contrib_mission_catalog_at(size_t idx)
{
    if (idx >= zcl_contrib_mission_catalog_count()) return NULL;
    return &k_missions[idx];
}

const struct zcl_contrib_mission_v1 *zcl_contrib_mission_find(const char *id)
{
    size_t i, n;
    if (!id) return NULL;
    n = strlen(id);
    if (!mc_slug_n(id, n)) return NULL;
    for (i = 0; i < zcl_contrib_mission_catalog_count(); i++)
        if (strlen(k_missions[i].mission_id) == n &&
            memcmp(k_missions[i].mission_id, id, n) == 0)
            return &k_missions[i];
    return NULL;
}

bool zcl_contrib_preset_resolve(const char *preset_name,
                                struct zcl_contrib_mission_spec *specs,
                                size_t max_specs, size_t *spec_count,
                                uint32_t *role_mask_out,
                                uint32_t *max_tokens_day_out, char *err,
                                size_t err_cap)
{
    const size_t n_presets = sizeof k_presets / sizeof k_presets[0];
    size_t p, i;
    if (spec_count) *spec_count = 0;
    if (!preset_name || !specs || !spec_count || !role_mask_out ||
        !max_tokens_day_out)
        return mc_fail(err, err_cap, "bad_args");
    for (p = 0; p < n_presets; p++)
        if (strcmp(k_presets[p].name, preset_name) == 0) break;
    if (p == n_presets) return mc_fail(err, err_cap, "unknown_preset");
    if (max_specs < k_presets[p].count) return mc_fail(err, err_cap, "no_room");
    for (i = 0; i < k_presets[p].count; i++) {
        memcpy(specs[i].mission_id, k_presets[p].ids[i],
               strlen(k_presets[p].ids[i]) + 1);
        specs[i].share_bps = k_presets[p].bps[i];
    }
    *spec_count = k_presets[p].count;
    *role_mask_out = k_presets[p].role_mask;
    *max_tokens_day_out = k_presets[p].max_tokens_day;
    return true;
}
