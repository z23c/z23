/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: static Windows acceptance for the RFC v3 volunteer catalog,
 * policy compiler, next-10 ranker, Task Scheduler XML, and receipt. */
#include "command/cli_render_contrib_ux_extra.h"
#include "command/native_contrib_init_priv.h"
#include "command/native_contrib_mission_catalog.h"
#include "command/native_contrib_policy_sim.h"
#include "command/native_contrib_receipt.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#include <windows.h>
#endif

static int g_fail;
static unsigned long long g_rank_us;

static const char *const k_missions[] = {
    "windows-exe", "fresh-sync-2x", "fortress-node", "volunteer-ux",
    "zero-warnings", "cpu-verifier", "independent-reviewer"
};
static const char *const k_presets[] = {
    "cpu-only", "night-owl", "light-review", "balanced", "max-frontier"
};
static const char k_cfg[] = "C:/z23/worker.json";
static const char k_xml[] = "C:/z23/autopilot.xml";
static const char k_jobs[] =
    "{\"card_id\":\"win32-blocker\",\"area\":\"win32-portability\","
    "\"difficulty\":\"S\",\"needle\":8500,\"land_bps\":9000,"
    "\"est_tokens\":2500,\"contention_bps\":0}\n"
    "{\"card_id\":\"cli-note\",\"area\":\"cli-ux\",\"difficulty\":\"S\","
    "\"needle\":2000,\"land_bps\":9000,\"est_tokens\":2500,"
    "\"contention_bps\":0}\n";

static void check(int cond, const char *msg)
{
    if (cond) return;
    fprintf(stderr, "contrib_v3_windows: %s\n", msg);
    g_fail++;
}

static int weights_10000(const uint16_t *w, size_t n)
{
    uint32_t sum = 0;
    size_t i;
    for (i = 0; i < n; i++) sum += w[i];
    return sum == 10000u;
}

static unsigned long long mono_ticks(void)
{
#if defined(_WIN32)
    LARGE_INTEGER now;
    if (!QueryPerformanceCounter(&now)) return 0;
    return (unsigned long long)now.QuadPart;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000000ull +
           (unsigned long long)ts.tv_nsec / 1000ull;
#endif
}

static unsigned long long ticks_to_us(unsigned long long dt)
{
#if defined(_WIN32)
    static LARGE_INTEGER hz;
    if (hz.QuadPart == 0 && !QueryPerformanceFrequency(&hz)) return 1000000ull;
    if (hz.QuadPart <= 0) return 1000000ull;
    return (dt * 1000000ull) / (unsigned long long)hz.QuadPart;
#else
    return dt;
#endif
}

static void check_catalog(void)
{
    size_t i;
    check(zcl_contrib_mission_catalog_count() == 7, "mission count");
    check(zcl_contrib_mission_catalog_at(7) == NULL, "mission past end");
    for (i = 0; i < 7; i++) {
        const struct zcl_contrib_mission_v1 *m = zcl_contrib_mission_catalog_at(i);
        uint32_t sum = 0;
        uint8_t a;
        check(m != NULL, "mission row");
        if (!m) continue;
        check(strcmp(m->mission_id, k_missions[i]) == 0, "mission id");
        check(zcl_contrib_mission_find(k_missions[i]) == m, "mission find");
        for (a = 0; a < m->area_count; a++) sum += m->areas[a].weight_bps;
        check(sum == 10000u, "mission basis points");
    }
}

static void check_policy(void)
{
    size_t i;
    char err[64];
    for (i = 0; i < 5; i++) {
        struct zcl_contrib_policy_doc doc;
        memset(&doc, 0, sizeof doc);
        err[0] = '\0';
        check(zcl_contrib_policy_compile_preset(k_presets[i], "", &doc, err,
                                                sizeof err), k_presets[i]);
        check(weights_10000(doc.weights, ZCL_CONTRIB_AREA_COUNT), "preset wt");
        check(strcmp(doc.preset, k_presets[i]) == 0, "preset name");
    }
    err[0] = '\0';
    check(!zcl_contrib_policy_compile_preset("no-such", "", NULL, err,
                                             sizeof err), "bad preset");
    for (i = 0; i < 7; i++) {
        struct zcl_contrib_policy_doc doc;
        memset(&doc, 0, sizeof doc);
        err[0] = '\0';
        check(zcl_contrib_policy_compile_mission(k_missions[i], "", "all",
                                                 &doc, err, sizeof err),
              k_missions[i]);
        check(weights_10000(doc.weights, ZCL_CONTRIB_AREA_COUNT), "mission wt");
        check(strcmp(doc.mission, k_missions[i]) == 0, "compiled mission");
    }
}

static void check_rank(void)
{
    struct zcl_contrib_mission_spec specs[ZCL_CONTRIB_MISSION_SPEC_MAX];
    struct zcl_contrib_compiled_mission_plan plan;
    struct zcl_contrib_policy_job jobs[8];
    struct zcl_contrib_policy_pick top[ZCL_CONTRIB_POLICY_TOP];
    uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
    char err[64];
    size_t nspec = 0, njobs = 0, npick = 0;
    uint32_t mask = 0, budget = 0;
    unsigned long long t0, t1;
    err[0] = '\0';
    memset(specs, 0, sizeof specs);
    memset(&plan, 0, sizeof plan);
    memset(denied, 0, sizeof denied);
    memset(jobs, 0, sizeof jobs);
    memset(top, 0, sizeof top);
    check(zcl_contrib_preset_resolve("balanced", specs,
                                    ZCL_CONTRIB_MISSION_SPEC_MAX, &nspec, &mask,
                                    &budget, err, sizeof err), "resolve");
    check(zcl_contrib_mission_compile(specs, nspec, mask, denied, &plan, err,
                                     sizeof err), "plan");
    check(zcl_contrib_policy_parse_jobs(k_jobs, strlen(k_jobs), jobs, 8, &njobs,
                                       err, sizeof err), "jobs");
    check(njobs == 2, "two jobs");
    (void)zcl_contrib_policy_rank(&plan, jobs, njobs, top,
                                  ZCL_CONTRIB_POLICY_TOP, &npick);
    t0 = mono_ticks();
    check(zcl_contrib_policy_rank(&plan, jobs, njobs, top,
                                  ZCL_CONTRIB_POLICY_TOP, &npick), "rank");
    t1 = mono_ticks();
    g_rank_us = ticks_to_us(t1 >= t0 ? t1 - t0 : 0);
    check(g_rank_us < 3000ull, "rank under 3ms");
    check(npick == 2, "next-10 kept both");
    check(strcmp(top[0].card_id, "win32-blocker") == 0, "roi winner");
    check(strcmp(top[1].card_id, "cli-note") == 0, "roi second");
    check(top[0].roi_score >= top[1].roi_score, "roi order");
}

static void check_wintask(void)
{
    char xml[4096], node[4096], cmd[192], raw[512], out[1024];
    struct json_value doc;
    struct buf b;
    size_t n = 0;
    int wr;
    check(zcl_contrib_init_wintask_text(k_cfg, false, xml, sizeof xml, &n),
          "wintask");
    check(n == strlen(xml), "wintask length");
    check(strstr(xml, "<Task version=\"1.2\"") != NULL, "task version");
    check(strstr(xml, "<Command>z23.exe</Command>") != NULL, "z23.exe");
    check(strstr(xml, "contrib autopilot --config=C:/z23/worker.json") != NULL,
          "autopilot args");
    check(strstr(xml, "<Interval>PT5M</Interval>") != NULL, "five minutes");
    check(strstr(xml, "--from_node") == NULL, "node flag absent");
    check(zcl_contrib_init_wintask_text(k_cfg, true, node, sizeof node, &n),
          "wintask node");
    check(strstr(node, "--from_node=true") != NULL, "from_node arg");
    wr = snprintf(cmd, sizeof cmd,
                  "schtasks /Create /TN Z23ContribAutopilot /XML %s", k_xml);
    check(wr > 0 && (size_t)wr < sizeof cmd, "schtasks command");
    wr = snprintf(raw, sizeof raw,
                  "{\"windows_task_xml_path\":\"%s\",\"from_node\":true,"
                  "\"next_steps\":[\"%s\"]}", k_xml, cmd);
    check(wr > 0 && (size_t)wr < sizeof raw, "card json");
    json_init(&doc);
    check(json_read(&doc, raw, strlen(raw)), "card parse");
    memset(&b, 0, sizeof b);
    b.p = out;
    b.cap = sizeof out;
    zcl_cli_ux_render_init_host(&b, &doc);
    zcl_cli_ux_render_init_next(&b, &doc);
    check(!b.overflow && strstr(out, "WinTask: C:/z23/autopilot.xml") != NULL,
          "wintask line");
    check(strstr(out, "Source:  local node (--from_node=true)") != NULL,
          "from node line");
    check(strstr(out, cmd) != NULL, "schtasks line");
    json_free(&doc);
}

static int boxed_74(const char *text)
{
    const char *p = text;
    int borders = 0;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = nl != NULL ? (size_t)(nl - p) : strlen(p);
        if ((p[0] == '+' || p[0] == '|') && (len != 74 || p[len - 1] != p[0]))
            return 0;
        if (p[0] == '+') borders++;
        if (nl == NULL) break;
        p = nl + 1;
    }
    return borders == 2;
}

static void fill_key(char *dst, char bit)
{
    size_t i;
    for (i = 0; i < 64; i++) dst[i] = bit;
    dst[64] = '\0';
}

static void check_receipt(void)
{
    struct zcl_contrib_receipt_input in;
    char text[2048], badge[512];
    size_t n = 0;
    memset(&in, 0, sizeof in);
    memcpy(in.commit_oid, "a60f0600df0123456789abcdef0123456789abcd", 41);
    memcpy(in.mission_id, "windows-exe", 12);
    in.mission_cleared = 90;
    in.mission_total = 120;
    in.volunteer_mission_cleared = 14;
    in.win32_cards_cleared = 1;
    in.assertions_added = 6;
    in.binary_bytes_delta = -312;
    in.sync_ms_delta = -18;
    fill_key(in.author_pubkey, 'a');
    fill_key(in.reviewer_pubkey, 'b');
    in.attempt_number = 1;
    in.effective_tokens = 4120;
    in.first_try_land_bps = 9420;
    in.active_streak_days = 12;
    check(zcl_contrib_receipt_format_ascii(&in, text, sizeof text, &n),
          "receipt");
    check(n == strlen(text) && boxed_74(text), "74-column box");
    check(strstr(text, "Z23 VERIFIED IMPACT RECEIPT") != NULL, "receipt title");
    check(strstr(text, "windows-exe") != NULL, "receipt mission");
    check(zcl_contrib_badge_markdown(in.author_pubkey, "", badge, sizeof badge,
                                    &n), "key badge");
    check(strstr(badge, "badge.svg?key=") != NULL, "svg key embed");
    check(strstr(badge, "](https://z23.sh/explorer/contrib?key=") != NULL,
          "badge link");
    check(zcl_contrib_badge_markdown("", "windows-exe", badge, sizeof badge,
                                    &n), "mission badge");
    check(strstr(badge, "badge.svg?mission=windows-exe") != NULL,
          "svg mission embed");
}

int main(void)
{
    check_catalog();
    check_policy();
    check_rank();
    check_wintask();
    check_receipt();
    if (g_fail != 0) {
        fprintf(stderr, "contrib_v3_windows: FAIL %d\n", g_fail);
        return 1;
    }
    printf("contrib_v3_windows: PASS 0 failures rank_us=%llu\n", g_rank_us);
    return 0;
}
