/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the pre-claim ROI score, blob/interface freshness
 * guard, and soft-lease contention cooler. */
#include "test/test_core.h"
#include "base/hex.h"
#include "command/native_contrib_roi_freshness.h"
#include "sha3/sha3.h"

#include <string.h>

static int t_join(char *out, size_t cap, const char *dir, const char *rel)
{
    int n = snprintf(out, cap, "%s/%s", dir, rel);
    return n > 0 && (size_t)n < cap;
}

static int t_mkdir(const char *path)
{
#if defined(_WIN32)
    return _mkdir(path) == 0 || errno == EEXIST;
#else
    return mkdir(path, 0700) == 0 || errno == EEXIST;
#endif
}

static int t_bytes(const char *path, const void *b, size_t n)
{
    FILE *f = fopen(path, "wb");
    size_t w;
    if (!f) return 0;
    w = fwrite(b, 1, n, f);
    if (fclose(f) != 0) return 0;
    return w == n;
}

static int t_sha(const char *path, char hex[65])
{
    unsigned char buf[8192];
    unsigned char dig[32];
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf, f);
    if (fclose(f) != 0) return 0;
    if (n == sizeof buf) return 0;
    zcl_sha3_256(buf, n, dig);
    zcl_hex_encode(dig, sizeof dig, hex);
    return 1;
}

static void t_pin(struct zcl_contrib_file_pin *p, const char *rel,
                  const char *hex)
{
    memset(p, 0, sizeof *p);
    snprintf(p->rel_path, sizeof p->rel_path, "%s", rel);
    if (!hex) return;
    snprintf(p->expected_blob_sha3_hex, sizeof p->expected_blob_sha3_hex,
             "%s", hex);
}

static void t_rm(const char *dir)
{
    char p[PATH_MAX];
    if (!dir || !dir[0]) return;
    if (t_join(p, sizeof p, dir, "src/a.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/b.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/real.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/link.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src")) rmdir(p);
    rmdir(dir);
}

static int t_roi(void)
{
    int failures = 0;
    uint32_t p0;
    uint32_t win;
    uint32_t big;
    uint32_t hot;
    uint32_t win_hot;
    uint32_t clamped;
    uint32_t extreme;
    TEST_CASE("contrib_roi_freshness score") {
        ASSERT_EQ(zcl_contrib_compute_roi_score(
                      ZCL_NEEDLE_COSMETIC_CHURN, 20000u, 10000u, 500u, 0u),
                  0u);
        ASSERT_EQ(zcl_contrib_compute_roi_score(0u, 1u, 1u, 1u, 1u), 0u);
        p0 = zcl_contrib_compute_roi_score(
            ZCL_NEEDLE_P0_HEALTH_OR_SECURITY, 10000u, 5000u, 2000u, 0u);
        win = zcl_contrib_compute_roi_score(
            ZCL_NEEDLE_WIN32_EXE_BLOCKER, 10000u, 5000u, 2000u, 0u);
        big = zcl_contrib_compute_roi_score(
            ZCL_NEEDLE_P0_HEALTH_OR_SECURITY, 10000u, 5000u, 40000u, 0u);
        hot = zcl_contrib_compute_roi_score(
            ZCL_NEEDLE_P0_HEALTH_OR_SECURITY, 10000u, 5000u, 2000u, 20000u);
        win_hot = zcl_contrib_compute_roi_score(
            ZCL_NEEDLE_WIN32_EXE_BLOCKER, 10000u, 5000u, 2000u, 20000u);
        ASSERT_EQ(p0, 25000u);
        ASSERT_EQ(win, 21250u);
        ASSERT_EQ(big, 1250u);
        ASSERT_EQ(hot, 8333u);
        ASSERT_EQ(win_hot, 7083u);
        ASSERT(p0 > big);
        ASSERT(win > big);
        ASSERT(p0 > hot);
        ASSERT(win > win_hot);
        clamped = zcl_contrib_compute_roi_score(10000u, 1u, 1u, 1u, 999999u);
        ASSERT_EQ(clamped, 2500u);
        extreme = zcl_contrib_compute_roi_score(
            UINT32_MAX, UINT32_MAX, UINT32_MAX, 0u, UINT32_MAX);
        ASSERT_EQ(extreme, UINT32_MAX);
    } TEST_END
    return failures;
}

static int t_fresh_ok(const char *dir, const char *ha, const char *hb,
                      const char *iface)
{
    struct zcl_contrib_file_pin pins[2];
    struct zcl_contrib_freshness_report rep;
    t_pin(&pins[0], "src/a.c", ha);
    t_pin(&pins[1], "src/b.c", hb);
    return zcl_contrib_check_freshness(dir, pins, 2, iface, iface, &rep) &&
           rep.fresh && rep.files_checked == 2 &&
           rep.first_drifted_index == SIZE_MAX &&
           strcmp(rep.reason, "fresh") == 0;
}

static int t_fresh(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char ha[65];
    char hb[65];
    char iface[65];
    char iface_bad[65];
    struct zcl_contrib_file_pin pins[2];
    struct zcl_contrib_freshness_report rep;
    unsigned char dig[32];
    dir[0] = '\0';
    ha[0] = '\0';
    hb[0] = '\0';
    TEST_CASE("contrib_roi_freshness blobs") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "roi_fresh") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        ASSERT(t_join(path, sizeof path, dir, "src/a.c"));
        ASSERT(t_bytes(path, "alpha\n", 6));
        ASSERT(t_sha(path, ha));
        ASSERT(t_join(path, sizeof path, dir, "src/b.c"));
        ASSERT(t_bytes(path, "beta\n", 5));
        ASSERT(t_sha(path, hb));
        zcl_sha3_256((const unsigned char *)"iface-v1", 8, dig);
        zcl_hex_encode(dig, sizeof dig, iface);
        ASSERT(t_fresh_ok(dir, ha, hb, iface));
        t_pin(&pins[0], "src/a.c", ha);
        t_pin(&pins[1], "src/b.c", hb);
        ASSERT(zcl_contrib_check_freshness(dir, pins, 2, "", NULL, &rep));
        ASSERT(rep.fresh);
        ASSERT(t_join(path, sizeof path, dir, "src/b.c"));
        ASSERT(t_bytes(path, "beta!\n", 6));
        t_pin(&pins[0], "src/a.c", ha);
        t_pin(&pins[1], "src/b.c", hb);
        ASSERT(!zcl_contrib_check_freshness(dir, pins, 2, iface, iface, &rep));
        ASSERT(!rep.fresh);
        ASSERT_STR_EQ(rep.reason, "blob_drifted");
        ASSERT_EQ(rep.first_drifted_index, (size_t)1);
        ASSERT_EQ(rep.files_checked, (size_t)1);
        ASSERT(t_bytes(path, "beta\n", 5));
        memcpy(iface_bad, iface, sizeof iface_bad);
        iface_bad[0] = (char)(iface_bad[0] == 'a' ? 'b' : 'a');
        t_pin(&pins[1], "src/b.c", hb);
        ASSERT(!zcl_contrib_check_freshness(
            dir, pins, 2, iface, iface_bad, &rep));
        ASSERT(!rep.fresh);
        ASSERT_STR_EQ(rep.reason, "iface_drifted");
        ASSERT_EQ(rep.files_checked, (size_t)2);
        ASSERT_EQ(rep.first_drifted_index, SIZE_MAX);
    } TEST_END
    t_rm(dir);
    return failures;
}

static int t_paths(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char hex[65];
    struct zcl_contrib_file_pin pins[2];
    struct zcl_contrib_freshness_report rep;
    dir[0] = '\0';
    hex[0] = '\0';
    TEST_CASE("contrib_roi_freshness paths") {
        t_pin(&pins[0], "core/x.c", NULL);
        ASSERT(!zcl_contrib_check_freshness(".", pins, 1, NULL, NULL, &rep));
        ASSERT(!rep.fresh);
        ASSERT_STR_EQ(rep.reason, "bad_path");
        ASSERT_EQ(rep.first_drifted_index, (size_t)0);
        t_pin(&pins[0], "../esc.c", NULL);
        ASSERT(!zcl_contrib_check_freshness(".", pins, 1, NULL, NULL, &rep));
        ASSERT_STR_EQ(rep.reason, "bad_path");
        ASSERT(test_mkdtemp(dir, sizeof dir, "roi_path") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        ASSERT(t_join(path, sizeof path, dir, "src/a.c"));
        ASSERT(t_bytes(path, "alpha\n", 6));
        ASSERT(t_sha(path, hex));
        t_pin(&pins[0], "src/a.c", hex);
        t_pin(&pins[1], "core/x.c", hex);
        ASSERT(!zcl_contrib_check_freshness(dir, pins, 2, NULL, NULL, &rep));
        ASSERT_STR_EQ(rep.reason, "bad_path");
        ASSERT_EQ(rep.first_drifted_index, (size_t)1);
        ASSERT_EQ(rep.files_checked, (size_t)1);
        t_pin(&pins[0], "src/missing.c", hex);
        ASSERT(!zcl_contrib_check_freshness(dir, pins, 1, NULL, NULL, &rep));
        ASSERT_STR_EQ(rep.reason, "missing_file");
#if !defined(_WIN32)
        ASSERT(t_join(path, sizeof path, dir, "src/real.c"));
        ASSERT(t_bytes(path, "int real;\n", 10));
        ASSERT(t_sha(path, hex));
        ASSERT(t_join(path, sizeof path, dir, "src/link.c"));
        ASSERT(symlink("real.c", path) == 0);
        t_pin(&pins[0], "src/link.c", hex);
        ASSERT(!zcl_contrib_check_freshness(dir, pins, 1, NULL, NULL, &rep));
        ASSERT(!rep.fresh);
        ASSERT_STR_EQ(rep.reason, "symlink");
#endif
        ASSERT(!zcl_contrib_check_freshness(dir, NULL, 1, NULL, NULL, &rep));
        ASSERT_STR_EQ(rep.reason, "bad_args");
    } TEST_END
    t_rm(dir);
    return failures;
}

static void t_lease(struct zcl_contrib_lease_entry *e, const char *path,
                    int64_t at, bool verify)
{
    memset(e, 0, sizeof *e);
    snprintf(e->rel_path, sizeof e->rel_path, "%s", path);
    e->claimed_at_unix = at;
    e->is_verify_role = verify;
}

static int t_lease_eval(const struct zcl_contrib_lease_entry *rows, size_t n,
                        uint32_t rejects, int64_t now,
                        struct zcl_contrib_contention_state *out)
{
    const char *owned[] = {"src/a.c"};
    return zcl_contrib_eval_contention(owned, 1, rows, n, rejects, now, out);
}

static int t_contend(void)
{
    int failures = 0;
    const int64_t now = 1700000000;
    struct zcl_contrib_lease_entry rows[3];
    struct zcl_contrib_contention_state st;
    TEST_CASE("contrib_roi_freshness contention") {
        t_lease(&rows[0], "src/a.c", now - 600, false);
        t_lease(&rows[1], "other/z.c", now - 10, false);
        ASSERT(t_lease_eval(rows, 2, 0u, now, &st));
        ASSERT(st.patch_lease_blocked);
        ASSERT_EQ(st.active_patch_claims, 1u);
        ASSERT_EQ(st.contention_penalty_bps, 10000u);
        ASSERT(st.verify_slot_available);
        t_lease(&rows[0], "src/a.c", now - 1500, false);
        ASSERT(t_lease_eval(rows, 1, 0u, now, &st));
        ASSERT(!st.patch_lease_blocked);
        ASSERT_EQ(st.active_patch_claims, 0u);
        ASSERT_EQ(st.contention_penalty_bps, 0u);
        t_lease(&rows[0], "src/a.c", now - 1200, false);
        ASSERT(t_lease_eval(rows, 1, 0u, now, &st));
        ASSERT(!st.patch_lease_blocked);
        t_lease(&rows[0], "src/a.c", now - 1199, false);
        ASSERT(t_lease_eval(rows, 1, 0u, now, &st));
        ASSERT(st.patch_lease_blocked);
        t_lease(&rows[0], "src/a.c", now - 60, true);
        t_lease(&rows[1], "src/a.c", now - 360, true);
        ASSERT(t_lease_eval(rows, 2, 0u, now, &st));
        ASSERT_EQ(st.active_verify_claims, 1u);
        ASSERT(st.verify_slot_available);
        ASSERT(!st.patch_lease_blocked);
        t_lease(&rows[1], "src/a.c", now - 30, true);
        ASSERT(t_lease_eval(rows, 2, 0u, now, &st));
        ASSERT_EQ(st.active_verify_claims, 2u);
        ASSERT(!st.verify_slot_available);
        ASSERT(t_lease_eval(NULL, 0, 10u, now, &st));
        ASSERT_EQ(st.contention_penalty_bps, 30000u);
        ASSERT(!st.patch_lease_blocked);
        ASSERT(st.verify_slot_available);
        ASSERT_EQ(st.rebase_rejects_6h, 10u);
        t_lease(&rows[0], "src/a.c", now - 60, false);
        ASSERT(t_lease_eval(rows, 1, 10u, now, &st));
        ASSERT(st.patch_lease_blocked);
        ASSERT_EQ(st.contention_penalty_bps, 30000u);
    } TEST_END
    return failures;
}

int test_contrib_roi_freshness(void)
{
    int failures = 0;
    failures += t_roi();
    failures += t_fresh();
    failures += t_paths();
    failures += t_contend();
    return failures;
}
