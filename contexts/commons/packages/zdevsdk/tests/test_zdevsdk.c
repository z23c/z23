/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: exact-byte tests for capture, reload, scaffold, collab, and sandbox. */

#include "zdevsdk/zdevsdk.h"

#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", msg);
        g_fail++;
    }
}

static void test_ppm(void)
{
    const uint8_t rgba[8] = {255, 0, 0, 128, 0, 255, 0, 64};
    const uint8_t want[] = {
        'P', '6', '\n', '2', ' ', '1', '\n', '2', '5', '5', '\n',
        255, 0, 0, 0, 255, 0
    };
    uint8_t buf[64];
    size_t n = 42;
    int rc;
    memset(buf, 0xa5, sizeof buf);
    rc = zcapture_write_ppm(rgba, 2, 1, buf, sizeof want - 1u, &n);
    expect(rc == ZDEVSDK_ERR_NOSPACE, "ppm short status");
    expect(n == 42, "ppm short len");
    expect(buf[0] == 0xa5, "ppm short canary");
    n = 0;
    rc = zcapture_write_ppm(rgba, 2, 1, buf, sizeof want, &n);
    expect(rc == ZDEVSDK_OK, "ppm ok");
    expect(n == sizeof want, "ppm len");
    expect(memcmp(buf, want, sizeof want) == 0, "ppm bytes");
}

static void test_diff(void)
{
    uint8_t a[3 * 2 * 4];
    uint8_t b[3 * 2 * 4];
    struct zcapture_diff d;
    int rc;
    memset(a, 10, sizeof a);
    memset(b, 10, sizeof b);
    b[1 * 4 + 0] = 20;
    b[(1 * 3 + 2) * 4 + 2] = 13;
    rc = zcapture_diff_rgba(a, b, 3, 2, 0, &d);
    expect(rc == ZDEVSDK_OK, "diff rc");
    expect(d.changed_pixels == 2, "diff count");
    expect(d.min_x == 1 && d.min_y == 0, "diff min");
    expect(d.max_x == 2 && d.max_y == 1, "diff max");
    expect(d.max_channel_delta == 10, "diff maxd");
    expect(d.changed_ppm == (2u * 1000000u) / 6u, "diff ppm");
    b[1 * 4 + 0] = 12;
    rc = zcapture_diff_rgba(a, b, 3, 2, 2, &d);
    expect(d.changed_pixels == 1, "tol count");
    expect(d.max_channel_delta == 3, "tol maxd");
    expect(d.min_x == 2 && d.max_y == 1, "tol box");
    memset(b, 10, sizeof b);
    b[0] = 12;
    rc = zcapture_diff_rgba(a, b, 3, 2, 5, &d);
    expect(rc == ZDEVSDK_OK && d.changed_pixels == 0, "inside tol");
    expect(d.max_channel_delta == 2, "inside maxd");
    expect(d.changed_ppm == 0 && d.min_x == 0 && d.max_x == 0, "empty box");
    expect(d.min_y == 0 && d.max_y == 0, "empty box y");
    memset(b, 0, sizeof b);
    memset(a, 0, sizeof a);
    rc = zcapture_diff_rgba(a, b, 1, 1, 0, &d);
    expect(d.changed_pixels == 0 && d.changed_ppm == 0, "same ppm");
    a[0] = 1;
    rc = zcapture_diff_rgba(a, b, 1, 1, 0, &d);
    expect(d.changed_ppm == 1000000u, "full ppm");
}

static void test_diff_edges(void)
{
    struct zcapture_diff d;
    struct zcapture_diff poison;
    struct zcapture_diff saved;
    uint8_t pix[4] = {1, 2, 3, 4};
    int rc;
    memset(&d, 0xa5, sizeof d);
    rc = zcapture_diff_rgba(NULL, NULL, 0, UINT32_MAX, 0, &d);
    expect(rc == ZDEVSDK_OK, "zero width rc");
    expect(d.changed_pixels == 0 && d.changed_ppm == 0, "zero width counts");
    expect(d.max_channel_delta == 0, "zero width delta");
    expect(d.min_x == 0 && d.min_y == 0 && d.max_x == 0 && d.max_y == 0, "zero width box");
    memset(&poison, 0x5a, sizeof poison);
    saved = poison;
    rc = zcapture_diff_rgba(pix, pix, 65536u, 65536u, 0, &poison);
    expect(rc == ZDEVSDK_ERR_ARG, "reject dims");
    expect(memcmp(&poison, &saved, sizeof poison) == 0, "reject dims untouched");
}

static int reject_new(const void *state, size_t len, void *ctx)
{
    (void)state;
    (void)len;
    (void)ctx;
    return 1;
}

static int accept_new(const void *state, size_t len, void *ctx)
{
    (void)state;
    (void)len;
    (void)ctx;
    return 0;
}

static void test_reload(void)
{
    const uint8_t payload[3] = {'a', 'b', 'c'};
    uint8_t wire[64];
    uint8_t out[8];
    uint32_t schema = 9;
    uint32_t plen = 9;
    size_t n = 7;
    int rc;
    uint8_t cur[8];
    uint8_t cand[8];
    memset(wire, 0xa5, sizeof wire);
    rc = zreload_pack(3, payload, 3, wire, ZRELOAD_HEADER_BYTES + 2u, &n);
    expect(rc == ZDEVSDK_ERR_NOSPACE && n == 7, "pack short");
    expect(wire[0] == 0xa5, "pack canary");
    rc = zreload_pack(3, payload, 3, wire, sizeof wire, &n);
    expect(rc == ZDEVSDK_OK && n == ZRELOAD_HEADER_BYTES + 3u, "pack ok");
    expect(wire[0] == 'Z' && wire[1] == 'R' && wire[2] == 'L' && wire[3] == 'D', "magic");
    memset(out, 0x5a, sizeof out);
    rc = zreload_unpack_verify(wire, n, &schema, out, sizeof out, &plen);
    expect(rc == ZDEVSDK_OK && schema == 3 && plen == 3, "unpack");
    expect(memcmp(out, payload, 3) == 0, "payload");
    schema = 9;
    plen = 9;
    memset(out, 0x5a, sizeof out);
    wire[n] = 0x11;
    rc = zreload_unpack_verify(wire, n + 1u, &schema, out, sizeof out, &plen);
    expect(rc == ZDEVSDK_ERR_FORMAT, "trail");
    expect(schema == 9 && plen == 9 && out[0] == 0x5a, "trail canary");
    rc = zreload_unpack_verify(wire, n, &schema, out, 2, &plen);
    expect(rc == ZDEVSDK_ERR_NOSPACE, "unpack short");
    expect(schema == 9 && plen == 9 && out[0] == 0x5a, "unpack short canary");
    wire[12] ^= 0x1u;
    schema = 9;
    plen = 9;
    memset(out, 0x5a, sizeof out);
    rc = zreload_unpack_verify(wire, n, &schema, out, sizeof out, &plen);
    expect(rc == ZDEVSDK_ERR_CHECKSUM, "tamper");
    expect(schema == 9 && plen == 9 && out[0] == 0x5a, "tamper canary");
    memcpy(cur, "OLDSTATE", 8);
    memcpy(cand, "NEWSTATE", 8);
    rc = zreload_supervised_swap(cur, cand, 8, reject_new, NULL);
    expect(rc == ZDEVSDK_ERR_DENIED, "rollback status");
    expect(memcmp(cur, "OLDSTATE", 8) == 0, "rollback bytes");
    rc = zreload_supervised_swap(cur, cand, 8, accept_new, NULL);
    expect(rc == ZDEVSDK_OK && memcmp(cur, "NEWSTATE", 8) == 0, "swap");
}

static void test_one_bad_name(const char *name)
{
    char buf[128];
    size_t n = 11;
    int rc = zscaffold_validate_spec(name, "alice", ZSCAFFOLD_GAME_2D, 1, buf, sizeof buf, &n);
    expect(rc == ZDEVSDK_ERR_ARG && n == 11, name);
}

static void test_scaffold(void)
{
    const char *want = "{\"schema\":1,\"name\":\"zapp\",\"author\":\"alice\",\"kind\":\"GAME_2D\",\"capabilities\":5}";
    char buf[160];
    size_t n = 77;
    int rc;
    test_one_bad_name("../x");
    test_one_bad_name("a/b");
    test_one_bad_name("a\\b");
    test_one_bad_name("foo bar");
    test_one_bad_name("Foo");
    test_one_bad_name("a.b");
    test_one_bad_name("1abc");
    test_one_bad_name("bad\nname");
    memset(buf, 0xa5, sizeof buf);
    rc = zscaffold_validate_spec("zapp", "alice", ZSCAFFOLD_GAME_2D, 5, buf, strlen(want) - 1u, &n);
    expect(rc == ZDEVSDK_ERR_NOSPACE && n == 77, "manifest short");
    expect((unsigned char)buf[0] == 0xa5, "manifest canary");
    rc = zscaffold_validate_spec("zapp", "alice", ZSCAFFOLD_GAME_2D, 5, buf, strlen(want), &n);
    expect(rc == ZDEVSDK_OK && n == strlen(want), "manifest len");
    expect(memcmp(buf, want, strlen(want)) == 0, "manifest bytes");
    rc = zscaffold_validate_spec("sim", "ada", ZSCAFFOLD_SIMULATION, 0, buf, sizeof buf, &n);
    expect(rc == ZDEVSDK_OK && memcmp(buf, "{\"schema\":1,\"name\":\"sim\",\"author\":\"ada\",\"kind\":\"SIMULATION\",\"capabilities\":0}", n) == 0, "sim");
    rc = zscaffold_validate_spec("desk", "ada", ZSCAFFOLD_DESKTOP_APP, 0, buf, sizeof buf, &n);
    expect(rc == ZDEVSDK_OK, "desk");
    rc = zscaffold_validate_spec("g3", "ada", ZSCAFFOLD_GAME_3D, 0, buf, sizeof buf, &n);
    expect(rc == ZDEVSDK_OK, "g3");
    rc = zscaffold_validate_spec("zapp", "alice", 9, 0, buf, sizeof buf, &n);
    expect(rc == ZDEVSDK_ERR_ARG, "bad kind");
}

static void expect_merge(int rc, size_t mn, size_t cn, int want_rc, size_t want_m, size_t want_c,
                        const char *msg)
{
    expect(rc == want_rc, msg);
    expect(mn == want_m, msg);
    expect(cn == want_c, msg);
}

static void test_merge_disjoint(void)
{
    const struct zcollab_kv base[] = {{"a", "1"}, {"b", "2"}};
    const struct zcollab_kv ours[] = {{"b", "9"}, {"a", "1"}};
    const struct zcollab_kv theirs[] = {{"a", "1"}, {"b", "2"}, {"c", "3"}};
    struct zcollab_kv merged[8];
    struct zcollab_conflict conf[4];
    size_t mn = 5;
    size_t cn = 5;
    int rc;
    memset(merged, 0xa5, sizeof merged);
    rc = zcollab_merge_kv(base, 2, ours, 2, theirs, 3, merged, 1, &mn, conf, 4, &cn);
    expect_merge(rc, mn, cn, ZDEVSDK_ERR_NOSPACE, 5, 5, "merge short");
    rc = zcollab_merge_kv(base, 2, ours, 2, theirs, 3, merged, 8, &mn, conf, 4, &cn);
    expect_merge(rc, mn, cn, ZDEVSDK_OK, 3, 0, "disjoint n");
    expect(strcmp(merged[0].key, "a") == 0, "m a key");
    expect(strcmp(merged[0].value, "1") == 0, "m a val");
    expect(strcmp(merged[1].key, "b") == 0, "m b key");
    expect(strcmp(merged[1].value, "9") == 0, "m b val");
    expect(strcmp(merged[2].key, "c") == 0, "m c key");
    expect(strcmp(merged[2].value, "3") == 0, "m c val");
}

static void test_merge_dedup(void)
{
    const struct zcollab_kv base[] = {{"a", "1"}, {"b", "2"}};
    const struct zcollab_kv ours_same[] = {{"a", "1"}, {"b", "9"}};
    const struct zcollab_kv theirs_same[] = {{"b", "9"}, {"a", "1"}};
    struct zcollab_kv merged[8];
    struct zcollab_conflict conf[4];
    size_t mn = 0;
    size_t cn = 0;
    int rc = zcollab_merge_kv(base, 2, ours_same, 2, theirs_same, 2, merged, 8, &mn, conf, 4, &cn);
    expect_merge(rc, mn, cn, ZDEVSDK_OK, 2, 0, "dedup n");
    expect(strcmp(merged[1].key, "b") == 0, "dedup key");
    expect(strcmp(merged[1].value, "9") == 0, "dedup val");
}

static void test_merge_conflict(void)
{
    const struct zcollab_kv base[] = {{"a", "1"}, {"b", "2"}};
    const struct zcollab_kv ours[] = {{"b", "9"}, {"a", "1"}};
    const struct zcollab_kv theirs_bad[] = {{"a", "1"}, {"b", "8"}, {"c", "3"}};
    struct zcollab_kv merged[8];
    struct zcollab_conflict conf[4];
    size_t mn = 0;
    size_t cn = 0;
    int rc = zcollab_merge_kv(base, 2, ours, 2, theirs_bad, 3, merged, 8, &mn, conf, 4, &cn);
    expect_merge(rc, mn, cn, ZDEVSDK_OK, 2, 1, "conflict n");
    expect(strcmp(merged[0].key, "a") == 0, "conflict kept a");
    expect(strcmp(merged[1].key, "c") == 0, "conflict kept c");
    expect(strcmp(conf[0].key, "b") == 0, "conflict key");
    expect(strcmp(conf[0].ours, "9") == 0, "conflict ours");
    expect(strcmp(conf[0].theirs, "8") == 0, "conflict theirs");
}

static void test_merge_reject(void)
{
    const struct zcollab_kv base[] = {{"a", "1"}, {"b", "2"}};
    const struct zcollab_kv ours[] = {{"b", "9"}, {"a", "1"}};
    const struct zcollab_kv theirs[] = {{"a", "1"}, {"b", "2"}, {"c", "3"}};
    const struct zcollab_kv dups[] = {{"a", "1"}, {"a", "2"}};
    struct zcollab_kv merged[8];
    struct zcollab_conflict conf[4];
    size_t mn = 5;
    size_t cn = 5;
    int rc = zcollab_merge_kv(base, 2, ours, 2, theirs, 3, (struct zcollab_kv *)ours, 8, &mn,
                             conf, 4, &cn);
    expect(rc == ZDEVSDK_ERR_ARG, "alias merged");
    expect(mn == 5 && cn == 5, "alias counts");
    expect(strcmp(ours[0].value, "9") == 0, "alias ours intact");
    rc = zcollab_merge_kv(dups, 2, ours, 2, theirs, 3, merged, 8, &mn, conf, 4, &cn);
    expect(rc == ZDEVSDK_ERR_ARG, "dup key");
    expect(mn == 5 && cn == 5, "dup counts");
}

static void test_merge_delete(void)
{
    const struct zcollab_kv base[] = {{"a", "1"}, {"b", "2"}};
    const struct zcollab_kv ours_del[] = {{"a", "1"}};
    const struct zcollab_kv theirs[] = {{"a", "1"}, {"b", "2"}, {"c", "3"}};
    struct zcollab_kv merged[8];
    struct zcollab_conflict conf[4];
    size_t mn = 0;
    size_t cn = 0;
    int rc = zcollab_merge_kv(base, 2, ours_del, 1, theirs, 3, merged, 8, &mn, conf, 4, &cn);
    expect_merge(rc, mn, cn, ZDEVSDK_OK, 2, 0, "delete n");
    expect(strcmp(merged[0].key, "a") == 0, "delete a");
    expect(strcmp(merged[1].key, "c") == 0, "delete c");
}

static void test_sandbox(void)
{
    struct zsandbox_budget b;
    int rc;
    memset(&b, 0, sizeof b);
    b.allowed_caps_mask = 0x1u;
    b.max_mem_bytes = 100;
    b.max_cpu_us = 50;
    b.max_ops = 2;
    expect(zsandbox_check_cap(&b, 0x1u) == ZDEVSDK_OK, "cap ok");
    expect(zsandbox_check_cap(&b, 0x2u) == ZDEVSDK_ERR_DENIED, "cap deny");
    expect(zsandbox_check_cap(&b, 0x3u) == ZDEVSDK_ERR_DENIED, "cap partial");
    expect(zsandbox_check_cap(&b, 0) == ZDEVSDK_ERR_DENIED, "cap zero");
    rc = zsandbox_charge_mem(&b, 100);
    expect(rc == ZDEVSDK_OK && b.used_mem_bytes == 100, "mem fill");
    rc = zsandbox_charge_mem(&b, 1);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_mem_bytes == 100, "mem limit");
    rc = zsandbox_charge_mem(&b, UINT64_MAX);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_mem_bytes == 100, "mem ovf");
    rc = zsandbox_release_mem(&b, 101);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_mem_bytes == 100, "mem under");
    rc = zsandbox_release_mem(&b, 40);
    expect(rc == ZDEVSDK_OK && b.used_mem_bytes == 60, "mem rel");
    rc = zsandbox_charge_cpu(&b, 51);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_cpu_us == 0, "cpu deny");
    rc = zsandbox_charge_cpu(&b, 50);
    expect(rc == ZDEVSDK_OK && b.used_cpu_us == 50, "cpu ok");
    rc = zsandbox_charge_op(&b, UINT64_MAX);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_ops == 0, "op ovf");
    rc = zsandbox_charge_op(&b, 2);
    expect(rc == ZDEVSDK_OK && b.used_ops == 2, "op ok");
    rc = zsandbox_charge_op(&b, 1);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_ops == 2, "op limit");
    b.used_cpu_us = 1;
    b.max_cpu_us = UINT64_MAX;
    rc = zsandbox_charge_cpu(&b, UINT64_MAX);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_cpu_us == 1, "cpu add ovf");
    b.used_ops = 4;
    b.max_ops = UINT64_MAX;
    rc = zsandbox_charge_op(&b, UINT64_MAX - 3u);
    expect(rc == ZDEVSDK_ERR_DENIED && b.used_ops == 4, "op add ovf");
}

int main(void)
{
    test_ppm();
    test_diff();
    test_diff_edges();
    test_reload();
    test_scaffold();
    test_merge_disjoint();
    test_merge_dedup();
    test_merge_conflict();
    test_merge_reject();
    test_merge_delete();
    test_sandbox();
    if (g_fail) {
        fprintf(stderr, "%d failure(s)\n", g_fail);
        return 1;
    }
    printf("zdevsdk tests ok\n");
    return 0;
}
