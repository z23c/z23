/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable unit and walker-integration checks for
 * vcs_object_load_raw_matching() pre-read size and stack-prefix filtering.
 * Wired from test_vcs_core() so these checks run under ONLY=vcs_core. */

#include "vcs/vcs_object.h"
#include "vcs/zcode_commons_projection.h"
#include "vcs/zcode_patronage_projection.h"
#include "vcs/zcode_publication_index.h"
#include "vcs/zcode_science_index.h"
#include "vcs/zcode_task_index.h"
#include "test/test_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct vcs_object_wire_rule vm_unit_rules[] = {
    { 64, 64, {'A','A','A','A','A','A','A','A'}, 8 },
    { 8, 8, {'E','X','A','C','T','8','!','!'}, 8 },
    { 128, 0, {'V','A','R','W','I','R','E','1'}, 8 },
};

static bool vm_check(int *failures, const char *name, bool ok)
{
    printf("vcs_object_match: %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
    return ok;
}

static int vm_check_rejections(const char *dir, const uint8_t fixed_addr[32])
{
    int failures = 0;
    uint8_t *wire = (uint8_t *)0x1;
    size_t len = 99, matched = 99;
    struct vcs_object_wire_rule bad_range = { 20, 10, {0}, 0 };
    int rc = vcs_object_load_raw_matching(dir, fixed_addr, &bad_range, 1,
                                          &wire, &len, &matched);
    vm_check(&failures, "invalid min>max rule rejected with zeroed outputs",
             rc == -1 && wire == NULL && len == 0 && matched == 0);

    wire = (uint8_t *)0x1;
    len = 99;
    matched = 99;
    struct vcs_object_wire_rule bad_px = { 0, 4, {'A','B','C','D','E','F','G','H'}, 8 };
    rc = vcs_object_load_raw_matching(dir, fixed_addr, &bad_px, 1,
                                      &wire, &len, &matched);
    vm_check(&failures, "invalid prefix_len>max_bytes rule rejected",
             rc == -1 && wire == NULL && len == 0 && matched == 0);

    uint8_t missing_addr[32];
    memset(missing_addr, 0xEE, sizeof(missing_addr));
    wire = (uint8_t *)0x1;
    len = 99;
    matched = 99;
    rc = vcs_object_load_raw_matching(dir, missing_addr, vm_unit_rules, 3,
                                      &wire, &len, &matched);
    vm_check(&failures, "missing CAS object returns -1 (never 1) with zeroed outputs",
             rc == -1 && wire == NULL && len == 0 && matched == 0);
    return failures;
}

static int vm_check_skip_case(const char *dir, const uint8_t addr[32],
                              uint64_t exp_sz, uint64_t exp_px,
                              uint64_t exp_bytes, const char *label)
{
    int failures = 0;
    uint8_t *wire = NULL;
    size_t len = 0, matched = 0;
    struct vcs_object_match_stats st = {0};

    vcs_object_match_stats_reset();
    int rc = vcs_object_load_raw_matching(dir, addr, vm_unit_rules, 3,
                                          &wire, &len, &matched);
    vcs_object_match_stats_get(&st);
    bool ok = rc == 1 && wire == NULL && len == 0 &&
              st.size_skips == exp_sz && st.prefix_skips == exp_px &&
              st.bytes_read == exp_bytes && st.allocs == 0;
    vm_check(&failures, label, ok);
    return failures;
}

static int vm_check_skips_and_empty(const char *dir,
                                    const uint8_t small_addr[32],
                                    const uint8_t big_miss_addr[32])
{
    int failures = 0;
    uint8_t *wire = NULL;
    size_t len = 0, matched = 0;
    struct vcs_object_match_stats st = {0};

    uint8_t empty_addr[32];
    vm_check(&failures, "seed 0-byte blob",
             vcs_object_put(dir, NULL, 0, VCS_TAG_BLOB, empty_addr));
    struct vcs_object_wire_rule empty_rule = { 0, 0, {0}, 0 };
    vcs_object_match_stats_reset();
    int rc_emp = vcs_object_load_raw_matching(dir, empty_addr, &empty_rule, 1,
                                              &wire, &len, &matched);
    vcs_object_match_stats_get(&st);
    bool emp_ok = rc_emp == 0 && wire == NULL && len == 0 && matched == 0 &&
                  st.matches == 1 && st.bytes_read == 0 && st.allocs == 0;
    vm_check(&failures, "0-byte prefix_len==0 match succeeds with 0 bytes read, 0 allocs",
             emp_ok);

    failures += vm_check_skip_case(dir, small_addr, 1, 0, 0,
                                   "size miss reads 0 bytes and allocates 0");
    failures += vm_check_skip_case(dir, big_miss_addr, 0, 1, 8,
                                   "prefix miss on 16 KiB blob reads 8 bytes and allocates 0");
    return failures;
}

static int vm_check_exact_match(const char *dir, const uint8_t addr[32],
                                const uint8_t *expected, size_t expected_len,
                                size_t expected_rule, const char *label)
{
    int failures = 0;
    uint8_t *wire = NULL;
    size_t len = 0, matched = 0;
    struct vcs_object_match_stats st = {0};

    vcs_object_match_stats_reset();
    int rc = vcs_object_load_raw_matching(dir, addr, vm_unit_rules, 3,
                                          &wire, &len, &matched);
    vcs_object_match_stats_get(&st);
    bool ok = rc == 0 && matched == expected_rule && len == expected_len;
    ok = ok && wire != NULL && memcmp(wire, expected, expected_len) == 0;
    ok = ok && st.matches == 1 && st.bytes_read == expected_len && st.allocs == 1;
    vm_check(&failures, label, ok);
    free(wire);
    return failures;
}

static int vm_unit_checks(const char *dir)
{
    int failures = 0;
    uint8_t small_buf[10], big_miss[16384], fixed_hit[64], exact8_hit[8], var_hit[512];
    uint8_t small_addr[32], big_miss_addr[32], fixed_addr[32], exact8_addr[32], var_addr[32];

    memset(small_buf, 0x33, sizeof(small_buf));
    memset(big_miss, 0x55, sizeof(big_miss));
    memset(fixed_hit, 0x11, sizeof(fixed_hit));
    memcpy(fixed_hit, vm_unit_rules[0].prefix, 8);
    memcpy(exact8_hit, vm_unit_rules[1].prefix, 8);
    memset(var_hit, 0x77, sizeof(var_hit));
    memcpy(var_hit, vm_unit_rules[2].prefix, 8);

    bool seeded = vcs_object_put(dir, small_buf, sizeof(small_buf), VCS_TAG_BLOB, small_addr) &&
                  vcs_object_put(dir, big_miss, sizeof(big_miss), VCS_TAG_BLOB, big_miss_addr) &&
                  vcs_object_put(dir, fixed_hit, sizeof(fixed_hit), VCS_TAG_BLOB, fixed_addr) &&
                  vcs_object_put(dir, exact8_hit, sizeof(exact8_hit), VCS_TAG_BLOB, exact8_addr) &&
                  vcs_object_put(dir, var_hit, sizeof(var_hit), VCS_TAG_BLOB, var_addr);
    if (!vm_check(&failures, "seed unit test objects", seeded))
        return failures;

    failures += vm_check_rejections(dir, fixed_addr);
    failures += vm_check_skips_and_empty(dir, small_addr, big_miss_addr);
    failures += vm_check_exact_match(dir, fixed_addr, fixed_hit, sizeof(fixed_hit),
                                     0, "fixed-size match returns rule 0 and exact bytes");
    failures += vm_check_exact_match(dir, exact8_addr, exact8_hit, sizeof(exact8_hit),
                                     1, "8-byte exact match returns rule 1 without over-read");
    failures += vm_check_exact_match(dir, var_addr, var_hit, sizeof(var_hit),
                                     2, "variable-size match returns rule 2 and exact bytes");
    return failures;
}

static bool vm_seed_unrelated_cas(const char *dir)
{
    uint8_t big[16384];
    for (int i = 0; i < 8; i++) {
        memset(big, (uint8_t)(0x40 + i), sizeof(big));
        uint8_t h[32];
        if (!vcs_object_put(dir, big, sizeof(big), VCS_TAG_BLOB, h))
            return false;
    }
    uint8_t tiny[10];
    for (int i = 0; i < 4; i++) {
        memset(tiny, (uint8_t)(0x80 + i), sizeof(tiny));
        uint8_t h[32];
        if (!vcs_object_put(dir, tiny, sizeof(tiny), VCS_TAG_BLOB, h))
            return false;
    }
    return true;
}

static bool vm_stats_expect(const struct vcs_object_match_stats *st,
                            uint64_t calls, uint64_t sz_skips,
                            uint64_t px_skips, uint64_t bytes)
{
    return st->calls == calls && st->size_skips == sz_skips &&
           st->prefix_skips == px_skips && st->bytes_read == bytes &&
           st->allocs == 0;
}

static int vm_walker_checks_part1(const char *dir)
{
    int failures = 0;
    struct vcs_object_match_stats st = {0};

    vcs_object_match_stats_reset();
    struct vcs_zcode_science_index *sci =
        vcs_zcode_science_index_build(dir, 1700000000);
    vcs_object_match_stats_get(&st);
    vm_check(&failures, "science_index skips 12 unrelated blobs with 0 bytes read, 0 allocs",
             sci != NULL && vm_stats_expect(&st, 12, 12, 0, 0));
    vcs_zcode_science_index_free(sci);

    vcs_object_match_stats_reset();
    struct vcs_zcode_task_index *ti =
        vcs_zcode_task_index_build(dir, 1700000000);
    vcs_object_match_stats_get(&st);
    vm_check(&failures, "task_index reads <= 64B across 128 KiB unrelated blobs, 0 allocs",
             ti != NULL && vcs_zcode_task_index_complete(ti) &&
             vm_stats_expect(&st, 12, 4, 8, 64));
    vcs_zcode_task_index_free(ti);

    vcs_object_match_stats_reset();
    struct vcs_zcode_publication_index *pi =
        vcs_zcode_publication_index_build(dir);
    vcs_object_match_stats_get(&st);
    vm_check(&failures, "publication_index skips 16KiB blobs on size, 0 allocs",
             pi != NULL && vcs_zcode_publication_index_complete(pi) &&
             vm_stats_expect(&st, 12, 8, 4, 32));
    vcs_zcode_publication_index_free(pi);
    return failures;
}

static int vm_walker_checks_part2(const char *dir)
{
    int failures = 0;
    struct vcs_object_match_stats st = {0};

    vcs_object_match_stats_reset();
    struct vcs_zcode_commons_projection *cp =
        vcs_zcode_commons_projection_build(dir);
    vcs_object_match_stats_get(&st);
    vm_check(&failures, "commons_projection skips unrelated blobs with <= 64B read, 0 allocs",
             cp != NULL && vcs_zcode_commons_claim_projection_ready(cp) &&
             vm_stats_expect(&st, 12, 4, 8, 64));
    vcs_zcode_commons_projection_free(cp);

    uint8_t genesis[32] = {1};
    struct vcs_zcode_patronage_validation_context pctx = {
        .workspace = dir,
        .expected_network_genesis_root = genesis,
        .now_unix = 1700000000,
    };
    vcs_object_match_stats_reset();
    struct vcs_zcode_patronage_projection *pp =
        vcs_zcode_patronage_projection_build(&pctx);
    vcs_object_match_stats_get(&st);
    vm_check(&failures, "patronage_projection skips 12 unrelated blobs with 0 bytes read, 0 allocs",
             pp != NULL && vm_stats_expect(&st, 12, 12, 0, 0));
    vcs_zcode_patronage_projection_free(pp);

    uint8_t corrupt_pub[16] = {'Z','C','P','R','E','S','\r','\n', 1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t corrupt_addr[32];
    vm_check(&failures, "seed truncated right-magic publication wire",
             vcs_object_put(dir, corrupt_pub, sizeof(corrupt_pub), VCS_TAG_BLOB, corrupt_addr));
    struct vcs_zcode_publication_index *pi_bad =
        vcs_zcode_publication_index_build(dir);
    vm_check(&failures, "publication_index flags corrupt right-magic wire incomplete",
             pi_bad != NULL && !vcs_zcode_publication_index_complete(pi_bad));
    vcs_zcode_publication_index_free(pi_bad);
    return failures;
}

int run_vcs_object_match_checks(void);
int run_vcs_object_match_checks(void)
{
    int failures = 0;
    char dir1[512], dir2[512];

    test_make_tmpdir(dir1, sizeof(dir1), "vcs_obj_match", "unit");
    if (vm_check(&failures, "init unit CAS", vcs_object_store_init(dir1)))
        failures += vm_unit_checks(dir1);
    test_rm_rf_recursive(dir1);

    test_make_tmpdir(dir2, sizeof(dir2), "vcs_obj_match", "walkers");
    if (vm_check(&failures, "init walker CAS", vcs_object_store_init(dir2)) &&
        vm_check(&failures, "seed 12 unrelated CAS blobs", vm_seed_unrelated_cas(dir2))) {
        failures += vm_walker_checks_part1(dir2);
        failures += vm_walker_checks_part2(dir2);
    }
    test_rm_rf_recursive(dir2);

    return failures;
}
