/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: check-zcc-cache bootstrap identity suite: the bootstrap compiler
 * rebuilds byte-identically from unchanged sources in any checkout, tracks a
 * source or flag edit, restores on revert, never launches a compiler when
 * unchanged, and its read-only freshness probe refuses incomplete inputs.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc_text.h"
#include "lintc.h"
#include "gate_zcc_cache_priv.h"

static char bs_bin[ZC_PATH], bs_one[ZC_PATH], bs_two[ZC_PATH];

static int boot_fixture(const char *dest)
{
    FILE *f = fopen(zcf("%s/tools/dev/zcc-bootstrap-inputs.list", zc.root), "r");
    char line[ZC_PATH];
    int bad = !f;
    while (!bad && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = '\0';
        if (!line[0] || strncmp(line, "license=", 8) == 0)
            continue;
        char dir[ZC_PATH];
        const char *dst = zcf("%s/%s", dest, line);
        memcpy(dir, dst, strlen(dst) + 1);
        char *slash = strrchr(dir, '/');
        if (slash)
            *slash = '\0';
        bad = csr_mkdirs(dir) ||
              zc_copy(zcf("%s/%s", zc.root, line), dst, 0);
    }
    if (f)
        fclose(f);
    return bad;
}

static int boot_check_published(char *built, const char *output)
{
    built[strcspn(built, "\n")] = '\0';
    if (strcmp(built, zcf("%s/zcc", output)) != 0 || access(built, X_OK) != 0) {
        zc_fail("isolated bootstrap did not publish its executable");
        return 1;
    }
    return 0;
}

static pid_t boot_start(const char *checkout, const char *output,
                        const char *outf, const char *const *extra)
{
    const char *env[4] = { zcf("ZCL_BIN_DIR=%s", output) };
    for (int i = 0; extra && extra[i] && i < 2; i++)
        env[i + 1] = extra[i];
    struct zc_cmd c = { .argv = ZC_ARGV(zcf("%s/tools/dev/zcc_bootstrap.sh", checkout)),
        .env = env, .outf = outf };
    return zc_start(&c);
}

static int boot_finish(pid_t pid, const char *output, const char *outf)
{
    char built[ZC_PATH] = "";
    if (pid <= 0 || zc_wait(pid) != 0) {
        zc_fail("isolated bootstrap child failed");
        return 1;
    }
    FILE *f = fopen(outf, "r");
    if (f) {
        if (!fgets(built, sizeof built, f))
            built[0] = '\0';
        fclose(f);
    }
    return boot_check_published(built, output);
}

static int boot_run(const char *checkout, const char *output, const char *const *extra)
{
    char built[ZC_PATH];
    const char *env[4] = { zcf("ZCL_BIN_DIR=%s", output) };
    for (int i = 0; extra && extra[i] && i < 2; i++)
        env[i + 1] = extra[i];
    struct zc_cmd c = { .argv = ZC_ARGV(zcf("%s/tools/dev/zcc_bootstrap.sh", checkout)),
        .env = env, .out = built, .cap = sizeof built };
    if (zc_run(&c) != 0) {
        zc_fail("isolated bootstrap child failed");
        return 1;
    }
    return boot_check_published(built, output);
}

int zc_boot_status_selftest(void)
{
    const char *script = "bootstrap-status/tools/dev/zcc_bootstrap.sh";
    const int statuses[] = {0, 7};
    if (zc_put("bootstrap-status/out/zcc", "#!/bin/sh\nexit 0\n") ||
        chmod(zcw("bootstrap-status/out/zcc"), 0755)) return 1;
    for (size_t i = 0; i < sizeof statuses / sizeof statuses[0]; i++) {
        if (zc_put(script, zcf("#!/bin/sh\nprintf '%%s\\n' \"$ZCL_BIN_DIR/zcc\"\nexit %d\n",
                              statuses[i])) || chmod(zcw("%s", script), 0755)) return 1;
        int saved_failures = zc.failures;
        if (statuses[i] != 0)
            fputs("check_zcc_cache selftest: expecting bootstrap child refusal next\n", stderr);
        int rc = boot_run(zcw("bootstrap-status"), zcw("bootstrap-status/out"), NULL);
        zc.failures = saved_failures;
        if ((rc == 0) != (statuses[i] == 0)) return 1;
    }
    return 0;
}

static int boot_probe(const char *a, const char *b, int want_ok, const char *msg)
{
    const char *const env[] = { zc_zd("bootstrap-probe-cache"), NULL };
    const char *const av2[] = { bs_bin, "--zcc-bootstrap-fresh", a, b, NULL };
    const char *const av1[] = { bs_bin, "--zcc-bootstrap-fresh", a, NULL };
    struct zc_cmd c = { .argv = b ? av2 : av1, .env = env, .keep_out = 1 };
    int ok = zc_run(&c) == 0;
    return zc_want(ok == want_ok, msg);
}

static int boot_edit_mutate(const char *root, const char *original)
{
    const char *zc_c = zcf("%s/tools/zcc.c", root);
    const char *edited = zcf("%s/tools/zcc.c.fixture", root);
    return zc_copy(zc_c, original, 1) ||
           zc_sed_first(zc_c, edited, "usage: zcc <compiler>",
                        "usage: zcc-fixture <compiler>") ||
           rename(edited, zc_c) != 0;
}

static int boot_edit_check_mutated(const char *edit_bin, const char *hash)
{
    char now[ZC_SHA];
    struct zc_cmd u = { .argv = ZC_ARGV(edit_bin), .outf = zcw("bootstrap-usage"), .merge = 1 };
    zc_run(&u);
    zc_want(lct_file_has(zcw("bootstrap-usage"), "usage: zcc-fixture <compiler>"),
            "bootstrap source edit did not change the published behavior");
    zc_want(zc_sha(edit_bin, now) && strcmp(now, hash) != 0,
            "bootstrap source edit did not change compiler bytes");
    return 0;
}

static int boot_edit_check_restored(const char *edit_bin, const char *hash)
{
    char now[ZC_SHA];
    zc_want(zc_sha(edit_bin, now) && strcmp(now, hash) == 0,
            "restoring bootstrap source did not restore compiler bytes");
    struct zc_cmd u = { .argv = ZC_ARGV(edit_bin),
        .outf = zcw("bootstrap-restored-usage"), .merge = 1 };
    zc_run(&u);
    zc_want(lct_file_has(zcw("bootstrap-restored-usage"), "usage: zcc <compiler>"),
            "restoring bootstrap source mtime retained mutated compiler behavior");
    return 0;
}

static int boot_probes(const char *bin, const char *root)
{
    const char *zc_c = zcf("%s/tools/zcc.c", root);
    const char *tools = zcf("%s/tools", root);
    boot_probe(bin, zc_c, 1, "restored bootstrap inputs were not timestamp-fresh");
    boot_probe(bin, zcw("bootstrap-missing"), 0,
               "bootstrap probe accepted a missing or non-regular input");
    boot_probe(bin, tools, 0, "bootstrap probe accepted a missing or non-regular input");
    boot_probe(bin, NULL, 0, "bootstrap probe accepted no inputs");
    boot_probe(tools, zc_c, 0, "bootstrap probe accepted a non-regular binary");
    zc_want(!zc_exists(zcw("bootstrap-probe-cache")), "bootstrap probe created cache state");
    return 0;
}

static int boot_tail(const char *hash)
{
    char now[ZC_SHA];
    const char *out_one = zcw("bootstrap-out-one");
    const char *const extra[] = { zcf("BOOTSTRAP_TEST_COUNT=%s", zcw("bootstrap-compiler.calls")),
        zcf("ZCL_BOOTSTRAP_CC=%s", zcw("bootstrap-compiler")), NULL };
    if (zc_put("bootstrap-compiler", "#!/bin/sh\nprintf 'compile\\n' >> \"$BOOTSTRAP_TEST_COUNT\"\n"
               "exec cc \"$@\"\n") || chmod(zcw("bootstrap-compiler"), 0755) ||
        zc_put("bootstrap-compiler.calls", "") || boot_run(bs_one, out_one, extra))
        return 1;
    zc_want(!zc_nonempty(zcw("bootstrap-compiler.calls")),
            "unchanged bootstrap launched a compiler");
    const char *sh = zcf("%s/tools/dev/zcc_bootstrap.sh", bs_one);
    if (zc_sed_first(sh, zcw("bootstrap-flags"), "BOOTSTRAP_FLAGS=(-std=c23 -O2 ",
                     "BOOTSTRAP_FLAGS=(-std=c23 -O0 ") ||
        zc_copy(zcw("bootstrap-flags"), sh, 0) || boot_run(bs_one, out_one, NULL))
        return 1;
    zc_want(zc_sha(bs_bin, now) && strcmp(now, hash) != 0,
            "bootstrap flag edit did not change compiler bytes");
    return 0;
}

/* Apple only: the signature identity and Mach-O UUID must not depend on the
 * staging filename. */
static int boot_line_is(const char *path, const char *want)
{
    FILE *f = fopen(path, "r");
    char line[ZC_LINE];
    int hit = 0;
    while (f && !hit && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = '\0';
        hit = strcmp(line, want) == 0;
    }
    if (f)
        fclose(f);
    return hit;
}

/* The uuid field two lines after LC_UUID in `otool -l`, or "". */
static void boot_uuid(const char *path, char *uuid, size_t cap)
{
    FILE *f = fopen(path, "r");
    char line[ZC_LINE];
    int skip = -1;
    uuid[0] = '\0';
    while (f && fgets(line, sizeof line, f)) {
        if (skip < 0 && strstr(line, "LC_UUID"))
            skip = 2;
        else if (skip > 0 && --skip == 0) {
            char key[ZC_LINE], val[ZC_LINE];
            if (sscanf(line, "%1023s %1023s", key, val) == 2)
                zc_str(uuid, cap, val);
            break;
        }
    }
    if (f)
        fclose(f);
}

static void boot_sign_one(const char *built)
{
    char uuid[ZC_LINE];
    struct zc_cmd v = { .argv = ZC_ARGV("codesign", "--verify", "--strict", built) };
    zc_want(zc_run(&v) == 0, "bootstrap signature is invalid");
    struct zc_cmd d = { .argv = ZC_ARGV("codesign", "-dvv", built),
        .outf = zcw("bootstrap-signature"), .merge = 1 };
    zc_run(&d);
    zc_want(boot_line_is(zcw("bootstrap-signature"), "Identifier=zcc"),
            "bootstrap signature identity depends on its staging filename");
    struct zc_cmd o = { .argv = ZC_ARGV("otool", "-l", built),
        .outf = zcw("bootstrap-otool") };
    zc_run(&o);
    boot_uuid(zcw("bootstrap-otool"), uuid, sizeof uuid);
    zc_want(uuid[0] && strcmp(uuid, "00000000-0000-0000-0000-000000000000") != 0,
            "bootstrap lost its nonzero content-derived UUID");
}

static void boot_sign(void)
{
    if (!zc_on("Darwin"))
        return;
    boot_sign_one(bs_bin);
    boot_sign_one(zcw("bootstrap-out-repeat/zcc"));
    boot_sign_one(zcw("bootstrap-out-two/zcc"));
}

static void boot_verify_wave1(void)
{
    zc_want(zc_same(bs_bin, zcw("bootstrap-out-repeat/zcc")),
            "identical bootstrap sources rebuilt to different compiler bytes");
    zc_want(zc_same(bs_bin, zcw("bootstrap-out-two/zcc")),
            "physical checkout location changed bootstrap compiler bytes");
    boot_sign();
}

static int boot_wave1(const char *restore_root, const char *out_one,
                      const char *out_rep, const char *out_two,
                      const char *out_restore)
{
    pid_t p_rep = boot_start(bs_one, out_rep, zcw("boot-rep.out"), NULL);
    pid_t p_two = boot_start(bs_two, out_two, zcw("boot-two.out"), NULL);
    pid_t p_restore = boot_start(restore_root, out_restore,
                                 zcw("boot-restore-cold.out"), NULL);
    int r_one = boot_run(bs_one, out_one, NULL);
    int r_rep = boot_finish(p_rep, out_rep, zcw("boot-rep.out"));
    int r_two = boot_finish(p_two, out_two, zcw("boot-two.out"));
    int r_restore = boot_finish(p_restore, out_restore,
                                zcw("boot-restore-cold.out"));
    if (r_one || r_rep || r_two || r_restore)
        return 1;
    boot_verify_wave1();
    return 0;
}

static int boot_wave2(const char *restore_root, const char *out_two,
                      const char *out_restore, const char *hash)
{
    /* All three invalidations rebuild independently from their wave1 bytes. */
    pid_t p_ed1 = boot_start(bs_two, out_two, zcw("boot-ed1.out"), NULL);
    pid_t p_restore = boot_start(restore_root, out_restore,
                                 zcw("boot-restore-warm.out"), NULL);
    int r_tail = boot_tail(hash);
    int r_ed1 = boot_finish(p_ed1, out_two, zcw("boot-ed1.out"));
    int r_restore = boot_finish(p_restore, out_restore,
                                zcw("boot-restore-warm.out"));
    if (r_tail || r_ed1 || r_restore)
        return 1;
    return boot_edit_check_mutated(zcf("%s/zcc", out_two), hash) ||
           boot_edit_check_restored(zcf("%s/zcc", out_restore), hash);
}

int zc_sec_boot(void)
{
    char hash[ZC_SHA];
    const char *out_one = zcw("bootstrap-out-one");
    const char *out_rep = zcw("bootstrap-out-repeat");
    const char *out_two = zcw("bootstrap-out-two");
    const char *out_restore = zcw("bootstrap-out-restore");
    const char *restore_root = zcw("bootstrap-restore");
    const char *restore_original = zcw("bootstrap-restore-original");
    zc_str(bs_one, sizeof bs_one, zcw("bootstrap-one"));
    zc_str(bs_two, sizeof bs_two, zcw("bootstrap-two"));
    zc_str(bs_bin, sizeof bs_bin, zcw("bootstrap-out-one/zcc"));
    if (boot_fixture(bs_one) || boot_fixture(bs_two) || boot_fixture(restore_root))
        return 1;
    if (boot_edit_mutate(restore_root, restore_original) ||
        boot_wave1(restore_root, out_one, out_rep, out_two, out_restore) ||
        !zc_sha(bs_bin, hash) || boot_edit_mutate(bs_two, zcw("bootstrap-source-original")))
        return 1;
    if (zc_copy(restore_original, zcf("%s/tools/zcc.c", restore_root), 1) ||
        boot_wave2(restore_root, out_two, out_restore, hash))
        return 1;
    return boot_probes(zcf("%s/zcc", out_restore), restore_root);
}
