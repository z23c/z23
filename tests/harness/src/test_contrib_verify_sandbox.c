/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the fail-closed patch gate and hermetic sandbox profile. */
#include "test/test_core.h"
#include "command/native_contrib_verify_sandbox.h"

#include <string.h>

static const char *const k_own[] = {
    "tools/command/native_contrib_card.c",
    "tools/command/native_contrib_card.h"
};

static const char *const k_five[] = {
    "apps/a.c", "apps/b.c", "apps/c.c", "apps/d.c", "apps/e.c"
};

static bool put_diff(char *dst, size_t cap, const char *path,
                     const char *extra, const char *add)
{
    int n = snprintf(dst, cap,
        "diff --git a/%s b/%s\n"
        "%s"
        "--- a/%s\n"
        "+++ b/%s\n"
        "@@ -1 +1,2 @@\n"
        " ctx\n"
        "+%s\n",
        path, path, extra ? extra : "", path, path, add);
    return n > 0 && (size_t)n < cap;
}

static int expect_buf(const char *name, const char *diff, size_t len,
                      const char *const *own, size_t nown,
                      enum zcl_patch_gate_code want)
{
    struct zcl_patch_gate_report r;
    bool ok;
    int failures = 0;
    size_t i;
    memset(&r, 0, sizeof r);
    ok = zcl_contrib_patch_gate_check(diff, len, own, nown, &r);
    TEST_CASE(name) {
        ASSERT_EQ(ok, want == ZCL_PATCH_GATE_OK);
        ASSERT_EQ(r.code, want);
        for (i = 0; r.reason[i] != '\0'; i++)
            ASSERT((unsigned char)r.reason[i] >= 32 &&
                   (unsigned char)r.reason[i] < 127);
    } TEST_END
    return failures;
}

static int expect_diff(const char *name, const char *diff,
                       const char *const *own, size_t nown,
                       enum zcl_patch_gate_code want)
{
    return expect_buf(name, diff, diff ? strlen(diff) : 0, own, nown, want);
}

static int t_accept(void)
{
    char one[1024];
    struct zcl_patch_gate_report r;
    int failures = 0;
    const char *safe =
        "int filesystem_init(void); int reopen(int fd); /* ordinary */";
    memset(&r, 0, sizeof r);
    if (!put_diff(one, sizeof one, k_own[0], "", safe)) return 1;
    failures += expect_diff("one owned c file", one, k_own, 2, ZCL_PATCH_GATE_OK);
    TEST_CASE("safe identifiers are not exec escapes") {
        ASSERT(zcl_contrib_patch_gate_check(one, strlen(one), k_own, 2, &r));
        ASSERT_EQ(r.files_touched, 1);
        ASSERT_EQ(r.added_lines, 1);
        ASSERT_EQ(r.offending_line, 0);
        ASSERT(strstr(one, "filesystem_init(") != NULL);
        ASSERT(strstr(one, "reopen(") != NULL);
    } TEST_END
    return failures;
}

static int t_two(void)
{
    char two[2048], made[1024], gone[1024];
    struct zcl_patch_gate_report r;
    int failures = 0;
    memset(&r, 0, sizeof r);
    if (!put_diff(two, sizeof two, k_own[0], "",
                  "#include \"local.h\" #include <stdio.h>")) return 1;
    if (!put_diff(two + strlen(two), sizeof two - strlen(two), k_own[1], "",
                  "int reopen(int fd);")) return 1;
    failures += expect_diff("two owned c and h files", two, k_own, 2,
                            ZCL_PATCH_GATE_OK);
    TEST_CASE("two files counted") {
        ASSERT(zcl_contrib_patch_gate_check(two, strlen(two), k_own, 2, &r));
        ASSERT_EQ(r.files_touched, 2);
        ASSERT_EQ(r.added_lines, 2);
    } TEST_END
    snprintf(made, sizeof made,
        "diff --git a/%s b/%s\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/%s\n"
        "@@ -0,0 +1 @@\n"
        "+int filesystem_init(void);\n",
        k_own[1], k_own[1], k_own[1]);
    failures += expect_diff("create owned header", made, k_own, 2,
                            ZCL_PATCH_GATE_OK);
    snprintf(gone, sizeof gone,
        "diff --git a/%s b/%s\n"
        "deleted file mode 100644\n"
        "--- a/%s\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-int x;\n",
        k_own[0], k_own[0], k_own[0]);
    failures += expect_diff("delete owned source", gone, k_own, 2,
                            ZCL_PATCH_GATE_OK);
    return failures;
}

static int t_paths(void)
{
    char buf[1024], many[4096];
    size_t used = 0, i;
    int failures = 0;
    const char *bad_path[] = {
        "core/consensus.c",
        "contexts/wallet/spend.c",
        "Makefile",
        "tools/lint/x.sh",
        ".github/workflows/a.yml",
        "apps/not_owned.c"
    };
    enum zcl_patch_gate_code bad_code[] = {
        ZCL_PATCH_GATE_DENY_SEALED_CORE,
        ZCL_PATCH_GATE_DENY_CUSTODY_ROOM,
        ZCL_PATCH_GATE_DENY_BUILD_OR_SCRIPT,
        ZCL_PATCH_GATE_DENY_BUILD_OR_SCRIPT,
        ZCL_PATCH_GATE_DENY_BUILD_OR_SCRIPT,
        ZCL_PATCH_GATE_DENY_UNOWNED_PATH
    };
    const char *bad_name[] = {
        "sealed core", "custody room", "makefile", "lint script",
        "github workflow", "unowned c file"
    };
    for (i = 0; i < 6; i++) {
        if (!put_diff(buf, sizeof buf, bad_path[i], "", "int x;")) return 1;
        failures += expect_diff(bad_name[i], buf, k_own, 2, bad_code[i]);
    }
    many[0] = '\0';
    for (i = 0; i < 5; i++) {
        int n = snprintf(many + used, sizeof many - used,
            "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -0,0 +1 @@\n+int x%u;\n",
            k_five[i], k_five[i], k_five[i], k_five[i], (unsigned)i);
        if (n <= 0 || (size_t)n >= sizeof many - used) return 1;
        used += (size_t)n;
    }
    failures += expect_diff("five files", many, k_five, 5,
                            ZCL_PATCH_GATE_DENY_TOO_MANY_FILES);
    snprintf(buf, sizeof buf,
        "diff --git a/%s b/%s\n--- /dev/null\n+++ b/apps/not_owned.c\n",
        "apps/not_owned.c", "apps/not_owned.c");
    failures += expect_diff("devnull create outside ownership", buf, k_own, 2,
                            ZCL_PATCH_GATE_DENY_UNOWNED_PATH);
    return failures;
}

static int t_shape(void)
{
    char big[65537], buf[1024], nul[8];
    struct zcl_patch_gate_report r;
    int failures = 0;
    memset(big, 'A', sizeof big);
    memset(&r, 0, sizeof r);
    failures += expect_buf("empty diff", "", 0, k_own, 2, ZCL_PATCH_GATE_DENY_SIZE);
    failures += expect_buf("oversize diff", big, sizeof big, k_own, 2,
                           ZCL_PATCH_GATE_DENY_SIZE);
    memcpy(nul, "ab", 2);
    nul[2] = '\0';
    nul[3] = 'c';
    failures += expect_buf("embedded nul", nul, 4, k_own, 2, ZCL_PATCH_GATE_DENY_SIZE);
    if (!put_diff(buf, sizeof buf, k_own[0], "new file mode 120000\n", "link"))
        return 1;
    failures += expect_diff("symlink mode", buf, k_own, 2, ZCL_PATCH_GATE_DENY_SYMLINK);
    if (!put_diff(buf, sizeof buf, k_own[0], "old mode 120000\n", "link")) return 1;
    failures += expect_diff("old symlink mode", buf, k_own, 2,
                            ZCL_PATCH_GATE_DENY_SYMLINK);
    if (!put_diff(buf, sizeof buf, k_own[0], "GIT binary patch\n", "x")) return 1;
    failures += expect_diff("git binary patch", buf, k_own, 2,
                            ZCL_PATCH_GATE_DENY_BINARY);
    snprintf(buf, sizeof buf, "Binary files a/%s and b/%s differ\n",
             k_own[0], k_own[0]);
    failures += expect_diff("binary files line", buf, k_own, 2,
                            ZCL_PATCH_GATE_DENY_BINARY);
    TEST_CASE("nul line and bad arguments") {
        ASSERT(!zcl_contrib_patch_gate_check(nul, 4, k_own, 2, &r));
        ASSERT_EQ(r.code, ZCL_PATCH_GATE_DENY_SIZE);
        ASSERT_EQ(r.offending_line, 1);
        ASSERT(!zcl_contrib_patch_gate_check(NULL, 1, k_own, 2, &r));
        ASSERT_EQ(r.code, ZCL_PATCH_GATE_ERR_BAD_ARG);
        ASSERT(!zcl_contrib_patch_gate_check("x", 1, NULL, 1, &r));
        ASSERT_EQ(r.code, ZCL_PATCH_GATE_ERR_BAD_ARG);
        ASSERT(!zcl_contrib_patch_gate_check("x", 1, k_own, 2, NULL));
    } TEST_END
    return failures;
}

static int t_exec(void)
{
    char buf[1024];
    int failures = 0;
    size_t i;
    const char *lines[] = {
        "#embed \"secret.bin\"",
        "#include \"../secret.h\"",
        "system(\"id\")",
        "popen(",
        "CreateProcessA(",
        "dlopen(",
        "execv(",
        "LoadLibraryA("
    };
    for (i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        if (!put_diff(buf, sizeof buf, k_own[0], "", lines[i])) return 1;
        failures += expect_diff(lines[i], buf, k_own, 2,
                                ZCL_PATCH_GATE_DENY_EXEC_ESCAPE);
    }
    return failures;
}

static void spec_of(struct zcl_sandbox_spec *sp, enum zcl_sandbox_os os)
{
    memset(sp, 0, sizeof *sp);
    sp->os = os;
    sp->repo_ro_dir = "/repo/src";
    sp->scratch_rw_dir = "/scratch/work";
    sp->test_group = "contrib_verify_sandbox";
    sp->wall_timeout_s = 45;
    sp->mem_limit_mb = 512;
}

static int t_plans(void)
{
    struct zcl_sandbox_spec sp;
    struct zcl_sandbox_plan pl;
    char err[64];
    int failures = 0;
    TEST_CASE("sandbox profiles") {
        spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT_EQ(err[0], '\0');
        ASSERT(pl.network_denied);
        ASSERT(pl.home_isolated);
        ASSERT_EQ(pl.wall_timeout_s, 45);
        ASSERT_EQ(pl.mem_limit_mb, 512);
        ASSERT(strstr(pl.profile_text, "--unshare-all") != NULL);
        ASSERT(strstr(pl.profile_text, "--ro-bind /repo/src /src") != NULL);
        ASSERT(strstr(pl.profile_text, "--bind /scratch/work /work") != NULL);
        ASSERT(strstr(pl.profile_text, "--clearenv") != NULL);
        ASSERT(strstr(pl.profile_text, "--die-with-parent") != NULL);
        ASSERT(strstr(pl.profile_text, "--tmpfs /tmp") != NULL);
        spec_of(&sp, ZCL_SANDBOX_OS_MACOS);
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT(strstr(pl.profile_text, "(deny default)") != NULL);
        ASSERT(strstr(pl.profile_text, "(deny network*)") != NULL);
        ASSERT(strstr(pl.profile_text, "(subpath \"/scratch/work\")") != NULL);
        ASSERT(pl.network_denied);
        ASSERT(pl.home_isolated);
        spec_of(&sp, ZCL_SANDBOX_OS_WIN32);
        sp.mem_limit_mb = 512;
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT(strstr(pl.profile_text, "JOB_OBJECT_LIMIT_ACTIVE_PROCESS=32") != NULL);
        ASSERT(strstr(pl.profile_text, "JOB_OBJECT_UILIMIT_ALL=1") != NULL);
        ASSERT(strstr(pl.profile_text, "JOB_OBJECT_LIMIT_JOB_MEMORY=536870912") != NULL);
        ASSERT(strstr(pl.profile_text, "SCRATCH=/scratch/work") != NULL);
        ASSERT(pl.network_denied);
        ASSERT(pl.home_isolated);
        spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
        sp.wall_timeout_s = 0;
        sp.mem_limit_mb = 0;
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT_EQ(pl.wall_timeout_s, 45);
        ASSERT_EQ(pl.mem_limit_mb, 512);
        spec_of(&sp, ZCL_SANDBOX_OS_WIN32);
        sp.wall_timeout_s = 0;
        sp.mem_limit_mb = 0;
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT_EQ(pl.wall_timeout_s, 45);
        ASSERT_EQ(pl.mem_limit_mb, 1024);
        spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
        sp.wall_timeout_s = 1;
        sp.mem_limit_mb = 1;
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT_EQ(pl.wall_timeout_s, 5);
        ASSERT_EQ(pl.mem_limit_mb, 128);
        sp.wall_timeout_s = 1000;
        sp.mem_limit_mb = 9000;
        ASSERT(zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT_EQ(pl.wall_timeout_s, 120);
        ASSERT_EQ(pl.mem_limit_mb, 2048);
    } TEST_END
    return failures;
}

static int t_inject(void)
{
    struct zcl_sandbox_spec sp;
    struct zcl_sandbox_plan pl;
    char err[64];
    int failures = 0;
    size_t i;
    const char *bad[] = {
        "/repo\n", "/repo\"", "/repo(", "/repo;", "/repo/../etc", "/scratch/.."
    };
    char group65[66];
    memset(group65, 'a', 65);
    group65[65] = '\0';
    TEST_CASE("reject injection") {
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
            sp.repo_ro_dir = bad[i];
            memset(&pl, 0x5a, sizeof pl);
            ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
            ASSERT_EQ(pl.profile_text[0], '\0');
            ASSERT(err[0] != '\0');
            spec_of(&sp, ZCL_SANDBOX_OS_MACOS);
            sp.scratch_rw_dir = bad[i];
            ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
            ASSERT_EQ(pl.profile_text[0], '\0');
        }
        spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
        sp.test_group = "ab;cd";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT_EQ(pl.profile_text[0], '\0');
        sp.test_group = "a\"b";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        sp.test_group = "a(b";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        sp.test_group = "a\nb";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        sp.test_group = "foo..bar";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
        sp.scratch_rw_dir = "/repo/src";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        sp.scratch_rw_dir = "/repo/src/child";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        spec_of(&sp, ZCL_SANDBOX_OS_LINUX);
        sp.test_group = group65;
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        sp.test_group = "";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        sp.os = (enum zcl_sandbox_os)0;
        sp.test_group = "ok_group";
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, &pl, err, sizeof err));
        ASSERT(!zcl_contrib_sandbox_build_plan(NULL, &pl, err, sizeof err));
        ASSERT(!zcl_contrib_sandbox_build_plan(&sp, NULL, err, sizeof err));
    } TEST_END
    return failures;
}

int test_contrib_verify_sandbox(void)
{
    int failures = 0;
    failures += t_accept();
    failures += t_two();
    failures += t_paths();
    failures += t_shape();
    failures += t_exec();
    failures += t_plans();
    failures += t_inject();
    printf("contrib_verify_sandbox: %s (%d)\n", failures ? "FAIL" : "OK", failures);
    return failures;
}
