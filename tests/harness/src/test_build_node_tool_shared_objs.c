/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 *
 * purpose: Falsifiable contract tests for Slice 53 (shared per-TU object
 * compilation for BUILD_NODE_TOOL): verifies shared TU deduplication under
 * ZCC_VERIFIED=1, 1-byte shared-TU and header depfile invalidation, strict
 * flag-profile isolation, @rsp response-file integrity under zcc, monolith
 * LTO preservation for test_zcl/test_parallel_wpo, depfile scope isolation
 * for t-fast, and check-standalone-tools-link broken-link detection. */
#define _POSIX_C_SOURCE 200809L

#include "test/test_core.h"

#if defined(ZCL_TESTING) && !defined(_WIN32)

#include "util/spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { BNT_TIMEOUT_MS = 120 * 1000, BNT_OUT_CAP = 65536 };

static bool bnt_mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) return false;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] != '/') continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return false;
        tmp[i] = '/';
    }
    return mkdir(tmp, 0755) == 0 || errno == EEXIST;
}

static bool bnt_write_file(const char *path, const char *data, bool exec)
{
    const char *slash = strrchr(path, '/');
    if (slash && slash > path) {
        char dir[PATH_MAX];
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir)) return false;
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
        if (!bnt_mkdir_p(dir)) return false;
    }
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    size_t len = strlen(data);
    bool ok = (len == 0 || fwrite(data, 1, len, f) == len);
    if (fclose(f) != 0) ok = false;
    if (ok && exec && chmod(path, 0755) != 0) ok = false;
    return ok;
}

static bool bnt_read_file(const char *path, char *buf, size_t cap, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(buf, 1, cap - 1, f);
    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    if (!ok) return false;
    buf[n] = '\0';
    if (out_len) *out_len = n;
    return true;
}

static bool bnt_files_equal(const char *a, const char *b)
{
    FILE *fa = fopen(a, "rb");
    FILE *fb = fopen(b, "rb");
    if (!fa || !fb) {
        if (fa) fclose(fa);
        if (fb) fclose(fb);
        return false;
    }
    unsigned char ba[4096], bb[4096];
    bool eq = true;
    for (;;) {
        size_t na = fread(ba, 1, sizeof(ba), fa);
        size_t nb = fread(bb, 1, sizeof(bb), fb);
        if (na != nb || (na > 0 && memcmp(ba, bb, na) != 0)) {
            eq = false;
            break;
        }
        if (na == 0) break;
    }
    if (ferror(fa) || ferror(fb)) eq = false;
    if (fclose(fa) != 0) eq = false;
    if (fclose(fb) != 0) eq = false;
    return eq;
}

static bool bnt_copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    FILE *out = fopen(dst, "wb");
    if (!in || !out) {
        if (in) fclose(in);
        if (out) fclose(out);
        return false;
    }
    unsigned char buf[4096];
    bool ok = true;
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), in);
        if (n > 0 && fwrite(buf, 1, n, out) != n) { ok = false; break; }
        if (n == 0) break;
    }
    if (ferror(in) || ferror(out)) ok = false;
    if (fclose(in) != 0) ok = false;
    if (fclose(out) != 0) ok = false;
    return ok;
}

static void bnt_set_old_mtime(const char *path)
{
    struct timespec ts[2] = { { 1700000000, 0 }, { 1700000000, 0 } };
    (void)utimensat(AT_FDCWD, path, ts, 0);
}

static int bnt_count_log_matches(const char *log_path, const char *needle)
{
    char buf[BNT_OUT_CAP];
    if (!bnt_read_file(log_path, buf, sizeof(buf), NULL)) return -1;
    int count = 0;
    for (char *p = buf; *p; ) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        if (strstr(p, needle)) count++;
        if (!nl) break;
        p = nl + 1;
    }
    return count;
}

static int bnt_run_cmd(const char *cwd, const char *const argv[],
                       char *out, size_t cap)
{
    bool timed_out = false;
    int rc = zcl_spawn_capture_merged_in_dir_observed(
        argv, cwd, out, cap, BNT_TIMEOUT_MS, &timed_out);
    if (timed_out) return -2;
    return rc;
}

static bool bnt_extract_block(const char *repo_mk, const char *begin_mark,
                              const char *end_mark, char *out, size_t cap)
{
    FILE *f = fopen(repo_mk, "rb");
    if (!f) return false;
    char line[2048];
    bool in_block = false, found_begin = false, found_end = false;
    size_t blen = strlen(begin_mark), elen = strlen(end_mark), used = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, begin_mark, blen) == 0) {
            in_block = true;
            found_begin = true;
        }
        if (in_block) {
            size_t len = strlen(line);
            if (used + len + 1 >= cap) { fclose(f); return false; }
            memcpy(out + used, line, len);
            used += len;
        }
        if (in_block && strncmp(line, end_mark, elen) == 0) {
            found_end = true;
            break;
        }
    }
    if (fclose(f) != 0) return false;
    out[used] = '\0';
    return found_begin && found_end;
}

static bool bnt_extract_macro(const char *repo_mk, char *out, size_t cap)
{
    return bnt_extract_block(repo_mk, "# BUILD_NODE_TOOL_BEGIN",
                             "# BUILD_NODE_TOOL_END", out, cap);
}

static bool bnt_find_repo_root(char *root, size_t cap)
{
    if (!getcwd(root, cap)) return false;
    char mk[PATH_MAX];
    for (int depth = 0; depth < 6; depth++) {
        if (snprintf(mk, sizeof(mk), "%s/Makefile", root) < (int)sizeof(mk) &&
            access(mk, R_OK) == 0)
            return true;
        char *slash = strrchr(root, '/');
        if (!slash || slash == root) break;
        *slash = '\0';
    }
    return false;
}

struct bnt_file_spec {
    const char *rel;
    const char *data;
    bool exec;
};

static bool bnt_write_specs(const char *dir, const struct bnt_file_spec *specs, size_t n)
{
    char path[PATH_MAX];
    for (size_t i = 0; i < n; i++) {
        if (snprintf(path, sizeof(path), "%s/%s", dir, specs[i].rel) >= (int)sizeof(path))
            return false;
        if (!bnt_write_file(path, specs[i].data, specs[i].exec))
            return false;
    }
    return true;
}

static bool bnt_setup_fixture(const char *repo, const char *dir)
{
    char mk_src[PATH_MAX], macro[32768], path[PATH_MAX], full_mk[49152];
    if (snprintf(mk_src, sizeof(mk_src), "%s/Makefile", repo) >= (int)sizeof(mk_src))
        return false;
    if (!bnt_extract_macro(mk_src, macro, sizeof(macro))) return false;

    static const char header_mk[] =
        "BUILD_DIR := build\n"
        "BIN_DIR := build/bin\n"
        "VIEW_GEN_HEADERS :=\n"
        "OBJECT_GEN_HEADERS :=\n"
        "COMMAND_CATALOG_DEFS :=\n"
        "VENDOR_LIBS :=\n"
        "TOR_LIBS :=\n"
        "LIBS :=\n"
        "GTK_LIBS :=\n"
        "WEBKIT_LIBS :=\n"
        "BUILD_IDENTITY_STAMP := build/id.stamp\n"
        "BUILD_IDENTITY_CPPFLAGS := -DZCL_BUILD_SOURCE_ID=\\\"fixture\\\" -DZCL_BUILD_CLEAN=1\n"
        "BUILD_SOURCE_ID := 0000000000000000000000000000000000000000000000000000000000000000\n"
        "BUILD_CLEAN := 1\n"
        "BUILD_MUTATION := 0000000000000000000000000000000000000000000000000000000000000000\n"
        "ZCL_LTO_FLAG := -flto=auto\n"
        "ZCL_DEV_LINKER :=\n"
        "ZCL_TU_RANDOM_SEED :=\n"
        "ZCL_CLANG_COMPAT_CFLAGS :=\n"
        "ZCL_WARN_MAYBE_UNINITIALIZED :=\n"
        "ZCL_HOST_OS := Linux\n"
        "ZCL_CC_IS_CLANG :=\n"
        "CFLAGS := -std=c23 -O2 $(ZCL_LTO_FLAG) -Wall -Wextra -Werror -Isrc\n"
        "CACHED_CFLAGS = $(filter-out -DZCL_BUILD_SOURCE_ID=% -DZCL_BUILD_CLEAN=%,$(CFLAGS))\n"
        "LDFLAGS := $(ZCL_LTO_FLAG)\n"
        "ALL_SRCS := src/shared_a.c src/shared_b.c platform/modules/util/src/clientversion.c\n\n";
    static const char footer_mk[] =
        "\n$(eval $(call BUILD_NODE_TOOL,tool_one,src/tool_one.c))\n"
        "$(eval $(call BUILD_NODE_TOOL,tool_two,src/tool_two.c))\n"
        "$(eval $(call BUILD_NODE_TOOL,tool_testing,src/tool_testing.c,,-DZCL_TESTING))\n"
        "$(eval $(call BUILD_NODE_TOOL,tool_custom_a,src/tool_custom.c,,-DFOO_VAL=11 -DBAR_VAL=22))\n"
        "$(eval $(call BUILD_NODE_TOOL,tool_custom_b,src/tool_custom.c,,-DFOO_VAL=11 -DBAR_VAL=33))\n"
        "$(eval $(call BUILD_NODE_TOOL,tool_mono,src/tool_one.c,,-DZCL_TESTING,monolith))\n"
        ".PHONY: print-dep-flag\n"
        "print-dep-flag:\n"
        "\t@printf 'INC=[%s] TAG=[%s] OBJ=[%s]\\n' '$(ZCL_NODE_TOOL_INCLUDE_ALL_DEPFILES)' '$(NODE_TOOL_BASE_TAG)' '$(NODE_TOOL_OBJ_DIR_tool_one)'\n";

    if (snprintf(full_mk, sizeof(full_mk), "%s%s%s", header_mk, macro, footer_mk) >=
        (int)sizeof(full_mk))
        return false;
    if (snprintf(path, sizeof(path), "%s/Fixture.mk", dir) >= (int)sizeof(path) ||
        !bnt_write_file(path, full_mk, false)) return false;

    static const struct bnt_file_spec specs[] = {
        { "build/id.stamp", "stamp\n", false },
        { "tools/dev/source-identity.sh",
          "#!/bin/sh\n[ \"$1\" = verify-record ] && exit 0; exit 1\n", true },
        { "cc_wrap.sh",
          "#!/bin/sh\nset -eu\nmode=link\nsrc=''\n"
          "for a in \"$@\"; do\n"
          "  case \"$a\" in\n"
          "    -c) mode=compile ;;\n"
          "    *.c) src=\"$a\" ;;\n"
          "    -flto|-flto=*) printf 'LTO_LEAK %s\\n' \"$a\" >> \"$BNT_CC_LOG\" ;;\n"
          "  esac\n"
          "done\n"
          "printf '%s %s\\n' \"$mode\" \"$src\" >> \"$BNT_CC_LOG\"\n"
          "exec cc \"$@\"\n", true },
        { "cc_wrap_alt.sh",
          "#!/bin/sh\nset -eu\n"
          "printf 'alt\\n' >> \"$BNT_CC_LOG\"\n"
          "exec cc -DTOOL_VARIANT=3 \"$@\"\n", true },
        { "src/shared_hdr.h", "#define SHARED_HDR_BONUS 100\n", false },
        { "src/shared_a.c",
          "#include \"shared_hdr.h\"\n"
          "#ifndef TOOL_VARIANT\n#define TOOL_VARIANT 1\n#endif\n"
          "int shared_a(void) { return 41 + SHARED_HDR_BONUS; }\n"
          "int shared_variant(void) { return TOOL_VARIANT; }\n"
          "int shared_testing_flag(void) {\n"
          "#ifdef ZCL_TESTING\n  return 1;\n#else\n  return 0;\n#endif\n}\n"
          "int shared_custom_sum(void) {\n"
          "#if defined(FOO_VAL) && defined(BAR_VAL)\n  return FOO_VAL + BAR_VAL;\n"
          "#else\n  return 0;\n#endif\n}\n", false },
        { "src/shared_b.c", "int shared_b(void) { return 7; }\n", false },
        { "platform/modules/util/src/clientversion.c",
          "#ifndef ZCL_BUILD_SOURCE_ID\n#define ZCL_BUILD_SOURCE_ID \"unset\"\n#endif\n"
          "const char *bnt_source_id(void) { return ZCL_BUILD_SOURCE_ID; }\n", false },
        { "src/tool_one.c",
          "#include <stdio.h>\n"
          "int shared_a(void); int shared_b(void); int shared_testing_flag(void);\n"
          "int shared_variant(void); const char *bnt_source_id(void);\n"
          "int main(void) { printf(\"ONE:%d:%d:T=%d:V=%d:%s\\n\", shared_a(), shared_b(), "
          "shared_testing_flag(), shared_variant(), bnt_source_id()); return 0; }\n", false },
        { "src/tool_two.c",
          "#include <stdio.h>\n"
          "int shared_a(void); int shared_b(void);\n"
          "int main(void) { printf(\"TWO:%d:%d\\n\", shared_a(), shared_b()); return 0; }\n",
          false },
        { "src/tool_testing.c",
          "#include <stdio.h>\n"
          "int shared_testing_flag(void);\n"
          "int main(void) { printf(\"TESTING=%d\\n\", shared_testing_flag()); return 0; }\n",
          false },
        { "src/tool_custom.c",
          "#include <stdio.h>\n"
          "int shared_custom_sum(void);\n"
          "int main(void) { printf(\"CUSTOM=%d\\n\", shared_custom_sum()); return 0; }\n",
          false },
    };
    return bnt_write_specs(dir, specs, sizeof(specs) / sizeof(specs[0]));
}

static void bnt_age_glob(const char *pattern)
{
    glob_t gl = {0};
    if (glob(pattern, 0, NULL, &gl) != 0) return;
    for (size_t i = 0; i < gl.gl_pathc; i++)
        bnt_set_old_mtime(gl.gl_pathv[i]);
    globfree(&gl);
}

static void bnt_age_tree(const char *dir)
{
    static const char *const rels[] = {
        "src/shared_hdr.h", "src/shared_a.c", "src/shared_b.c",
        "src/tool_one.c", "src/tool_two.c",
        "platform/modules/util/src/clientversion.c", "build/id.stamp",
        "build/bin/tool_one", "build/bin/tool_two"
    };
    static const char *const pats[] = {
        "build/node-tool-obj/base-*/default/src/*.o",
        "build/node-tool-obj/base-*/default/platform/modules/util/src/*.o",
        "build/node-tool-obj/base-*/default/*.link.rsp"
    };
    char p[PATH_MAX];
    for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
        if (snprintf(p, sizeof(p), "%s/%s", dir, rels[i]) < (int)sizeof(p))
            bnt_set_old_mtime(p);
    }
    for (size_t i = 0; i < sizeof(pats) / sizeof(pats[0]); i++) {
        if (snprintf(p, sizeof(p), "%s/%s", dir, pats[i]) < (int)sizeof(p))
            bnt_age_glob(p);
    }
}

static int bnt_run_fixture_make_opts(const char *dir, const char *log_path,
                                     const char *cc_rel, const char *extra_var,
                                     const char *t1, const char *t2, const char *t3,
                                     char *out, size_t cap)
{
    char cc_arg[PATH_MAX + 16], log_env[PATH_MAX + 16];
    if (snprintf(cc_arg, sizeof(cc_arg), "CC=%s/%s", dir, cc_rel) >= (int)sizeof(cc_arg) ||
        snprintf(log_env, sizeof(log_env), "BNT_CC_LOG=%s", log_path) >= (int)sizeof(log_env))
        return -1;
    const char *argv[26];
    int n = 0;
    argv[n++] = "env";
    argv[n++] = "-u"; argv[n++] = "MAKEFLAGS";
    argv[n++] = "-u"; argv[n++] = "MFLAGS";
    argv[n++] = "-u"; argv[n++] = "MAKEOVERRIDES";
    argv[n++] = "-u"; argv[n++] = "GNUMAKEFLAGS";
    argv[n++] = "ZCC_VERIFIED=1";
    argv[n++] = log_env;
    argv[n++] = "make";
    argv[n++] = "--no-print-directory";
    argv[n++] = "-f"; argv[n++] = "Fixture.mk";
    argv[n++] = "-j2";
    argv[n++] = cc_arg;
    if (extra_var) argv[n++] = extra_var;
    if (t1) argv[n++] = t1;
    if (t2) argv[n++] = t2;
    if (t3) argv[n++] = t3;
    argv[n] = NULL;
    return bnt_run_cmd(dir, argv, out, cap);
}

static int bnt_run_fixture_make(const char *dir, const char *log_path,
                                const char *t1, const char *t2, const char *t3,
                                char *out, size_t cap)
{
    return bnt_run_fixture_make_opts(dir, log_path, "cc_wrap.sh", NULL,
                                     t1, t2, t3, out, cap);
}

static int bnt_test_shared_dedup(const char *dir)
{
    int failures = 0;
    char out[BNT_OUT_CAP], log[PATH_MAX], p1[PATH_MAX], p2[PATH_MAX];
    char rsp_pat[PATH_MAX], rsp_buf[4096];
    snprintf(log, sizeof(log), "%s/cc.log", dir);
    snprintf(p1, sizeof(p1), "%s/build/bin/tool_one", dir);
    snprintf(p2, sizeof(p2), "%s/build/bin/tool_two", dir);
    snprintf(rsp_pat, sizeof(rsp_pat), "%s/build/node-tool-obj/base-*/default/tool_one.link.rsp", dir);

    TEST_CASE("BUILD_NODE_TOOL: two default tools compile shared TUs once under ZCC_VERIFIED=1") {
        ASSERT(bnt_write_file(log, "", false));
        int rc = bnt_run_fixture_make(dir, log, "tool_one", "tool_two", NULL, out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_a.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_b.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile platform/modules/util/src/clientversion.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/tool_one.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/tool_two.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "LTO_LEAK"), 0);
        glob_t gl = {0};
        ASSERT_EQ(glob(rsp_pat, 0, NULL, &gl), 0);
        ASSERT_EQ(gl.gl_pathc, (size_t)1);
        ASSERT(bnt_read_file(gl.gl_pathv[0], rsp_buf, sizeof(rsp_buf), NULL));
        globfree(&gl);
        ASSERT(strstr(rsp_buf, ".o") != NULL);
        ASSERT(strstr(rsp_buf, ".c") == NULL);
        const char *run1[] = { p1, NULL };
        const char *run2[] = { p2, NULL };
        ASSERT_EQ(bnt_run_cmd(dir, run1, out, sizeof(out)), 0);
        ASSERT(strstr(out, "ONE:141:7:T=0:V=1:fixture") != NULL);
        ASSERT_EQ(bnt_run_cmd(dir, run2, out, sizeof(out)), 0);
        ASSERT(strstr(out, "TWO:141:7") != NULL);
    } TEST_END
    return failures;
}

static int bnt_test_incremental_and_depfile(const char *dir)
{
    int failures = 0;
    char out[BNT_OUT_CAP], log[PATH_MAX], p1[PATH_MAX], p2[PATH_MAX];
    char b1_save[PATH_MAX], b2_save[PATH_MAX];
    snprintf(log, sizeof(log), "%s/cc.log", dir);
    snprintf(p1, sizeof(p1), "%s/build/bin/tool_one", dir);
    snprintf(p2, sizeof(p2), "%s/build/bin/tool_two", dir);
    snprintf(b1_save, sizeof(b1_save), "%s/tool_one.before", dir);
    snprintf(b2_save, sizeof(b2_save), "%s/tool_two.before", dir);

    TEST_CASE("BUILD_NODE_TOOL: 1-byte shared TU edit recompiles only that TU and updates both binaries") {
        char src_a[PATH_MAX], hdr[PATH_MAX];
        snprintf(src_a, sizeof(src_a), "%s/src/shared_a.c", dir);
        snprintf(hdr, sizeof(hdr), "%s/src/shared_hdr.h", dir);
        ASSERT(bnt_copy_file(p1, b1_save));
        ASSERT(bnt_copy_file(p2, b2_save));
        bnt_age_tree(dir);
        ASSERT(bnt_write_file(log, "", false));
        ASSERT(bnt_write_file(src_a,
            "#include \"shared_hdr.h\"\n"
            "#ifndef TOOL_VARIANT\n#define TOOL_VARIANT 1\n#endif\n"
            "int shared_a(void) { return 42 + SHARED_HDR_BONUS; }\n"
            "int shared_variant(void) { return TOOL_VARIANT; }\n"
            "int shared_testing_flag(void) {\n"
            "#ifdef ZCL_TESTING\n  return 1;\n#else\n  return 0;\n#endif\n}\n"
            "int shared_custom_sum(void) {\n"
            "#if defined(FOO_VAL) && defined(BAR_VAL)\n  return FOO_VAL + BAR_VAL;\n"
            "#else\n  return 0;\n#endif\n}\n", false));
        ASSERT_EQ(bnt_run_fixture_make(dir, log, "tool_one", "tool_two", NULL, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_a.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_b.c"), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/tool_one.c"), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/tool_two.c"), 0);
        ASSERT(!bnt_files_equal(p1, b1_save));
        ASSERT(!bnt_files_equal(p2, b2_save));
        const char *run1[] = { p1, NULL };
        const char *run2[] = { p2, NULL };
        ASSERT_EQ(bnt_run_cmd(dir, run1, out, sizeof(out)), 0);
        ASSERT(strstr(out, "ONE:142:7:T=0:V=1:fixture") != NULL);
        ASSERT_EQ(bnt_run_cmd(dir, run2, out, sizeof(out)), 0);
        ASSERT(strstr(out, "TWO:142:7") != NULL);

        /* Header depfile (-MMD -MP): editing shared_hdr.h recompiles only shared_a.c. */
        bnt_age_tree(dir);
        ASSERT(bnt_write_file(log, "", false));
        ASSERT(bnt_write_file(hdr, "#define SHARED_HDR_BONUS 200\n", false));
        ASSERT_EQ(bnt_run_fixture_make(dir, log, "tool_one", "tool_two", NULL, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_a.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_b.c"), 0);
        ASSERT_EQ(bnt_run_cmd(dir, run1, out, sizeof(out)), 0);
        ASSERT(strstr(out, "ONE:242:7:T=0:V=1:fixture") != NULL);
    } TEST_END

    return failures;
}

static int bnt_test_profile_isolation(const char *dir)
{
    int failures = 0;
    char out[BNT_OUT_CAP], log[PATH_MAX], path[PATH_MAX], pat[PATH_MAX];
    snprintf(log, sizeof(log), "%s/cc_iso.log", dir);

    TEST_CASE("BUILD_NODE_TOOL: distinct $(4) flags use isolated object trees and symbols") {
        ASSERT(bnt_write_file(log, "", false));
        ASSERT_EQ(bnt_run_fixture_make(dir, log, "tool_testing", "tool_custom_a",
                                       "tool_custom_b", out, sizeof(out)), 0);
        snprintf(pat, sizeof(pat), "%s/build/node-tool-obj/base-*/testing/src/shared_a.o", dir);
        glob_t gl_t = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl_t), 0);
        ASSERT_EQ(gl_t.gl_pathc, (size_t)1);
        globfree(&gl_t);
        snprintf(pat, sizeof(pat), "%s/build/node-tool-obj/base-*/flags-*/src/shared_a.o", dir);
        glob_t gl = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl), 0);
        ASSERT_EQ(gl.gl_pathc, (size_t)2);
        globfree(&gl);

        snprintf(path, sizeof(path), "%s/build/bin/tool_testing", dir);
        const char *rt[] = { path, NULL };
        ASSERT_EQ(bnt_run_cmd(dir, rt, out, sizeof(out)), 0);
        ASSERT(strstr(out, "TESTING=1") != NULL);

        snprintf(path, sizeof(path), "%s/build/bin/tool_custom_a", dir);
        const char *ra[] = { path, NULL };
        ASSERT_EQ(bnt_run_cmd(dir, ra, out, sizeof(out)), 0);
        ASSERT(strstr(out, "CUSTOM=33") != NULL);

        snprintf(path, sizeof(path), "%s/build/bin/tool_custom_b", dir);
        const char *rb[] = { path, NULL };
        ASSERT_EQ(bnt_run_cmd(dir, rb, out, sizeof(out)), 0);
        ASSERT(strstr(out, "CUSTOM=44") != NULL);
    } TEST_END

    return failures;
}

static int bnt_test_rsp_integrity(const char *repo, const char *dir)
{
    int failures = 0;
    char zcc[PATH_MAX], out[BNT_OUT_CAP], cache_env[PATH_MAX + 32];
    char main_c[PATH_MAX], ov_c[PATH_MAX], main_o[PATH_MAX], ov_o[PATH_MAX];
    char rsp[PATH_MAX], bin[PATH_MAX], bin_copy[PATH_MAX], rsp_text[PATH_MAX * 2 + 8];
    snprintf(zcc, sizeof(zcc), "%s/build/bin/zcc", repo);
    snprintf(cache_env, sizeof(cache_env), "ZCC_CACHE_DIR=%s/zcc-cache", dir);
    snprintf(main_c, sizeof(main_c), "%s/rsp/main.c", dir);
    snprintf(ov_c, sizeof(ov_c), "%s/rsp/override.c", dir);
    snprintf(main_o, sizeof(main_o), "%s/rsp/main.o", dir);
    snprintf(ov_o, sizeof(ov_o), "%s/rsp/override.o", dir);
    snprintf(rsp, sizeof(rsp), "%s/rsp/inputs.link.rsp", dir);
    snprintf(bin, sizeof(bin), "%s/rsp/prog", dir);
    snprintf(bin_copy, sizeof(bin_copy), "%s/rsp/prog.first", dir);

    TEST_CASE("BUILD_NODE_TOOL: dropping or mutating an object in @rsp changes binary under zcc") {
        ASSERT_EQ(access(zcc, X_OK), 0);
        ASSERT(bnt_write_file(main_c,
            "#include <stdio.h>\n"
            "__attribute__((weak)) int rsp_val(void) { return 1; }\n"
            "int main(void) { printf(\"VAL=%d\\n\", rsp_val()); return 0; }\n", false));
        ASSERT(bnt_write_file(ov_c, "int rsp_val(void) { return 100; }\n", false));
        const char *c1[] = { "cc", "-std=c23", "-O2", "-c", "-o", main_o, main_c, NULL };
        const char *c2[] = { "cc", "-std=c23", "-O2", "-c", "-o", ov_o, ov_c, NULL };
        ASSERT_EQ(bnt_run_cmd(dir, c1, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_run_cmd(dir, c2, out, sizeof(out)), 0);

        char at_rsp[PATH_MAX + 2];
        snprintf(at_rsp, sizeof(at_rsp), "@%s", rsp);
        const char *link_cmd[] = { "env", "-u", "ZCC_VERIFIED", "-u", "ZCC_DISABLE",
            cache_env, zcc, "cc", "-O2", "-o", bin, at_rsp, NULL };
        const char *run_bin[] = { bin, NULL };

        /* Link 1: main.o + override.o -> VAL=100. */
        snprintf(rsp_text, sizeof(rsp_text), "%s %s\n", main_o, ov_o);
        ASSERT(bnt_write_file(rsp, rsp_text, false));
        ASSERT_EQ(bnt_run_cmd(dir, link_cmd, out, sizeof(out)), 0);
        ASSERT(bnt_copy_file(bin, bin_copy));
        ASSERT_EQ(bnt_run_cmd(dir, run_bin, out, sizeof(out)), 0);
        ASSERT(strstr(out, "VAL=100") != NULL);

        /* Link 2: drop override.o from same @rsp path -> VAL=1 (no stale hit). */
        snprintf(rsp_text, sizeof(rsp_text), "%s\n", main_o);
        ASSERT(bnt_write_file(rsp, rsp_text, false));
        ASSERT_EQ(bnt_run_cmd(dir, link_cmd, out, sizeof(out)), 0);
        ASSERT(!bnt_files_equal(bin, bin_copy));
        ASSERT_EQ(bnt_run_cmd(dir, run_bin, out, sizeof(out)), 0);
        ASSERT(strstr(out, "VAL=1") != NULL);

        /* Link 3: mutate override.o with same two-object @rsp -> VAL=200. */
        ASSERT(bnt_write_file(ov_c, "int rsp_val(void) { return 200; }\n", false));
        ASSERT_EQ(bnt_run_cmd(dir, c2, out, sizeof(out)), 0);
        snprintf(rsp_text, sizeof(rsp_text), "%s %s\n", main_o, ov_o);
        ASSERT(bnt_write_file(rsp, rsp_text, false));
        ASSERT_EQ(bnt_run_cmd(dir, link_cmd, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_run_cmd(dir, run_bin, out, sizeof(out)), 0);
        ASSERT(strstr(out, "VAL=200") != NULL);
    } TEST_END

    return failures;
}

static int bnt_test_base_toolchain_and_cflags_isolation(const char *dir)
{
    int failures = 0;
    char out[BNT_OUT_CAP], log[PATH_MAX], p1[PATH_MAX], pat[PATH_MAX];
    snprintf(log, sizeof(log), "%s/cc_base.log", dir);
    snprintf(p1, sizeof(p1), "%s/build/bin/tool_one", dir);
    snprintf(pat, sizeof(pat), "%s/build/node-tool-obj/base-*/default/src/shared_a.o", dir);

    TEST_CASE("BUILD_NODE_TOOL: CLI CFLAGS and CC overrides isolate base object trees and strip -flto") {
        const char *run1[] = { p1, NULL };
        /* Override CFLAGS with -DTOOL_VARIANT=2 -flto=thin: distinct base-* dir, no LTO leak. */
        ASSERT(bnt_write_file(log, "", false));
        ASSERT_EQ(bnt_run_fixture_make_opts(dir, log, "cc_wrap.sh",
            "CFLAGS=-std=c23 -O2 -flto=thin -DTOOL_VARIANT=2 -Wall -Wextra -Werror -Isrc",
            "tool_one", NULL, NULL, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "LTO_LEAK"), 0);
        glob_t gl2 = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl2), 0);
        ASSERT_EQ(gl2.gl_pathc, (size_t)2);
        globfree(&gl2);
        ASSERT_EQ(bnt_run_cmd(dir, run1, out, sizeof(out)), 0);
        ASSERT(strstr(out, "ONE:242:7:T=0:V=2:fixture") != NULL);

        /* Override CC with distinct wrapper defining TOOL_VARIANT=3: 3rd base-* dir, no stale .o. */
        ASSERT(bnt_write_file(log, "", false));
        ASSERT_EQ(bnt_run_fixture_make_opts(dir, log, "cc_wrap_alt.sh", NULL,
            "tool_one", NULL, NULL, out, sizeof(out)), 0);
        glob_t gl3 = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl3), 0);
        ASSERT_EQ(gl3.gl_pathc, (size_t)3);
        globfree(&gl3);
        ASSERT_EQ(bnt_run_cmd(dir, run1, out, sizeof(out)), 0);
        ASSERT(strstr(out, "ONE:242:7:T=0:V=3:fixture") != NULL);

        /* A -> B -> A: switching back to original CC relinks cached V=1 .o without recompiling. */
        ASSERT(bnt_write_file(log, "", false));
        ASSERT_EQ(bnt_run_fixture_make_opts(dir, log, "cc_wrap.sh", NULL,
            "tool_one", NULL, NULL, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/shared_a.c"), 0);
        ASSERT_EQ(bnt_run_cmd(dir, run1, out, sizeof(out)), 0);
        ASSERT(strstr(out, "ONE:242:7:T=0:V=1:fixture") != NULL);
    } TEST_END
    return failures;
}

static int bnt_test_monolith_and_dep_scope(const char *repo, const char *dir)
{
    int failures = 0;
    char out[BNT_OUT_CAP], mk_path[PATH_MAX];
    snprintf(mk_path, sizeof(mk_path), "%s/Makefile", repo);

    TEST_CASE("BUILD_NODE_TOOL: monolith LTO preserved and t-fast depfile scope isolated") {
        const char *mono_cmd[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
            "make", "--no-print-directory", "-n", "-f", "Fixture.mk", "tool_mono", NULL };
        ASSERT_EQ(bnt_run_cmd(dir, mono_cmd, out, sizeof(out)), 0);
        ASSERT(strstr(out, "-flto=auto") != NULL);
        ASSERT(strstr(out, "@build/bin/tool_mono.link.rsp") != NULL);
        ASSERT(strstr(out, " -c -o ") == NULL);

        /* Narrowed ZCL_DEPFILE_PROFILES (like t-fast) skips node-tool depfiles and base tag shell fork. */
        const char *dep_cmd[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
            "make", "--no-print-directory", "-f", "Fixture.mk",
            "ZCL_DEPFILE_ALL_PROFILES=build-only dev test-fast",
            "ZCL_DEPFILE_PROFILES=test-fast", "print-dep-flag", NULL };
        ASSERT_EQ(bnt_run_cmd(dir, dep_cmd, out, sizeof(out)), 0);
        ASSERT(strstr(out, "INC=[] TAG=[] OBJ=[build/node-tool-obj/inactive/default]") != NULL);

        /* Real Makefile keeps monolith opt-in on test_zcl and test_parallel_wpo. */
        FILE *f = fopen(mk_path, "rb");
        ASSERT(f != NULL);
        bool has_tz = false, has_wpo = false;
        char line[2048];
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, "$(eval $(call BUILD_NODE_TOOL,test_zcl,") &&
                strstr(line, ",monolith))"))
                has_tz = true;
            if (strstr(line, "$(eval $(call BUILD_NODE_TOOL,test_parallel_wpo,") &&
                strstr(line, ",monolith))"))
                has_wpo = true;
        }
        ASSERT_EQ(fclose(f), 0);
        ASSERT(has_tz);
        ASSERT(has_wpo);
    } TEST_END
    return failures;
}

static int bnt_test_standalone_gate(const char *repo, const char *dir)
{
    int failures = 0;
    char out[BNT_OUT_CAP], lint_bin[PATH_MAX], gate_dir[PATH_MAX], path[PATH_MAX];
    snprintf(lint_bin, sizeof(lint_bin), "%s/build/bin/z23-lint", repo);
    snprintf(gate_dir, sizeof(gate_dir), "%s/stl-gate", dir);

    TEST_CASE("check-standalone-tools-link: catches a broken standalone tool link") {
        ASSERT_EQ(access(lint_bin, X_OK), 0);
        char mk_buf[4096], root_env[PATH_MAX + 32];
        size_t pos = (size_t)snprintf(mk_buf, sizeof(mk_buf),
            "BIN_DIR = build/bin\n"
            "FUZZ_TARGETS = $(BIN_DIR)/fuzz_dummy\n"
            "fuzz-ci: check-fuzz-ci-tools $(FUZZ_TARGETS) $(BIN_DIR)/run-fuzz-ci\n");
        for (int i = 1; i <= 19; i++) {
            pos += (size_t)snprintf(mk_buf + pos, sizeof(mk_buf) - pos,
                "$(BIN_DIR)/ok_%02d:\n\t@mkdir -p $(dir $@) && : > $@\n", i);
        }
        (void)snprintf(mk_buf + pos, sizeof(mk_buf) - pos,
            "$(BIN_DIR)/broken_tool: broken.c\n\t@mkdir -p $(dir $@)\n"
            "\tcc -std=c23 -o $@ broken.c\n");
        snprintf(path, sizeof(path), "%s/Makefile", gate_dir);
        ASSERT(bnt_write_file(path, mk_buf, false));
        snprintf(path, sizeof(path), "%s/broken.c", gate_dir);
        ASSERT(bnt_write_file(path,
            "int missing_symbol_never_defined(void);\n"
            "int main(void) { return missing_symbol_never_defined(); }\n", false));

        snprintf(root_env, sizeof(root_env), "ZCL_LINT_REPO_ROOT=%s", gate_dir);
        const char *gate_cmd[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", "ZCL_TOOLS_LINK_JOBS=1",
            root_env, lint_bin, "check-standalone-tools-link", "--build-only", NULL };
        ASSERT_EQ(bnt_run_cmd(gate_dir, gate_cmd, out, sizeof(out)), 1);

        ASSERT(bnt_write_file(path, "int main(void) { return 0; }\n", false));
        ASSERT_EQ(bnt_run_cmd(gate_dir, gate_cmd, out, sizeof(out)), 0);
    } TEST_END

    return failures;
}

static void bnt_st_age_dir(const char *sdir)
{
    static const char *const globs[] = {
        "%s/src/*.c", "%s/src/*.h", "%s/build/tool-obj/*/src/*.o", "%s/build/bin/*"
    };
    char pat[PATH_MAX];
    for (size_t gi = 0; gi < sizeof(globs) / sizeof(globs[0]); gi++) {
        snprintf(pat, sizeof(pat), globs[gi], sdir);
        glob_t gl = {0};
        if (glob(pat, 0, NULL, &gl) == 0) {
            for (size_t i = 0; i < gl.gl_pathc; i++) bnt_set_old_mtime(gl.gl_pathv[i]);
            globfree(&gl);
        }
    }
}

static bool bnt_st_setup(const char *mk_src, const char *sdir, const char *log)
{
    char block[32768], full_mk[49152], path[PATH_MAX];
    if (!bnt_extract_block(mk_src, "# STANDALONE_TOOL_OBJ_BEGIN",
                           "# STANDALONE_TOOL_OBJ_END", block, sizeof(block)))
        return false;
    static const char hdr[] =
        "BUILD_DIR := build\n"
        "BIN_DIR := build/bin\n"
        "ZCL_HOST_OS := Linux\n"
        "ZCL_TU_RANDOM_SEED :=\n"
        "REPRO_CFLAGS :=\n"
        "ZCL_WARN_STRINGOP_OVERFLOW :=\n"
        "ZCL_WARN_FORMAT_TRUNCATION :=\n"
        "ZCL_PLATFORM_CPPFLAGS :=\n"
        "HARDEN_CFLAGS :=\n"
        "LDFLAGS :=\n"
        "HARDEN_LDFLAGS :=\n"
        "EXTRA_ST_FLAG :=\n"
        "ZCL_NODE_TOOL_INCLUDE_ALL_DEPFILES = $(if $(filter-out $(ZCL_DEPFILE_PROFILES),$(ZCL_DEPFILE_ALL_PROFILES)),,1)\n\n";
    static const char ftr[] =
        "\nSTANDALONE_TOOL_CFLAGS_st_base = -std=c23 -O2 -Wall -Wextra -Werror -Isrc $(EXTRA_ST_FLAG)\n"
        "STANDALONE_TOOL_CFLAGS_st_alt = $(STANDALONE_TOOL_CFLAGS_st_base) -DST_ALT=7\n"
        "$(eval $(call STANDALONE_TOOL_BIND,alpha,st_base,src/alpha.c src/lib_a.c src/lib_b.c))\n"
        "$(eval $(call STANDALONE_TOOL_BIND,beta,st_base,src/beta.c src/lib_a.c src/lib_b.c))\n"
        "$(eval $(call STANDALONE_TOOL_BIND,gamma,st_alt,src/gamma.c src/lib_a.c))\n"
        "$(BIN_DIR)/alpha: $(STANDALONE_TOOL_OBJS_alpha)\n"
        "\t@mkdir -p $(dir $@)\n"
        "\t$(CC) $(STANDALONE_TOOL_CFLAGS_st_base) -o $@ $(STANDALONE_TOOL_OBJS_alpha)\n"
        "$(BIN_DIR)/beta: $(STANDALONE_TOOL_OBJS_beta)\n"
        "\t@mkdir -p $(dir $@)\n"
        "\t$(CC) $(STANDALONE_TOOL_CFLAGS_st_base) -o $@ $(STANDALONE_TOOL_OBJS_beta)\n"
        "$(BIN_DIR)/gamma: $(STANDALONE_TOOL_OBJS_gamma)\n"
        "\t@mkdir -p $(dir $@)\n"
        "\t$(CC) $(STANDALONE_TOOL_CFLAGS_st_alt) -o $@ $(STANDALONE_TOOL_OBJS_gamma)\n"
        ".PHONY: print-st-flag\n"
        "print-st-flag:\n"
        "\t@printf 'INC=[%s] TAG=[%s] OBJ=[%s]\\n' '$(STANDALONE_TOOL_INCLUDE_ALL_DEPFILES)' '$(STANDALONE_TOOL_TAG_st_base)' '$(STANDALONE_TOOL_OBJ_DIR_alpha)'\n";
    if (snprintf(full_mk, sizeof(full_mk), "%s%s%s", hdr, block, ftr) >= (int)sizeof(full_mk))
        return false;
    if (snprintf(path, sizeof(path), "%s/Standalone.mk", sdir) >= (int)sizeof(path))
        return false;
    if (!bnt_write_file(path, full_mk, false)) return false;

    static const struct bnt_file_spec specs[] = {
        { "cc_wrap.sh",
          "#!/bin/sh\nset -eu\nmode=link\nsrc=''\n"
          "for a in \"$@\"; do\n"
          "  case \"$a\" in -c) mode=compile ;; *.c) src=\"$a\" ;; esac\n"
          "done\n"
          "printf '%s %s\\n' \"$mode\" \"$src\" >> \"$BNT_CC_LOG\"\n"
          "exec cc \"$@\"\n", true },
        { "cc_wrap_alt.sh",
          "#!/bin/sh\nset -eu\nexec cc -DST_CC_TAG=9 \"$@\"\n", true },
        { "src/lib_hdr.h", "#define LIB_HDR_VAL 10\n", false },
        { "src/lib_a.c",
          "#include \"lib_hdr.h\"\n"
          "#include <string.h>\n"
          "#ifndef ST_ALT\n#define ST_ALT 0\n#endif\n"
          "#ifndef ST_CC_TAG\n#define ST_CC_TAG 1\n#endif\n"
          "#ifndef ST_MSG\n#define ST_MSG \"ok\"\n#endif\n"
          "int lib_a_val(void) { return LIB_HDR_VAL + ST_ALT * 100 + ST_CC_TAG; }\n"
          "int lib_a_msglen(void) { return (int)strlen(ST_MSG); }\n", false },
        { "src/lib_b.c", "int lib_b_val(void) { return 33; }\n", false },
        { "src/alpha.c",
          "#include <stdio.h>\nint lib_a_val(void); int lib_b_val(void); int lib_a_msglen(void);\n"
          "int main(void) { printf(\"A:%d:%d:M=%d\\n\", lib_a_val(), lib_b_val(), lib_a_msglen()); return 0; }\n", false },
        { "src/beta.c",
          "#include <stdio.h>\nint lib_a_val(void); int lib_b_val(void);\n"
          "int main(void) { printf(\"B:%d:%d\\n\", lib_a_val(), lib_b_val()); return 0; }\n", false },
        { "src/gamma.c",
          "#include <stdio.h>\nint lib_a_val(void);\n"
          "int main(void) { printf(\"G:%d\\n\", lib_a_val()); return 0; }\n", false },
    };
    return bnt_write_specs(sdir, specs, sizeof(specs) / sizeof(specs[0])) &&
           bnt_write_file(log, "", false);
}

static int bnt_st_test_core(const char *sdir, const char *log)
{
    int failures = 0;
    char out[BNT_OUT_CAP], cc_arg[PATH_MAX + 8], cc_alt[PATH_MAX + 8];
    char log_env[PATH_MAX + 16], path[PATH_MAX], pat[PATH_MAX];
    snprintf(cc_arg, sizeof(cc_arg), "CC=%s/cc_wrap.sh", sdir);
    snprintf(cc_alt, sizeof(cc_alt), "CC=%s/cc_wrap_alt.sh", sdir);
    snprintf(log_env, sizeof(log_env), "BNT_CC_LOG=%s", log);
    const char *run_a[] = { "./build/bin/alpha", NULL };
    const char *run_b[] = { "./build/bin/beta", NULL };
    const char *run_g[] = { "./build/bin/gamma", NULL };

    TEST_CASE("STANDALONE_TOOL_OBJ: shared dedup, header depfile, CC isolation and A->B->A relink") {
        const char *mk_ab[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "build/bin/alpha", "build/bin/beta", "build/bin/gamma", NULL };
        ASSERT_EQ(bnt_run_cmd(sdir, mk_ab, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_b.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_a.c"), 2);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:11:33:M=2") != NULL);
        ASSERT_EQ(bnt_run_cmd(sdir, run_b, out, sizeof(out)), 0);
        ASSERT(strstr(out, "B:11:33") != NULL);
        ASSERT_EQ(bnt_run_cmd(sdir, run_g, out, sizeof(out)), 0);
        ASSERT(strstr(out, "G:711") != NULL);

        bnt_st_age_dir(sdir);
        snprintf(path, sizeof(path), "%s/src/lib_hdr.h", sdir);
        ASSERT(bnt_write_file(path, "#define LIB_HDR_VAL 20\n", false));
        ASSERT(bnt_write_file(log, "", false));
        const char *mk_inc[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "build/bin/alpha", "build/bin/beta", NULL };
        ASSERT_EQ(bnt_run_cmd(sdir, mk_inc, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_a.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_b.c"), 0);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:21:33:M=2") != NULL);
        ASSERT_EQ(bnt_run_cmd(sdir, run_b, out, sizeof(out)), 0);
        ASSERT(strstr(out, "B:21:33") != NULL);

        const char *mk_alt[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_alt,
            "build/bin/alpha", NULL };
        ASSERT_EQ(bnt_run_cmd(sdir, mk_alt, out, sizeof(out)), 0);
        snprintf(pat, sizeof(pat), "%s/build/tool-obj/st_base-*/src/lib_a.o", sdir);
        glob_t gl2 = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl2), 0);
        ASSERT_EQ(gl2.gl_pathc, (size_t)2);
        globfree(&gl2);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:29:33:M=2") != NULL);

        ASSERT(bnt_write_file(log, "", false));
        const char *mk_a[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "build/bin/alpha", NULL };
        ASSERT_EQ(bnt_run_cmd(sdir, mk_a, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_a.c"), 0);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:21:33:M=2") != NULL);
    } TEST_END
    return failures;
}

static int bnt_st_test_flags_and_missing_dep(const char *sdir, const char *log)
{
    int failures = 0;
    char out[BNT_OUT_CAP], cc_arg[PATH_MAX + 8], log_env[PATH_MAX + 16];
    char path[PATH_MAX], pat[PATH_MAX];
    snprintf(cc_arg, sizeof(cc_arg), "CC=%s/cc_wrap.sh", sdir);
    snprintf(log_env, sizeof(log_env), "BNT_CC_LOG=%s", log);
    const char *run_a[] = { "./build/bin/alpha", NULL };

    TEST_CASE("STANDALONE_TOOL_OBJ: whitespace/seed key exactness, missing .d guard and narrowed scope") {
        const char *mk_ws1[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "EXTRA_ST_FLAG=-DST_MSG='\"a b\"'", "build/bin/alpha", NULL };
        const char *mk_ws2[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "EXTRA_ST_FLAG=-DST_MSG='\"a  b\"'", "build/bin/alpha", NULL };
        const char *mk_seed1[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "ZCL_TU_RANDOM_SEED=-frandom-seed=$<", "build/bin/alpha", NULL };
        const char *mk_tag_seed1[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "ZCL_TU_RANDOM_SEED=-frandom-seed=$<", "print-st-flag", NULL };
        const char *mk_tag_seed2[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "ZCL_TU_RANDOM_SEED=-frandom-seed=", "print-st-flag", NULL };
        const char *mk_a[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS", log_env,
            "make", "--no-print-directory", "-f", "Standalone.mk", cc_arg,
            "build/bin/alpha", NULL };

        ASSERT_EQ(bnt_run_cmd(sdir, mk_ws1, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:21:33:M=3") != NULL);
        ASSERT_EQ(bnt_run_cmd(sdir, mk_ws2, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:21:33:M=4") != NULL);
        ASSERT_EQ(bnt_run_cmd(sdir, mk_seed1, out, sizeof(out)), 0);
        char tag1[256], tag2[256];
        ASSERT_EQ(bnt_run_cmd(sdir, mk_tag_seed1, tag1, sizeof(tag1)), 0);
        ASSERT_EQ(bnt_run_cmd(sdir, mk_tag_seed2, tag2, sizeof(tag2)), 0);
        ASSERT(strstr(tag1, "TAG=[") != NULL && strstr(tag2, "TAG=[") != NULL);
        ASSERT(strcmp(tag1, tag2) != 0);
        snprintf(pat, sizeof(pat), "%s/build/tool-obj/st_base-*/src/lib_a.o", sdir);
        glob_t gl_ws = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl_ws), 0);
        ASSERT_EQ(gl_ws.gl_pathc, (size_t)5);
        globfree(&gl_ws);

        ASSERT_EQ(bnt_run_cmd(sdir, mk_a, out, sizeof(out)), 0);
        bnt_st_age_dir(sdir);
        snprintf(pat, sizeof(pat), "%s/build/tool-obj/st_base-*/src/lib_a.d", sdir);
        glob_t gl_dep = {0};
        ASSERT_EQ(glob(pat, 0, NULL, &gl_dep), 0);
        ASSERT(gl_dep.gl_pathc >= 1);
        for (size_t i = 0; i < gl_dep.gl_pathc; i++) ASSERT_EQ(unlink(gl_dep.gl_pathv[i]), 0);
        globfree(&gl_dep);
        snprintf(path, sizeof(path), "%s/src/lib_hdr.h", sdir);
        ASSERT(bnt_write_file(path, "#define LIB_HDR_VAL 30\n", false));
        ASSERT(bnt_write_file(log, "", false));
        ASSERT_EQ(bnt_run_cmd(sdir, mk_a, out, sizeof(out)), 0);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_a.c"), 1);
        ASSERT_EQ(bnt_count_log_matches(log, "compile src/lib_b.c"), 0);
        ASSERT_EQ(bnt_run_cmd(sdir, run_a, out, sizeof(out)), 0);
        ASSERT(strstr(out, "A:31:33:M=2") != NULL);

        const char *mk_narrow[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
            "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
            "make", "--no-print-directory", "-f", "Standalone.mk",
            "ZCL_DEPFILE_ALL_PROFILES=build-only dev test-fast",
            "ZCL_DEPFILE_PROFILES=test-fast", "print-st-flag", NULL };
        ASSERT_EQ(bnt_run_cmd(sdir, mk_narrow, out, sizeof(out)), 0);
        ASSERT(strstr(out, "INC=[] TAG=[] OBJ=[build/tool-obj/inactive/st_base]") != NULL);
    } TEST_END
    return failures;
}

static bool bnt_file_has_inactive(const char *path)
{
    FILE *pf = fopen(path, "rb");
    if (!pf) return true;
    char line[2048];
    bool saw = false;
    while (fgets(line, sizeof(line), pf)) {
        if (strstr(line, "tool-obj/inactive") || strstr(line, "inactive profile")) {
            saw = true;
            break;
        }
    }
    if (fclose(pf) != 0) saw = true;
    return saw;
}

static int bnt_st_test_prod_reachability(const char *repo, const char *sdir)
{
    int failures = 0;
    char mk_src[PATH_MAX], out[BNT_OUT_CAP], line[2048];
    snprintf(mk_src, sizeof(mk_src), "%s/Makefile", repo);

    TEST_CASE("STANDALONE_TOOL_OBJ: real Makefile wiring and production make -n reachability") {
        FILE *mf = fopen(mk_src, "rb");
        ASSERT(mf != NULL);
        bool has_sess = false, has_bot = false, has_cc = false, has_tun = false, has_rv = false;
        while (fgets(line, sizeof(line), mf)) {
            if (strstr(line, "BUILD_NODE_TOOL,session,tools/session.c,-lm,,no-alias")) has_sess = true;
            if (strstr(line, "BUILD_NODE_TOOL,bot,tools/bot.c,-lm,,no-alias")) has_bot = true;
            if (strstr(line, "STANDALONE_TOOL_BIND,corpus-census,std_o2,")) has_cc = true;
            if (strstr(line, "STANDALONE_TOOL_BIND,tunnel,tunnel_o1,")) has_tun = true;
            if (strstr(line, "STANDALONE_TOOL_BIND,z23-machine-geli-volume,rv_o2,")) has_rv = true;
        }
        ASSERT_EQ(fclose(mf), 0);
        ASSERT(has_sess && has_bot && has_cc && has_tun && has_rv);

        static const char *const prod_goals[] = {
            "lint", "proof-lint-prebuild", "dev-proof-bundle-prefork",
            "secure-release-regressions-locked"
        };
        for (size_t gi = 0; gi < sizeof(prod_goals) / sizeof(prod_goals[0]); gi++) {
            char cmd_buf[PATH_MAX + 256], pout[PATH_MAX];
            snprintf(pout, sizeof(pout), "%s/prod_%zu.out", sdir, gi);
            snprintf(cmd_buf, sizeof(cmd_buf),
                "make -n --no-print-directory '%s' > '%s' 2>&1", prod_goals[gi], pout);
            const char *prod_cmd[] = { "env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
                "-u", "MAKEOVERRIDES", "-u", "GNUMAKEFLAGS",
                "ZCL_CHECKOUT_LOCK_HELD=1", "sh", "-c", cmd_buf, NULL };
            ASSERT_EQ(bnt_run_cmd(repo, prod_cmd, out, sizeof(out)), 0);
            ASSERT(!bnt_file_has_inactive(pout));
        }
    } TEST_END
    return failures;
}

static int bnt_test_standalone_tool_shared_objs(const char *repo, const char *parent_dir)
{
    char sdir[PATH_MAX], mk_src[PATH_MAX], log[PATH_MAX];
    snprintf(sdir, sizeof(sdir), "%s/st-shared", parent_dir);
    snprintf(mk_src, sizeof(mk_src), "%s/Makefile", repo);
    snprintf(log, sizeof(log), "%s/st_cc.log", sdir);
    if (!bnt_st_setup(mk_src, sdir, log)) return 1;
    int failures = 0;
    failures += bnt_st_test_core(sdir, log);
    failures += bnt_st_test_flags_and_missing_dep(sdir, log);
    failures += bnt_st_test_prod_reachability(repo, sdir);
    return failures;
}

int test_build_node_tool_shared_objs(void)
{
    int failures = 0;
    char repo[PATH_MAX], dir[PATH_MAX];
    if (!bnt_find_repo_root(repo, sizeof(repo))) {
        fprintf(stderr, "build_node_tool_shared_objs: could not locate repo Makefile\n");
        return 1;
    }
    test_make_tmpdir(dir, sizeof(dir), "bnt_shared", "objs");
    if (!bnt_setup_fixture(repo, dir)) {
        fprintf(stderr, "build_node_tool_shared_objs: fixture setup failed\n");
        (void)test_rm_rf_recursive(dir);
        return 1;
    }
    failures += bnt_test_shared_dedup(dir);
    failures += bnt_test_incremental_and_depfile(dir);
    failures += bnt_test_profile_isolation(dir);
    failures += bnt_test_base_toolchain_and_cflags_isolation(dir);
    failures += bnt_test_rsp_integrity(repo, dir);
    failures += bnt_test_monolith_and_dep_scope(repo, dir);
    failures += bnt_test_standalone_gate(repo, dir);
    failures += bnt_test_standalone_tool_shared_objs(repo, dir);
    if (test_rm_rf_recursive(dir) != 0) failures++;
    return failures;
}

#else

int test_build_node_tool_shared_objs(void) { return 0; }

#endif
