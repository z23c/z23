/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the pre-packed context brief: exact hunk, SHA3-256 pin,
 * fail-closed paths, control-byte stripping, and the 6144-byte cap. */
#include "test/test_core.h"
#include "base/hex.h"
#include "command/native_dev_contrib_brief.h"
#include "sha3/sha3.h"

#include <string.h>

static void t_req(struct zcl_contrib_brief_request *r, const char *root,
                  const char *rel)
{
    memset(r, 0, sizeof *r);
    r->repo_root = root;
    r->rel_path = rel;
    r->focus_start_line = 50;
    r->focus_end_line = 0;
    r->context_lines = 0;
    r->card_id = "card-brief-1";
    r->area = "cli-ux";
    r->summary = "pack the focus hunk";
    r->test_group = "contrib_brief";
}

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

static int t_rows(const char *path)
{
    FILE *f = fopen(path, "wb");
    int i;
    int bad = 0;
    if (!f) return 0;
    for (i = 1; i <= 100 && !bad; i++)
        bad = fprintf(f, "row-%03d body\n", i) < 0;
    if (fclose(f) != 0) return 0;
    return !bad;
}

static int t_bytes(const char *path, const unsigned char *b, size_t n)
{
    FILE *f = fopen(path, "wb");
    size_t w;
    if (!f) return 0;
    w = fwrite(b, 1, n, f);
    if (fclose(f) != 0) return 0;
    return w == n;
}

static int t_wide(const char *path, int lines, int width)
{
    FILE *f = fopen(path, "wb");
    char buf[480];
    int i;
    int c;
    if (!f) return 0;
    if (width < 1 || width >= (int)sizeof buf) {
        (void)fclose(f);
        return 0;
    }
    for (c = 0; c < width; c++) buf[c] = 'x';
    for (i = 0; i < lines; i++) {
        if (fwrite(buf, 1, (size_t)width, f) != (size_t)width ||
            fputc('\n', f) == EOF) {
            (void)fclose(f);
            return 0;
        }
    }
    return fclose(f) == 0;
}

static int t_hex64(const char *s)
{
    int i;
    for (i = 0; i < 64; i++) {
        char c = s[i];
        int dig = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!dig) return 0;
    }
    return s[64] == '\0';
}

static int t_ascii(const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c != '\n' && c != '\t' && (c < 0x20 || c >= 0x7f)) return 0;
    }
    return s[n] == '\0';
}

/* Printable ASCII plus newlines only: no backtick, no control byte. */
static int t_plain(const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '`') return 0;
        if (c != '\n' && (c < 0x20 || c >= 0x7f)) return 0;
    }
    return s[n] == '\0';
}

static int t_before(const char *text, const char *earlier, const char *later)
{
    const char *a = strstr(text, earlier);
    const char *b = strstr(text, later);
    return a != NULL && b != NULL && a < b;
}

static int t_file_sha(const char *path, char hex[65])
{
    unsigned char buf[8192];
    unsigned char dig[32];
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf, f);
    if (fclose(f) != 0 || n == 0 || n == sizeof buf) return 0;
    zcl_sha3_256(buf, n, dig);
    zcl_hex_encode(dig, sizeof dig, hex);
    return 1;
}

static void t_rm(const char *dir)
{
    char p[PATH_MAX];
    if (!dir || !dir[0]) return;
    if (t_join(p, sizeof p, dir, "src/rows.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/ansi.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/wide.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/nul.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/real.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src/link.c")) unlink(p);
    if (t_join(p, sizeof p, dir, "src")) rmdir(p);
    rmdir(dir);
}

static int t_hundred(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char want[65];
    struct zcl_contrib_brief_request req;
    struct zcl_contrib_brief_out out;
    char err[64];
    dir[0] = '\0';
    TEST_CASE("contrib_brief hundred-line hunk") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "cbrief") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        ASSERT(t_join(path, sizeof path, dir, "src/rows.c"));
        ASSERT(t_rows(path));
        ASSERT(t_file_sha(path, want));
        t_req(&req, dir, "src/rows.c");
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_EQ(out.total_lines, 100);
        ASSERT_EQ(out.slice_start_line, 25);
        ASSERT_EQ(out.slice_end_line, 75);
        ASSERT_EQ(out.truncated_lines, false);
        ASSERT(out.bytes_written <= ZCL_CONTRIB_BRIEF_MAX_BYTES);
        ASSERT_EQ(out.bytes_written, strlen(out.text));
        ASSERT_EQ(out.text[out.bytes_written], '\0');
        ASSERT(t_hex64(out.blob_sha3_hex));
        ASSERT_STR_EQ(out.blob_sha3_hex, want);
        ASSERT(strstr(out.text, "  25: row-025 body\n") != NULL);
        ASSERT(strstr(out.text, "  50: row-050 body\n") != NULL);
        ASSERT(strstr(out.text, "  75: row-075 body\n") != NULL);
        ASSERT(strstr(out.text, "  24:") == NULL);
        ASSERT(strstr(out.text, "  76:") == NULL);
        ASSERT(strstr(out.text, "Focus: L50-L50\n") != NULL);
        ASSERT(strstr(out.text,
                      "Verify: env ZCL_TOR=stub make -j16 t-fast-exact "
                      "ONLY=contrib_brief\n") != NULL);
        ASSERT(strstr(out.text,
                      "Rules: Pure C23 only, <= 450 LOC/file, M <= 15, "
                      "pure ASCII, edit only owned_paths; do not run broad "
                      "repo searches.\n") != NULL);
        ASSERT(t_ascii(out.text, out.bytes_written));
        req.context_lines = 1;
        req.focus_end_line = 50;
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_EQ(out.slice_start_line, 49);
        ASSERT_EQ(out.slice_end_line, 51);
        req.context_lines = 100;
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_EQ(out.slice_start_line, 10);
        ASSERT_EQ(out.slice_end_line, 90);
        ASSERT_EQ(out.truncated_lines, false);
    } TEST_END
    t_rm(dir);
    return failures;
}

static int t_reject(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    struct zcl_contrib_brief_request req;
    struct zcl_contrib_brief_out out;
    char err[64];
    static const unsigned char nulb[] = { 'a', 0, 'b', '\n' };
    dir[0] = '\0';
    TEST_CASE("contrib_brief fail-closed paths") {
        ASSERT(!zcl_dev_contrib_brief_pack(NULL, &out, err, sizeof err));
        ASSERT_STR_EQ(err, "bad_request");
        t_req(&req, ".", "src/a.c");
        req.focus_start_line = 0;
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_STR_EQ(err, "bad_focus");
        t_req(&req, ".", "core/x.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_STR_EQ(err, "bad_path");
        t_req(&req, ".", "contexts/wallet/y.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        t_req(&req, ".", "../escape.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        t_req(&req, ".", "src\\escape.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        t_req(&req, ".", "/etc/passwd");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT(test_mkdtemp(dir, sizeof dir, "cbrief") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        t_req(&req, dir, "src/missing.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_STR_EQ(err, "missing_file");
        ASSERT(t_join(path, sizeof path, dir, "src/nul.c"));
        ASSERT(t_bytes(path, nulb, sizeof nulb));
        t_req(&req, dir, "src/nul.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_STR_EQ(err, "embedded_nul");
        ASSERT_EQ(out.bytes_written, 0u);
#if !defined(_WIN32)
        ASSERT(t_join(path, sizeof path, dir, "src/real.c"));
        ASSERT(t_bytes(path, (const unsigned char *)"int real;\n", 10));
        ASSERT(t_join(path, sizeof path, dir, "src/link.c"));
        ASSERT(symlink("real.c", path) == 0);
        t_req(&req, dir, "src/link.c");
        ASSERT(!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_STR_EQ(err, "symlink");
#endif
    } TEST_END
    t_rm(dir);
    return failures;
}

static int t_ansi(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    struct zcl_contrib_brief_request req;
    struct zcl_contrib_brief_out out;
    char err[64];
    static const unsigned char raw[] = {
        'a', 'l', 'p', 'h', 'a', 0x1b, '[', '3', '1', 'm', 0x7f,
        'b', 'e', 't', 'a', '\n'
    };
    dir[0] = '\0';
    TEST_CASE("contrib_brief strips controls") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "cbrief") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        ASSERT(t_join(path, sizeof path, dir, "src/ansi.c"));
        ASSERT(t_bytes(path, raw, sizeof raw));
        t_req(&req, dir, "src/ansi.c");
        req.focus_start_line = 1;
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT(strstr(out.text, "   1: alpha?[31m?beta\n") != NULL);
        ASSERT(memchr(out.text, 0x1b, out.bytes_written) == NULL);
        ASSERT(memchr(out.text, 0x7f, out.bytes_written) == NULL);
        ASSERT(t_ascii(out.text, out.bytes_written));
        ASSERT_EQ(out.total_lines, 1);
        ASSERT_EQ(out.truncated_lines, false);
    } TEST_END
    t_rm(dir);
    return failures;
}

static int t_cap(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    struct zcl_contrib_brief_request req;
    struct zcl_contrib_brief_out out;
    char err[64];
    dir[0] = '\0';
    TEST_CASE("contrib_brief byte cap") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "cbrief") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        ASSERT(t_join(path, sizeof path, dir, "src/wide.c"));
        ASSERT(t_wide(path, 40, 400));
        t_req(&req, dir, "src/wide.c");
        req.focus_start_line = 20;
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT_EQ(out.truncated_lines, true);
        ASSERT(out.bytes_written <= ZCL_CONTRIB_BRIEF_MAX_BYTES);
        ASSERT_EQ(out.bytes_written, strlen(out.text));
        ASSERT_EQ(out.text[out.bytes_written], '\0');
        ASSERT(out.bytes_written > 0);
        ASSERT_EQ(out.text[out.bytes_written - 1], '\n');
        ASSERT(strstr(out.text, "   1: ") != NULL);
        ASSERT(t_ascii(out.text, out.bytes_written));
        ASSERT(t_hex64(out.blob_sha3_hex));
        ASSERT(t_plain(out.text, out.bytes_written));
        ASSERT(t_before(out.text, "[GUARDRAIL-3]", "   1: "));
        ASSERT(out.slice_start_line <= out.slice_end_line);
        ASSERT(out.slice_end_line < out.total_lines);
        {
            char mark[16];
            char next[16];
            int mw = snprintf(mark, sizeof mark, "%4d: ", out.slice_end_line);
            int nw = snprintf(next, sizeof next, "%4d: ",
                              out.slice_end_line + 1);
            ASSERT(mw > 0 && (size_t)mw < sizeof mark);
            ASSERT(nw > 0 && (size_t)nw < sizeof next);
            ASSERT(strstr(out.text, mark) != NULL);
            ASSERT(strstr(out.text, next) == NULL);
        }
    } TEST_END
    t_rm(dir);
    return failures;
}

static int t_guard(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    struct zcl_contrib_brief_request req;
    struct zcl_contrib_brief_out out;
    char err[64];
    dir[0] = '\0';
    TEST_CASE("contrib_brief top-3 guardrails") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "cbrief") != NULL);
        ASSERT(t_join(path, sizeof path, dir, "src"));
        ASSERT(t_mkdir(path));
        ASSERT(t_join(path, sizeof path, dir, "src/rows.c"));
        ASSERT(t_rows(path));
        t_req(&req, dir, "src/rows.c");
        req.area = "win32-portability";
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT(out.bytes_written <= ZCL_CONTRIB_BRIEF_MAX_BYTES);
        ASSERT_EQ(out.bytes_written, strlen(out.text));
        ASSERT_EQ(out.text[out.bytes_written], '\0');
        ASSERT(t_plain(out.text, out.bytes_written));
        ASSERT(strstr(out.text, "[GUARDRAIL-1] WIN32_POSIX_O_NOFOLLOW:") != NULL);
        ASSERT(strstr(out.text, "[GUARDRAIL-2] WIN32_ENV_OR_TMP:") != NULL);
        ASSERT(strstr(out.text, "[GUARDRAIL-3] MINGW_LLP64_PRI64:") != NULL);
        ASSERT(strstr(out.text, "O_NOFOLLOW") != NULL);
        ASSERT(strstr(out.text, "PRIu64") != NULL);
        ASSERT(strstr(out.text, "windows_compat") != NULL);
        ASSERT(t_before(out.text, "Rules:", "[GUARDRAIL-1]"));
        ASSERT(t_before(out.text, "[GUARDRAIL-1]", "[GUARDRAIL-2]"));
        ASSERT(t_before(out.text, "[GUARDRAIL-2]", "[GUARDRAIL-3]"));
        ASSERT(t_before(out.text, "[GUARDRAIL-3]", "  25: row-025 body\n"));
        ASSERT_EQ(out.truncated_lines, false);
        req.area = "docs-claims";
        ASSERT(zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err));
        ASSERT(strstr(out.text, "[GUARDRAIL-1] LINT_DOC_CLAIMS:") != NULL);
        ASSERT(t_before(out.text, "[GUARDRAIL-1] LINT_DOC_CLAIMS:",
                        "[GUARDRAIL-2]"));
        ASSERT(t_before(out.text, "[GUARDRAIL-3]", "  25: row-025 body\n"));
        ASSERT(out.bytes_written <= ZCL_CONTRIB_BRIEF_MAX_BYTES);
        ASSERT(t_plain(out.text, out.bytes_written));
        ASSERT_EQ(out.truncated_lines, false);
    } TEST_END
    t_rm(dir);
    return failures;
}

int test_contrib_brief(void)
{
    int failures = 0;
    failures += t_hundred();
    failures += t_reject();
    failures += t_ansi();
    failures += t_cap();
    failures += t_guard();
    return failures;
}
