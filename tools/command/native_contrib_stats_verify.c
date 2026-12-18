/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Fail closed before git, then summarize native verdict checks. */
#include "native_contrib_stats_verify.h"
#include "command/native_contrib_verify.h"
#include "json/json.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#include <windows.h>
#endif

/* native_contrib_verify rejects a root longer than this before git starts. */
enum { CSV_ROOT_MAX = 512, CSV_REF_MAX = 128 };

static int csv_kind(const char *path)
{
#if defined(_WIN32)
    DWORD a = GetFileAttributesA(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    if ((a & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return 2;
    if ((a & FILE_ATTRIBUTE_DIRECTORY) != 0) return 1;
    return 3;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode)) return 2;
    if (S_ISDIR(st.st_mode)) return 1;
    if (S_ISREG(st.st_mode)) return 3;
    return 0;
#endif
}

static int csv_controls(const char *s)
{
    const unsigned char *p;
    if (!s) return 1;
    for (p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 1;
    }
    return 0;
}

static const char *csv_cut(const char *p)
{
    const char *slash = strchr(p, '/');
    const char *back = strchr(p, '\\');
    if (!slash) return back;
    if (!back) return slash;
    return slash < back ? slash : back;
}

static int csv_dotdot(const char *s)
{
    const char *p;
    if (!s) return 1;
    p = s;
    while (*p) {
        const char *cut = csv_cut(p);
        size_t n = cut ? (size_t)(cut - p) : strlen(p);
        if (n == 2 && p[0] == '.' && p[1] == '.') return 1;
        if (!cut) return 0;
        p = cut + 1;
    }
    return 0;
}

static int csv_ref_body(const char *s)
{
    const unsigned char *p;
    for (p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' ||
                 c == '-';
        if (!ok) return 0;
    }
    return 1;
}

static int csv_ref_ok(const char *ref)
{
    if (!ref || ref[0] == '\0' || ref[0] == '-') return 0;
    if (strlen(ref) > CSV_REF_MAX) return 0;
    if (strstr(ref, "..")) return 0;
    if (csv_controls(ref)) return 0;
    return csv_ref_body(ref);
}

static int csv_repo_ok(const char *root)
{
    char norm[CSV_ROOT_MAX + 1];
    char git[CSV_ROOT_MAX + 8];
    size_t len;
    int n;
    int kind;
    if (!root || root[0] == '\0' || root[0] == '-') return 0;
    len = strlen(root);
    if (len > CSV_ROOT_MAX) return 0;
    if (csv_controls(root) || csv_dotdot(root)) return 0;
    memcpy(norm, root, len + 1);
    while (len > 1 && (norm[len - 1] == '/' || norm[len - 1] == '\\'))
        norm[--len] = '\0';
    if (csv_kind(norm) != 1) return 0;
    n = snprintf(git, sizeof git, "%s/.git", norm);
    if (n < 0 || (size_t)n >= sizeof git) return 0;
    kind = csv_kind(git);
    return kind == 1 || kind == 3;
}

static int csv_flag(const struct json_value *in)
{
    const struct json_value *v = json_get(in, "verify");
    if (!v) return 0;
    if (v->type != JSON_BOOL) return 4;
    return json_get_bool(v) ? 1 : 0;
}

static int csv_copy(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n + 1 > cap) return 0;
    memcpy(dst, src, n + 1);
    return 1;
}

static int64_t csv_i64(size_t n)
{
    if (n > (size_t)INT64_MAX) return INT64_MAX;
    return (int64_t)n;
}

static int64_t csv_add(size_t a, size_t b)
{
    if (a > (size_t)INT64_MAX || b > (size_t)INT64_MAX - a) return INT64_MAX;
    return (int64_t)(a + b);
}

int zcl_contrib_stats_verify_args(const struct json_value *in,
                                  struct zcl_contrib_stats_verify_out *out)
{
    const struct json_value *ref;
    const struct json_value *root;
    const char *text;
    int flag;
    if (!in || !out) return 4;
    flag = csv_flag(in);
    if (flag == 0) return 0;
    if (flag != 1) return 4;
    memset(out, 0, sizeof *out);
    ref = json_get(in, "ref");
    text = "origin/main";
    if (ref) {
        if (ref->type != JSON_STR) return 3;
        text = json_get_str(ref);
    }
    if (!csv_ref_ok(text) || !csv_copy(out->ref, sizeof out->ref, text)) return 3;
    root = json_get(in, "repo_root");
    if (!root || root->type != JSON_STR) return 2;
    text = json_get_str(root);
    if (!csv_repo_ok(text) || !csv_copy(out->root, sizeof out->root, text)) return 2;
    return 1;
}

int zcl_contrib_stats_verify_file(const char *verdicts,
                                  struct zcl_contrib_stats_verify_out *out)
{
    struct zcl_contrib_verify_summary sum;
    if (!out || !out->root[0] || !out->ref[0]) return 4;
    if (!zcl_contrib_verify_verdicts_file(out->root, out->ref, verdicts, &sum))
        return 4;
    out->checked = csv_i64(sum.landed_checked);
    out->passed = csv_i64(sum.verified_ok);
    out->failed = csv_add(sum.not_ancestor, sum.trailer_mismatch);
    out->unverified = csv_add(sum.parse_errors, sum.duplicate_commits);
    return 1;
}
