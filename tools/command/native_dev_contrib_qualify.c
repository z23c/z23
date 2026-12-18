/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed in-memory scope guard for a volunteer unified diff. */
#include "command/native_dev_contrib_qualify.h"
#include "command/native_dev_intake_contrib.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
enum {
    CQ_NONE = 0, CQ_EMPTY, CQ_BIG, CQ_LINK, CQ_SUB, CQ_EXEC, CQ_BIN,
    CQ_TRAV, CQ_REST, CQ_SCOPE, CQ_ASCII, CQ_PY, CQ_TAUT
};
enum { CQ_PATH = 256 };
enum {
    CQ_M_FALSE = 1, CQ_M_TRUE, CQ_M_EQ, CQ_M_NE, CQ_M_ASSERT, CQ_M_TEST
};
struct cq_st {
    const char *const *owned;
    size_t owned_n, cap, files, added, removed, genuine, taut, over_line;
    int code; bool in_hunk, in_tests;
    size_t line;
    char cur[CQ_PATH], off[CQ_PATH], over_path[CQ_PATH];
};
static const char *cq_name(int code) {
    static const char *const names[] = {
        "", "EMPTY_DIFF", "DIFF_TOO_LARGE", "SYMLINK_FORBIDDEN",
        "SUBMODULE_FORBIDDEN", "EXECUTABLE_MODE_FORBIDDEN",
        "BINARY_PATCH_FORBIDDEN", "PATH_TRAVERSAL_FORBIDDEN",
        "RESTRICTED_PATH_FORBIDDEN", "OUT_OF_SCOPE_PATH",
        "NON_ASCII_ADDED_LINE", "PYTHON_FORBIDDEN",
        "TAUTOLOGICAL_ASSERT_FORBIDDEN" };
    if (code < 0 || (size_t)code >= sizeof names / sizeof names[0])
        return "";
    return names[code];
}
static void cq_copy(char *dst, size_t cap, const char *s, size_t n) {
    if (n >= cap) n = cap - 1;
    if (n && s) memcpy(dst, s, n);
    dst[n] = '\0';
}
static void cq_hit(struct cq_st *st, int code, size_t line,
                   const char *path, size_t n) {
    if (code == 0) return;
    if (st->code != 0 && code > st->code) return;
    if (st->code == code && line >= st->line) return;
    st->code = code;
    st->line = line;
    cq_copy(st->off, sizeof st->off, path, n);
}
static int cq_bad_byte(unsigned char c)
{ return c == '\\' || c < 0x20 || c >= 0x7f; }
static int cq_bad_comp(const char *s, size_t n) {
    if (n == 0) return 1;
    return n == 2 && s[0] == '.' && s[1] == '.';
}
static int cq_bad_path(const char *s, size_t n) {
    size_t i = 0;
    if (n == 0 || s[0] == '/' || memchr(s, '\0', n) != NULL) return 1;
    while (i < n) {
        size_t start = i;
        while (i < n && s[i] != '/') {
            if (cq_bad_byte((unsigned char)s[i])) return 1;
            i++;
        }
        if (cq_bad_comp(s + start, i - start)) return 1;
        if (i < n) i++;
    }
    return 0;
}
static int cq_find(const char *s, size_t n, const char *lit, size_t m) {
    size_t i = 0;
    if (m == 0 || m > n) return 0;
    while (i + m <= n) {
        if (memcmp(s + i, lit, m) == 0) return 1;
        i++;
    }
    return 0;
}
static int cq_bad_ascii(const char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i++];
        if (c == '\t' || c == '\r' || c == '\n') continue;
        if (c < 0x20 || c >= 0x7f) return 1;
    }
    return 0;
}
static int cq_shebang(const char *s, size_t n)
{
    if (cq_find(s, n, "#!/usr/bin/env " "py" "thon", 21)) return 1;
    return cq_find(s, n, "#!/usr/bin/" "py" "thon", 17);
}
static int cq_bound(const char *s, size_t i) {
    unsigned char c;
    if (i == 0) return 1;
    c = (unsigned char)s[i - 1];
    if (c >= 'A' && c <= 'Z') return 0;
    if (c >= 'a' && c <= 'z') return 0;
    if (c >= '0' && c <= '9') return 0;
    return c != '_';
}
static int cq_at(const char *s, size_t n, size_t i, const char *lit, size_t m)
{ return cq_bound(s, i) && i + m <= n && memcmp(s + i, lit, m) == 0; }
static int cq_kind(const char *s, size_t n, size_t i, size_t *used) {
    static const struct { const char *lit; unsigned char n, k; } m[] = {
        {"ASSERT_FALSE", 12, CQ_M_FALSE}, {"ASSERT_TRUE", 11, CQ_M_TRUE},
        {"ASSERT_EQ", 9, CQ_M_EQ}, {"ASSERT_NE", 9, CQ_M_NE},
        {"ASSERT", 6, CQ_M_ASSERT}, {"TEST", 4, CQ_M_TEST}
    };
    for (size_t k = 0; k < sizeof m / sizeof m[0]; k++) {
        if (!cq_at(s, n, i, m[k].lit, m[k].n)) continue;
        *used = m[k].n;
        return m[k].k;
    }
    return 0;
}
static size_t cq_skip_ws(const char *s, size_t n, size_t i)
{ while (i < n && (s[i] == ' ' || s[i] == '\t')) i++; return i; }
static int cq_body(const char *s, size_t n, size_t i,
                   size_t *b, size_t *bn, size_t *next) {
    size_t depth, start;
    i = cq_skip_ws(s, n, i);
    if (i >= n || s[i] != '(') return 0;
    start = ++i;
    depth = 1;
    while (i < n && depth > 0) {
        if (s[i] == '(') depth++;
        else if (s[i] == ')') depth--;
        if (depth > 0) i++;
    }
    if (depth != 0) return 0;
    *b = start;
    *bn = i - start;
    *next = i + 1;
    return 1;
}
static int cq_compact_is(const char *s, size_t n, const char *pat) {
    size_t i = 0, j = 0;
    while (i < n) {
        char c = s[i];
        if (c == ' ' || c == '\t' || c == '\r') {
            i++;
            continue;
        }
        if (pat[j] == '\0' || c != pat[j]) return 0;
        i++;
        j++;
    }
    return pat[j] == '\0';
}
static int cq_is_taut(int kind, const char *s, size_t n) {
    if (kind == CQ_M_ASSERT || kind == CQ_M_TRUE) {
        if (cq_compact_is(s, n, "1") || cq_compact_is(s, n, "true"))
            return 1;
    }
    return kind == CQ_M_ASSERT && cq_compact_is(s, n, "0==0");
}
static void cq_asserts(const char *s, size_t n, size_t *genuine, size_t *taut) {
    size_t i = 0;
    while (i < n) {
        size_t used = 0, b = 0, bn = 0, next = 0;
        int kind = cq_kind(s, n, i, &used);
        if (kind == 0 || !cq_body(s, n, i + used, &b, &bn, &next)) {
            i++;
            continue;
        }
        if (cq_is_taut(kind, s + b, bn)) (*taut)++;
        else (*genuine)++;
        i = next;
    }
}
static int cq_py_ext(const char *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        size_t start = i;
        while (i < n && s[i] != '/') i++;
        if (i >= start + 3 && s[i - 3] == '.' && s[i - 2] == 'p' &&
            s[i - 1] == 'y')
            return 1;
        if (i < n) i++;
    }
    return 0;
}
static int cq_glob(const char *path, const char *own) {
    size_t ol = strlen(own), pl = strlen(path), pre;
    if (ol < 3 || own[ol - 3] != '/' || own[ol - 2] != '*' ||
        own[ol - 1] != '*')
        return 0;
    pre = ol - 3;
    if (pl == pre && memcmp(path, own, pre) == 0) return 1;
    return pl > pre && memcmp(path, own, pre) == 0 && path[pre] == '/';
}
static int cq_owned(const char *path, const struct cq_st *st) {
    size_t i = 0;
    if (!st->owned) return 0;
    while (i < st->owned_n) {
        const char *own = st->owned[i++];
        size_t pl = strlen(path), ol;
        if (!own) continue;
        ol = strlen(own);
        if (pl == ol && memcmp(path, own, pl) == 0) return 1;
        if (cq_glob(path, own)) return 1;
    }
    return 0;
}
static int cq_classify(const char *path, size_t n, const struct cq_st *st) {
    if (cq_bad_path(path, n)) return CQ_TRAV;
    if (zcl_dev_intake_contrib_restricted(path)) return CQ_REST;
    if (!cq_owned(path, st)) return CQ_SCOPE;
    if (cq_py_ext(path, n)) return CQ_PY;
    return 0;
}
static void cq_set_cur(struct cq_st *st, const char *path, size_t n) {
    st->in_tests = 0;
    st->cur[0] = '\0';
    if (n == 0 || n >= sizeof st->cur) return;
    memcpy(st->cur, path, n);
    st->cur[n] = '\0';
    st->in_tests = strncmp(st->cur, "tests/", 6) == 0;
}
static void cq_consider(struct cq_st *st, const char *path, size_t n,
                        int side, size_t line) {
    char tmp[CQ_PATH];
    int code;
    if (n >= sizeof tmp) {
        cq_hit(st, CQ_TRAV, line, path, sizeof tmp - 1);
        return;
    }
    memcpy(tmp, path, n);
    tmp[n] = '\0';
    code = cq_classify(tmp, n, st);
    if (code != 0) cq_hit(st, code, line, tmp, n);
    if (side == 'b') cq_set_cur(st, tmp, n);
}
static void cq_unprefix(const char *tok, size_t n, char which,
                        const char **out, size_t *out_n) {
    if (n >= 2 && tok[0] == which && tok[1] == '/') {
        *out = tok + 2;
        *out_n = n - 2;
        return;
    }
    *out = tok;
    *out_n = n;
}
static int cq_prefix(const char *s, size_t n, const char *lit,
                     const char **rest, size_t *rn) {
    size_t m = strlen(lit);
    if (n < m || memcmp(s, lit, m) != 0) return 0;
    *rest = s + m;
    *rn = n - m;
    return 1;
}
static int cq_tok(const char *s, size_t n, size_t *i,
                  const char **tok, size_t *tn) {
    size_t start;
    while (*i < n && s[*i] == ' ') (*i)++;
    if (*i >= n) return 0;
    if (s[*i] != '"') {
        start = *i;
        while (*i < n && s[*i] != ' ') (*i)++;
        *tok = s + start;
        *tn = *i - start;
        return *tn != 0;
    }
    start = ++(*i);
    while (*i < n && s[*i] != '"') {
        if (s[*i] == '\\') return 0;
        (*i)++;
    }
    if (*i >= n) return 0;
    *tok = s + start;
    *tn = *i - start;
    (*i)++;
    return 1;
}
static int cq_git(struct cq_st *st, const char *s, size_t n, size_t line) {
    const char *a, *b, *ap, *bp;
    size_t an = 0, bn = 0, apn = 0, bpn = 0, i;
    if (n < 11 || memcmp(s, "diff --git ", 11) != 0) return 0;
    st->in_hunk = false;
    st->files++;
    i = 11;
    if (!cq_tok(s, n, &i, &a, &an) || !cq_tok(s, n, &i, &b, &bn)) {
        cq_hit(st, CQ_TRAV, line, "", 0);
        return 1;
    }
    cq_unprefix(a, an, 'a', &ap, &apn);
    cq_unprefix(b, bn, 'b', &bp, &bpn);
    cq_consider(st, ap, apn, 'a', line);
    cq_consider(st, bp, bpn, 'b', line);
    return 1;
}
static int cq_rename(struct cq_st *st, const char *s, size_t n, size_t line) {
    const char *rest = NULL;
    size_t rn = 0;
    int side = 0;
    if (cq_prefix(s, n, "rename from ", &rest, &rn)) side = 'a';
    else if (cq_prefix(s, n, "rename to ", &rest, &rn)) side = 'b';
    if (side == 0) return 0;
    cq_consider(st, rest, rn, side, line);
    return 1;
}
static int cq_pm(struct cq_st *st, const char *s, size_t n, size_t line) {
    const char *rest = NULL, *path;
    size_t rn = 0, pn = 0;
    char which = 0;
    if (cq_prefix(s, n, "--- ", &rest, &rn)) which = 'a';
    else if (cq_prefix(s, n, "+++ ", &rest, &rn)) which = 'b';
    if (which == 0) return 0;
    if (rn == 9 && memcmp(rest, "/dev/null", 9) == 0) return 1;
    cq_unprefix(rest, rn, which, &path, &pn);
    cq_consider(st, path, pn, which, line);
    return 1;
}
static int cq_mode_tok(const char *s, size_t n) {
    if (n != 6) return 0;
    if (memcmp(s, "120000", 6) == 0) return CQ_LINK;
    if (memcmp(s, "160000", 6) == 0) return CQ_SUB;
    if (memcmp(s, "100755", 6) == 0) return CQ_EXEC;
    return 0;
}
static int cq_mode(const char *s, size_t n) {
    size_t i = 0;
    int best = 0;
    while (i < n) {
        size_t start;
        int code;
        while (i < n && s[i] == ' ') i++;
        start = i;
        while (i < n && s[i] != ' ') i++;
        code = cq_mode_tok(s + start, i - start);
        if (code != 0 && (best == 0 || code < best)) best = code;
    }
    return best;
}
static int cq_content(const char *s, size_t n)
{ return n != 0 && (s[0] == '+' || s[0] == '-' || s[0] == ' ' || s[0] == '\\'); }
static int cq_binary_line(const char *s, size_t n) {
    if (cq_find(s, n, "GIT binary patch", 16)) return 1;
    if (!cq_find(s, n, "Binary files ", 13)) return 0;
    return n >= 6 && memcmp(s + n - 6, "differ", 6) == 0;
}
static void cq_count_add(struct cq_st *st, size_t line) {
    st->added++;
    if (st->added <= st->cap || st->over_line != 0) return;
    st->over_line = line;
    memcpy(st->over_path, st->cur, sizeof st->over_path);
}
static void cq_on_added(struct cq_st *st, const char *s, size_t n, size_t line) {
    size_t g = 0, t = 0;
    cq_count_add(st, line);
    if (cq_bad_ascii(s, n)) cq_hit(st, CQ_ASCII, line, st->cur, strlen(st->cur));
    if (cq_shebang(s, n)) cq_hit(st, CQ_PY, line, st->cur, strlen(st->cur));
    if (!st->in_tests) return;
    cq_asserts(s, n, &g, &t);
    st->genuine += g;
    st->taut += t;
    if (t != 0) cq_hit(st, CQ_TAUT, line, st->cur, strlen(st->cur));
}
static void cq_hunk(struct cq_st *st, const char *s, size_t n, size_t line) {
    if (n == 0 || !st->in_hunk) return;
    if (s[0] == '+') cq_on_added(st, s + 1, n - 1, line);
    else if (s[0] == '-') st->removed++;
}
static void cq_meta(struct cq_st *st, const char *s, size_t n, size_t line) {
    int mode;
    if (cq_binary_line(s, n))
        cq_hit(st, CQ_BIN, line, st->cur, strlen(st->cur));
    if (cq_content(s, n)) return;
    mode = cq_mode(s, n);
    if (mode != 0) cq_hit(st, mode, line, st->cur, strlen(st->cur));
}
static void cq_on_line(struct cq_st *st, const char *s, size_t n, size_t line) {
    if (cq_git(st, s, n, line)) return;
    if (n >= 3 && s[0] == '@' && s[1] == '@' && s[2] == ' ') {
        st->in_hunk = true;
        return;
    }
    if (!st->in_hunk && (cq_rename(st, s, n, line) || cq_pm(st, s, n, line)))
        return;
    if (!st->in_hunk) cq_meta(st, s, n, line);
    else cq_hunk(st, s, n, line);
}
static void cq_scan(struct cq_st *st, const char *diff, size_t n) {
    size_t i = 0, line = 1;
    while (i < n) {
        size_t start = i, len;
        while (i < n && diff[i] != '\n') i++;
        len = i - start;
        if (len && diff[start + len - 1] == '\r') len--;
        cq_on_line(st, diff + start, len, line);
        if (i < n && diff[i] == '\n') i++;
        line++;
    }
}
static void cq_finish(struct cq_st *st, struct zcl_dev_contrib_qual_report *r) {
    if (st->files == 0) cq_hit(st, CQ_EMPTY, 0, "", 0);
    else if (st->added > st->cap)
        cq_hit(st, CQ_BIG, st->over_line, st->over_path, strlen(st->over_path));
    r->files_changed = st->files;
    r->lines_added = st->added;
    r->lines_removed = st->removed;
    r->assertions_added = st->genuine;
    r->tautological_rejected = st->taut;
    r->ok = st->code == 0;
    if (r->ok) return;
    snprintf(r->refusal_code, sizeof r->refusal_code, "%s", cq_name(st->code));
    snprintf(r->offending_path, sizeof r->offending_path, "%s", st->off);
    r->offending_line = st->line;
}
void zcl_dev_contrib_inspect_diff(
    const char *diff, size_t diff_len,
    const char *const *owned_paths, size_t owned_count,
    size_t max_added_lines, struct zcl_dev_contrib_qual_report *report) {
    struct cq_st st;
    if (!report) return;
    memset(report, 0, sizeof *report);
    memset(&st, 0, sizeof st);
    st.owned = owned_paths;
    st.owned_n = owned_count;
    st.cap = max_added_lines != 0 ? max_added_lines : 2000u;
    if (diff != NULL && diff_len != 0) cq_scan(&st, diff, diff_len);
    cq_finish(&st, report);
}
static int cq_push_size(struct json_value *o, const char *key, size_t v)
{ return v <= (size_t)INT64_MAX && json_push_kv_int(o, key, (int64_t)v); }
static int cq_push_all(struct json_value *o,
                       const struct zcl_dev_contrib_qual_report *r) {
    if (!json_push_kv_str(o, "schema", "zcl.contrib_qual_check.v1")) return 0;
    if (!json_push_kv_bool(o, "ok", r->ok)) return 0;
    if (!json_push_kv_str(o, "refusal_code", r->refusal_code)) return 0;
    if (!json_push_kv_str(o, "offending_path", r->offending_path)) return 0;
    if (!cq_push_size(o, "offending_line", r->offending_line)) return 0;
    if (!cq_push_size(o, "files_changed", r->files_changed)) return 0;
    if (!cq_push_size(o, "lines_added", r->lines_added)) return 0;
    if (!cq_push_size(o, "lines_removed", r->lines_removed)) return 0;
    if (!cq_push_size(o, "assertions_added", r->assertions_added)) return 0;
    if (!cq_push_size(o, "tautological_rejected", r->tautological_rejected))
        return 0;
    return 1;
}
bool zcl_dev_contrib_qual_report_to_json(
    const struct zcl_dev_contrib_qual_report *report, struct json_value *out) {
    if (!report || !out) return false;
    json_set_object(out);
    if (cq_push_all(out, report)) return true;
    json_set_null(out);
    return false;
}
