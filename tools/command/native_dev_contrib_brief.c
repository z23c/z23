/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pack one owned source hunk and its Top-3 guardrails into a
 * bounded pure-ASCII brief.
 * Pure C23, no allocation, Win32-portable. Symlinks are refused. */
#include "command/native_dev_contrib_brief.h"

#include "base/hex.h"
#include "command/native_contrib_lesson_memory.h"
#include "command/native_contrib_schema.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(_WIN32)
#include <windows.h>
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_BINARY
#define O_BINARY 0
#endif

enum {
    BRIEF_FILE_MAX = 512 * 1024,
    BRIEF_ID_MAX = 64,
    BRIEF_AREA_MAX = 64,
    BRIEF_SUM_MAX = 240,
    BRIEF_GROUP_MAX = 64,
    BRIEF_CTX_MAX = 40
};

/* One file at a time. The brief copies out before the next call. */
static unsigned char g_file[BRIEF_FILE_MAX];

static void brief_err(char *err, size_t cap, const char *msg)
{
    if (!err || cap == 0) return;
    snprintf(err, cap, "%s", msg ? msg : "");
}

static bool brief_text_ok(const char *s, size_t max)
{
    if (!s || !s[0]) return false;
    return strlen(s) <= max;
}

static bool brief_meta(const struct zcl_contrib_brief_request *req,
                       char *err, size_t cap)
{
    if (!brief_text_ok(req->card_id, BRIEF_ID_MAX))
        return brief_err(err, cap, "bad_card"), false;
    if (!brief_text_ok(req->area, BRIEF_AREA_MAX))
        return brief_err(err, cap, "bad_area"), false;
    if (!brief_text_ok(req->summary, BRIEF_SUM_MAX))
        return brief_err(err, cap, "bad_summary"), false;
    if (!brief_text_ok(req->test_group, BRIEF_GROUP_MAX))
        return brief_err(err, cap, "bad_test_group"), false;
    if (!zcl_contrib_path_ok(req->rel_path))
        return brief_err(err, cap, "bad_path"), false;
    return true;
}

static int brief_ctx(int n)
{
    if (n == 0) return ZCL_CONTRIB_BRIEF_CONTEXT_LINES;
    if (n < 1) return 1;
    if (n > BRIEF_CTX_MAX) return BRIEF_CTX_MAX;
    return n;
}

static bool brief_focus(const struct zcl_contrib_brief_request *req,
                        int *start, int *end, int *ctx,
                        char *err, size_t cap)
{
    if (req->focus_start_line < 1)
        return brief_err(err, cap, "bad_focus"), false;
    if (req->focus_end_line < 0 ||
        (req->focus_end_line > 0 &&
         req->focus_end_line < req->focus_start_line))
        return brief_err(err, cap, "bad_focus"), false;
    *start = req->focus_start_line;
    *end = req->focus_end_line == 0 ? req->focus_start_line
                                    : req->focus_end_line;
    *ctx = brief_ctx(req->context_lines);
    return true;
}

static bool brief_root_dir(const char *root, char *err, size_t cap)
{
    struct stat st;
    if (!root || !root[0]) return brief_err(err, cap, "bad_root"), false;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode))
        return brief_err(err, cap, "bad_root"), false;
    return true;
}

static bool brief_join(char *out, size_t cap, const char *root,
                       const char *rel)
{
    size_t n = strlen(root);
    int w;
    if (n == 0 || n >= cap) return false;
    while (n > 1 && (root[n - 1] == '/' || root[n - 1] == '\\')) n--;
    memcpy(out, root, n);
    w = snprintf(out + n, cap - n, "/%s", rel);
    return w > 0 && (size_t)w < cap - n;
}

static int brief_open_ro(const char *path, char *err, size_t cap)
{
#if !defined(_WIN32)
    struct stat st;
    int fd;
    if (lstat(path, &st) != 0)
        return brief_err(err, cap, "missing_file"), -1;
    if (S_ISLNK(st.st_mode)) return brief_err(err, cap, "symlink"), -1;
    if (!S_ISREG(st.st_mode))
        return brief_err(err, cap, "not_regular"), -1;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return brief_err(err, cap, errno == ELOOP ? "symlink" : "open_failed"),
               -1;
    return fd;
#else
    DWORD attrs = GetFileAttributesA(path);
    int fd;
    if (attrs == INVALID_FILE_ATTRIBUTES)
        return brief_err(err, cap, "missing_file"), -1;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return brief_err(err, cap, "symlink"), -1;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)
        return brief_err(err, cap, "not_regular"), -1;
    fd = open(path, O_RDONLY | O_BINARY);
    if (fd < 0) return brief_err(err, cap, "open_failed"), -1;
    return fd;
#endif
}

static bool brief_read_fd(int fd, size_t *n, char *err, size_t cap)
{
    struct stat st;
    size_t got = 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        return brief_err(err, cap, "not_regular"), false;
    if (st.st_size < 0 ||
        (unsigned long long)st.st_size > (unsigned long long)BRIEF_FILE_MAX)
        return brief_err(err, cap, "too_large"), false;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, g_file + got, (size_t)st.st_size - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return brief_err(err, cap, "read_failed"), false;
        got += (size_t)r;
    }
    *n = got;
    return true;
}

static bool brief_load(const char *path, size_t *n, char *err, size_t cap)
{
    int fd = brief_open_ro(path, err, cap);
    bool ok;
    if (fd < 0) return false;
    ok = brief_read_fd(fd, n, err, cap);
    if (close(fd) != 0) return brief_err(err, cap, "read_failed"), false;
    return ok;
}

/* Non-empty files count 1, plus each newline that is not the last byte. */
static int brief_lines(const unsigned char *b, size_t n) {
    int lines = n > 0;
    for (size_t i = 0; i + 1 < n; i++) lines += b[i] == '\n';
    return lines;
}

static void brief_slice(int focus_s, int focus_e, int ctx, int total,
                        int *ss, int *se)
{
    int start = 1;
    int end = focus_e;
    if (focus_s > ctx) start = focus_s - ctx;
    if (end <= INT_MAX - ctx) end += ctx;
    else end = INT_MAX;
    if (end > total) end = total;
    *ss = start;
    *se = end;
}

static void brief_pin(const unsigned char *b, size_t n, char hex[65])
{
    unsigned char dig[SHA3_256_OUTPUT_SIZE];
    zcl_sha3_256(b, n, dig);
    zcl_hex_encode(dig, sizeof dig, hex);
}

struct brief_w {
    char *d;
    size_t n;
    size_t cap;
};

static bool brief_room(const struct brief_w *w, size_t need)
{
    return need <= w->cap && w->n <= w->cap - need;
}

static bool brief_add(struct brief_w *w, const char *s, size_t n)
{
    if (!brief_room(w, n)) return false;
    if (n) memcpy(w->d + w->n, s, n);
    w->n += n;
    w->d[w->n] = '\0';
    return true;
}

static bool brief_line(struct brief_w *w, const char *s)
{
    return brief_add(w, s, strlen(s)) && brief_add(w, "\n", 1);
}

static char brief_vis(unsigned char c)
{
    if (c == '\t' || (c >= 0x20 && c < 0x7f)) return (char)c;
    return '?';
}

static void brief_san(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (cap == 0) return;
    while (src[i] && i + 1 < cap) {
        dst[i] = brief_vis((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static bool brief_wfmt(struct brief_w *w, char *buf, size_t cap,
                       const char *fmt, ...)
{
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap) return false;
    return brief_line(w, buf);
}

static bool brief_header(struct brief_w *w,
                         const struct zcl_contrib_brief_request *req,
                         const struct zcl_contrib_brief_out *out,
                         int focus_s, int focus_e)
{
    char card[BRIEF_ID_MAX + 1];
    char area[BRIEF_AREA_MAX + 1];
    char sum[BRIEF_SUM_MAX + 1];
    char group[BRIEF_GROUP_MAX + 1];
    char path[ZCL_CONTRIB_PATH_MAX + 1];
    char buf[512];
    brief_san(card, sizeof card, req->card_id);
    brief_san(area, sizeof area, req->area);
    brief_san(sum, sizeof sum, req->summary);
    brief_san(group, sizeof group, req->test_group);
    brief_san(path, sizeof path, req->rel_path);
    if (!brief_line(w, "Z23 Pre-Packed Context Brief")) return false;
    if (!brief_wfmt(w, buf, sizeof buf, "Card: %s", card)) return false;
    if (!brief_wfmt(w, buf, sizeof buf, "Area: %s", area)) return false;
    if (!brief_wfmt(w, buf, sizeof buf, "Summary: %s", sum)) return false;
    if (!brief_wfmt(w, buf, sizeof buf, "File: %s (%d lines, sha3=%s)",
                    path, out->total_lines, out->blob_sha3_hex))
        return false;
    if (!brief_wfmt(w, buf, sizeof buf, "Focus: L%d-L%d", focus_s, focus_e))
        return false;
    if (!brief_wfmt(w, buf, sizeof buf,
                    "Verify: env ZCL_TOR=stub make -j16 t-fast-exact ONLY=%s",
                    group))
        return false;
    return brief_line(w,
        "Rules: Pure C23 only, <= 450 LOC/file, M <= 15, pure ASCII, edit only owned_paths; do not run broad repo searches.");
}

/* Top-3 area and Win32 lessons, at most 540 bytes, before the hunk. */
static bool brief_guardrails(struct brief_w *w,
                             const struct zcl_contrib_brief_request *req)
{
    struct zcl_contrib_lesson_v1 cat[ZCL_LESSON_COUNT];
    char guard[544] = {0};
    size_t got;
    size_t n = 0;
    bool is_win32 = req->area &&
                    strcmp(req->area, "win32-portability") == 0;
    memset(cat, 0, sizeof cat);
    got = zcl_contrib_lesson_builtin_catalog(cat, ZCL_LESSON_COUNT);
    if (got == 0) return false;
    if (!zcl_contrib_lesson_format_top3(cat, got, req->area, is_win32,
                                        guard, sizeof guard, &n))
        return false;
    if (n == 0 || n > 540) return false;
    return brief_add(w, guard, n);
}

static bool brief_emit_line(struct brief_w *w, int num,
                            const unsigned char *p, size_t len)
{
    char prefix[16];
    int pn = snprintf(prefix, sizeof prefix, "%4d: ", num);
    size_t i;
    if (pn < 0 || (size_t)pn >= sizeof prefix) return false;
    if (!brief_room(w, (size_t)pn + len + 1)) return false;
    memcpy(w->d + w->n, prefix, (size_t)pn);
    w->n += (size_t)pn;
    for (i = 0; i < len; i++) w->d[w->n++] = brief_vis(p[i]);
    w->d[w->n++] = '\n';
    w->d[w->n] = '\0';
    return true;
}

static void brief_emit_span(struct brief_w *w, const unsigned char *b,
                            size_t n, int from, int *to, bool *trunc)
{
    int line = 1;
    int last = 0;
    size_t i = 0;
    while (i < n && line < from) {
        if (b[i] == '\n') line++;
        i++;
    }
    while (line <= *to && i < n) {
        size_t start = i;
        while (i < n && b[i] != '\n') i++;
        if (!brief_emit_line(w, line, b + start, i - start)) {
            *trunc = true;
            *to = last;
            return;
        }
        last = line;
        if (i < n) i++;
        line++;
    }
}

bool zcl_dev_contrib_brief_pack(const struct zcl_contrib_brief_request *req,
                                struct zcl_contrib_brief_out *out,
                                char *err, size_t err_cap)
{
    int focus_s = 0;
    int focus_e = 0;
    int ctx = 0;
    size_t n = 0;
    char path[4096];
    struct brief_w w;
    if (!req || !out) return brief_err(err, err_cap, "bad_request"), false;
    memset(out, 0, sizeof *out);
    brief_err(err, err_cap, "");
    if (!brief_meta(req, err, err_cap)) return false;
    if (!brief_focus(req, &focus_s, &focus_e, &ctx, err, err_cap))
        return false;
    if (!brief_root_dir(req->repo_root, err, err_cap)) return false;
    if (!brief_join(path, sizeof path, req->repo_root, req->rel_path))
        return brief_err(err, err_cap, "bad_path"), false;
    if (!brief_load(path, &n, err, err_cap)) return false;
    if (n > 0 && memchr(g_file, 0, n) != NULL) {
        memset(out, 0, sizeof *out);
        return brief_err(err, err_cap, "embedded_nul"), false;
    }
    brief_pin(g_file, n, out->blob_sha3_hex);
    out->total_lines = brief_lines(g_file, n);
    brief_slice(focus_s, focus_e, ctx, out->total_lines,
                &out->slice_start_line, &out->slice_end_line);
    w.d = out->text;
    w.n = 0;
    w.cap = ZCL_CONTRIB_BRIEF_MAX_BYTES;
    out->text[0] = '\0';
    if (!brief_header(&w, req, out, focus_s, focus_e) ||
        !brief_guardrails(&w, req)) {
        memset(out, 0, sizeof *out);
        return brief_err(err, err_cap, "brief_overflow"), false;
    }
    if (out->slice_start_line <= out->slice_end_line)
        brief_emit_span(&w, g_file, n, out->slice_start_line,
                        &out->slice_end_line, &out->truncated_lines);
    out->bytes_written = w.n;
    brief_err(err, err_cap, "");
    return true;
}
