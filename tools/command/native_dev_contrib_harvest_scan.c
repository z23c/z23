/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: walk a repository and emit one harvest card per eligible file. */
#include "command/native_dev_contrib_harvest_priv.h"
#include "command/native_dev_intake_contrib.h"

#include "base/frame.h"
#include "platform/directory_compat.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

enum { HV_FILE_MAX = 262144 };

static int hv_def(int v, int dflt, int lo, int hi)
{
    if (v == 0) v = dflt;
    if (v < lo) v = lo;
    if (v > hi) v = hi;
    return v;
}

static size_t hv_cap(const struct zcl_harvest_options *o, size_t cards_cap)
{
    size_t m = o->max_cards ? o->max_cards : 64;
    if (m > 64) m = 64;
    if (m > cards_cap) m = cards_cap;
    return m;
}

static int hv_bad_comp(const char *s, size_t n)
{
    if (n == 0 || n > 240) return 1;
    if (n == 1 && s[0] == '.') return 1;
    if (n == 2 && s[0] == '.' && s[1] == '.') return 1;
    return 0;
}

static int hv_span(const char *p, size_t *i)
{
    size_t k = *i;
    unsigned char c;
    if (p[k] == '/' || p[k] == '\\' || p[k] == '\0') return 0;
    while (p[k] && p[k] != '/' && p[k] != '\\') {
        c = (unsigned char)p[k];
        if (c < 0x20 || c > 0x7e) return 0;
        k++;
    }
    if (p[k] == '\\') return 0;
    *i = k;
    return 1;
}

int hv_rel_safe(const char *p)
{
    size_t i = 0;
    if (!p || p[0] == '\0' || p[0] == '/' || p[0] == '\\') return 0;
    while (p[i]) {
        size_t start = i;
        if (!hv_span(p, &i)) return 0;
        if (hv_bad_comp(p + start, i - start)) return 0;
        if (p[i] == '/') {
            i++;
            if (p[i] == '\0') return 0;
        }
    }
    return 1;
}

static int hv_abs(char *out, size_t cap, const char *root, const char *rel)
{
    int n;
    if (!rel || rel[0] == '\0') n = snprintf(out, cap, "%s", root);
    else n = snprintf(out, cap, "%s/%s", root, rel);
    if (n < 0 || (size_t)n >= cap) return 0;
    return 1;
}

static int hv_child(char *out, size_t cap, const char *rel, const char *name)
{
    int n;
    if (!name || name[0] == '\0' || strchr(name, '/') || strchr(name, '\\'))
        return 0;
    if (!rel || rel[0] == '\0') n = snprintf(out, cap, "%s", name);
    else n = snprintf(out, cap, "%s/%s", rel, name);
    if (n < 0 || (size_t)n >= cap || (size_t)n >= 256) return 0;
    return hv_rel_safe(out);
}

static int hv_dot_name(const char *rel)
{
    const char *s = strrchr(rel, '/');
    s = s ? s + 1 : rel;
    return s[0] == '.';
}

static int hv_prefix(const char *path, const char *pre)
{
    size_t n = strlen(pre);
    return strncmp(path, pre, n) == 0;
}

static int hv_skip(const char *rel)
{
    if (!rel || hv_dot_name(rel)) return 1;
    if (strcmp(rel, "build") == 0 || strcmp(rel, "vendor") == 0) return 1;
    if (strcmp(rel, "contexts/commons/corpus") == 0) return 1;
    if (hv_prefix(rel, "contexts/commons/corpus/")) return 1;
    if (hv_prefix(rel, "build/") || hv_prefix(rel, "vendor/")) return 1;
    if (hv_prefix(rel, ".git/") || strcmp(rel, ".git") == 0) return 1;
    if (zcl_dev_intake_contrib_restricted(rel)) return 1;
    return 0;
}

static int hv_suffix(const char *name, const char *suf)
{
    size_t n = strlen(name);
    size_t m = strlen(suf);
    if (n < m) return 0;
    return memcmp(name + n - m, suf, m) == 0;
}

static int hv_line_count(const char *s, size_t n)
{
    size_t i;
    int lines = 0;
    if (n == 0) return 0;
    for (i = 0; i < n; i++) if (s[i] == '\n') lines++;
    if (s[n - 1] != '\n') lines++;
    return lines;
}

static int hv_slurp(const char *path, char *buf, size_t cap, size_t *n)
{
    struct platform_private_file file;
    uint64_t size = 0;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) return -1;
    if (!platform_private_file_size(&file, &size) || size > cap) {
        platform_private_file_close(&file);
        return size > cap ? -2 : -1;
    }
    if (size > 0 &&
        !platform_private_file_read_at(&file, buf, (size_t)size, 0)) {
        platform_private_file_close(&file);
        return -1;
    }
    platform_private_file_close(&file);
    buf[size] = '\0';
    *n = (size_t)size;
    return 0;
}

int zcl_hv_target_exists(const struct zcl_hv_acc *a, const char *rel)
{
    char full[512];
    struct platform_private_file file;
    if (!hv_rel_safe(rel)) return 0;
    if (!hv_abs(full, sizeof full, a->root, rel)) return 0;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(full, &file)) return 0;
    platform_private_file_close(&file);
    return 1;
}

static void hv_scan_c(struct zcl_hv_acc *a, const char *path, const char *s,
                      size_t n, int lines)
{
    if (lines > a->max_loc) return;
    zcl_hv_scan_functions(a, path, s, n);
    if (strncmp(path, "platform/adapters/", 18) != 0) zcl_hv_scan_posix(a, path, s, n);
}

static void hv_one(struct zcl_hv_acc *a, const char *rel, const char *name)
{
    char path[256];
    char full[512];
    size_t n = 0;
    int lines;
    int rc;
    if (!hv_child(path, sizeof path, rel, name)) return;
    if (hv_skip(path)) return;
    if (!hv_abs(full, sizeof full, a->root, path)) return;
    rc = hv_slurp(full, a->buf, a->buf_cap - 1, &n);
    if (rc != 0) return;
    lines = hv_line_count(a->buf, n);
    if (hv_suffix(name, ".c")) hv_scan_c(a, path, a->buf, n, lines);
    else if (hv_suffix(name, ".md") && hv_prefix(path, "docs/"))
        zcl_hv_scan_docs(a, path, a->buf, n);
}

/* Refuse a symlink before descending. Listing already omits links; lstat
 * is the POSIX check that a raced replacement cannot be followed. */
static int hv_real_dir(const char *full)
{
#if !defined(_WIN32)
    struct stat st;
    if (lstat(full, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode)) return 0;
#else
    (void)full;
#endif
    return 1;
}

static void hv_walk(struct zcl_hv_acc *a, const char *rel, int depth)
{
    char full[512];
    struct platform_directory_list dirs = {0};
    struct platform_directory_list files = {0};
    size_t i;
    int ok;
    if (depth > 32) return;
    if (rel[0] && hv_skip(rel)) return;
    if (!hv_abs(full, sizeof full, a->root, rel)) return;
    ok = platform_directory_list_children_sorted(full, &dirs, &files);
    if (ok) {
        for (i = 0; i < files.count; i++)
            hv_one(a, rel, files.entries[i].name);
        for (i = 0; i < dirs.count; i++) {
            char child[256];
            char child_full[512];
            if (!hv_child(child, sizeof child, rel, dirs.entries[i].name)) continue;
            if (hv_skip(child)) continue;
            if (!hv_abs(child_full, sizeof child_full, a->root, child)) continue;
            if (!hv_real_dir(child_full)) continue;
            hv_walk(a, child, depth + 1);
        }
    }
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
}

static int hv_ready(const struct zcl_harvest_options *opts,
                    const struct zcl_harvest_card *cards, size_t cards_cap)
{
    if (!opts || !cards || cards_cap == 0) return 0;
    if (!opts->repo_root || opts->repo_root[0] == '\0') return 0;
    return 1;
}

size_t zcl_harvest_scan(const struct zcl_harvest_options *opts,
                        struct zcl_harvest_card *cards, size_t cards_cap)
{
    struct zcl_hv_acc a;
    struct zcl_frame fr;
    size_t n;
    if (!hv_ready(opts, cards, cards_cap)) return 0;
    memset(&fr, 0, sizeof fr);
    memset(&a, 0, sizeof a);
    a.cards = cards;
    a.cap = hv_cap(opts, cards_cap);
    if (a.cap == 0) return 0;
    a.opt = opts;
    a.root = opts->repo_root;
    a.min_m = hv_def(opts->min_complexity_m, 13, 1, 200);
    a.max_m = hv_def(opts->max_complexity_m, 28, a.min_m, 400);
    a.max_loc = hv_def(opts->max_file_loc, 700, 1, 20000);
    a.buf_cap = HV_FILE_MAX;
    a.buf = zcl_frame_alloc(&fr, a.buf_cap, "harvest-file");
    if (!a.buf) {
        zcl_frame_free(&fr);
        return 0;
    }
    memset(cards, 0, sizeof(*cards) * a.cap);
    hv_walk(&a, "", 0);
    zcl_hv_scan_repro(&a);
    zcl_hv_sort(a.cards, a.n);
    n = a.n;
    zcl_frame_free(&fr);
    return n;
}
