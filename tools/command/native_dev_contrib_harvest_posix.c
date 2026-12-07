/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: unguarded POSIX-call scanner for portability harvest cards. */
#include "command/native_dev_contrib_harvest_priv.h"

#include <string.h>

/* NOT_POSIX is a single negated POSIX platform (#ifndef __linux__ and the
 * listed siblings, no && or ||). #else flips it to POSIX, same as WIN.
 * A positive platform guard is POSIX-only only when the line has no ||. */
enum { HV_G_OTHER = 0, HV_G_POSIX = 1, HV_G_WIN = 2, HV_G_NOT_POSIX = 3 };

struct hv_guard {
    unsigned char stk[24];
    int sp;
    int block;
    int posix;
    int compat;
};

static int hv_id_start(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return 1;
    if (c >= 'a' && c <= 'z') return 1;
    return c == '_';
}

static int hv_is_id(unsigned char c)
{
    if (hv_id_start(c)) return 1;
    return c >= '0' && c <= '9';
}

static size_t hv_skip_block(const char *s, size_t n, size_t i, int *block)
{
    if (i + 1 < n && s[i] == '*' && s[i + 1] == '/') {
        *block = 0;
        return i + 2;
    }
    return i + 1;
}

static size_t hv_skip_quote(const char *s, size_t n, size_t i, int *str, int *chr)
{
    char end = *str ? '"' : '\'';
    if (s[i] == '\\' && i + 1 < n) return i + 2;
    if (s[i] == end) {
        *str = 0;
        *chr = 0;
    }
    return i + 1;
}

static int hv_open_skip(const char *s, size_t n, size_t *i, int *block,
                        int *str, int *chr)
{
    if (*i + 1 < n && s[*i] == '/' && s[*i + 1] == '/') return 1;
    if (*i + 1 < n && s[*i] == '/' && s[*i + 1] == '*') {
        *block = 1;
        *i += 2;
        return 2;
    }
    if (s[*i] == '"') {
        *str = 1;
        (*i)++;
        return 2;
    }
    if (s[*i] == '\'') {
        *chr = 1;
        (*i)++;
        return 2;
    }
    return 0;
}

static void hv_plain(const char *s, size_t n, char *out, size_t cap, int *block)
{
    size_t i = 0;
    size_t w = 0;
    int str = 0;
    int chr = 0;
    if (!cap) return;
    while (i < n && w + 1 < cap) {
        int op;
        if (*block) {
            i = hv_skip_block(s, n, i, block);
            continue;
        }
        if (str || chr) {
            i = hv_skip_quote(s, n, i, &str, &chr);
            continue;
        }
        op = hv_open_skip(s, n, &i, block, &str, &chr);
        if (op == 1) break;
        if (op == 2) continue;
        out[w++] = s[i++];
    }
    out[w] = '\0';
}

static void hv_guard_recount(struct hv_guard *g)
{
    int i;
    g->posix = 0;
    for (i = 0; i < g->sp; i++) if (g->stk[i] == HV_G_POSIX) g->posix = 1;
}

static int hv_ifndef_win(const char *s)
{
    const char *p = strstr(s, "#ifndef");
    if (!p) return 0;
    p += 7;
    while (*p == ' ' || *p == '\t') p++;
    return strncmp(p, "_WIN32", 6) == 0 && !hv_id_start((unsigned char)p[6]);
}

static int hv_ifdef_win(const char *s)
{
    const char *p = strstr(s, "#ifdef");
    if (!p) return 0;
    p += 6;
    while (*p == ' ' || *p == '\t') p++;
    return strncmp(p, "_WIN32", 6) == 0 && !hv_id_start((unsigned char)p[6]);
}

static int hv_one_name(const char *p, const char *name)
{
    size_t n = strlen(name);
    if (strncmp(p, name, n) != 0) return 0;
    return !hv_id_start((unsigned char)p[n]);
}

static int hv_plat_at(const char *p, int positive)
{
    if (hv_one_name(p, "__linux__")) return 1;
    if (hv_one_name(p, "__unix__")) return 1;
    if (hv_one_name(p, "__APPLE__")) return 1;
    if (positive && hv_one_name(p, "__ANDROID__")) return 1;
    return 0;
}

static int hv_dir_plat(const char *s, const char *dir, int skip, int positive)
{
    const char *p = strstr(s, dir);
    if (!p) return 0;
    p += (size_t)skip;
    while (*p == ' ' || *p == '\t') p++;
    return hv_plat_at(p, positive);
}

static int hv_bang_before(const char *s, const char *p)
{
    while (p > s && (p[-1] == ' ' || p[-1] == '\t' || p[-1] == '(')) p--;
    if (p > s && p[-1] == '!') return 1;
    return 0;
}

static int hv_defined_hit(const char *s, const char *p, int want_bang)
{
    const char *name;
    if (hv_bang_before(s, p) != want_bang) return 0;
    name = p + 8;
    while (*name == ' ' || *name == '\t') name++;
    return hv_plat_at(name, want_bang == 0);
}

static int hv_defined_plat(const char *s, int want_bang)
{
    const char *p = s;
    while ((p = strstr(p, "defined(")) != NULL) {
        if (hv_defined_hit(s, p, want_bang)) return 1;
        p += 8;
    }
    return 0;
}

static int hv_pos_posix(const char *s)
{
    if (strstr(s, "||")) return 0;
    if (hv_dir_plat(s, "#ifdef", 6, 1)) return 1;
    return hv_defined_plat(s, 0);
}

static int hv_neg_posix(const char *s)
{
    if (strstr(s, "||")) return 0;
    if (strstr(s, "&&")) return 0;
    if (hv_dir_plat(s, "#ifndef", 7, 0)) return 1;
    return hv_defined_plat(s, 1);
}

static int hv_kind(const char *s)
{
    if (strstr(s, "!defined(_WIN32)") || strstr(s, "!defined (_WIN32)")) return HV_G_POSIX;
    if (hv_ifndef_win(s)) return HV_G_POSIX;
    if (strstr(s, "defined(_WIN32)") || hv_ifdef_win(s)) return HV_G_WIN;
    if (hv_pos_posix(s)) return HV_G_POSIX;
    if (hv_neg_posix(s)) return HV_G_NOT_POSIX;
    return HV_G_OTHER;
}

static int hv_hash(const char *line, const char **out)
{
    const char *s = line;
    while (*s == ' ' || *s == '\t') s++;
    if (*s != '#') return 0;
    *out = s;
    return 1;
}

static void hv_pp_endif(struct hv_guard *g)
{
    if (g->sp) g->sp--;
    hv_guard_recount(g);
}

static void hv_pp_else(struct hv_guard *g, const char *s)
{
    unsigned char k;
    if (!g->sp) return;
    k = g->stk[g->sp - 1];
    if (strncmp(s, "#else", 5) == 0) {
        if (k == HV_G_POSIX) g->stk[g->sp - 1] = HV_G_WIN;
        else if (k == HV_G_WIN) g->stk[g->sp - 1] = HV_G_POSIX;
        else if (k == HV_G_NOT_POSIX) g->stk[g->sp - 1] = HV_G_POSIX;
    } else g->stk[g->sp - 1] = (unsigned char)hv_kind(s);
    hv_guard_recount(g);
}

static void hv_pp_if(struct hv_guard *g, const char *s)
{
    if (g->sp < (int)(sizeof g->stk)) g->stk[g->sp++] = (unsigned char)hv_kind(s);
    hv_guard_recount(g);
}

static void hv_pp(struct hv_guard *g, const char *line)
{
    const char *s;
    if (!hv_hash(line, &s)) return;
    if (strncmp(s, "#endif", 6) == 0) {
        hv_pp_endif(g);
        return;
    }
    if (strncmp(s, "#else", 5) == 0 || strncmp(s, "#elif", 5) == 0) {
        hv_pp_else(g, s);
        return;
    }
    if (strncmp(s, "#if", 3) == 0) hv_pp_if(g, s);
}

static int hv_is_hash(const char *s, size_t n)
{
    size_t i = 0;
    while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
    return i < n && s[i] == '#';
}

static const char *hv_at_call(const char *s)
{
    static const char *names[] = {"unsetenv", "setenv", "mkdtemp", "fork"};
    size_t i;
    for (i = 0; i < 4; i++) {
        const char *p = s;
        size_t n = strlen(names[i]);
        while ((p = strstr(p, names[i])) != NULL) {
            int bound = (p == s) || !hv_is_id((unsigned char)p[-1]);
            if (bound && p[n] == '(') return names[i];
            p += n;
        }
    }
    return NULL;
}

static const char *hv_cut_comment(const char *s)
{
    int str = 0;
    const char *p = s;
    while (*p) {
        if (!str && p[0] == '/' && p[1] == '/') return p;
        if (!str && p[0] == '/' && p[1] == '*') {
            const char *e = strstr(p + 2, "*/");
            if (!e) return p;
            p = e + 2;
            continue;
        }
        if (*p == '"' && (p == s || p[-1] != '\\')) str = !str;
        p++;
    }
    return p;
}

static int hv_hdr_at(const char *q, const char *end)
{
    static const char hdr[] = "\"test/windows_compat.h\"";
    size_t n = sizeof hdr - 1;
    while (q < end && (*q == ' ' || *q == '\t')) q++;
    if ((size_t)(end - q) < n) return 0;
    return strncmp(q, hdr, n) == 0;
}

static int hv_inc_at(const char *s, const char *end)
{
    const char *p = s;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p >= end || *p != '#') return 0;
    p++;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if ((size_t)(end - p) < 7 || strncmp(p, "include", 7) != 0) return 0;
    p += 7;
    if (p >= end || (*p != ' ' && *p != '\t' && *p != '"')) return 0;
    return hv_hdr_at(p, end);
}

static void hv_note_compat(struct hv_guard *g, const char *s, size_t n)
{
    char buf[400];
    size_t m = sizeof buf - 1;
    if (g->sp != 0 || g->compat) return;
    if (n < m) m = n;
    memcpy(buf, s, m);
    buf[m] = '\0';
    if (hv_inc_at(buf, hv_cut_comment(buf))) g->compat = 1;
}

static int hv_drop_call(const struct hv_guard *g, const char *call)
{
    if (!call) return 1;
    if (!g->compat) return 0;
    if (strcmp(call, "setenv") == 0) return 1;
    if (strcmp(call, "unsetenv") == 0) return 1;
    if (strcmp(call, "mkdtemp") == 0) return 1;
    return 0;
}


static void hv_posix_line(struct zcl_hv_acc *a, const char *path, struct hv_guard *g,
                          const char *s, size_t n, int line)
{
    char plain[1024];
    const char *call;
    int was = g->block;
    plain[0] = '\0';
    hv_plain(s, n, plain, sizeof plain, &g->block);
    if (!was && hv_is_hash(s, n)) {
        hv_note_compat(g, s, n);
        hv_pp(g, plain);
        return;
    }
    if (g->posix) return;
    call = hv_at_call(plain);
    if (hv_drop_call(g, call)) return;
    zcl_hv_emit_posix(a, path, call, line);
}

void zcl_hv_scan_posix(struct zcl_hv_acc *a, const char *path, const char *s, size_t n)
{
    struct hv_guard g;
    size_t i = 0;
    int line = 1;
    memset(&g, 0, sizeof g);
    while (i < n) {
        size_t start = i;
        while (i < n && s[i] != '\n') i++;
        hv_posix_line(a, path, &g, s + start, i - start, line);
        if (i < n && s[i] == '\n') {
            i++;
            line++;
        }
    }
}
