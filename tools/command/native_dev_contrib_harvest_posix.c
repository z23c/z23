/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: unguarded POSIX-call scanner for portability harvest cards. */
#include "command/native_dev_contrib_harvest_priv.h"

#include <string.h>

enum { HV_G_OTHER = 0, HV_G_POSIX = 1, HV_G_WIN = 2 };

struct hv_guard {
    unsigned char stk[24];
    int sp;
    int block;
    int posix;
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

static int hv_kind(const char *s)
{
    if (strstr(s, "!defined(_WIN32)") || strstr(s, "!defined (_WIN32)")) return HV_G_POSIX;
    if (hv_ifndef_win(s)) return HV_G_POSIX;
    if (strstr(s, "defined(_WIN32)") || hv_ifdef_win(s)) return HV_G_WIN;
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

static void hv_pp_from(struct hv_guard *g, const char *s, size_t n)
{
    char buf[400];
    size_t m = n < sizeof buf - 1 ? n : sizeof buf - 1;
    memcpy(buf, s, m);
    buf[m] = '\0';
    hv_pp(g, buf);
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
        hv_pp_from(g, s, n);
        return;
    }
    if (g->posix) return;
    call = hv_at_call(plain);
    if (call) zcl_hv_emit_posix(a, path, call, line);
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
