/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: comment-aware C23 function scanner for complexity harvest cards. */
#include "command/native_dev_contrib_harvest_priv.h"

#include <string.h>

enum {
    HV_EV_EOF = 0,
    HV_EV_IDENT = 1,
    HV_EV_DEC = 2,
    HV_EV_LP = 3,
    HV_EV_RP = 4,
    HV_EV_LB = 5,
    HV_EV_RB = 6,
    HV_EV_SEMI = 7,
    HV_EV_OTHER = 8
};

struct hv_lx {
    const char *s;
    size_t n;
    size_t i;
    int line;
    int mode;
    int pp;
};

struct hv_fn {
    int brace;
    int paren;
    int pending;
    int armed;
    int live;
    int m;
    int start;
    int end;
    int name_line;
    char name[64];
};

static void hv_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || !cap) return;
    if (!src) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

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

static int hv_dec_kw(const char *s)
{
    if (strcmp(s, "if") == 0 || strcmp(s, "for") == 0) return 1;
    if (strcmp(s, "while") == 0 || strcmp(s, "case") == 0) return 1;
    return 0;
}

static int hv_not_name(const char *id)
{
    static const char *k[] = {
        "auto", "bool", "break", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "goto", "inline", "int",
        "long", "register", "restrict", "return", "short", "signed", "sizeof",
        "static", "struct", "switch", "typedef", "union", "unsigned", "void",
        "volatile", "_Bool", "true", "false", "NULL", "typeof", "alignof"
    };
    size_t i;
    for (i = 0; i < sizeof k / sizeof k[0]; i++)
        if (strcmp(id, k[i]) == 0) return 1;
    return 0;
}

static void hv_nl(struct hv_lx *x)
{
    x->line++;
    x->i++;
    x->pp = 0;
    if (x->mode == 1) x->mode = 0;
}

static void hv_linecom(struct hv_lx *x)
{
    if (x->i >= x->n || x->s[x->i] == '\n') {
        x->mode = 0;
        return;
    }
    x->i++;
}

static void hv_block(struct hv_lx *x)
{
    if (x->i >= x->n) return;
    if (x->s[x->i] == '\n') return;
    if (x->i + 1 < x->n && x->s[x->i] == '*' && x->s[x->i + 1] == '/') {
        x->i += 2;
        x->mode = 0;
        return;
    }
    x->i++;
}

static void hv_quote(struct hv_lx *x)
{
    char end = x->mode == 3 ? '"' : '\'';
    if (x->i >= x->n) {
        x->mode = 0;
        return;
    }
    if (x->s[x->i] == '\\' && x->i + 1 < x->n) {
        x->i += 2;
        return;
    }
    if (x->s[x->i] == '\n') return;
    if (x->s[x->i] == end) x->mode = 0;
    x->i++;
}

static void hv_pp_skip(struct hv_lx *x)
{
    if (x->i >= x->n || x->s[x->i] == '\n') return;
    if (x->s[x->i] == '\\' && x->i + 1 < x->n && x->s[x->i + 1] == '\n') {
        x->i += 2;
        x->line++;
        return;
    }
    x->i++;
}

static int hv_skip_mode(struct hv_lx *x)
{
    if (x->mode == 1) {
        hv_linecom(x);
        return 1;
    }
    if (x->mode == 2) {
        hv_block(x);
        return 1;
    }
    if (x->mode == 3 || x->mode == 4) {
        hv_quote(x);
        return 1;
    }
    if (x->pp) {
        hv_pp_skip(x);
        return 1;
    }
    return 0;
}

static int hv_ident(struct hv_lx *x, char *id, size_t cap)
{
    size_t n = 0;
    while (x->i < x->n && hv_is_id((unsigned char)x->s[x->i])) {
        if (n + 1 < cap) id[n++] = x->s[x->i];
        x->i++;
    }
    if (cap) id[n < cap ? n : cap - 1] = '\0';
    if (hv_dec_kw(id)) return HV_EV_DEC;
    return HV_EV_IDENT;
}

static int hv_ops(struct hv_lx *x)
{
    char c = x->s[x->i];
    char d = (x->i + 1 < x->n) ? x->s[x->i + 1] : '\0';
    if (c == '&' && d == '&') {
        x->i += 2;
        return HV_EV_DEC;
    }
    if (c == '|' && d == '|') {
        x->i += 2;
        return HV_EV_DEC;
    }
    if (c == '?') {
        x->i++;
        return HV_EV_DEC;
    }
    x->i++;
    return HV_EV_OTHER;
}

static int hv_punct(struct hv_lx *x)
{
    char c = x->s[x->i];
    if (c == '(') { x->i++; return HV_EV_LP; }
    if (c == ')') { x->i++; return HV_EV_RP; }
    if (c == '{') { x->i++; return HV_EV_LB; }
    if (c == '}') { x->i++; return HV_EV_RB; }
    if (c == ';') { x->i++; return HV_EV_SEMI; }
    return hv_ops(x);
}

static int hv_enter(struct hv_lx *x)
{
    char c;
    if (x->i + 1 >= x->n || x->s[x->i] != '/') return 0;
    c = x->s[x->i + 1];
    if (c == '/') {
        x->mode = 1;
        x->i += 2;
        return 1;
    }
    if (c == '*') {
        x->mode = 2;
        x->i += 2;
        return 1;
    }
    return 0;
}

static int hv_code(struct hv_lx *x, char *id, size_t cap)
{
    unsigned char c = (unsigned char)x->s[x->i];
    if (c == '#') {
        x->pp = 1;
        x->i++;
        return HV_EV_OTHER;
    }
    if (c == '/' && hv_enter(x)) return HV_EV_OTHER;
    if (c == '"') {
        x->mode = 3;
        x->i++;
        return HV_EV_OTHER;
    }
    if (c == '\'') {
        x->mode = 4;
        x->i++;
        return HV_EV_OTHER;
    }
    if (hv_id_start(c)) return hv_ident(x, id, cap);
    return hv_punct(x);
}

static int hv_next(struct hv_lx *x, char *id, size_t cap)
{
    for (;;) {
        if (x->i >= x->n) return HV_EV_EOF;
        if (x->s[x->i] == '\n') {
            hv_nl(x);
            continue;
        }
        if (hv_skip_mode(x)) continue;
        return hv_code(x, id, cap);
    }
}

static void hv_name(struct hv_fn *f, const char *id, int line)
{
    if (hv_not_name(id)) {
        f->pending = 0;
        return;
    }
    hv_copy(f->name, sizeof f->name, id);
    f->name_line = line;
    f->pending = 1;
    f->armed = 0;
}

static void hv_fn_ident(struct hv_fn *f, const char *id, int line)
{
    if (f->brace == 0 && f->paren == 0 && !f->live) hv_name(f, id, line);
}

static void hv_fn_lp(struct hv_fn *f)
{
    if (f->pending && f->paren == 0 && f->brace == 0 && !f->live) f->armed = 1;
    f->pending = 0;
    f->paren++;
}

static void hv_fn_rp(struct hv_fn *f)
{
    f->pending = 0;
    if (f->paren > 0) f->paren--;
}

static void hv_fn_lb(struct hv_fn *f)
{
    if (!f->live && f->brace == 0 && f->paren == 0 && f->armed && f->name[0]) {
        f->live = 1;
        f->m = 1;
        f->start = f->name_line;
    }
    f->pending = 0;
    f->brace++;
}

static int hv_fn_rb(struct hv_fn *f, int line)
{
    f->pending = 0;
    if (f->brace > 0) f->brace--;
    if (f->live && f->brace == 0) {
        f->end = line;
        f->live = 0;
        f->armed = 0;
        return 1;
    }
    return 0;
}

static void hv_fn_semi(struct hv_fn *f)
{
    if (f->brace == 0 && f->paren == 0) {
        f->pending = 0;
        f->armed = 0;
        f->name[0] = '\0';
    }
}

static void hv_fn_dec(struct hv_fn *f)
{
    f->pending = 0;
    if (f->live) f->m++;
}

static void hv_fn_ev(struct zcl_hv_acc *a, const char *path, struct hv_fn *f,
                     int ev, const char *id, int line)
{
    int done = 0;
    if (ev == HV_EV_IDENT) hv_fn_ident(f, id, line);
    else if (ev == HV_EV_DEC) hv_fn_dec(f);
    else if (ev == HV_EV_LP) hv_fn_lp(f);
    else if (ev == HV_EV_RP) hv_fn_rp(f);
    else if (ev == HV_EV_LB) hv_fn_lb(f);
    else if (ev == HV_EV_RB) done = hv_fn_rb(f, line);
    else if (ev == HV_EV_SEMI) hv_fn_semi(f);
    else f->pending = 0;
    if (done) zcl_hv_emit_complexity(a, path, f->name, f->m, f->start, f->end);
}

void zcl_hv_scan_functions(struct zcl_hv_acc *a, const char *path, const char *s, size_t n)
{
    struct hv_lx lx;
    struct hv_fn fn;
    char id[64];
    int ev;
    memset(&lx, 0, sizeof lx);
    memset(&fn, 0, sizeof fn);
    lx.s = s;
    lx.n = n;
    lx.line = 1;
    while ((ev = hv_next(&lx, id, sizeof id)) != HV_EV_EOF)
        hv_fn_ev(a, path, &fn, ev, id, lx.line);
}
