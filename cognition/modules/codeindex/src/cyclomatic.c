/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: pure C23 McCabe cyclomatic-complexity scanner shared by
 * z23-lint (check-cyclomatic-complexity) and z23 code guide.
 */
#include "codeindex/cyclomatic.h"

#include "base/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { LX_CODE = 0, LX_LINE, LX_BLOCK, LX_STR, LX_CHR };
enum { CYC_PP_MAX = 64, CYC_OCC_MAX = 8192, CYC_OCC_INIT = 64, CYC_TEXT_LINE_MAX = 8192 };
enum { PPC_NONE = 0, PPC_OPEN, PPC_ELSE, PPC_END };

static int cyc_ident_char_ok(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

static int cyc_ovf(int r, size_t cap)
{
    return r < 0 || (size_t)r >= cap;
}

struct cyc_sp {
    int brace, paren, bracket;
    int decl_group, decl_init, cand_depth, head_group;
    int in_func, func_line;
    char func_name[CI_CYC_NAME_MAX];
    int head_ok, head_line;
    char head_name[CI_CYC_NAME_MAX];
    char cand[CI_CYC_NAME_MAX];
    int cand_ok, cand_line;
    int last_sig;
    char last_tok[CI_CYC_NAME_MAX];
};

struct cyc_reg {
    struct cyc_sp entry;
    struct cyc_sp first;
    int first_done;
    int line;
};

struct cyc_lx {
    int state, esc, pp, sol;
    int ppc_depth;
    struct cyc_reg reg[CYC_PP_MAX];
    int brace, paren, bracket;
    int decl_group, decl_init, cand_depth, head_group;
    int in_func, m, func_line;
    char func_name[CI_CYC_NAME_MAX];
    char tok[CI_CYC_NAME_MAX];
    int toklen, tok_ovf;
    char last_tok[CI_CYC_NAME_MAX];
    int last_sig;
    int head_ok, head_line;
    char head_name[CI_CYC_NAME_MAX];
    char cand[CI_CYC_NAME_MAX];
    int cand_ok, cand_line;
    int mac, mac_m, mac_line, mac_do;
    char mac_name[CI_CYC_NAME_MAX];
    char mac_tail[9];
};

struct cyc_occ_entry {
    char name[CI_CYC_NAME_MAX];
    int count;
};

struct cyc_occ {
    ci_cyclomatic_fn on_func;
    void *ctx;
    struct cyc_occ_entry *entries;
    int n;
    int cap;
    char *err;
    size_t err_cap;
};

struct cyc_emit {
    int (*on_func)(const char *path, const char *name, int line, int m,
                   void *ctx);
    void *ctx;
    const char *path;
    char *err;
    size_t err_cap;
};

struct ci_cyclomatic_scanner {
    struct cyc_lx lx;
    struct cyc_occ occ;
    struct cyc_emit em;
};

struct cyc_span {
    const char *line;
    size_t n;
    size_t *i;
    int lineno;
};

static int cyc_set_err(char *err, size_t err_cap, const char *fmt,
                       const char *a, int line, const char *b)
{
    if (err && err_cap > 0) {
        if (b)
            (void)snprintf(err, err_cap, fmt, a, line, b);
        else
            (void)snprintf(err, err_cap, fmt, a);
    }
    return 2;
}

static int cyc_off(const struct cyc_lx *lx)
{
    return lx->pp;
}

static int cyc_pp_word(const char *line, size_t n, char *out, size_t cap)
{
    size_t i = 0;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    if (i >= n || line[i] != '#')
        return 0;
    i++;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    size_t k = 0;
    while (i < n && cyc_ident_char_ok((unsigned char)line[i]) && k + 1 < cap)
        out[k++] = line[i++];
    out[k] = '\0';
    return 1;
}

static int cyc_pp_kind(const char *w)
{
    static const char *const k_open[] = { "if", "ifdef", "ifndef", NULL };
    static const char *const k_else[] = { "else", "elif", "elifdef",
                                          "elifndef", NULL };
    for (int i = 0; k_open[i]; i++)
        if (strcmp(w, k_open[i]) == 0)
            return PPC_OPEN;
    for (int i = 0; k_else[i]; i++)
        if (strcmp(w, k_else[i]) == 0)
            return PPC_ELSE;
    return strcmp(w, "endif") == 0 ? PPC_END : PPC_NONE;
}

static void cyc_sp_save(const struct cyc_lx *lx, struct cyc_sp *s)
{
    s->brace = lx->brace;
    s->paren = lx->paren;
    s->bracket = lx->bracket;
    s->decl_group = lx->decl_group;
    s->decl_init = lx->decl_init;
    s->cand_depth = lx->cand_depth;
    s->head_group = lx->head_group;
    s->in_func = lx->in_func;
    s->func_line = lx->func_line;
    memcpy(s->func_name, lx->func_name, sizeof s->func_name);
    s->head_ok = lx->head_ok;
    s->head_line = lx->head_line;
    memcpy(s->head_name, lx->head_name, sizeof s->head_name);
    memcpy(s->cand, lx->cand, sizeof s->cand);
    s->cand_ok = lx->cand_ok;
    s->cand_line = lx->cand_line;
    s->last_sig = lx->last_sig;
    memcpy(s->last_tok, lx->last_tok, sizeof s->last_tok);
}

static void cyc_sp_load(struct cyc_lx *lx, const struct cyc_sp *s)
{
    lx->brace = s->brace;
    lx->paren = s->paren;
    lx->bracket = s->bracket;
    lx->decl_group = s->decl_group;
    lx->decl_init = s->decl_init;
    lx->cand_depth = s->cand_depth;
    lx->head_group = s->head_group;
    lx->in_func = s->in_func;
    lx->func_line = s->func_line;
    memcpy(lx->func_name, s->func_name, sizeof lx->func_name);
    lx->head_ok = s->head_ok;
    lx->head_line = s->head_line;
    memcpy(lx->head_name, s->head_name, sizeof lx->head_name);
    memcpy(lx->cand, s->cand, sizeof lx->cand);
    lx->cand_ok = s->cand_ok;
    lx->cand_line = s->cand_line;
    lx->last_sig = s->last_sig;
    memcpy(lx->last_tok, s->last_tok, sizeof lx->last_tok);
}

static int cyc_pp_open(struct cyc_lx *lx, const struct cyc_emit *em, int lineno)
{
    if (lx->ppc_depth >= CYC_PP_MAX)
        return cyc_set_err(em->err, em->err_cap, "%s:%d: %s", em->path, lineno,
                           "preprocessor conditionals nest too deeply for "
                           "the complexity gate");
    struct cyc_reg *r = &lx->reg[lx->ppc_depth++];
    memset(r, 0, sizeof *r);
    cyc_sp_save(lx, &r->entry);
    r->line = lineno;
    return 0;
}

static int cyc_pp_branch_end(struct cyc_lx *lx, const struct cyc_emit *em)
{
    struct cyc_reg *r = &lx->reg[lx->ppc_depth - 1];
    if (!r->first_done) {
        cyc_sp_save(lx, &r->first);
        r->first_done = 1;
        return 0;
    }
    if (lx->brace != r->first.brace || lx->paren != r->first.paren ||
        lx->bracket != r->first.bracket)
        return cyc_set_err(em->err, em->err_cap, "%s:%d: %s", em->path, r->line,
                           "preprocessor branches end at different brace, paren or "
                           "bracket depths; balance the branches so the "
                           "complexity gate can attribute the code after "
                           "the #endif");
    return 0;
}

static int cyc_pp_cond(struct cyc_lx *lx, const struct cyc_emit *em,
                       const char *line, size_t n, int lineno)
{
    char w[16];
    if (lx->state != LX_CODE || lx->pp)
        return 0;
    if (!cyc_pp_word(line, n, w, sizeof w))
        return 0;
    int kind = cyc_pp_kind(w);
    if (kind == PPC_OPEN)
        return cyc_pp_open(lx, em, lineno);
    if (kind == PPC_NONE || lx->ppc_depth == 0)
        return 0;
    int rc = cyc_pp_branch_end(lx, em);
    if (rc)
        return rc;
    struct cyc_reg *r = &lx->reg[lx->ppc_depth - 1];
    if (kind == PPC_ELSE) {
        cyc_sp_load(lx, &r->entry);
        return 0;
    }
    cyc_sp_load(lx, &r->first);
    lx->ppc_depth--;
    return 0;
}

static int cyc_is_kw(const char *t, const char *kw)
{
    size_t i = 0;
    for (; kw[i] != '\0'; i++)
        if (t[i] != kw[i])
            return 0;
    return t[i] == '\0';
}

static void cyc_decide(struct cyc_lx *lx)
{
    if (lx->mac)
        lx->mac_m++;
    else if (lx->in_func && !cyc_off(lx))
        lx->m++;
}

static void cyc_tok_end(struct cyc_lx *lx)
{
    if (lx->toklen <= 0)
        return;
    if (!lx->tok_ovf) {
        lx->tok[lx->toklen] = '\0';
        const char *t = lx->tok;
        int n = lx->toklen;
        if ((n == 2 && memcmp(t, "if", 2) == 0) ||
            (n == 3 && memcmp(t, "for", 3) == 0) ||
            (n == 4 && memcmp(t, "case", 4) == 0) ||
            (n == 5 && memcmp(t, "while", 5) == 0))
            cyc_decide(lx);
        if (lx->mac && n == 2 && memcmp(t, "do", 2) == 0 && lx->mac_m == 1)
            lx->mac_do = 1;
        memcpy(lx->last_tok, lx->tok, sizeof lx->last_tok);
        lx->last_sig = 'i';
    }
    lx->toklen = 0;
    lx->tok_ovf = 0;
}

static int cyc_close_func(struct cyc_lx *lx, const struct cyc_emit *em)
{
    int rc = em->on_func(em->path, lx->func_name, lx->func_line, lx->m,
                         em->ctx);
    lx->in_func = 0;
    return rc;
}

static int cyc_occ_grow(struct cyc_occ *o, const char *path)
{
    int next = o->cap ? o->cap * 2 : CYC_OCC_INIT;
    if (next > CYC_OCC_MAX)
        next = CYC_OCC_MAX;
    struct cyc_occ_entry *nb = zcl_realloc(
        o->entries, (size_t)next * sizeof(*nb), "ci_cyc_occ");
    if (!nb)
        return cyc_set_err(o->err, o->err_cap, "out of memory scanning %s",
                           path, 0, NULL);
    o->entries = nb;
    o->cap = next;
    return 0;
}

static int cyc_occ_emit(const char *path, const char *name, int line, int m,
                        void *ctx)
{
    struct cyc_occ *o = ctx;
    int idx = -1;
    for (int i = 0; i < o->n; i++) {
        if (strcmp(o->entries[i].name, name) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        size_t nlen = strlen(name);
        if (o->n >= CYC_OCC_MAX || nlen >= CI_CYC_NAME_MAX)
            return cyc_set_err(o->err, o->err_cap,
                               "too many function definitions: %s",
                               path, 0, NULL);
        if (o->n >= o->cap) {
            int grc = cyc_occ_grow(o, path);
            if (grc)
                return grc;
        }
        idx = o->n++;
        memcpy(o->entries[idx].name, name, nlen + 1);
        o->entries[idx].count = 0;
    }
    o->entries[idx].count++;
    if (o->entries[idx].count == 1)
        return o->on_func(path, name, line, m, o->ctx);
    char disp[CI_CYC_NAME_MAX + 16];
    if (cyc_ovf(snprintf(disp, sizeof disp, "%s#%d", name,
                         o->entries[idx].count),
                sizeof disp))
        return 2;
    return o->on_func(path, disp, line, m, o->ctx);
}

static void cyc_ident_char(struct cyc_lx *lx, char c)
{
    if (lx->toklen >= 0) {
        if (lx->toklen >= CI_CYC_NAME_MAX - 1) {
            lx->tok_ovf = 1;
            lx->toklen = -1;
        } else {
            lx->tok[lx->toklen++] = c;
        }
    }
    lx->sol = 0;
}

static void cyc_candidate(struct cyc_lx *lx, int lineno)
{
    lx->cand_ok = lx->last_sig == 'i' &&
        !cyc_is_kw(lx->last_tok, "if") &&
        !cyc_is_kw(lx->last_tok, "for") &&
        !cyc_is_kw(lx->last_tok, "while") &&
        !cyc_is_kw(lx->last_tok, "switch");
    memcpy(lx->cand, lx->last_tok, sizeof lx->cand);
    lx->cand_line = lineno;
    lx->cand_depth = lx->paren + 1;
    lx->head_group = 0;
}

static void cyc_decl_lparen(struct cyc_lx *lx, int lineno)
{
    if (lx->paren == 0 && lx->head_ok && lx->last_sig == ')') {
        if (lx->head_group) {
            memcpy(lx->head_name, lx->cand, sizeof lx->head_name);
            lx->head_line = lx->cand_line;
            lx->head_group = 0;
            lx->decl_group = 1;
        }
        return;
    }
    if (lx->cand_ok && lx->cand_depth == lx->paren && lx->last_sig == '(') {
        lx->cand_ok = 0;
        lx->decl_group = 1;
    } else if (lx->paren == 0) {
        lx->head_ok = 0;
        lx->decl_group = lx->last_sig == '*';
        cyc_candidate(lx, lineno);
    } else if (lx->decl_group && !lx->cand_ok && !lx->head_ok &&
               lx->last_sig == 'i') {
        cyc_candidate(lx, lineno);
    }
}

static int cyc_declarator(const struct cyc_lx *lx) { return !cyc_off(lx) && !lx->brace && !lx->bracket && !lx->decl_init; }

static void cyc_c_lparen(struct cyc_lx *lx, int lineno)
{
    if (cyc_declarator(lx))
        cyc_decl_lparen(lx, lineno);
    if (!cyc_off(lx))
        lx->paren++;
}

static void cyc_decl_rparen(struct cyc_lx *lx, int lineno)
{
    if (lx->cand_ok && lx->cand_depth == lx->paren) {
        lx->head_ok = 1;
        memcpy(lx->head_name, lx->cand, sizeof lx->head_name);
        lx->head_line = lx->cand_line;
        lx->cand_ok = 0;
        lx->head_group = !lx->decl_group && lx->paren == 1 &&
                         lx->last_sig == 'i';
        if (lx->head_group) {
            memcpy(lx->cand, lx->last_tok, sizeof lx->cand);
            lx->cand_line = lineno;
        }
    } else if (lx->decl_group && !lx->cand_ok && !lx->head_ok &&
               lx->last_sig == 'i') {
        lx->head_ok = 1;
        memcpy(lx->head_name, lx->last_tok, sizeof lx->head_name);
        lx->head_line = lineno;
    }
}

static void cyc_c_rparen(struct cyc_lx *lx, int lineno)
{
    if (cyc_off(lx) || lx->paren <= 0)
        return;
    if (cyc_declarator(lx))
        cyc_decl_rparen(lx, lineno);
    lx->paren--;
}

static void cyc_c_lbrace(struct cyc_lx *lx)
{
    if (!cyc_off(lx) && lx->brace == 0 && !lx->paren && !lx->bracket) {
        if (!lx->decl_init && lx->head_ok &&
            (lx->last_sig == ')' || lx->last_sig == ']')) {
            lx->in_func = 1;
            lx->m = 1;
            lx->func_line = lx->head_line;
            memcpy(lx->func_name, lx->head_name, sizeof lx->func_name);
        }
        lx->head_ok = 0;
        lx->cand_ok = 0;
        lx->decl_group = 0;
        lx->head_group = 0;
    }
    if (!cyc_off(lx))
        lx->brace++;
}

static int cyc_c_rbrace(struct cyc_lx *lx, const struct cyc_emit *em)
{
    if (cyc_off(lx))
        return 0;
    lx->brace--;
    if (lx->in_func && lx->brace == 0)
        return cyc_close_func(lx, em);
    return 0;
}

static void cyc_c_logic(struct cyc_lx *lx, const char *line, size_t n,
                        size_t *i, char c)
{
    if (*i + 1 >= n || line[*i + 1] != c)
        return;
    (*i)++;
    if (*i + 1 < n && line[*i + 1] == '=')
        return;
    cyc_decide(lx);
}

static void cyc_c_quest(struct cyc_lx *lx) { cyc_decide(lx); }

static void cyc_c_bracket(struct cyc_lx *lx, char c)
{
    if (cyc_off(lx) || lx->brace)
        return;
    if (c == '[')
        lx->bracket++;
    else if (lx->bracket > 0)
        lx->bracket--;
}

static void cyc_c_other(struct cyc_lx *lx, char c)
{
    if (cyc_off(lx) || lx->brace || lx->bracket)
        return;
    if (lx->paren == 0) {
        lx->head_ok = 0;
        lx->cand_ok = 0;
        lx->decl_group = 0;
        lx->head_group = 0;
        lx->decl_init = c == '=' || (lx->decl_init && c != ';');
    } else if (c == '*' && lx->last_sig == '(' && lx->cand_ok &&
               lx->cand_depth == lx->paren) {
        lx->cand_ok = 0;
        lx->decl_group = 1;
    }
}

static int cyc_punct(struct cyc_lx *lx, const struct cyc_emit *em,
                     const struct cyc_span *s, char c)
{
    switch (c) {
    case '(': cyc_c_lparen(lx, s->lineno); break;
    case ')': cyc_c_rparen(lx, s->lineno); break;
    case '[':
    case ']': cyc_c_bracket(lx, c); break;
    case '{': cyc_c_lbrace(lx); break;
    case '}': {
        int rc = cyc_c_rbrace(lx, em);
        if (rc)
            return rc;
        break;
    }
    case ';': cyc_c_other(lx, c); break;
    case '&':
    case '|': cyc_c_logic(lx, s->line, s->n, s->i, c); break;
    case '?': cyc_c_quest(lx); break;
    default: cyc_c_other(lx, c); break;
    }
    lx->last_sig = c;
    return 0;
}

static int cyc_mac_name(const char *line, size_t n, char *name)
{
    size_t i = 0;
    while (i < n && line[i] != 'd')
        i++;
    if (i + 6 > n)
        return 0;
    i += 6;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    size_t k = 0;
    while (i < n && cyc_ident_char_ok((unsigned char)line[i]) &&
           k + 1 < CI_CYC_NAME_MAX)
        name[k++] = line[i++];
    name[k] = '\0';
    return k > 0 && i < n && line[i] == '(';
}

static int cyc_mac_open(struct cyc_lx *lx, const char *line, size_t n,
                        int lineno)
{
    char w[16];
    if (lx->state != LX_CODE || lx->pp || !cyc_pp_word(line, n, w, sizeof w) ||
        strcmp(w, "define") != 0)
        return 0;
    if (!cyc_mac_name(line, n, lx->mac_name))
        return 0;
    lx->mac = 1;
    lx->mac_m = 1;
    lx->mac_do = 0;
    lx->mac_line = lineno;
    memset(lx->mac_tail, 0, sizeof lx->mac_tail);
    return 1;
}

static void cyc_mac_tail(struct cyc_lx *lx, char c)
{
    size_t len = sizeof lx->mac_tail - 1;
    if (!lx->mac || c == ';' || c == ' ' || c == '\t' || c == '\n' ||
        c == '\r' || c == '\\')
        return;
    memmove(lx->mac_tail, lx->mac_tail + 1, len - 1);
    lx->mac_tail[len - 1] = c;
}

static int cyc_mac_close(struct cyc_lx *lx, const struct cyc_emit *em)
{
    if (!lx->mac || lx->pp)
        return 0;
    cyc_tok_end(lx);
    lx->mac = 0;
    if (lx->mac_do && strcmp(lx->mac_tail, "while(0)") == 0)
        lx->mac_m--;
    return em->on_func(em->path, lx->mac_name, lx->mac_line, lx->mac_m,
                       em->ctx);
}

static void cyc_eol(struct cyc_lx *lx, const char *line, size_t n)
{
    if (n > 0 && line[n - 1] == '\n') {
        n--;
        if (n > 0 && line[n - 1] == '\r')
            n--;
    }
    int bs = n > 0 && line[n - 1] == '\\';
    if (lx->state == LX_LINE && !bs)
        lx->state = LX_CODE;
    if (lx->state == LX_CODE || lx->state == LX_LINE)
        lx->pp = lx->pp && bs;
    lx->sol = 1;
}

static void cyc_feed_block(struct cyc_lx *lx, const char *line, size_t n,
                           size_t *i, char c)
{
    if (c == '*' && *i + 1 < n && line[*i + 1] == '/') {
        lx->state = LX_CODE;
        (*i)++;
    }
}

static void cyc_feed_strchr(struct cyc_lx *lx, char c)
{
    if (lx->esc) {
        lx->esc = 0;
        return;
    }
    if (c == '\\') {
        lx->esc = 1;
        return;
    }
    if ((lx->state == LX_STR && c == '"') ||
        (lx->state == LX_CHR && c == '\'')) {
        lx->state = LX_CODE;
        lx->last_sig = c;
    }
}

static int cyc_open_nc(struct cyc_lx *lx, const char *line, size_t n,
                       size_t *i, char c)
{
    if (c == '/' && *i + 1 < n && line[*i + 1] == '/') {
        lx->state = LX_LINE;
        return 1;
    }
    if (c == '/' && *i + 1 < n && line[*i + 1] == '*') {
        lx->state = LX_BLOCK;
        (*i)++;
        return 1;
    }
    if (c == '"') {
        lx->state = LX_STR;
        return 1;
    }
    if (c == '\'') {
        lx->state = LX_CHR;
        return 1;
    }
    return 0;
}

static int cyc_feed_punct(struct cyc_lx *lx, const struct cyc_emit *em,
                          const struct cyc_span *s, char c)
{
    if (lx->sol && c == '#')
        lx->pp = 1;
    cyc_mac_tail(lx, c);
    if (lx->toklen > 0)
        cyc_tok_end(lx);
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
        return 0;
    lx->sol = 0;
    return cyc_punct(lx, em, s, c);
}

struct ci_cyclomatic_scanner *ci_cyclomatic_scanner_new(
    const char *path, ci_cyclomatic_fn on_func, void *ctx,
    char *err, size_t err_cap)
{
    if (err && err_cap > 0)
        err[0] = '\0';
    if (!path || !on_func)
        return NULL;
    struct ci_cyclomatic_scanner *s =
        zcl_calloc(1, sizeof(*s), "ci_cyc_scanner");
    if (!s) {
        (void)cyc_set_err(err, err_cap, "out of memory scanning %s",
                          path, 0, NULL);
        return NULL;
    }
    s->lx.state = LX_CODE;
    s->lx.sol = 1;
    s->occ.on_func = on_func;
    s->occ.ctx = ctx;
    s->occ.err = err;
    s->occ.err_cap = err_cap;
    s->em.on_func = cyc_occ_emit;
    s->em.ctx = &s->occ;
    s->em.path = path;
    s->em.err = err;
    s->em.err_cap = err_cap;
    return s;
}

int ci_cyclomatic_scanner_feed_line(struct ci_cyclomatic_scanner *s,
                                    const char *line, size_t len, int lineno)
{
    if (!s || !line)
        return 2;
    struct cyc_lx *lx = &s->lx;
    const struct cyc_emit *em = &s->em;
    int pprc = cyc_pp_cond(lx, em, line, len, lineno);
    (void)cyc_mac_open(lx, line, len, lineno);
    if (pprc)
        return pprc;
    for (size_t i = 0; i < len; i++) {
        struct cyc_span sp = { line, len, &i, lineno };
        char c = line[i];
        if (c == '\0')
            continue;
        if (lx->state == LX_BLOCK) {
            cyc_feed_block(lx, line, len, &i, c);
            continue;
        }
        if (lx->state == LX_STR || lx->state == LX_CHR) {
            cyc_feed_strchr(lx, c);
            continue;
        }
        if (lx->state == LX_LINE)
            break;
        if (cyc_ident_char_ok((unsigned char)c)) {
            cyc_mac_tail(lx, c);
            cyc_ident_char(lx, c);
            continue;
        }
        if (cyc_open_nc(lx, line, len, &i, c))
            continue;
        int rc = cyc_feed_punct(lx, em, &sp, c);
        if (rc)
            return rc;
    }
    cyc_eol(lx, line, len);
    return cyc_mac_close(lx, em);
}

int ci_cyclomatic_scanner_finish(struct ci_cyclomatic_scanner *s)
{
    if (!s)
        return 2;
    if (s->lx.in_func)
        return cyc_close_func(&s->lx, &s->em);
    return 0;
}

void ci_cyclomatic_scanner_free(struct ci_cyclomatic_scanner *s)
{
    if (!s)
        return;
    free(s->occ.entries);
    free(s);
}

int ci_cyclomatic_scan_text(const char *text, const char *path,
                            ci_cyclomatic_fn on_func, void *ctx,
                            char *err, size_t err_cap)
{
    if (err && err_cap > 0)
        err[0] = '\0';
    if (!text || !path || !on_func)
        return 2;
    struct ci_cyclomatic_scanner *s =
        ci_cyclomatic_scanner_new(path, on_func, ctx, err, err_cap);
    if (!s)
        return 2;
    int lineno = 1, rc = 0;
    const char *p = text;
    while (*p && rc == 0) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) + 1 : strlen(p);
        if (n >= CYC_TEXT_LINE_MAX) {
            rc = cyc_set_err(err, err_cap, "line too long: %s", path, 0, NULL);
            break;
        }
        rc = ci_cyclomatic_scanner_feed_line(s, p, n, lineno++);
        p += n;
    }
    if (rc == 0)
        rc = ci_cyclomatic_scanner_finish(s);
    ci_cyclomatic_scanner_free(s);
    return rc;
}
