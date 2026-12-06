/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate family — per-function cyclomatic complexity for the C23
 * lint runtime (check-cyclomatic-complexity). Counts decision points
 * (if/for/while/case keywords, && and || operators, ternary ?) inside each
 * C function definition after stripping comments and string/char literals,
 * and enforces cap 15 against the shrink-only exact-pin baseline at
 * tools/lint/cyclomatic_complexity_baseline.txt.
 *
 * Gate: check-cyclomatic-complexity
 * Metric: M = 1 + decision points per function definition. else, default
 * and goto do not add. A definition opens when { appears at file scope and
 * a completed declarator head precedes it. Grouped pointer declarators keep
 * the function name through return-function or array suffixes; callback
 * parameters cannot replace that name. Prototypes and initializers do not
 * open bodies. Preprocessor lines are lexed for comments
 * and literals but contribute neither decision points nor braces.
 * Operators: && and || each add one decision point, and only when the two
 * operator characters are ADJACENT in the source. The pairing is never
 * carried across any other character, so `f(&x); if (a & b)` and
 * `g(&p, &q)` add nothing; a lone & or | (address-of, bitwise), &= and |=,
 * and &&= / ||= add nothing either. Literals and comments are skipped
 * before operator scanning, so && inside a string or a comment is invisible.
 * Preprocessor conditionals: EVERY branch of a #if / #ifdef / #ifndef
 * region is read and every decision point in it is counted, so no branch of
 * real code is ever invisible to the cap. Only the STRUCTURE — brace and
 * paren/bracket depth, and the declarator head being assembled — is taken from the
 * FIRST branch: each later branch restarts from the depth the region opened
 * at, and the #endif resumes at the depth the first branch reached. Without
 * that, branches that open or close different numbers of braces would
 * desynchronise the depth and glue the whole rest of the file onto one
 * function. Conditions are never evaluated. A region whose branches do not
 * all end at the same brace, paren and bracket depth has no single structure to
 * resume from; rather than silently mis-attribute the code after the
 * #endif, the gate fails on that file and names the #if line. Nesting is a
 * stack, so an inner region resolves before its outer one.
 * Baseline semantics (only-gets-simpler ratchet): an over-cap function not
 * pinned fails; a pin whose function grew fails; a pin for a function that
 * no longer exists fails as stale; a pin whose function is now within the
 * cap fails as retired (delete the line, so it cannot regrow). A function
 * that shrank but is still over the cap passes with a note, and
 * --tighten-baseline lowers its pin in place. Exact pins pass.
 * Modes (ZCL_LINT_MODE, default RATCHET): WARN reports and exits 0;
 * RATCHET enforces the baseline; FAIL fails every over-cap function and
 * ignores the baseline.
 *
 * Function-like macros: a `#define NAME(...)` in a scanned file is measured as a
 * function named NAME over its whole spliced body, with the same decision
 * points and the same cap, so control flow moved into a macro cannot dodge
 * the gate. The closing while of a `do { ... } while (0)` wrapper is no
 * decision point. Object-like macros are not measured. Macro expansions and
 * control flow split across included files are not reconstructed.
 *
 * The selftest lives in gate_function_complexity_selftest.c.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_function_complexity_priv.h"
#include "lint_narrow_hook.h"

enum { CYC_MAX = 15, CYC_TOP = 20 };
/* --report histogram: M = CYC_HIST_LO .. CYC_HIST_LO + CYC_HIST_N - 1. */
enum { CYC_HIST_LO = 11, CYC_HIST_N = 5 };
enum { LX_CODE = 0, LX_LINE, LX_BLOCK, LX_STR, LX_CHR };

static const char k_cyc_base_rel[] =
    "tools/lint/cyclomatic_complexity_baseline.txt";
static const char k_cyc_ls[] = "git ls-files -z -- '*.c' '*.h' '*.inc' '*.def'";
/* TMPDIR fallback for the selftest: the one pinned bare-tmp site here. */
const char cyc_tmp_default[] = "/tmp";

/* ── the lexer ───────────────────────────────────────────────────────────
 * One pass over the stripped stream, char by char. Comments and string/char
 * literals are tracked exactly (escapes honoured) so a `?` inside a string
 * or an `if` inside a comment counts nothing. Brace depth finds function
 * bodies; the declarator head is tracked only at file scope. */

/* The structural half of the lexer state: what a preprocessor branch may
 * not leak into the branch after it. The decision count m is deliberately
 * NOT here — decisions accumulate across every branch, so no real branching
 * is hidden from the cap. */
struct cyc_sp {
    int brace, paren, bracket;
    int decl_group, decl_init, cand_depth, head_group;
    int in_func, func_line;
    char func_name[CYC_NAME];
    int head_ok, head_line;
    char head_name[CYC_NAME];
    char cand[CYC_NAME];
    int cand_ok, cand_line;
    int last_sig;
    char last_tok[CYC_NAME];
};

/* One open #if/#ifdef/#ifndef region. */
enum { CYC_PP_MAX = 64 };
struct cyc_reg {
    struct cyc_sp entry;   /* structure where the region opened */
    struct cyc_sp first;   /* structure where its first branch ended */
    int first_done;
    int line;              /* the #if line, for the failure message */
};

struct cyc_lx {
    int state, esc, pp, sol;
    int ppc_depth;         /* #if/#ifdef/#ifndef nesting depth */
    struct cyc_reg reg[CYC_PP_MAX];
    int brace, paren, bracket;
    int decl_group, decl_init, cand_depth, head_group;
    int in_func, m, func_line;
    char func_name[CYC_NAME];
    char tok[CYC_NAME];
    int toklen, tok_ovf;
    char last_tok[CYC_NAME];
    int last_sig;          /* significant char, or 'i' for an identifier */
    int head_ok, head_line;
    char head_name[CYC_NAME];
    char cand[CYC_NAME];
    int cand_ok, cand_line;
    /* A function-like macro body being measured as if it were a function.
     * mac_tail holds the last significant code characters, so a closing
     * `while (0)` can be recognised; it is not part of the preprocessor
     * snapshot because a macro never straddles a conditional. */
    int mac, mac_m, mac_line, mac_do;
    char mac_name[CYC_NAME];
    char mac_tail[9];
};

/* Characters the lexer must not count: a preprocessor directive line
 * contributes neither braces, parens, nor decision points. */
static int cyc_off(const struct cyc_lx *lx)
{
    return lx->pp;
}

/* ── preprocessor conditionals ───────────────────────────────────────────
 * Decisions come from every branch; structure comes from the first one.
 * #if/#ifdef/#ifndef pushes a region and snapshots the structure; #else and
 * #elif end the running branch and restore the snapshot; #endif ends the
 * last branch and resumes at the structure the first branch reached.
 * Conditions are never evaluated. */
enum { PPC_NONE = 0, PPC_OPEN, PPC_ELSE, PPC_END };

/* Copy the directive word of a `# word ...` line into out. Returns 0 when
 * the line is not a directive. */
static int cyc_pp_word(const char *line, ssize_t n, char *out, size_t cap)
{
    ssize_t i = 0;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    if (i >= n || line[i] != '#')
        return 0;
    i++;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    size_t k = 0;
    while (i < n && lintc_ident_char((unsigned char)line[i]) && k + 1 < cap)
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

static int cyc_pp_fail(const char *path, int line, const char *what)
{
    char msg[1024];
    if (ovf(snprintf(msg, sizeof msg, "%s:%d: %s", path, line, what),
            sizeof msg))
        return 2;
    return die("z23-lint: %s\n", msg);
}

static int cyc_pp_open(struct cyc_lx *lx, const char *path, int lineno)
{
    if (lx->ppc_depth >= CYC_PP_MAX)
        return cyc_pp_fail(path, lineno,
                           "preprocessor conditionals nest too deeply for "
                           "the complexity gate");
    struct cyc_reg *r = &lx->reg[lx->ppc_depth++];
    memset(r, 0, sizeof *r);
    cyc_sp_save(lx, &r->entry);
    r->line = lineno;
    return 0;
}

/* End the branch that is running in the innermost region. The first branch
 * defines the structure the region resumes at; a later branch that ends at
 * a different brace, paren or bracket depth leaves the gate no defensible way to
 * attribute what follows the #endif, so it fails the file. */
static int cyc_pp_branch_end(struct cyc_lx *lx, const char *path)
{
    struct cyc_reg *r = &lx->reg[lx->ppc_depth - 1];
    if (!r->first_done) {
        cyc_sp_save(lx, &r->first);
        r->first_done = 1;
        return 0;
    }
    if (lx->brace != r->first.brace || lx->paren != r->first.paren ||
        lx->bracket != r->first.bracket)
        return cyc_pp_fail(path, r->line,
                           "preprocessor branches end at different brace, paren or "
                           "bracket depths; balance the branches so the "
                           "complexity gate can attribute the code after "
                           "the #endif");
    return 0;
}

/* Called once per physical line, before the characters are fed, so the
 * directive is classified before the code-state scanner marks it pp. A
 * directive inside a comment or spliced onto a previous line is not one. */
static int cyc_pp_cond(struct cyc_lx *lx, const char *path, const char *line,
                       ssize_t n, int lineno)
{
    char w[16];
    if (lx->state != LX_CODE || lx->pp)
        return 0;
    if (!cyc_pp_word(line, n, w, sizeof w))
        return 0;
    int kind = cyc_pp_kind(w);
    if (kind == PPC_OPEN)
        return cyc_pp_open(lx, path, lineno);
    if (kind == PPC_NONE || lx->ppc_depth == 0)
        return 0;          /* a stray #else/#endif pairs with nothing */
    int rc = cyc_pp_branch_end(lx, path);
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

/* strcmp(t, kw) == 0 with a first-mismatch early exit: this predicate runs
 * per identifier token over every scanned file, and nearly every token
 * differs from the keyword in its first letter, so the short-circuit keeps
 * the whole-tree cost off strcmp. The boolean result is identical for every
 * pair of NUL-terminated strings: compare char by char, differ -> 0, equal
 * prefix with both strings ending -> 1, keyword exhausted while t continues
 * -> 0. It never reads past t's terminator (the mismatch returns first). */
static int cyc_is_kw(const char *t, const char *kw)
{
    size_t i = 0;
    for (; kw[i] != '\0'; i++)
        if (t[i] != kw[i])
            return 0;
    return t[i] == '\0';
}

/* One decision point: inside a function body, or inside the body of a
 * function-like macro being measured. */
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
        if (cyc_is_kw(lx->tok, "if") || cyc_is_kw(lx->tok, "for")
            || cyc_is_kw(lx->tok, "while") || cyc_is_kw(lx->tok, "case"))
            cyc_decide(lx);
        if (lx->mac && cyc_is_kw(lx->tok, "do") && lx->mac_m == 1)
            lx->mac_do = 1;
        /* Fixed-width copy of the whole token buffer, not toklen+1: the
         * bytes past the NUL are never read by anything (every reader of
         * these name buffers is NUL-bounded -- cyc_is_kw, strcmp and the
         * on_func callbacks), so the observable string is byte-identical
         * either way, and the constant width lets the compiler inline the
         * copy instead of paying a libc call per identifier token. */
        memcpy(lx->last_tok, lx->tok, sizeof lx->last_tok);
        lx->last_sig = 'i';
    }
    lx->toklen = 0;
    lx->tok_ovf = 0;
}

struct cyc_emit {
    int (*on_func)(const char *path, const char *name, int line, int m,
                   void *ctx);
    void *ctx;
    const char *path;
};

static int cyc_close_func(struct cyc_lx *lx, const struct cyc_emit *em)
{
    int rc = em->on_func(em->path, lx->func_name, lx->func_line, lx->m,
                         em->ctx);
    lx->in_func = 0;
    return rc;
}

/* The same name may be defined more than once in one file — an #ifdef/#else
 * variant pair is the common case, and every branch is read (see the
 * header), so both variants are reported and each is measured on its own.
 * A repeat is keyed name#2, name#3, ... in scan order, which is stable on
 * every host because no condition is ever evaluated and no branch is ever
 * skipped, so a baseline pin stays an exact path:function:M match. The name
 * table is
 * static storage reset per file (the runtime is single-threaded); it must
 * hold every distinct function name in the largest translation unit. */
enum { CYC_OCC_MAX = 8192 };
static char g_occ_names[CYC_OCC_MAX][CYC_NAME];
static int g_occ_count[CYC_OCC_MAX];

struct cyc_occ {
    int (*on_func)(const char *, const char *, int, int, void *);
    void *ctx;
    int n;
};

static int cyc_occ_emit(const char *path, const char *name, int line, int m,
                        void *ctx)
{
    struct cyc_occ *o = ctx;
    int idx = -1;
    for (int i = 0; i < o->n; i++)
        if (strcmp(g_occ_names[i], name) == 0) {
            idx = i;
            break;
        }
    if (idx < 0) {
        if (o->n >= CYC_OCC_MAX || strlen(name) >= CYC_NAME)
            return die("z23-lint: too many function definitions: %s\n",
                       path);
        idx = o->n++;
        memcpy(g_occ_names[idx], name, strlen(name) + 1);
        g_occ_count[idx] = 0;
    }
    g_occ_count[idx]++;
    if (g_occ_count[idx] == 1)
        return o->on_func(path, name, line, m, o->ctx);
    char disp[CYC_NAME + 16];
    if (ovf(snprintf(disp, sizeof disp, "%s#%d", name, g_occ_count[idx]),
            sizeof disp))
        return 2;
    return o->on_func(path, disp, line, m, o->ctx);
}

/* Code-state handlers, one small helper per significant character so no
 * single function carries the whole decision load. */

static void cyc_ident_char(struct cyc_lx *lx, char c)
{
    if (lx->toklen >= 0) {
        if (lx->toklen >= CYC_NAME - 1) {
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
    lx->cand_ok = lx->last_sig == 'i'
        && !cyc_is_kw(lx->last_tok, "if")
        && !cyc_is_kw(lx->last_tok, "for")
        && !cyc_is_kw(lx->last_tok, "while")
        && !cyc_is_kw(lx->last_tok, "switch");
    memcpy(lx->cand, lx->last_tok, sizeof lx->cand);
    lx->cand_line = lineno;
    lx->cand_depth = lx->paren + 1;
    lx->head_group = 0;
}

/* A leading '(' or '*' cannot start a C23 parameter declaration. It exposes
 * a grouped declarator instead, as in int (*factory(int x))(int). */
static void cyc_decl_lparen(struct cyc_lx *lx, int lineno)
{
    if (lx->paren == 0 && lx->head_ok && lx->last_sig == ')') {
        /* int (name)(args): the next parameter suffix disambiguates the
         * enclosed name from a parameter of an ordinary function. A direct
         * function cannot itself return a function in C23. */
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
    } else if (lx->decl_group && !lx->cand_ok && !lx->head_ok && lx->last_sig == 'i') {
        cyc_candidate(lx, lineno);
    }
}

static int cyc_declarator(const struct cyc_lx *lx)
{
    return !cyc_off(lx) && !lx->brace && !lx->bracket && !lx->decl_init;
}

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
        lx->head_group = !lx->decl_group && lx->paren == 1 && lx->last_sig == 'i';
        if (lx->head_group) {
            memcpy(lx->cand, lx->last_tok, sizeof lx->cand);
            lx->cand_line = lineno;
        }
    } else if (lx->decl_group && !lx->cand_ok && !lx->head_ok && lx->last_sig == 'i') {
        /* The name itself may be parenthesized: int (*(factory)(int))(int). */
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
        if (!lx->decl_init && lx->head_ok && (lx->last_sig == ')' || lx->last_sig == ']')) {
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

/* `&&` / `||`: one decision point, and only for two ADJACENT operator
 * characters. A lone `&` or `|` (address-of, bitwise) counts nothing, and
 * nothing is ever paired across an intervening character, so `f(&x); if (a
 * & b)` and `g(&p, &q)` count nothing. `&=` and `|=` are not doubled
 * operators at all; `&&=` / `||=` are rejected by the trailing `=` test.
 * The second operator character is consumed here so `&&&` counts once. */
static void cyc_c_logic(struct cyc_lx *lx, const char *line, ssize_t n,
                        ssize_t *i, char c)
{
    if (*i + 1 >= n || line[*i + 1] != c)
        return;
    (*i)++;
    if (*i + 1 < n && line[*i + 1] == '=')
        return;
    cyc_decide(lx);
}

static void cyc_c_quest(struct cyc_lx *lx)
{
    cyc_decide(lx);
}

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
    } else if (c == '*' && lx->last_sig == '(' && lx->cand_ok && lx->cand_depth == lx->paren) {
        lx->cand_ok = 0;
        lx->decl_group = 1;
    }
}

struct cyc_span {
    const char *line;
    ssize_t n;
    ssize_t *i;          /* cursor; an operator handler may consume ahead */
    int lineno;
};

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

/* Copy the identifier after `#define ` into name; returns 1 when a
 * parenthesis touches it (a function-like macro). */
static int cyc_mac_name(const char *line, ssize_t n, char *name)
{
    ssize_t i = 0;
    while (i < n && line[i] != 'd')
        i++;
    i += 6;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    size_t k = 0;
    while (i < n && lintc_ident_char((unsigned char)line[i]) && k + 1 < CYC_NAME)
        name[k++] = line[i++];
    name[k] = '\0';
    return k > 0 && i < n && line[i] == '(';
}

/* `#define NAME(` with the paren touching the name opens a function-like
 * macro; an object-like macro or a #define of anything else does not. The
 * logical line (backslash splices included) is measured as a function:
 * decision points in the body count against the same cap, so control flow
 * cannot be hidden by moving it into a file-local macro that expands inside
 * the function. Returns 1 when a macro was opened. */
static int cyc_mac_open(struct cyc_lx *lx, const char *line, ssize_t n,
                        int lineno)
{
    char w[16];
    if (lx->state != LX_CODE || lx->pp || !cyc_pp_word(line, n, w, sizeof w)
        || strcmp(w, "define") != 0)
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
    if (!lx->mac || c == ';' || c == ' ' || c == '\t' || c == '\n'
        || c == '\r' || c == '\\')
        return;
    memmove(lx->mac_tail, lx->mac_tail + 1, len - 1);
    lx->mac_tail[len - 1] = c;
}

/* The directive ended: report the macro like a function. The closing
 * `while (0)` of the standard `do { ... } while (0)` wrapper is no
 * decision point. */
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

/* Feed one code-state character. Returns 0 or the callback/die rc. */
static int cyc_code_char(struct cyc_lx *lx, const struct cyc_emit *em,
                         const struct cyc_span *s, char c)
{
    if (lx->sol && c == '#')
        lx->pp = 1;
    cyc_mac_tail(lx, c);
    if (lintc_ident_char((unsigned char)c)) {
        cyc_ident_char(lx, c);
        return 0;
    }
    cyc_tok_end(lx);
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
        return 0;
    lx->sol = 0;
    return cyc_punct(lx, em, s, c);
}

/* End-of-line: a trailing backslash splices line comments, literals, and
 * preprocessor directives onto the next line; anything else resets them. */
static void cyc_eol(struct cyc_lx *lx, const char *line, ssize_t n)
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

/* Block-comment state: only `*` immediately followed by `/` closes (both
 * chars consumed); every other char is comment text. */
static void cyc_feed_block(struct cyc_lx *lx, const char *line, ssize_t n,
                           ssize_t *i, char c)
{
    if (c == '*' && *i + 1 < n && line[*i + 1] == '/') {
        lx->state = LX_CODE;
        (*i)++;
    }
}

/* String/char-literal state: an escape hides the next char; the matching
 * quote closes the literal and counts as a significant character. */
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
    if ((lx->state == LX_STR && c == '"')
        || (lx->state == LX_CHR && c == '\'')) {
        lx->state = LX_CODE;
        lx->last_sig = c;
    }
}

/* Code-state openers: line comment, block comment, string, char. Returns 1
 * when c left the code state (a block-comment opener consumes its * too). */
static int cyc_open_nc(struct cyc_lx *lx, const char *line, ssize_t n,
                       ssize_t *i, char c)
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

static int cyc_feed_line(struct cyc_lx *lx, const struct cyc_emit *em,
                         const char *line, ssize_t n, int lineno)
{
    int pprc = cyc_pp_cond(lx, em->path, line, n, lineno);
    (void)cyc_mac_open(lx, line, n, lineno);
    if (pprc)
        return pprc;
    for (ssize_t i = 0; i < n; i++) {
        struct cyc_span s = { line, n, &i, lineno };
        char c = line[i];
        if (c == '\0')
            continue;
        if (lx->state == LX_BLOCK) {
            cyc_feed_block(lx, line, n, &i, c);
            continue;
        }
        if (lx->state == LX_STR || lx->state == LX_CHR) {
            cyc_feed_strchr(lx, c);
            continue;
        }
        if (lx->state == LX_LINE)
            continue;
        if (cyc_open_nc(lx, line, n, &i, c))
            continue;
        int rc = cyc_code_char(lx, em, &s, c);
        if (rc)
            return rc;
    }
    cyc_eol(lx, line, n);
    return cyc_mac_close(lx, em);
}

int cyc_scan_text(const char *text, const char *path,
                         int (*on_func)(const char *, const char *, int, int,
                                        void *),
                         void *ctx)
{
    struct cyc_lx lx;
    memset(&lx, 0, sizeof lx);
    lx.state = LX_CODE;
    lx.sol = 1;
    struct cyc_occ occ;
    memset(&occ, 0, sizeof occ);
    occ.on_func = on_func;
    occ.ctx = ctx;
    struct cyc_emit em = { cyc_occ_emit, &occ, path };
    int lineno = 1, rc = 0;
    const char *p = text;
    while (*p && rc == 0) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) + 1 : strlen(p);
        char line[8192];
        if (n >= sizeof line)
            return die("z23-lint: line too long: %s\n", path);
        memcpy(line, p, n);
        rc = cyc_feed_line(&lx, &em, line, (ssize_t)n, lineno++);
        p += n;
    }
    if (rc == 0 && lx.in_func)
        rc = cyc_close_func(&lx, &em);
    return rc;
}

/* ── scope ───────────────────────────────────────────────────────────────
 * tracked .c, .h, .inc and .def from the repo root, minus third-party vendor/,
 * build/, test-tmp/, and paths with a .z23-prefixed component. The in-tree
 * vendor/tor_stub.c is included. With
 * ZCL_CYCLOMATIC_ROOT set (the selftest fixture rail), walk that root
 * instead and report paths relative to it. */

struct cyc_walk {
    const char *root;    /* NULL: paths are already repo-relative */
    size_t root_len;
    int (*on_func)(const char *, const char *, int, int, void *);
    void *ctx;
    int files;
};

static int cyc_excluded(const char *p)
{
    if (strcmp(p, "vendor/tor_stub.c") == 0)
        return 0;
    return strncmp(p, "vendor/", 7) == 0 || strncmp(p, "build/", 6) == 0
        || strncmp(p, "test-tmp/", 9) == 0
        || strncmp(p, ".z23", 4) == 0 || strstr(p, "/.z23") != NULL;
}

static int cyc_scan_open(const char *open_path, const char *rel,
                         struct cyc_walk *w)
{
    FILE *f = fopen(open_path, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", open_path);
    struct cyc_lx lx;
    memset(&lx, 0, sizeof lx);
    lx.state = LX_CODE;
    lx.sol = 1;
    struct cyc_occ occ;
    memset(&occ, 0, sizeof occ);
    occ.on_func = w->on_func;
    occ.ctx = w->ctx;
    struct cyc_emit em = { cyc_occ_emit, &occ, rel };
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int lineno = 1, rc = 0;
    while ((n = getline(&line, &cap, f)) >= 0) {
        rc = cyc_feed_line(&lx, &em, line, n, lineno++);
        if (rc)
            break;
    }
    if (rc == 0)
        rc = fin(f, line, open_path, 0);
    else
        (void)fin(f, line, open_path, 0);
    if (rc == 0 && lx.in_func)
        rc = cyc_close_func(&lx, &em);
    return rc;
}

static int cyc_on_path(const char *path, void *ctx)
{
    struct cyc_walk *w = ctx;
    if (cyc_excluded(path))
        return 0;
    w->files++;
    return cyc_scan_open(path, path, w);
}

static int cyc_on_walk_file(const char *path, void *ctx)
{
    struct cyc_walk *w = ctx;
    const char *rel = path;
    if (strncmp(path, w->root, w->root_len) == 0 && path[w->root_len] == '/')
        rel = path + w->root_len + 1;
    if (cyc_excluded(rel))
        return 0;
    w->files++;
    return cyc_scan_open(path, rel, w);
}

/* ── the baseline ────────────────────────────────────────────────────────
 * Exact-pin compare is the shared shrink-only ratchet helper in lib.c
 * (lint_base_*; contract in lintc.h). Keys are `path:function`, with the
 * lexer's `function#N` suffix for repeat definitions. */

static struct lint_base g_cyc_pins;

static int cyc_key(char *key, size_t cap, const char *path, const char *name)
{
    return ovf(snprintf(key, cap, "%s:%s", path, name), cap);
}

const char k_cyc_base_hdr[] =
    "# check-cyclomatic-complexity baseline — every function over the"
    " cyclomatic cap of 15,\n"
    "# pinned at its current M as path:function:M (a repeated definition in"
    " one file keys as\n"
    "# function#2, function#3, ... in scan order). GENERATED — never"
    " hand-edit; regenerate with:\n"
    "#   build/bin/z23-lint check-cyclomatic-complexity --write-baseline\n"
    "# Only-gets-simpler ratchet: a pin may only fall. A grown function, a"
    " pin whose function\n"
    "# no longer exists, or a pin whose function is now within the cap"
    " fails the gate.\n"
    "# A shrunk function still over the cap passes; --tighten-baseline"
    " lowers its pin.\n";

static const char k_cyc_tighten_cmd[] =
    "`z23-lint check-cyclomatic-complexity --tighten-baseline`";

/* --tighten-baseline: after the scan, lower each pin whose function shrank
 * but is still over the cap, delete each retired or stale pin, and rewrite
 * the baseline in place with its generated header. Counts go to out. A
 * second run finds nothing to change, so the file is byte-identical. */
static int cyc_tighten(const char *base_path, FILE *out)
{
    int lowered, deleted, kept;
    if (lint_base_tighten(&g_cyc_pins, CYC_MAX, &lowered, &deleted, &kept))
        return 2;
    if (lint_base_write(&g_cyc_pins, base_path, k_cyc_base_hdr))
        return 2;
    return fprintf(out, "check_cyclomatic_complexity: tightened %s — "
                   "lowered=%d deleted=%d kept=%d\n",
                   base_path, lowered, deleted, kept) < 0
               ? die("z23-lint: write failed\n", "")
               : 0;
}

/* ── the run ───────────────────────────────────────────────────────────── */

struct cyc_acc {
    FILE *out;
    const char *mode;
    int funcs, viol;
    int gt10, gt15, gt20;
    int hist[CYC_HIST_N];      /* counts at M = CYC_HIST_LO + index */
    int out_hist[CYC_HIST_N];  /* the same, outside sealed/custody paths */
    struct cyc_top_ent {
        char path[RS_PATH];
        char name[CYC_NAME];
        int m;
    } top[CYC_TOP];
};

static int cyc_note(struct cyc_acc *a, const char *fmt, const char *path,
                    const char *name, int line, int m, int extra)
{
    a->viol++;
    return fprintf(a->out, fmt, path, line, name, m, extra) < 0
               ? die("z23-lint: write failed\n", "")
               : 0;
}

static void cyc_top_feed(struct cyc_acc *a, const char *path,
                         const char *name, int m)
{
    int i = CYC_TOP - 1;
    if (a->top[i].m >= m && a->top[i].path[0] != '\0')
        return;
    while (i > 0 && (a->top[i - 1].path[0] == '\0' || a->top[i - 1].m < m)) {
        a->top[i] = a->top[i - 1];
        i--;
    }
    snprintf(a->top[i].path, sizeof a->top[i].path, "%s", path);
    snprintf(a->top[i].name, sizeof a->top[i].name, "%s", name);
    a->top[i].m = m;
}

/* The sealed and custody rooms: core/, contexts/wallet/, engine/reducer/. */
static int cyc_sealed_path(const char *p)
{
    return strncmp(p, "core/", 5) == 0
        || strncmp(p, "contexts/wallet/", 16) == 0
        || strncmp(p, "engine/reducer/", 15) == 0;
}

static void cyc_hist_feed(struct cyc_acc *a, const char *path, int m)
{
    if (m < CYC_HIST_LO || m >= CYC_HIST_LO + CYC_HIST_N)
        return;
    a->hist[m - CYC_HIST_LO]++;
    if (!cyc_sealed_path(path))
        a->out_hist[m - CYC_HIST_LO]++;
}

static int cyc_on_func(const char *path, const char *name, int line, int m,
                       void *ctx)
{
    struct cyc_acc *a = ctx;
    a->funcs++;
    if (m > 10)
        a->gt10++;
    if (m > CYC_MAX)
        a->gt15++;
    if (m > 20)
        a->gt20++;
    cyc_top_feed(a, path, name, m);
    cyc_hist_feed(a, path, m);
    char key[LB_KEY];
    if (cyc_key(key, sizeof key, path, name))
        return 2;
    int pinned = lint_base_observe(&g_cyc_pins, key, m) >= 0;
    if (m <= CYC_MAX)
        return 0;
    if (strcmp(a->mode, "FAIL") == 0)
        return cyc_note(a, "%s:%d: %s M=%d exceeds cap %d (FAIL mode: "
                           "baseline ignored)\n",
                        path, name, line, m, CYC_MAX);
    if (!pinned)
        return cyc_note(a, "%s:%d: %s M=%d exceeds cap %d and is not pinned "
                           "in the baseline\n",
                        path, name, line, m, CYC_MAX);
    return 0;
}

/* Dump the captured violation lines from hits to err under a one-line
 * summary plus the re-pin hint. Returns 0 in WARN mode, 1 otherwise, or a
 * die() rc on a write/read failure. */
static int cyc_dump_viol(const struct cyc_acc *a, FILE *hits,
                         const char *mode, FILE *err)
{
    if (fprintf(err, "[check-cyclomatic-complexity] %s — %d complexity "
                "violation(s) at cap %d (mode: %s)\n",
                strcmp(mode, "WARN") == 0 ? "WARN" : "FAIL",
                a->viol, CYC_MAX, mode) < 0)
        return die("z23-lint: write failed\n", "");
    if (fseek(hits, 0, SEEK_SET) != 0)
        return die("z23-lint: fseek failed\n", "");
    char buf[4096];
    size_t n;
    int wrc = 0;
    while ((n = fread(buf, 1, sizeof buf, hits)) > 0)
        if (fwrite(buf, 1, n, err) != n) {
            wrc = die("z23-lint: write failed\n", "");
            break;
        }
    if (wrc == 0 && ferror(hits))
        wrc = die("z23-lint: read failed\n", "");
    if (wrc == 0
        && fputs("  Fix: split the function under the cap. To re-pin at "
                 "the CURRENT M, regenerate the baseline:\n"
                 "  build/bin/z23-lint check-cyclomatic-complexity "
                 "--write-baseline\n"
                 "  (tools/lint/cyclomatic_complexity_baseline.txt — "
                 "shrink-only ratchet: a pin may never rise, and a\n"
                 "  function that got simpler must be re-pinned lower.)\n",
                 err) < 0)
        wrc = die("z23-lint: write failed\n", "");
    if (wrc)
        return wrc;
    return strcmp(mode, "WARN") == 0 ? 0 : 1;
}

/* One histogram row: the lead text, then "M=11: n  M=12: n ..." over the
 * CYC_HIST_N counts, and a newline. Returns nonzero on a write failure. */
static int cyc_hist_line(FILE *out, const char *lead, const int *h)
{
    if (fputs(lead, out) == EOF)
        return 1;
    for (int i = 0; i < CYC_HIST_N; i++)
        if (fprintf(out, "%sM=%d: %d", i ? "  " : "", CYC_HIST_LO + i,
                    h[i]) < 0)
            return 1;
    return fputc('\n', out) == EOF;
}

/* --report: distribution summary, the M=11..15 histogram (all paths, then
 * outside the sealed/custody rooms), and the top-M table. */
static int cyc_report(const struct cyc_acc *a, int files, FILE *out)
{
    int rc2 = fprintf(out, "check_cyclomatic_complexity report: %d "
                      "functions in %d files\n  M>10: %d  M>15: %d  "
                      "M>20: %d\n",
                      a->funcs, files, a->gt10, a->gt15, a->gt20) < 0;
    rc2 = rc2 || cyc_hist_line(out, "  ", a->hist);
    rc2 = rc2 || cyc_hist_line(out, "  outside sealed/custody: ",
                               a->out_hist);
    rc2 = rc2 || fprintf(out, "  top %d by M:\n", CYC_TOP) < 0;
    for (int i = 0; !rc2 && i < CYC_TOP && a->top[i].path[0]; i++)
        rc2 = fprintf(out, "    M=%d %s:%s\n", a->top[i].m, a->top[i].path,
                      a->top[i].name) < 0;
    return rc2 ? die("z23-lint: write failed\n", "") : 0;
}

/* The ratchet verdict over a completed scan: with tighten, rewrite the
 * baseline first (lower the shrunk pins, delete the retired ones), then
 * compare every pin. Returns the violation count, or -1 on failure. */
static int cyc_ratchet(const char *base_path, int tighten, FILE *hits,
                       FILE *out)
{
    if (tighten && cyc_tighten(base_path, out))
        return -1;
    return lint_base_finish(&g_cyc_pins, hits, out, CYC_MAX,
                            k_cyc_tighten_cmd);
}

/* cyc_path_form/cyc_repo bodies live in the shared narrowing hooks
 * (lint_narrow_hook.h): the repo-root-tolerant path form and the resolver
 * that refuses only absolute changed paths when the root is missing. */

static int cyc_source(const char *path)
{
    size_t n = strlen(path);
    if (n >= 4 && (strcmp(path + n - 4, ".def") == 0 ||
                   strcmp(path + n - 4, ".inc") == 0))
        return 1;
    return n >= 2 && path[n - 2] == '.' &&
           (path[n - 1] == 'c' || path[n - 1] == 'h');
}

static int cyc_changed_has(const struct lint_changed *ch, const char *repo,
                           const char *path)
{
    for (int i = 0; i < ch->n; i++)
        if (strcmp(lint_narrow_repo_form_opt(ch->path[i], repo), path) == 0)
            return 1;
    return 0;
}

struct cyc_selected {
    const struct lint_changed *ch;
    const char *repo;
    struct cyc_walk *walk;
    char last[RS_PATH];
};

static int cyc_selected_index(const char *path, int stage, void *vctx)
{
    struct cyc_selected *sel = vctx;
    (void)stage;
    if (!cyc_source(path) || !cyc_changed_has(sel->ch, sel->repo, path) ||
        strcmp(sel->last, path) == 0)
        return 0;
    int rc = cyc_on_path(path, sel->walk);
    if (rc == 0 &&
        ovf(snprintf(sel->last, sizeof sel->last, "%s", path), sizeof sel->last))
        return 2;
    return rc;
}

static int cyc_selected_file(const char *root, const char *path,
                             struct cyc_walk *w)
{
    char full[4096];
    struct stat st;
    if (path[0] == '/' || cyc_excluded(path))
        return 0;
    if (ovf(snprintf(full, sizeof full, "%s/%s", root, path), sizeof full))
        return die("z23-lint: path too long: %s\n", path);
    if (lstat(full, &st) != 0)
        return errno == ENOENT ? 0 : die("z23-lint: cannot stat %s\n", full);
    if (!S_ISREG(st.st_mode))
        return 0;
    w->files++;
    return cyc_scan_open(full, path, w);
}

static int cyc_scan_selected(const char *root, const struct lint_changed *ch,
                             const char *repo, struct cyc_walk *w)
{
    if (!root) {
        struct cyc_selected sel = { ch, repo, w, {0} };
        char bad[8] = {0};
        if (lint_git_index_foreach(cyc_selected_index, &sel, bad) != 0)
            return die("z23-lint: cannot read Git index for complexity scan\n", "");
        return 0;
    }
    int rc = 0;
    for (int i = 0; rc == 0 && i < ch->n; i++) {
        const char *path = lint_narrow_repo_form_opt(ch->path[i], repo);
        if (cyc_source(path))
            rc = cyc_selected_file(root, path, w);
    }
    return rc;
}

/* The pin rows carry their key first (struct lb_row), so the shared filter
 * compacts whole rows in place. The repo root routes through file scope
 * because the shared match callback only sees one path at a time. */
static const char *g_cyc_narrow_repo;

static int cyc_key_match(const char *key, const char *path)
{
    path = lint_narrow_repo_form_opt(path, g_cyc_narrow_repo);
    size_t n = strlen(path);
    return strncmp(key, path, n) == 0 && key[n] == ':';
}

static void cyc_base_narrow(const struct lint_changed *ch, const char *repo)
{
    g_cyc_narrow_repo = repo;
    g_cyc_pins.n = lint_narrow_filter_keys((const char *const *)ch->path, ch->n,
                                           (const char **)g_cyc_pins.row,
                                           g_cyc_pins.n,
                                           (int)sizeof g_cyc_pins.row[0],
                                           cyc_key_match);
    g_cyc_narrow_repo = NULL;
}

/* The narrowing-hook descriptor: the repo-root-tolerant form and the
 * resolver that refuses only absolute changed paths when the root is
 * missing; everything else is the shared lint_narrow_ok body. */
static const struct lint_narrow_gate k_cyc_narrow_gate = {
    "check-cyclomatic-complexity", NULL, lint_narrow_repo_form_opt, NULL,
    lint_narrow_repo_opt, NULL, 0
};

int cyc_narrow_ok(const struct lint_changed *ch, const char *baseline)
{
    return lint_narrow_ok(ch, baseline, &k_cyc_narrow_gate);
}

struct cyc_eval {
    const char *root, *base_path, *mode, *repo;
    const struct lint_changed *changed;
    struct cyc_acc acc;
    struct cyc_walk walk;
};

static int cyc_measure(struct cyc_eval *e, int report, int tighten, FILE *hits,
                       FILE *out)
{
    int rc;
    if (e->changed)
        rc = cyc_scan_selected(e->root, e->changed, e->repo, &e->walk);
    else if (e->root)
        rc = walk_src(e->root, 3, cyc_on_walk_file, &e->walk);
    else
        rc = each_zpath(k_cyc_ls, cyc_on_path, &e->walk);
    if (e->changed && rc == 0 && lint_examined_print(e->walk.files, 0) < 0)
        rc = 2;
    if (rc == 0 && strcmp(e->mode, "FAIL") != 0 && !report) {
        int cv = cyc_ratchet(e->base_path, tighten, hits, out);
        if (cv < 0)
            rc = 2;
        else
            e->acc.viol += cv;
    }
    return rc;
}

static int cyc_finish(struct cyc_eval *e, int report, FILE *hits, FILE *out,
                      FILE *err)
{
    if (report) {
        int rc = cyc_report(&e->acc, e->walk.files, out);
        fclose(hits);
        return rc;
    }
    if (e->acc.viol) {
        int rc = cyc_dump_viol(&e->acc, hits, e->mode, err);
        fclose(hits);
        return rc;
    }
    if (fprintf(out, "check_cyclomatic_complexity: OK — %d functions "
                "scanned in %d files, %d baseline pin(s) exact at cap "
                "%d (mode: %s)\n",
                e->acc.funcs, e->walk.files, g_cyc_pins.n, CYC_MAX, e->mode) < 0) {
        fclose(hits);
        return die("z23-lint: write failed\n", "");
    }
    fclose(hits);
    return 0;
}

int cyc_check_with_changed(const char *root, const char *base_path,
                           const char *mode, int report, int tighten, FILE *out,
                           FILE *err, const struct lint_changed *changed)
{
    if (changed && (report || tighten))
        return 2;
    char repo_buf[4096];
    const char *repo = NULL;
    if (changed && lint_narrow_repo_opt(changed, repo_buf, &repo) != 0)
        return 2;
    if (!report && lint_base_load(&g_cyc_pins, base_path, err))
        return 2;
    if (changed && !report)
        cyc_base_narrow(changed, repo);
    FILE *hits = lintc_tmpfile();
    if (!hits)
        return die("z23-lint: tmpfile failed\n", "");
    struct cyc_eval e = {
        .root = root, .base_path = base_path, .mode = mode, .repo = repo,
        .changed = changed, .acc = { .out = hits, .mode = mode }
    };
    e.walk = (struct cyc_walk) {
        root, root ? strlen(root) : 0, cyc_on_func, &e.acc, 0
    };
    int rc = cyc_measure(&e, report, tighten, hits, out);
    if (rc) {
        fclose(hits);
        return rc;
    }
    return cyc_finish(&e, report, hits, out, err);
}

int cyc_check(const char *root, const char *base_path, const char *mode,
              int report, int tighten, FILE *out, FILE *err)
{
    return cyc_check_with_changed(root, base_path, mode, report, tighten, out,
                                  err, NULL);
}

static int cyc_mode_valid(const char *m)
{
    return strcmp(m, "WARN") == 0 || strcmp(m, "RATCHET") == 0
        || strcmp(m, "FAIL") == 0;
}

/* --write-baseline: regenerate the baseline from the current scan. Exact
 * path:function:M pins for every over-cap function, sorted; deterministic
 * for a fixed tree. This is the ratchet-upkeep command named in the gate's
 * failure hint — it writes whatever the tree measures TODAY, so raising a
 * pin is possible; review the diff like any baseline change. */
static int cyc_collect_pin(const char *path, const char *name, int line,
                           int m, void *ctx)
{
    int *funcs = ctx;
    (void)line;
    (*funcs)++;
    if (m <= CYC_MAX)
        return 0;
    char key[LB_KEY];
    if (cyc_key(key, sizeof key, path, name))
        return 2;
    return lint_base_pin(&g_cyc_pins, key, m);
}

int cyc_write_baseline(const char *root, const char *base_path)
{
    g_cyc_pins.n = 0;
    int funcs = 0;
    struct cyc_walk w = {
        root, root ? strlen(root) : 0, cyc_collect_pin, &funcs, 0
    };
    int rc;
    if (root)
        rc = walk_src(root, 3, cyc_on_walk_file, &w);
    else
        rc = each_zpath(k_cyc_ls, cyc_on_path, &w);
    if (rc)
        return rc;
    if (lint_base_write(&g_cyc_pins, base_path, k_cyc_base_hdr))
        return 2;
    return printf("check_cyclomatic_complexity: wrote %d pin(s) to %s "
                  "(%d functions scanned in %d files)\n",
                  g_cyc_pins.n, base_path, funcs, w.files) < 0
               ? die("z23-lint: write failed\n", "")
               : 0;
}

/* At most one of --report, --write-baseline and --tighten-baseline. */
static int cyc_args(int argc, char **argv, int *report, int *write_base,
                    int *tighten)
{
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--report") == 0)
            *report = 1;
        else if (strcmp(argv[i], "--write-baseline") == 0)
            *write_base = 1;
        else if (strcmp(argv[i], "--tighten-baseline") == 0)
            *tighten = 1;
        else
            return 1;
    }
    return *report + *write_base + *tighten > 1;
}

static int cyc_cli_validate(int argc, char **argv, struct lint_changed *changed,
                            int *report, int *write_base, int *tighten,
                            const char **mode)
{
    if (cyc_args(argc, argv, report, write_base, tighten)) {
        lint_changed_free(changed);
        return die("usage: z23-lint check-cyclomatic-complexity "
                   "[--report | --write-baseline | --tighten-baseline]\n", "");
    }
    *mode = env_or("ZCL_LINT_MODE", "RATCHET");
    if (!cyc_mode_valid(*mode)) {
        lint_changed_free(changed);
        return die("z23-lint: ZCL_LINT_MODE must be WARN, RATCHET, or FAIL\n", "");
    }
    if (*tighten && strcmp(*mode, "RATCHET") != 0) {
        lint_changed_free(changed);
        return die("z23-lint: --tighten-baseline needs ZCL_LINT_MODE=RATCHET\n", "");
    }
    if (changed->active && (*report || *write_base || *tighten)) {
        fputs("check-cyclomatic-complexity: --changed-files cannot be used "
              "with --report or baseline updates\n", stderr);
        lint_changed_free(changed);
        return 2;
    }
    return 0;
}

int check_cyclomatic_complexity_run(int argc, char **argv)
{
    struct lint_changed changed;
    if (lint_changed_bind(&argc, &argv, &changed) != 0)
        return 2;
    int report = 0, write_base = 0, tighten = 0;
    const char *mode = NULL;
    if (cyc_cli_validate(argc, argv, &changed, &report, &write_base, &tighten,
                         &mode) != 0)
        return 2;
    const char *root = getenv("ZCL_CYCLOMATIC_ROOT");
    if (root && !root[0])
        root = NULL;
    const char *base = getenv("ZCL_CYCLOMATIC_BASELINE");
    char base_buf[4096];
    if (!base || !base[0]) {
        if (root) {
            if (ovf(snprintf(base_buf, sizeof base_buf, "%s/%s", root,
                             k_cyc_base_rel), sizeof base_buf)) {
                lint_changed_free(&changed);
                return 2;
            }
            base = base_buf;
        } else {
            base = k_cyc_base_rel;
        }
    }
    if (write_base) {
        lint_changed_free(&changed);
        return cyc_write_baseline(root, base);
    }
    const struct lint_changed *narrow = cyc_narrow_ok(&changed, base)
                                      ? &changed : NULL;
    int rc = cyc_check_with_changed(root, base, mode, report, tighten, stdout,
                                    stderr, narrow);
    lint_changed_free(&changed);
    return rc;
}
