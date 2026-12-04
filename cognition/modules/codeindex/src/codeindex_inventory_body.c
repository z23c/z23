/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Derive include edges, normalized function bodies, and test roots. */

#include "codeindex_inventory_internal.h"

#include "base/checked.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool inv_ident_start(unsigned char c)
{
    return isalpha(c) || c == '_';
}

static bool inv_ident_char(unsigned char c)
{
    return isalnum(c) || c == '_';
}

/* Advances past spaces and tabs, staying inside [p, end). */
static size_t inv_skip_blanks(const char *src, size_t p, size_t end)
{
    while (p < end && (src[p] == ' ' || src[p] == '\t')) p++;
    return p;
}

/* Advances past isspace() bytes, staying inside [p, end). */
static size_t inv_skip_space(const char *clean, size_t p, size_t end)
{
    while (p < end && isspace((unsigned char)clean[p])) p++;
    return p;
}

static bool inv_include_push(struct inv_scan *s, int file_index, int line,
                             const char *token, size_t len)
{
    if (len == 0 || len >= sizeof(s->includes[0].token)) return true;
    if (s->include_count == s->include_cap) {
        int cap = s->include_cap ? s->include_cap * 2 : 4096;
        void *p = zcl_realloc(s->includes, (size_t)cap * sizeof(*s->includes),
                              "ci_inventory_includes");
        if (!p) return false;
        s->includes = p;
        s->include_cap = cap;
    }
    struct inv_include *row = &s->includes[s->include_count++];
    memset(row, 0, sizeof(*row));
    memcpy(row->token, token, len);
    row->token[len] = '\0';
    row->file_index = file_index;
    row->line = line;
    row->resolved_cap = -2;
    return true;
}

/* Closing delimiter for a `"` or `<` include operand at p, or 0 for neither. */
static char inv_include_delim(const char *src, size_t p, size_t end)
{
    if (p < end && src[p] == '"') return '"';
    if (p < end && src[p] == '<') return '>';
    return 0;
}

/* Parses the line [i, end) as `#include "x"` or `#include <x>` and records the
 * operand. Returns false only when inv_include_push fails. */
static bool inv_include_line(struct inv_scan *s, int file_index, int line,
                             const char *src, size_t i, size_t end)
{
    size_t p = inv_skip_blanks(src, i, end);
    if (p >= end || src[p] != '#') return true;
    p = inv_skip_blanks(src, p + 1, end);
    static const char word[] = "include";
    if (p + sizeof(word) - 1 > end ||
        memcmp(src + p, word, sizeof(word) - 1) != 0)
        return true;
    p = inv_skip_blanks(src, p + sizeof(word) - 1, end);
    char close = inv_include_delim(src, p, end);
    if (!close) return true;
    size_t start = ++p;
    while (p < end && src[p] != close) p++;
    if (p < end && !inv_include_push(s, file_index, line,
                                     src + start, p - start))
        return false;
    return true;
}

static void inv_scan_includes(struct inv_scan *s, int file_index,
                              const char *src, size_t len)
{
    int line = 1;
    size_t i = 0;
    while (i < len) {
        size_t end = i;
        while (end < len && src[end] != '\n') end++;
        if (!inv_include_line(s, file_index, line, src, i, end)) {
            s->failed = true;
            return;
        }
        i = end < len ? end + 1 : end;
        line++;
    }
}

/* Byte that replaces a blanked position: newlines survive, all else is a space. */
static char inv_blank_byte(char c)
{
    return c == '\n' ? '\n' : ' ';
}

/* True when src[i] == a and src[i + 1] == b, both inside the buffer. */
static bool inv_pair_at(const char *src, size_t len, size_t i, char a, char b)
{
    return i + 1 < len && src[i] == a && src[i + 1] == b;
}

enum inv_clean_state {
    INV_CLEAN_NORMAL,
    INV_CLEAN_LINE_COMMENT,
    INV_CLEAN_BLOCK_COMMENT,
    INV_CLEAN_STRING,
    INV_CLEAN_CHARACTER
};

/* Blanks one byte inside a string or character literal (an escaped byte
 * included) and returns the state that follows it. */
static enum inv_clean_state inv_clean_literal(const char *src, size_t len,
                                              char *out, size_t *i,
                                              enum inv_clean_state state)
{
    char c = src[*i];
    out[*i] = inv_blank_byte(c);
    if (c == '\\' && *i + 1 < len) {
        (*i)++;
        out[*i] = inv_blank_byte(src[*i]);
        return state;
    }
    if ((state == INV_CLEAN_STRING && c == '"') ||
        (state == INV_CLEAN_CHARACTER && c == '\''))
        return INV_CLEAN_NORMAL;
    return state;
}

/* Build a same-length structural buffer. Comments and literal interiors are
 * blank; the opening byte of a string/character literal is retained as @/$ so
 * the body fingerprint can bind the exact literal from the original bytes
 * without letting braces or comment markers inside it perturb structure. */
static char *inv_clean_source(const char *src, size_t len)
{
    char *out = zcl_malloc(len ? len : 1, "ci_inventory_clean");
    if (!out) return NULL;
    enum inv_clean_state state = INV_CLEAN_NORMAL;
    for (size_t i = 0; i < len; i++) {
        char c = src[i];
        if (state == INV_CLEAN_NORMAL) {
            if (inv_pair_at(src, len, i, '/', '/')) {
                out[i] = ' '; out[++i] = ' '; state = INV_CLEAN_LINE_COMMENT;
            } else if (inv_pair_at(src, len, i, '/', '*')) {
                out[i] = ' '; out[++i] = ' '; state = INV_CLEAN_BLOCK_COMMENT;
            } else if (c == '"') {
                out[i] = '@'; state = INV_CLEAN_STRING;
            } else if (c == '\'') {
                out[i] = '$'; state = INV_CLEAN_CHARACTER;
            } else {
                out[i] = c;
            }
        } else if (state == INV_CLEAN_LINE_COMMENT) {
            out[i] = inv_blank_byte(c);
            if (c == '\n') state = INV_CLEAN_NORMAL;
        } else if (state == INV_CLEAN_BLOCK_COMMENT) {
            if (inv_pair_at(src, len, i, '*', '/')) {
                out[i] = ' '; out[++i] = ' '; state = INV_CLEAN_NORMAL;
            } else out[i] = inv_blank_byte(c);
        } else {
            state = inv_clean_literal(src, len, out, &i, state);
        }
    }
    return out;
}

static bool inv_keyword(const char *token, size_t len)
{
    if (len < 2 || len > 8) return false;
    static const char *const words[] = {
        "if", "else", "for", "while", "do", "switch", "case", "default",
        "return", "break", "continue", "goto", "sizeof", "alignof",
        "static", "extern", "const", "volatile", "restrict", "inline",
        "void", "char", "short", "int", "long", "float", "double",
        "signed", "unsigned", "struct", "union", "enum", "typedef",
        "bool", "true", "false", "NULL", "_Atomic", "_Bool", NULL
    };
    for (size_t i = 0; words[i]; i++)
        if (token[0] == words[i][0] && strcmp(token, words[i]) == 0) return true;
    return false;
}

struct inv_sha_buf {
    struct sha3_256_ctx ctx;
    unsigned char buf[512];
    size_t used;
};

static void inv_sha_buf_init(struct inv_sha_buf *b, const char *domain,
                             size_t domain_size)
{
    sha3_256_init(&b->ctx);
    b->used = 0;
    sha3_256_write(&b->ctx, (const unsigned char *)domain, domain_size);
    static const unsigned char sep = 0;
    sha3_256_write(&b->ctx, &sep, 1);
}

static void inv_sha_buf_write(struct inv_sha_buf *b, const char *data,
                              size_t len)
{
    if (len > sizeof(b->buf) - b->used) {
        if (b->used) {
            sha3_256_write(&b->ctx, b->buf, b->used);
            b->used = 0;
        }
        if (len >= sizeof(b->buf)) {
            sha3_256_write(&b->ctx, (const unsigned char *)data, len);
            return;
        }
    }
    memcpy(b->buf + b->used, data, len);
    b->used += len;
}

static void inv_sha_buf_finish(struct inv_sha_buf *b, uint8_t out[32])
{
    if (b->used) sha3_256_write(&b->ctx, b->buf, b->used);
    sha3_256_finalize(&b->ctx, out);
}

static size_t inv_literal_end(const char *src, size_t len, size_t start,
                              char quote)
{
    size_t i = start + 1;
    while (i < len) {
        if (src[i] == '\\' && i + 1 < len) { i += 2; continue; }
        if (src[i] == quote) return i + 1;
        i++;
    }
    return len;
}

static bool inv_constant_tokens(char tokens[64][32], int count,
                                char value[16])
{
    int i = 0;
    while (i + 4 < count && strcmp(tokens[i], "(") == 0 &&
           strcmp(tokens[i + 1], "void") == 0 &&
           strcmp(tokens[i + 2], ")") == 0 &&
           strcmp(tokens[i + 4], ";") == 0) {
        i += 5;
    }
    if (i + 2 != count - 1 || strcmp(tokens[i], "return") != 0 ||
        strcmp(tokens[i + 2], ";") != 0)
        return false;
    const char *v = tokens[i + 1];
    if (strcmp(v, "true") != 0 && strcmp(v, "false") != 0 &&
        strcmp(v, "0") != 0 && strcmp(v, "1") != 0 &&
        strcmp(v, "NULL") != 0)
        return false;
    inv_cpy(value, 16, v);
    return true;
}

/* One normalized token: its exact text, its shape label, their byte counts,
 * and the index of the byte that follows the token. */
struct inv_fp_token {
    char exact[160];
    char shape[32];
    size_t exact_len;
    size_t shape_len;
    size_t next;
};

/* Stores `len` bytes from `from` as the exact text, clipped to the buffer. */
static void inv_token_text(struct inv_fp_token *t, const char *from, size_t len)
{
    if (len >= sizeof(t->exact)) len = sizeof(t->exact) - 1;
    memcpy(t->exact, from, len);
    t->exact[len] = '\0';
    t->exact_len = len;
}

static void inv_token_shape(struct inv_fp_token *t, const char *from, size_t len)
{
    if (len >= sizeof(t->shape)) len = sizeof(t->shape) - 1;
    memcpy(t->shape, from, len);
    t->shape[len] = '\0';
    t->shape_len = len;
}

static void inv_literal_token(struct inv_fp_token *t, const char *src,
                              size_t end, size_t i, char c)
{
    char quote = c == '@' ? '"' : '\'';
    t->next = inv_literal_end(src, end, i, quote);
    inv_token_text(t, src + i, t->next - i);
    inv_token_shape(t, c == '@' ? "STR" : "CHR", 3);
}

/* True when the identifier at i follows `.` or `->` within [start, i). */
static bool inv_member_before(const char *clean, size_t start, size_t i)
{
    size_t back = i;
    while (back > start && isspace((unsigned char)clean[back - 1])) back--;
    if (back > start && clean[back - 1] == '.') return true;
    return back > start + 1 && clean[back - 1] == '>' && clean[back - 2] == '-';
}

/* Shape label of a non-keyword identifier at i that ends at `next`. */
static const char *inv_ident_shape(const char *clean, size_t start,
                                   size_t end, size_t i, size_t next,
                                   size_t *out_len)
{
    size_t look = inv_skip_space(clean, next, end);
    if (look < end && clean[look] == '(') { *out_len = 4; return "CALL"; }
    if (inv_member_before(clean, start, i)) { *out_len = 6; return "MEMBER"; }
    *out_len = 2;
    return "ID";
}

static void inv_ident_token(struct inv_fp_token *t, const char *clean,
                            size_t start, size_t end, size_t i)
{
    size_t next = i + 1;
    while (next < end && inv_ident_char((unsigned char)clean[next])) next++;
    t->next = next;
    inv_token_text(t, clean + i, next - i);
    if (inv_keyword(t->exact, t->exact_len)) {
        inv_token_shape(t, t->exact, t->exact_len);
    } else {
        size_t slen = 0;
        const char *sh = inv_ident_shape(clean, start, end, i, next, &slen);
        inv_token_shape(t, sh, slen);
    }
}

static void inv_number_token(struct inv_fp_token *t, const char *clean,
                             size_t end, size_t i)
{
    size_t next = i + 1;
    while (next < end &&
           (isalnum((unsigned char)clean[next]) || clean[next] == '.' ||
            clean[next] == '\'' || clean[next] == '_')) next++;
    t->next = next;
    inv_token_text(t, clean + i, next - i);
    inv_token_shape(t, "NUM", 3);
}

/* True when `a` and `b` form one of the two-byte operators. */
static bool inv_is_pair_op(char a, char b)
{
    if (b != '=' && b != a && !(a == '-' && b == '>')) return false;
    static const char *const pairs[] = {
        "==", "!=", "<=", ">=", "++", "--", "->", "&&", "||",
        "<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
        "^=", "::", NULL
    };
    for (size_t p = 0; pairs[p]; p++)
        if (pairs[p][0] == a && pairs[p][1] == b) return true;
    return false;
}

static void inv_punct_token(struct inv_fp_token *t, const char *clean,
                            size_t end, size_t i)
{
    char c = clean[i];
    t->exact[0] = c;
    t->exact[1] = '\0';
    t->exact_len = 1;
    t->next = i + 1;
    if (t->next < end && inv_is_pair_op(c, clean[t->next])) {
        t->exact[1] = clean[t->next];
        t->exact[2] = '\0';
        t->exact_len = 2;
        t->next++;
    }
    inv_token_shape(t, t->exact, t->exact_len);
}

/* Classifies the non-space token that starts at clean[i]. */
static void inv_next_token(struct inv_fp_token *t, const char *src,
                           const char *clean, size_t start, size_t end,
                           size_t i)
{
    unsigned char c = (unsigned char)clean[i];
    if (c == '@' || c == '$') inv_literal_token(t, src, end, i, (char)c);
    else if (inv_ident_start(c)) inv_ident_token(t, clean, start, end, i);
    else if (isdigit(c)) inv_number_token(t, clean, end, i);
    else inv_punct_token(t, clean, end, i);
}

static void inv_body_fingerprints(const char *src, const char *clean,
                                  size_t start, size_t end,
                                  struct inv_body *body)
{
    struct inv_sha_buf exact, shape;
    static const char exact_domain[] = "zcl.code_body.normalized.v1";
    static const char shape_domain[] = "zcl.code_body.alpha_shape.v1";
    inv_sha_buf_init(&exact, exact_domain, sizeof(exact_domain));
    inv_sha_buf_init(&shape, shape_domain, sizeof(shape_domain));
    char small[64][32];
    int small_count = 0;
    int tokens = 0;
    size_t i = start;
    while (i < end) {
        if (isspace((unsigned char)clean[i])) { i++; continue; }
        struct inv_fp_token tok;
        inv_next_token(&tok, src, clean, start, end, i);
        /* Token builders terminate both buffers; include that separator
         * in the write without changing the fingerprint byte stream. */
        inv_sha_buf_write(&exact, tok.exact, tok.exact_len + 1);
        inv_sha_buf_write(&shape, tok.shape, tok.shape_len + 1);
        if (small_count < 64) inv_cpy(small[small_count++], 32, tok.exact);
        tokens++;
        i = tok.next;
    }
    inv_sha_buf_finish(&exact, body->exact_sha3);
    inv_sha_buf_finish(&shape, body->shape_sha3);
    body->token_count = tokens;
    body->constant_return = tokens == small_count &&
        inv_constant_tokens(small, small_count, body->constant_value);
}

/* True when clean[i] is a lone assignment '=' (not part of ==, !=, <=, >=). */
static bool inv_lone_eq(const char *clean, size_t start, size_t end, size_t i)
{
    char before = i > start ? clean[i - 1] : 0;
    char after = i + 1 < end ? clean[i + 1] : 0;
    return before != '=' && before != '!' && before != '<' && before != '>' &&
           after != '=';
}

static bool inv_has_top_eq(const char *clean, size_t start, size_t end)
{
    int paren = 0, bracket = 0;
    for (size_t i = start; i < end; i++) {
        if (clean[i] == '(') paren++;
        else if (clean[i] == ')' && paren > 0) paren--;
        else if (clean[i] == '[') bracket++;
        else if (clean[i] == ']' && bracket > 0) bracket--;
        else if (clean[i] == '=' && paren == 0 && bracket == 0 &&
                 inv_lone_eq(clean, start, end, i))
            return true;
    }
    return false;
}

/* True when the declaration starting at `start` opens with a typedef, struct,
 * union or enum keyword. */
static bool inv_tagged_decl(const char *clean, size_t start, size_t end)
{
    char first[32] = "";
    if (inv_ident_start((unsigned char)clean[start])) {
        size_t e = start + 1;
        while (e < end && inv_ident_char((unsigned char)clean[e])) e++;
        size_t n = e - start < sizeof(first) - 1 ? e - start : sizeof(first) - 1;
        memcpy(first, clean + start, n); first[n] = '\0';
    }
    return strcmp(first, "typedef") == 0 || strcmp(first, "struct") == 0 ||
           strcmp(first, "union") == 0 || strcmp(first, "enum") == 0;
}

/* Locates the identifier directly before the first '(' in [start, end) and
 * sets *name_start and *name_end to its span. False when there is no '(' or
 * no identifier directly before it. */
static bool inv_call_name_span(const char *clean, size_t start, size_t end,
                               size_t *name_start, size_t *name_end)
{
    size_t lp = start;
    while (lp < end && clean[lp] != '(') lp++;
    if (lp == end) return false;
    size_t p = lp;
    while (p > start && isspace((unsigned char)clean[p - 1])) p--;
    *name_end = p;
    while (p > start && inv_ident_char((unsigned char)clean[p - 1])) p--;
    if (p == *name_end || !inv_ident_start((unsigned char)clean[p])) return false;
    *name_start = p;
    return true;
}

/* True when the tag-led declaration [start, name) names a return type before
 * its function name, as in `enum clips_error f(...) {`. A tag followed by no
 * further identifier, as in `struct __attribute__((x)) S {`, is a tag
 * definition, and typedef never introduces a function body. */
static bool inv_tag_return_type(const char *clean, size_t start, size_t name)
{
    int words = 0;
    size_t i = start;
    while (i < name) {
        if (!inv_ident_start((unsigned char)clean[i])) { i++; continue; }
        size_t e = i;
        while (e < name && inv_ident_char((unsigned char)clean[e])) e++;
        if (words == 0 && e - i == 7 && memcmp(clean + i, "typedef", 7) == 0)
            return false;
        words++;
        i = e;
    }
    return words >= 2;
}

/* Sets *tag_led when the accepted declaration is tag-led (`enum e f(...)`). */
static bool inv_function_name(const char *clean, size_t start, size_t end,
                              char name[128], bool *tag_led)
{
    *tag_led = false;
    start = inv_skip_space(clean, start, end);
    if (start == end || inv_has_top_eq(clean, start, end)) return false;
    size_t p = 0, name_end = 0;
    if (!inv_call_name_span(clean, start, end, &p, &name_end)) return false;
    *tag_led = inv_tagged_decl(clean, start, end);
    if (*tag_led && !inv_tag_return_type(clean, start, p)) return false;
    size_t before = inv_skip_space(clean, start, p);
    if (before == p) return false; /* macro invocation, no return type */
    size_t n = name_end - p;
    if (n >= 128) n = 127;
    memcpy(name, clean + p, n); name[n] = '\0';
    return true;
}

static bool inv_macro_invocation_segment(const char *clean, size_t start,
                                         size_t end)
{
    while (start < end && isspace((unsigned char)clean[start])) start++;
    if (start == end || !inv_ident_start((unsigned char)clean[start]))
        return false;
    bool has_upper = false;
    size_t p = start;
    while (p < end && inv_ident_char((unsigned char)clean[p])) {
        unsigned char c = (unsigned char)clean[p];
        if (isupper(c)) has_upper = true;
        else if (islower(c)) return false;
        p++;
    }
    while (p < end && isspace((unsigned char)clean[p])) p++;
    return has_upper && p < end && clean[p] == '(';
}

/* Sorted index over ONE file's symbol occurrences, keyed by (name,
 * def_path), so inv_body_push recovers a function body's preprocessor guard
 * in O(log n + matches) instead of rescanning `s->occurrences`.
 *
 * A per-file index suffices: occurrences from other files never match
 * (`occ->file_index != file_index`), and inv_scan_all appends a file's
 * occurrences as one contiguous tail run immediately before scanning that
 * file's bodies. Build it once per file, right before those bodies. */
struct inv_guard_key {
    const char *name;
    const char *def_path;
    const char *guard;
    int def_line;
    int order; /* Position among this file's occurrences in the original
                * (ci_scan_text emission) order.  The original loop keeps
                * overwriting the guard on `def_line >= best_line`, so on a
                * def_line tie the LAST-emitted occurrence wins; sorting with
                * `order` as the final tie-break, and reading the last
                * matching entry in sorted order, reproduces that exactly. */
};

static int inv_guard_key_cmp(const void *a, const void *b)
{
    const struct inv_guard_key *x = a, *y = b;
    int c = strcmp(x->name, y->name);
    if (c) return c;
    c = strcmp(x->def_path, y->def_path);
    if (c) return c;
    return (x->order > y->order) - (x->order < y->order);
}

/* Lower-bound: first index whose (name, def_path) is not less than the
 * given pair. */
static int inv_guard_key_lower(const struct inv_guard_key *keys, int count,
                               const char *name, const char *def_path)
{
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        int c = strcmp(keys[mid].name, name);
        if (!c) c = strcmp(keys[mid].def_path, def_path);
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* Builds the guard-lookup index for the file whose occurrences form the
 * (already-appended) tail of `s->occurrences`. `*out_keys`/`*out_count` are
 * always set (possibly to NULL/0 for a file with no occurrences); the
 * caller owns `*out_keys` and must free() it. Returns false only on
 * allocation/overflow failure. */
static bool inv_guard_index_build(struct inv_scan *s, int file_index,
                                  struct inv_guard_key **out_keys,
                                  int *out_count)
{
    *out_keys = NULL;
    *out_count = 0;
    int end = s->occurrence_count;
    int start = end;
    while (start > 0 && s->occurrences[start - 1].file_index == file_index)
        start--;
    int n = end - start;
    if (n == 0) return true;
    size_t bytes;
    if (!zcl_size_mul((size_t)n, sizeof(struct inv_guard_key), &bytes))
        LOG_FAIL("codeindex.inventory",
                 "There are too many conditional definitions to analyze this file. Try a smaller source file.");
    struct inv_guard_key *keys =
        zcl_malloc(bytes, "ci_inventory_body_guard_index");
    if (!keys) return false;
    int k = 0;
    for (int i = start; i < end; i++) {
        const struct inv_symbol_occurrence *occ = &s->occurrences[i];
        /* def_line <= 0 can never satisfy the original loop's guard, so
         * dropping it here changes nothing but the index size. */
        if (occ->symbol.def_line <= 0) continue;
        keys[k].name = occ->symbol.name;
        keys[k].def_path = occ->symbol.def_path;
        keys[k].guard = occ->symbol.guard;
        keys[k].def_line = occ->symbol.def_line;
        keys[k].order = k;
        k++;
    }
    qsort(keys, (size_t)k, sizeof(*keys), inv_guard_key_cmp);
    *out_keys = keys;
    *out_count = k;
    return true;
}

static bool inv_body_push(struct inv_scan *s, int file_index, const char *src,
                          const char *clean, const char *name,
                          size_t open, size_t close,
                          int open_line, int close_line,
                          const struct inv_guard_key *guard_keys,
                          int guard_key_count)
{
    if (s->body_count == s->body_cap) {
        int cap = s->body_cap ? s->body_cap * 2 : 2048;
        void *p = zcl_realloc(s->bodies, (size_t)cap * sizeof(*s->bodies),
                              "ci_inventory_bodies");
        if (!p) return false;
        s->bodies = p;
        s->body_cap = cap;
    }
    struct inv_body *body = &s->bodies[s->body_count++];
    memset(body, 0, sizeof(*body));
    inv_cpy(body->name, sizeof(body->name), name);
    inv_cpy(body->path, sizeof(body->path), s->paths[file_index].path);
    body->file_index = file_index;
    body->line = open_line;
    body->end_line = close_line;
    int best_line = 0;
    int at = inv_guard_key_lower(guard_keys, guard_key_count, name,
                                 body->path);
    for (; at < guard_key_count && strcmp(guard_keys[at].name, name) == 0 &&
           strcmp(guard_keys[at].def_path, body->path) == 0; at++) {
        const struct inv_guard_key *k = &guard_keys[at];
        if (k->def_line > body->line || k->def_line < best_line)
            continue;
        best_line = k->def_line;
        inv_cpy(body->preprocessor_guard, sizeof(body->preprocessor_guard),
                k->guard);
    }
    inv_body_fingerprints(src, clean, open + 1, close, body);
    return true;
}

/* Blanks every preprocessor directive line in `clean`, including the
 * backslash-continued lines that follow it, so directive text never forms a
 * function body. Preprocessor rows are declaration data, never bodies. */
static void inv_blank_directives(const char *src, size_t len, char *clean)
{
    size_t line_start = 0;
    bool directive_continues = false;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && src[i] != '\n') continue;
        size_t p = inv_skip_blanks(src, line_start, i);
        bool directive = directive_continues || (p < i && src[p] == '#');
        size_t tail = i;
        while (tail > line_start &&
               (src[tail - 1] == ' ' || src[tail - 1] == '\t' ||
                src[tail - 1] == '\r')) tail--;
        directive_continues = directive && tail > line_start &&
                              src[tail - 1] == '\\';
        if (directive)
            for (size_t j = line_start; j < i; j++) clean[j] = ' ';
        line_start = i + 1;
    }
}

/* Brace/paren walk state over one file's cleaned source. */
struct inv_body_walk {
    size_t segment;   /* start of the current top-level segment */
    size_t open;      /* index of the '{' that opened the active body */
    int open_line;    /* 1-based line of that '{' */
    int brace;        /* brace depth; 0 means outside every body */
    int paren;        /* paren depth */
    char active[128]; /* name of the function being walked, "" when none */
    bool active_tag_led; /* the active body was found through the tag path */
};

/* True when the newline at clean[i] ends a top-level macro invocation line. */
static bool inv_macro_line_at(const struct inv_body_walk *w, const char *clean,
                              size_t i)
{
    return clean[i] == '\n' && w->brace == 0 && w->paren == 0 &&
           inv_macro_invocation_segment(clean, w->segment, i);
}

/* Handles clean[i] while outside every body: a '{' outside parens opens one
 * whose name comes from the segment before it. */
static void inv_walk_outside(struct inv_body_walk *w, const char *clean,
                             size_t i, int cur_line)
{
    char c = clean[i];
    /* Both segment consumers skip leading whitespace. Drop it as we walk
     * so each newline cannot rescan an accumulating blanked preamble. */
    if (i == w->segment && isspace((unsigned char)c)) {
        w->segment = i + 1;
        return;
    }
    if (c == '(') { w->paren++; return; }
    if (c == ')') { if (w->paren > 0) w->paren--; return; }
    if (w->paren == 0 && c == '{') {
        w->active[0] = '\0';
        (void)inv_function_name(clean, w->segment, i, w->active,
                                &w->active_tag_led);
        w->open = i;
        w->open_line = cur_line;
        w->brace = 1;
        return;
    }
    if (w->paren == 0 && (c == ';' || c == '}')) w->segment = i + 1;
}

/* Walks one file's cleaned source and pushes every function body found.
 * Tracks the 1-based line of `clean[i]` (== `src[i]`'s line -- every
 * position, including every '\n', is carried through 1:1 by both
 * inv_clean_source and the directive-blanking pass) without rescanning from
 * the start of the file for every body: `cur_line` is correct for index i at
 * the top of each iteration, and gets bumped once per newline as the scan
 * crosses it. */
static void inv_walk_bodies(struct inv_scan *s, int file_index,
                            const char *src, const char *clean, size_t len,
                            const struct inv_guard_key *guard_keys,
                            int guard_key_count)
{
    struct inv_body_walk w = {0};
    int cur_line = 1;
    char prev_char = '\0';
    for (size_t i = 0; i < len; i++) {
        if (prev_char == '\n') cur_line++;
        char c = clean[i];
        prev_char = c;
        if (inv_macro_line_at(&w, clean, i)) {
            w.segment = i + 1;
            continue;
        }
        if (w.brace == 0) {
            inv_walk_outside(&w, clean, i, cur_line);
            continue;
        }
        if (c == '{') w.brace++;
        else if (c == '}') {
            w.brace--;
            if (w.brace == 0) {
                if (w.active[0] && !inv_body_push(s, file_index, src, clean,
                                                  w.active, w.open, i,
                                                  w.open_line, cur_line,
                                                  guard_keys,
                                                  guard_key_count)) {
                    s->failed = true;
                    break;
                }
                if (w.active[0])
                    s->bodies[s->body_count - 1].tag_led = w.active_tag_led;
                w.active[0] = '\0';
                w.segment = i + 1;
            }
        }
    }
}

static void inv_scan_bodies(struct inv_scan *s, int file_index,
                            const char *src, size_t len)
{
    struct inv_guard_key *guard_keys = NULL;
    int guard_key_count = 0;
    if (!inv_guard_index_build(s, file_index, &guard_keys, &guard_key_count)) {
        s->failed = true;
        return;
    }
    char *clean = inv_clean_source(src, len);
    if (!clean) { free(guard_keys); s->failed = true; return; }
    inv_blank_directives(src, len, clean);
    inv_walk_bodies(s, file_index, src, clean, len, guard_keys,
                    guard_key_count);
    free(clean);
    free(guard_keys);
}

void inv_scan_includes_and_bodies(struct inv_scan *s, int file_index,
                                  const char *src, size_t len)
{
    inv_scan_includes(s, file_index, src, len);
    if (!s->failed)
        inv_scan_bodies(s, file_index, src, len);
}

static bool inv_group_push(struct inv_scan *s, const char *name,
                           const char *prefix)
{
    if (!name || !name[0]) return true;
    if (s->group_count == s->group_cap) {
        int cap = s->group_cap ? s->group_cap * 2 : 512;
        void *p = zcl_realloc(s->groups, (size_t)cap * sizeof(*s->groups),
                              "ci_inventory_test_groups");
        if (!p) return false;
        s->groups = p;
        s->group_cap = cap;
    }
    struct inv_registered_group *g = &s->groups[s->group_count++];
    memset(g, 0, sizeof(*g));
    inv_cpy(g->name, sizeof(g->name), name);
    (void)snprintf(g->root_symbol, sizeof(g->root_symbol), "%s%s", prefix, name);
    return true;
}

/* Advances a NUL-terminated line past spaces and tabs. */
static char *inv_skip_hspace(char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

/* Consumes a `ZCL_TEST_GROUP(` or `ZCL_SPEC_GROUP(` opener at *pp and returns
 * its symbol prefix, or NULL when the line is not a group row. */
static const char *inv_group_opener(char **pp)
{
    char *p = inv_skip_hspace(*pp);
    const char *prefix = NULL;
    if (strncmp(p, "ZCL_TEST_GROUP(", strlen("ZCL_TEST_GROUP(")) == 0) {
        p += strlen("ZCL_TEST_GROUP("); prefix = "test_";
    } else if (strncmp(p, "ZCL_SPEC_GROUP(",
                       strlen("ZCL_SPEC_GROUP(")) == 0) {
        p += strlen("ZCL_SPEC_GROUP("); prefix = "spec_";
    }
    *pp = p;
    return prefix;
}

/* Parses one catalog line. Returns false only when inv_group_push fails. */
static bool inv_group_line(struct inv_scan *s, char *p)
{
    const char *prefix = inv_group_opener(&p);
    if (!prefix) return true;
    p = inv_skip_hspace(p);
    char name[128];
    size_t used = 0;
    while (inv_ident_char((unsigned char)*p) && used + 1 < sizeof(name))
        name[used++] = *p++;
    name[used] = '\0';
    p = inv_skip_hspace(p);
    if (used && *p == ')') return inv_group_push(s, name, prefix);
    return true;
}

bool inv_read_registered_groups(struct inv_scan *s)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/tools/dev/test_group_catalog.def",
                     s->root);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    char line[512];
    bool ok = true;
    while (ok && fgets(line, sizeof(line), f)) ok = inv_group_line(s, line);
    if (ferror(f)) ok = false;
    fclose(f);
    return ok && s->group_count > 0;
}
