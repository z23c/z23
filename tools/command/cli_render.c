/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render — human presentation layer for the native command registry.
 * See cli_render.h for the prime directive (pipes stay byte-identical
 * canonical JSON; only a TTY / ZCL_HUMAN=1 gets these renderings).
 *
 * One module, four shared emitters — section header, kv line, table, and a
 * bounded JSON tree — that every per-shape renderer below composes. Design
 * tokens are structural, not color gimmicks: bold for the thing named,
 * dim for labels, red/green only where the value IS the signal (error
 * codes, sync state, blockers). No allocation anywhere: every renderer
 * writes into the caller's buffer through struct buf. */

#include "command/cli_render.h"
#include "command/cli_render_priv.h"
#include "json/json.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <unistd.h>
#endif

/* ── output buffer ─────────────────────────────────────────────────── */

static void buf_putn(struct buf *b, const char *s, size_t n)
{
    if (b->overflow)
        return;
    if (b->len + n >= b->cap) {
        b->overflow = true;
        return;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void buf_puts(struct buf *b, const char *s)
{
    if (s)
        buf_putn(b, s, strlen(s));
}

static void buf_putc(struct buf *b, char c)
{
    buf_putn(b, &c, 1);
}

/* ── environment ───────────────────────────────────────────────────── */

static bool env_bool(const char *name, bool *decided)
{
    const char *v = getenv(name);
    if (!v || !v[0])
        return false;
    *decided = true;
    return strcmp(v, "1") == 0 || strcmp(v, "true") == 0 ||
           strcmp(v, "yes") == 0 || strcmp(v, "on") == 0;
}

static bool fd_is_tty(int fd)
{
#if defined(_WIN32)
    return fd >= 0 && _isatty(fd) != 0;
#else
    return isatty(fd) != 0;
#endif
}

#if !defined(_WIN32)
static int columns_width(const char *text)
{
    if (!text || text[0] < '0' || text[0] > '9')
        return 0;
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);
    return errno || *end || value <= 0 || value > INT_MAX ? 0 : (int)value;
}
#endif

static void resolve_width(int fd, struct zcl_cli_render_env *env)
{
#if defined(_WIN32)
    if (fd >= 0) {
        intptr_t native = _get_osfhandle(fd);
        HANDLE output = native == -1 ? INVALID_HANDLE_VALUE : (HANDLE)native;
        DWORD mode = 0;
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (output != INVALID_HANDLE_VALUE &&
            GetConsoleMode(output, &mode) &&
            GetConsoleScreenBufferInfo(output, &info)) {
            SHORT columns = info.srWindow.Right - info.srWindow.Left + 1;
            if (columns > 0)
                env->width = columns;
        }
    }
#else
    struct winsize ws;
    if (fd >= 0 && ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
        env->width = ws.ws_col;
    else {
        int columns = columns_width(getenv("COLUMNS"));
        if (columns > 0)
            env->width = columns;
    }
#endif
}

struct zcl_cli_render_env zcl_cli_render_resolve(int fd)
{
    struct zcl_cli_render_env env = {
        .human = false, .ansi = false, .width = 80, .max_rows = 24,
    };

    bool decided = false;
    bool forced = env_bool("ZCL_HUMAN", &decided);
    env.human = decided ? forced : fd_is_tty(fd);

    const char *term = getenv("TERM");
    /* NO_COLOR: presence disables, even empty (no-color.org convention). */
    env.ansi = env.human && !getenv("NO_COLOR") &&
               !(term && strcmp(term, "dumb") == 0);

    resolve_width(fd, &env);
    if (env.width < 40)
        env.width = 40;
    if (env.width > 240)
        env.width = 240;
    return env;
}

/* ── ANSI tokens ───────────────────────────────────────────────────── */

static void ansi_bold(struct buf *b, const struct zcl_cli_render_env *e,
                      const char *s)
{
    if (e->ansi)
        buf_puts(b, "\033[1m");
    buf_puts(b, s);
    if (e->ansi)
        buf_puts(b, "\033[0m");
}

static void ansi_dim(struct buf *b, const struct zcl_cli_render_env *e,
                     const char *s)
{
    if (e->ansi)
        buf_puts(b, "\033[2m");
    buf_puts(b, s);
    if (e->ansi)
        buf_puts(b, "\033[0m");
}

/* color: 31 red, 32 green, 33 yellow */
static void ansi_color(struct buf *b, const struct zcl_cli_render_env *e,
                       int color, const char *s)
{
    if (e->ansi)
        buf_printf(b, "\033[%dm", color);
    buf_puts(b, s);
    if (e->ansi)
        buf_puts(b, "\033[0m");
}

/* ── text measurement / truncation ─────────────────────────────────── */

/* Display columns: every byte that is not a UTF-8 continuation byte. */
static size_t dwidth(const char *s)
{
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; p && *p; p++)
        if ((*p & 0xC0) != 0x80)
            n++;
    return n;
}

static size_t trunc_sequence_bytes(const unsigned char *p)
{
    size_t seqlen = 1;
    if ((*p & 0xE0) == 0xC0)
        seqlen = 2;
    else if ((*p & 0xF0) == 0xE0)
        seqlen = 3;
    else if ((*p & 0xF8) == 0xF0)
        seqlen = 4;
    /* A partial sequence at the string end emits only its lead byte.
     * Inspect bytes in order so no read or copy crosses the NUL. */
    for (size_t k = 1; k < seqlen; k++)
        if (p[k] == '\0') {
            seqlen = 1;
            break;
        }
    return seqlen;
}

/* Emit at most `cols` display columns of s, never splitting a UTF-8
 * sequence; if the string did not fit, end it with a one-column ellipsis.
 * Returns the columns emitted. */
static size_t buf_puts_trunc(struct buf *b, const char *s, size_t cols)
{
    if (!s)
        return 0;
    if (dwidth(s) <= cols) {
        buf_puts(b, s);
        return dwidth(s);
    }
    if (cols == 0)
        return 0;
    size_t budget = cols - 1; /* reserve one column for the ellipsis */
    size_t emitted = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p && emitted < budget) {
        size_t seqlen = trunc_sequence_bytes(p);
        buf_putn(b, (const char *)p, seqlen);
        p += seqlen;
        emitted++;
    }
    buf_puts(b, "…");
    return emitted + 1;
}

/* ── shared emitters ───────────────────────────────────────────────── */

/* Section header: bold text on its own line, capped at the width. */
static void emit_header(struct buf *b, const struct zcl_cli_render_env *e,
                        const char *text)
{
    if (e->ansi)
        buf_puts(b, "\033[1m");
    buf_puts_trunc(b, text, (size_t)e->width);
    if (e->ansi)
        buf_puts(b, "\033[0m");
    buf_putc(b, '\n');
}

/* One kv line: two-space indent, dim key padded to `kw` columns, value
 * truncated to the remaining width. */
static void emit_kv(struct buf *b, const struct zcl_cli_render_env *e,
                    size_t kw, const char *key, const char *value)
{
    buf_puts(b, "  ");
    size_t klen = strlen(key);
    char kpadded[64];
    if (klen < sizeof(kpadded)) {
        memcpy(kpadded, key, klen + 1);
        while (klen < kw && klen < sizeof(kpadded) - 1) {
            kpadded[klen] = ' ';
            kpadded[++klen] = '\0';
        }
        ansi_dim(b, e, kpadded);
    } else {
        ansi_dim(b, e, key);
    }
    buf_puts(b, "  ");
    size_t used = 2 + kw + 2;
    size_t room = (size_t)e->width > used ? (size_t)e->width - used : 1;
    buf_puts_trunc(b, value ? value : "", room);
    buf_putc(b, '\n');
}

/* Bytes spanning at most cols displayed code points, without splitting a
 * UTF-8 sequence. Command continuations remove the following newline, so a
 * token may safely continue at column zero on the next physical line. */
static size_t command_chunk_bytes(const char *s, size_t len, size_t cols)
{
    size_t bytes = 0, width = 0;
    while (bytes < len && width < cols) {
        const unsigned char c = (unsigned char)s[bytes];
        size_t sequence = 1;
        if ((c & 0xE0) == 0xC0) sequence = 2;
        else if ((c & 0xF0) == 0xE0) sequence = 3;
        else if ((c & 0xF8) == 0xF0) sequence = 4;
        if (sequence > len - bytes)
            sequence = 1;
        bytes += sequence;
        width++;
    }
    return bytes;
}

/* Render one command span in full. Every non-final physical line ends in a
 * shell continuation and the next starts at column zero: selecting the value
 * and pasting it into a POSIX shell reconstructs the exact original bytes,
 * even when a datadir token itself exceeds the terminal width. */
static void emit_kv_command_n(struct buf *b,
                              const struct zcl_cli_render_env *e, size_t kw,
                              const char *key, const char *value, size_t len)
{
    if (!value || len == 0) {
        emit_kv(b, e, kw, key, "");
        return;
    }
    buf_puts(b, "  ");
    size_t klen = strlen(key);
    char kpadded[64];
    if (klen >= sizeof(kpadded))
        klen = sizeof(kpadded) - 1; /* snprintf truncated; pad within it */
    (void)snprintf(kpadded, sizeof(kpadded), "%s", key);
    while (klen < kw && klen < sizeof(kpadded) - 1)
        kpadded[klen++] = ' ';
    kpadded[klen] = '\0';
    ansi_dim(b, e, kpadded);
    buf_puts(b, "  ");

    size_t prefix = 2 + kw + 2;
    while (len > 0) {
        size_t reserve = len > 1 ? 1 : 0;
        size_t room = (size_t)e->width > prefix + reserve
            ? (size_t)e->width - prefix - reserve : 1;
        size_t take = command_chunk_bytes(value, len, room);
        if (take == 0)
            take = 1;
        /* Do not put an inserted continuation after an existing backslash:
         * two adjacent backslashes would quote each other and leave the
         * newline active. Move that source byte to the next physical line. */
        while (take > 1 && take < len && value[take - 1] == '\\')
            take--;
        buf_putn(b, value, take);
        value += take;
        len -= take;
        if (len > 0)
            buf_puts(b, "\\\n");
        else
            buf_putc(b, '\n');
        prefix = 0;
    }
}

static void emit_kv_command(struct buf *b,
                            const struct zcl_cli_render_env *e, size_t kw,
                            const char *key, const char *value)
{
    emit_kv_command_n(b, e, kw, key, value ? value : "",
                      value ? strlen(value) : 0);
}

/* emit_kv for ASCII prose that must never be cut: wraps at spaces (a word
 * longer than the room splits), continuation lines indented under it. */
static void emit_kv_wrap(struct buf *b, const struct zcl_cli_render_env *e,
                         size_t kw, const char *key, const char *value)
{
    char line[512];
    size_t room = (size_t)e->width > kw + 4 ? (size_t)e->width - kw - 4 : 1;
    if (room > sizeof(line) - 1)
        room = sizeof(line) - 1;
    const char *s = value ? value : "";
    do {
        size_t take = strlen(s);
        if (take > room) {
            take = room;
            while (take > 0 && s[take] != ' ')
                take--;
            if (take == 0)
                take = room;
        }
        snprintf(line, sizeof(line), "%.*s", (int)take, s);
        emit_kv(b, e, kw, key, line);
        key = "";
        for (s += take; *s == ' '; s++)
            ;
    } while (*s);
}

/* One non-final header cell: truncated to the 64-byte buffer, padded to the
 * column width, bold. */
static void emit_table_header_cell(struct buf *b,
                                   const struct zcl_cli_render_env *e,
                                   const char *header, size_t wcol)
{
    char hdr[64];
    size_t hn = strlen(header);
    if (hn >= sizeof(hdr))
        hn = sizeof(hdr) - 1;
    memcpy(hdr, header, hn);
    size_t pad = wcol > hn ? wcol - hn : 0;
    if (hn + pad >= sizeof(hdr))
        pad = sizeof(hdr) - 1 - hn;
    memset(hdr + hn, ' ', pad);
    hdr[hn + pad] = '\0';
    ansi_bold(b, e, hdr);
    buf_puts(b, "  ");
}

static void table_natural_widths(size_t *w, int ncols, size_t stride,
                                 const char *const *headers,
                                 const char *const *cells, size_t rows)
{
    for (int c = 0; c < ncols; c++) {
        w[c] = dwidth(headers[c]);
        for (size_t r = 0; r < rows; r++) {
            size_t cw = dwidth(cells[r * stride + (size_t)c]);
            if (cw > w[c])
                w[c] = cw;
        }
        if (w[c] > 48)
            w[c] = 48;
    }
}

static void table_fit_widths(size_t *w, int ncols, size_t width)
{
    size_t total = 2; /* leading indent */
    for (int c = 0; c < ncols; c++)
        total += w[c];
    total += 2 * (size_t)(ncols - 1);
    while (total > width) {
        int widest = -1;
        for (int c = 0; c < ncols; c++)
            if (w[c] > 6 && (widest < 0 || w[c] > w[widest]))
                widest = c;
        if (widest < 0)
            break;
        w[widest]--;
        total--;
    }
}

static void emit_table_rows(struct buf *b, int ncols, size_t stride,
                             const size_t *w, const char *const *cells,
                             size_t rows)
{
    for (size_t r = 0; r < rows; r++) {
        buf_puts(b, "  ");
        for (int c = 0; c < ncols; c++) {
            const char *cell = cells[r * stride + (size_t)c];
            size_t used = buf_puts_trunc(b, cell ? cell : "", w[c]);
            for (size_t pad = used; c + 1 < ncols && pad < w[c]; pad++)
                buf_putc(b, ' ');
            if (c + 1 < ncols)
                buf_puts(b, "  ");
        }
        buf_putc(b, '\n');
    }
}

/* Render at most eight columns, retaining the caller's row-major stride.
 * Caller caps rows and prints the "... (N more, ...)" footer itself. */
static void emit_table(struct buf *b, const struct zcl_cli_render_env *e,
                       int ncols, const char *const *headers,
                       const char *const *cells, size_t rows)
{
    size_t w[8] = {0};
    if (ncols <= 0)
        return;
    size_t stride = (size_t)ncols;
    if (rows > SIZE_MAX / stride / sizeof(*cells))
        return;
    if (ncols > 8)
        ncols = 8; /* w[] extent; callers pass <= 8 by contract */
    table_natural_widths(w, ncols, stride, headers, cells, rows);
    table_fit_widths(w, ncols, (size_t)e->width);
    buf_puts(b, "  ");
    for (int c = 0; c < ncols; c++) {
        if (c + 1 == ncols) {
            ansi_bold(b, e, headers[c]);
            break;
        }
        emit_table_header_cell(b, e, headers[c], w[c]);
    }
    buf_putc(b, '\n');
    emit_table_rows(b, ncols, stride, w, cells, rows);
}

static void emit_more_footer(struct buf *b, size_t more)
{
    buf_printf(b, "... (%zu more, pipe to JSON for full)\n", more);
}

/* "next: <shell>" / "run: <shell>" hint line, width-capped. */
static void emit_hint_line(struct buf *b, const struct zcl_cli_render_env *e,
                           const char *label, const char *shell)
{
    size_t llen = strlen(label);
    buf_puts(b, label);
    if (e->ansi)
        buf_puts(b, "\033[1m");
    size_t room = (size_t)e->width > llen ? (size_t)e->width - llen : 1;
    buf_puts_trunc(b, shell, room);
    if (e->ansi)
        buf_puts(b, "\033[0m");
    buf_putc(b, '\n');
}

/* ── bounded JSON tree (ops.state / ops.logs data) ─────────────────── */

struct tree_ctx {
    struct buf *b;
    const struct zcl_cli_render_env *e;
    size_t lines;
    size_t max_lines;
    bool truncated;
};

static void scalar_text(const struct json_value *v, char *out, size_t cap)
{
    switch (v ? v->type : JSON_NULL) {
    case JSON_STR: {
        const char *s = json_get_str(v);
        snprintf(out, cap, "%s", s ? s : "");
        break;
    }
    case JSON_INT:
        snprintf(out, cap, "%lld", (long long)json_get_int(v));
        break;
    case JSON_REAL:
        snprintf(out, cap, "%g", json_get_real(v));
        break;
    case JSON_BOOL:
        snprintf(out, cap, "%s", json_get_bool(v) ? "true" : "false");
        break;
    default:
        snprintf(out, cap, "null");
        break;
    }
}

static bool tree_room(struct tree_ctx *ctx)
{
    if (ctx->lines >= ctx->max_lines) {
        ctx->truncated = true;
        return false;
    }
    return true;
}

static void emit_tree_node(struct tree_ctx *ctx, const char *key,
                           const struct json_value *v, int depth);

/* Widest scalar-child key at this object level, for kv alignment. */
static size_t tree_key_width(const struct json_value *obj)
{
    size_t kw = 0;
    for (size_t i = 0; i < obj->num_children; i++) {
        const struct json_value *c = &obj->children[i];
        if (c->type != JSON_OBJ && c->type != JSON_ARR) {
            size_t k = strlen(obj->keys[i]);
            if (k > kw)
                kw = k;
        }
    }
    if (kw > 32)
        kw = 32;
    return kw;
}

static void emit_tree_object(struct tree_ctx *ctx, const struct json_value *obj,
                             int depth)
{
    /* Scalar children align on the widest sibling key; object/array
     * children get their own "key:" section line and recurse. */
    size_t kw = tree_key_width(obj);
    for (size_t i = 0; i < obj->num_children; i++) {
        if (!tree_room(ctx))
            return;
        const struct json_value *c = &obj->children[i];
        if (c->type != JSON_OBJ && c->type != JSON_ARR) {
            char val[1024];
            scalar_text(c, val, sizeof(val));
            ctx->lines++;
            emit_kv(ctx->b, ctx->e, kw, obj->keys[i], val);
            continue;
        }
        emit_tree_node(ctx, obj->keys[i], c, depth);
    }
}

static bool tree_array_all_scalar(const struct json_value *arr)
{
    bool all_scalar = arr->num_children > 0;
    for (size_t i = 0; i < arr->num_children; i++)
        if (arr->children[i].type == JSON_OBJ ||
            arr->children[i].type == JSON_ARR) {
            all_scalar = false;
            break;
        }
    return all_scalar;
}

static bool tree_array_fits_csv(const struct json_value *arr, int width)
{
    size_t total_len = 0;
    for (size_t i = 0; i < arr->num_children; i++) {
        const char *s = json_get_str(&arr->children[i]);
        total_len += s ? strlen(s) : 16;
    }
    return arr->num_children <= 6 &&
           total_len + 2 * arr->num_children < (size_t)width / 2;
}

static void emit_tree_csv(struct tree_ctx *ctx, const char *key,
                          const struct json_value *arr)
{
    char joined[512];
    size_t jl = 0;
    joined[0] = '\0';
    for (size_t i = 0; i < arr->num_children; i++) {
        char item[160];
        scalar_text(&arr->children[i], item, sizeof(item));
        int n = snprintf(joined + jl, sizeof(joined) - jl, "%s%s",
                         i ? ", " : "", item);
        if (n < 0 || (size_t)n >= sizeof(joined) - jl)
            break;
        jl += (size_t)n;
    }
    ctx->lines++;
    emit_kv(ctx->b, ctx->e, 0, key, joined);
}

static void emit_tree_scalar_lines(struct tree_ctx *ctx, const char *key,
                                   const struct json_value *arr)
{
    for (size_t i = 0; i < arr->num_children; i++) {
        if (!tree_room(ctx))
            return;
        char item[1024];
        scalar_text(&arr->children[i], item, sizeof(item));
        ctx->lines++;
        emit_kv(ctx->b, ctx->e, 0, i == 0 ? key : "", item);
    }
}

static void emit_tree_items(struct tree_ctx *ctx, const char *key,
                            const struct json_value *arr, int depth)
{
    for (size_t i = 0; i < arr->num_children; i++) {
        if (!tree_room(ctx))
            return;
        char idx[24];
        snprintf(idx, sizeof(idx), "%s[%zu]", key ? key : "", i);
        emit_tree_node(ctx, idx, &arr->children[i], depth);
    }
}

static void emit_tree_array(struct tree_ctx *ctx, const char *key,
                            const struct json_value *arr, int depth)
{
    bool all_scalar = tree_array_all_scalar(arr);
    if (arr->num_children == 0) {
        ctx->lines++;
        emit_kv(ctx->b, ctx->e, 0, key, "[]");
        return;
    }
    if (all_scalar) {
        /* Short scalar arrays inline as csv; long ones one per line. A log
         * line array (ops.logs "lines") is the natural one-per-line case. */
        if (tree_array_fits_csv(arr, ctx->e->width)) {
            emit_tree_csv(ctx, key, arr);
            return;
        }
        emit_tree_scalar_lines(ctx, key, arr);
        return;
    }
    emit_tree_items(ctx, key, arr, depth);
}

static void emit_tree_node(struct tree_ctx *ctx, const char *key,
                           const struct json_value *v, int depth)
{
    if (v->type == JSON_OBJ) {
        if (depth >= 6) {
            ctx->lines++;
            emit_kv(ctx->b, ctx->e, 0, key, "{…}");
            return;
        }
        if (key && key[0]) {
            ctx->lines++;
            buf_puts(ctx->b, "  ");
            ansi_dim(ctx->b, ctx->e, key);
            buf_puts(ctx->b, ":\n");
        }
        emit_tree_object(ctx, v, depth + 1);
        return;
    }
    if (v->type == JSON_ARR) {
        emit_tree_array(ctx, key, v, depth);
        return;
    }
    char val[1024];
    scalar_text(v, val, sizeof(val));
    ctx->lines++;
    emit_kv(ctx->b, ctx->e, 0, key, val);
}

/* ── error suggestions ─────────────────────────────────────────────── */

/* Curated code → next-action table. This is the optional suggestion
 * descriptor the mission asks for: an entry here is a human-worded next
 * step for a code the registry's own next[] does not cover well; codes
 * absent from the table fall back to the envelope's next[0], then to
 * none. "%s" substitutes the envelope's command path. */
static const struct {
    const char *code;
    const char *suggestion;
} g_error_suggestions[] = {
    { "MISSING_SUBSYSTEM", "z23 statecatalog" },
    { "STATE_ERROR", "z23 statecatalog" },
    { "UNKNOWN_COMMAND", "z23 discover search <query>" },
    { "MISSING_QUERY", "z23 discover search <query>" },
    { "MISSING_PATH", "z23 discover help" },
    { "UNKNOWN_PATH", "z23 discover help" },
    { "BAD_INPUT", "z23 discover schema %s" },
    { "INVALID_INPUT", "z23 discover schema %s" },
    { "BAD_FLAG", "z23 discover schema %s" },
    { "TOO_MANY_ARGS", "z23 discover schema %s" },
    { "DUPLICATE_CONTROL", "z23 discover schema %s" },
    { "NODE_UNAVAILABLE", "z23 status" },
    { "CONNECT_REFUSED", "z23 status" },
    { "AUTH_REJECTED", "z23 status" },
};

static const char *error_suggestion_for(const char *code)
{
    if (!code)
        return NULL;
    for (size_t i = 0;
         i < sizeof(g_error_suggestions) / sizeof(g_error_suggestions[0]);
         i++)
        if (strcmp(g_error_suggestions[i].code, code) == 0)
            return g_error_suggestions[i].suggestion;
    return NULL;
}

static void command_words(const char *cmd, char *words, size_t cap)
{
    size_t wl = 0;
    for (const char *p = cmd; *p && wl + 1 < cap; p++)
        words[wl++] = *p == '.' ? ' ' : *p;
    words[wl] = '\0';
}

static bool single_key_positional(const struct json_value *input)
{
    return input && input->type == JSON_OBJ && input->num_children == 1 &&
           (strcmp(input->keys[0], "path") == 0 ||
            strcmp(input->keys[0], "query") == 0);
}

static bool input_json_shell(const char *words, const struct json_value *input,
                             char *out, size_t cap)
{
    if (!input || input->type != JSON_OBJ || input->num_children == 0)
        return false;
    char ij[384];
    size_t n = json_write(input, ij, sizeof(ij));
    if (!(n > 0 && n < sizeof(ij)))
        return false;
    int prefix = snprintf(out, cap, "z23 %s --input='", words);
    if (!(prefix > 0 && (size_t)prefix < cap &&
          n + 2 <= cap - (size_t)prefix))
        return false;
    memcpy(out + prefix, ij, n);
    out[prefix + n] = '\'';
    out[prefix + n + 1] = '\0';
    return true;
}

/* Render an envelope next[0] ({command, input, reason}) as one executable
 * shell line. discover.* single-key inputs (path/query) render as the
 * documented positional; anything else as --input='<json>'. */
static void next_as_shell(const struct json_value *next, char *out,
                          size_t cap)
{
    out[0] = '\0';
    const char *cmd = json_get_str(json_get(next, "command"));
    if (!cmd || !cmd[0])
        return;
    char words[128];
    command_words(cmd, words, sizeof(words));

    const struct json_value *input = json_get(next, "input");
    if (single_key_positional(input)) {
        const char *v = json_get_str(&input->children[0]);
        snprintf(out, cap, "z23 %s %s", words, v ? v : "");
        return;
    }
    if (input_json_shell(words, input, out, cap))
        return;
    snprintf(out, cap, "z23 %s", words);
}

/* ── per-shape renderers ───────────────────────────────────────────── */

/* A newcomer is shown how to open one branch of the root menu. Menu rows
 * do not say branch or leaf (status is a leaf), so the example is core,
 * and only when this menu lists it. */
static void emit_branch_hint(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *children, size_t total)
{
    for (size_t i = 0; i < total; i++) {
        const char *p = json_get_str(json_get(json_at(children, i), "path"));
        if (p && strcmp(p, "core") == 0) {
            emit_hint_line(b, e, "branch: ", "z23 discover help core");
            return;
        }
    }
}

static const char *const k_app_journey[] = {
    "app.list", "app.open", "app.copy", "app.save", "app.build",
    "app.share", "app.receive"
};
#define APP_JOURNEY_N (sizeof(k_app_journey) / sizeof(k_app_journey[0]))

static int app_journey_index(const char *path)
{
    for (size_t i = 0; path && i < APP_JOURNEY_N; i++)
        if (strcmp(path, k_app_journey[i]) == 0)
            return (int)i;
    return -1;
}

/* Wrap the non-journey child names, one blank-separated run per line. */
static void emit_app_agent_names(struct buf *b,
                                 const struct zcl_cli_render_env *e,
                                 const struct json_value *children,
                                 size_t total)
{
    size_t width = e->width > 4 ? (size_t)e->width : 4;
    size_t col = 0;
    for (size_t i = 0; i < total; i++) {
        const char *p = json_get_str(json_get(json_at(children, i), "path"));
        if (!p || app_journey_index(p) >= 0)
            continue;
        if (strncmp(p, "app.", 4) == 0)
            p += 4;
        size_t len = strlen(p);
        if (col > 0 && col + 1 + len > width) {
            buf_putc(b, '\n');
            col = 0;
        }
        if (col == 0) {
            buf_puts(b, "  ");
            col = 2;
        } else {
            buf_putc(b, ' ');
            col++;
        }
        size_t room = width > col ? width - col : 1;
        col += buf_puts_trunc(b, p, room);
    }
    if (col > 0)
        buf_putc(b, '\n');
}

/* The "app" menu: person journey first, every other leaf by name. */
static void render_app_menu(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *children, size_t total)
{
    const char *headers[4] = { "PATH", "SUMMARY", "RISK", "AVAIL" };
    const char *cellbuf[APP_JOURNEY_N * 4];
    size_t rows = 0;
    for (size_t j = 0; j < APP_JOURNEY_N; j++) {
        for (size_t i = 0; i < total; i++) {
            const struct json_value *ch = json_at(children, i);
            const char *p = json_get_str(json_get(ch, "path"));
            if (!p || strcmp(p, k_app_journey[j]) != 0)
                continue;
            cellbuf[rows * 4 + 0] = p;
            cellbuf[rows * 4 + 1] = json_get_str(json_get(ch, "summary"));
            cellbuf[rows * 4 + 2] = json_get_str(json_get(ch, "risk"));
            cellbuf[rows * 4 + 3] = json_get_str(json_get(ch, "availability"));
            rows++;
            break;
        }
    }
    buf_puts(b, "make and share an app\n");
    if (rows > 0)
        emit_table(b, e, 4, headers, cellbuf, rows);
    buf_puts(b, "\nfor agents and tools:\n");
    emit_app_agent_names(b, e, children, total);
}

static void render_menu_hints(struct buf *b,
                              const struct zcl_cli_render_env *e,
                              const struct json_value *root)
{
    const struct json_value *next = json_get(root, "next");
    if (next && next->type == JSON_OBJ) {
        char shell[512];
        next_as_shell(next, shell, sizeof(shell));
        if (shell[0]) {
            buf_putc(b, '\n');
            emit_hint_line(b, e, "next: ", shell);
        }
    }
}

static void menu_ascii(char *text)
{
    for (; *text; text++) {
        unsigned char ch = (unsigned char)*text;
        if (ch < 0x20 || ch > 0x7e)
            *text = '?';
    }
}

static bool menu_everyday(const char *path)
{
    static const char *const everyday[] = {
        "status", "explain", "app", "lab", "wallet", "fleet", "work", "watch"
    };
    for (size_t i = 0; path && i < sizeof(everyday) / sizeof(everyday[0]); i++)
        if (strcmp(path, everyday[i]) == 0)
            return true;
    return false;
}

static void render_root_menu_group(struct buf *b,
                                   const struct zcl_cli_render_env *e,
                                   const struct json_value *children,
                                   size_t total, bool everyday)
{
    const char *heading = everyday ? "Everyday use:" : "Builders and internals:";
    for (size_t i = 0; i < total; i++) {
        const struct json_value *child = json_at(children, i);
        const char *path = json_get_str(json_get(child, "path"));
        if (menu_everyday(path) != everyday)
            continue;
        if (heading) {
            emit_header(b, e, heading);
            heading = NULL;
        }
        const char *summary = json_get_str(json_get(child, "summary"));
        char row[512];
        snprintf(row, sizeof(row), "%s%s%s", path ? path : "?",
                 summary && *summary ? " - " : "", summary ? summary : "");
        menu_ascii(row);
        emit_kv_wrap(b, e, 0, "", row);
    }
    if (!heading)
        buf_putc(b, '\n');
}

static void render_branch_menu(struct buf *b, const struct zcl_cli_render_env *e,
                                const struct json_value *children, size_t total)
{
    size_t rows = total > e->max_rows ? e->max_rows : total;
    if (rows > 24)
        rows = 24;
    const char *headers[4] = { "PATH", "SUMMARY", "RISK", "AVAIL" };
    const char *cellbuf[24 * 4];
    if (rows > 0) {
        for (size_t r = 0; r < rows; r++) {
            const struct json_value *ch = json_at(children, r);
            cellbuf[r * 4 + 0] = json_get_str(json_get(ch, "path"));
            cellbuf[r * 4 + 1] = json_get_str(json_get(ch, "summary"));
            cellbuf[r * 4 + 2] = json_get_str(json_get(ch, "risk"));
            cellbuf[r * 4 + 3] = json_get_str(json_get(ch, "availability"));
        }
        emit_table(b, e, 4, headers, cellbuf, rows);
    }
    if (total > rows)
        emit_more_footer(b, total - rows);
}

static void render_menu(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *root)
{
    const char *path = json_get_str(json_get(root, "path"));
    const char *summary = json_get_str(json_get(root, "summary"));
    bool is_root = !path || !*path || strcmp(path, "root") == 0;

    char head[256];
    snprintf(head, sizeof(head), "%s%s%s", is_root ? "z23" : path,
             is_root ? " - " : " — ",
             summary ? summary : "");
    if (is_root) {
        menu_ascii(head);
        if ((size_t)e->width < sizeof(head))
            head[e->width] = '\0';
    }
    emit_header(b, e, head);
    buf_putc(b, '\n');

    const struct json_value *children = json_get(root, "children");
    size_t total = children && children->type == JSON_ARR
                       ? children->num_children
                       : 0;
    if (is_root) {
        render_root_menu_group(b, e, children, total, true);
        render_root_menu_group(b, e, children, total, false);
        render_menu_hints(b, e, root);
        emit_branch_hint(b, e, children, total);
        return;
    }
    if (strcmp(path, "app") == 0)
        render_app_menu(b, e, children, total);
    else
        render_branch_menu(b, e, children, total);
    render_menu_hints(b, e, root);
}

static void render_search(struct buf *b, const struct zcl_cli_render_env *e,
                          const struct json_value *root)
{
    const char *query = json_get_str(json_get(root, "query"));
    int64_t count = json_get_int(json_get(root, "count"));
    int64_t total = json_get_int(json_get(root, "total_matches"));

    char head[256];
    if (total > count)
        snprintf(head, sizeof(head), "%lld of %lld matches for \"%s\"",
                 (long long)count, (long long)total, query ? query : "");
    else
        snprintf(head, sizeof(head), "%lld matches for \"%s\"",
                 (long long)count, query ? query : "");
    emit_header(b, e, head);
    buf_putc(b, '\n');

    const struct json_value *matches = json_get(root, "matches");
    size_t rows = matches && matches->type == JSON_ARR
                      ? matches->num_children
                      : 0;
    if (rows > e->max_rows)
        rows = e->max_rows;
    if (rows > 24)
        rows = 24;
    const char *headers[4] = { "PATH", "MATCH", "RISK", "AVAIL" };
    const char *cellbuf[24 * 4];
    for (size_t r = 0; r < rows; r++) {
        const struct json_value *m = json_at(matches, r);
        cellbuf[r * 4 + 0] = json_get_str(json_get(m, "path"));
        cellbuf[r * 4 + 1] = json_get_str(json_get(m, "reason"));
        cellbuf[r * 4 + 2] = json_get_str(json_get(m, "risk"));
        cellbuf[r * 4 + 3] = json_get_str(json_get(m, "availability"));
    }
    if (rows > 0) {
        emit_table(b, e, 4, headers, cellbuf, rows);
        buf_putc(b, '\n');
    }

    const struct json_value *next = json_get(root, "next");
    if (next && next->type == JSON_OBJ) {
        char shell[512];
        next_as_shell(next, shell, sizeof(shell));
        if (shell[0])
            emit_hint_line(b, e, "next: ", shell);
    }
}

static void spec_availability(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *root)
{
    const char *avail = json_get_str(json_get(root, "availability"));
    char availbuf[160];
    availbuf[0] = '\0';
    if (avail && avail[0]) {
        snprintf(availbuf, sizeof(availbuf), "%s", avail);
        const char *reason =
            json_get_str(json_get(root, "availability_reason"));
        if (reason && reason[0])
            snprintf(availbuf + strlen(availbuf),
                     sizeof(availbuf) - strlen(availbuf), " — %s", reason);
    }
    if (availbuf[0])
        emit_kv(b, e, 12, "availability", availbuf);
}

static void spec_semantics(struct buf *b, const struct zcl_cli_render_env *e,
                           const struct json_value *root)
{
    const char *sem = json_get_str(json_get(root, "semantics"));
    if (sem && sem[0]) {
        buf_putc(b, '\n');
        size_t room = (size_t)e->width > 2 ? (size_t)e->width - 2 : 1;
        buf_puts(b, "  ");
        buf_puts_trunc(b, sem, room);
        buf_putc(b, '\n');
        buf_putc(b, '\n');
    }
}

static bool spec_is_positional(const struct json_value *positional,
                               const char *k)
{
    bool pos = false;
    if (!positional || positional->type != JSON_ARR)
        return false;
    for (size_t j = 0; j < positional->num_children; j++) {
        const char *pk = json_get_str(json_at(positional, j));
        if (k && pk && strcmp(k, pk) == 0)
            pos = true;
    }
    return pos;
}

static void spec_input_keys(const struct json_value *allowed,
                            const struct json_value *positional, char *keys,
                            size_t cap)
{
    keys[0] = '\0';
    size_t kl = 0;
    for (size_t i = 0; i < allowed->num_children; i++) {
        const char *k = json_get_str(json_at(allowed, i));
        bool pos = spec_is_positional(positional, k);
        int n = snprintf(keys + kl, cap - kl, "%s%s%s", i ? ", " : "",
                         k ? k : "", pos ? " (positional)" : "");
        if (n < 0 || (size_t)n >= cap - kl)
            break;
        kl += (size_t)n;
    }
}

static void spec_input(struct buf *b, const struct zcl_cli_render_env *e,
                       const struct json_value *root)
{
    const struct json_value *input = json_get(root, "input_schema");
    const struct json_value *allowed =
        input ? json_get(input, "allowed_keys") : NULL;
    const struct json_value *positional =
        input ? json_get(input, "positional_keys") : NULL;
    if (allowed && allowed->type == JSON_ARR) {
        char keys[384];
        spec_input_keys(allowed, positional, keys, sizeof(keys));
        emit_kv(b, e, 12, "input",
                allowed->num_children ? keys : "(no arguments)");
    }
}

static void spec_policy(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *root)
{
    const struct json_value *policy = json_get(root, "policy");
    if (policy && policy->type == JSON_OBJ) {
        char pol[384];
        snprintf(pol, sizeof(pol),
                 "%s · %s · %s · %s latency · %s cost · %lld ms budget",
                 json_get_str(json_get(policy, "effect"))
                     ? json_get_str(json_get(policy, "effect"))
                     : "?",
                 json_get_str(json_get(policy, "scope"))
                     ? json_get_str(json_get(policy, "scope"))
                     : "?",
                 json_get_str(json_get(policy, "authority"))
                     ? json_get_str(json_get(policy, "authority"))
                     : "?",
                 json_get_str(json_get(policy, "latency"))
                     ? json_get_str(json_get(policy, "latency"))
                     : "?",
                 json_get_str(json_get(policy, "cost"))
                     ? json_get_str(json_get(policy, "cost"))
                     : "?",
                 (long long)json_get_int(json_get(policy, "budget_ms")));
        emit_kv(b, e, 12, "policy", pol);
    }
}

static void spec_aliases(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *root)
{
    const struct json_value *aliases = json_get(root, "aliases");
    if (aliases && aliases->type == JSON_ARR && aliases->num_children > 0) {
        char al[256];
        al[0] = '\0';
        size_t al_len = 0;
        for (size_t i = 0; i < aliases->num_children; i++) {
            const char *a = json_get_str(json_at(aliases, i));
            int n = snprintf(al + al_len, sizeof(al) - al_len, "%s%s",
                             i ? ", " : "", a ? a : "");
            if (n < 0 || (size_t)n >= sizeof(al) - al_len)
                break;
            al_len += (size_t)n;
        }
        emit_kv(b, e, 12, "aliases", al);
    }
}

static void spec_example(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *root)
{
    const char *example = json_get_str(json_get(root, "example"));
    if (example && example[0]) {
        buf_putc(b, '\n');
        buf_puts(b, "  ");
        ansi_dim(b, e, "example:    ");
        if (e->ansi)
            buf_puts(b, "\033[1m");
        size_t room = (size_t)e->width > 14 ? (size_t)e->width - 14 : 1;
        buf_puts_trunc(b, example, room);
        if (e->ansi)
            buf_puts(b, "\033[0m");
        buf_putc(b, '\n');
    }
}

static void render_spec(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *root)
{
    const char *path = json_get_str(json_get(root, "path"));
    const char *summary = json_get_str(json_get(root, "summary"));

    char head[256];
    snprintf(head, sizeof(head), "%s — %s", path ? path : "",
             summary ? summary : "");
    emit_header(b, e, head);

    spec_availability(b, e, root);
    spec_semantics(b, e, root);
    spec_input(b, e, root);
    const char *out_schema = json_get_str(json_get(root, "output_schema"));
    if (out_schema && out_schema[0])
        emit_kv(b, e, 12, "output", out_schema);
    spec_policy(b, e, root);
    spec_aliases(b, e, root);
    spec_example(b, e, root);
}

static void render_schema_doc(struct buf *b,
                              const struct zcl_cli_render_env *e,
                              const struct json_value *root)
{
    const char *path = json_get_str(json_get(root, "path"));
    const char *side = json_get_str(json_get(root, "side"));
    char head[256];
    snprintf(head, sizeof(head), "%s (%s)", path ? path : "",
             side ? side : "input");
    emit_header(b, e, head);
    const char *id = json_get_str(json_get(root, "id"));
    if (id && id[0])
        emit_kv(b, e, 8, "id", id);
    const char *keys = json_get_str(json_get(root, "allowed_keys"));
    char spaced[384];
    if (keys && keys[0]) {
        /* the schema doc carries keys as one CSV string; humans read ", " */
        size_t sl = 0;
        for (const char *p = keys; *p && sl + 2 < sizeof(spaced); p++) {
            if (*p == ',') {
                spaced[sl++] = ',';
                spaced[sl++] = ' ';
            } else {
                spaced[sl++] = *p;
            }
        }
        spaced[sl] = '\0';
        keys = spaced;
    }
    emit_kv(b, e, 8, "keys",
            (keys && keys[0]) ? keys : "(no arguments)");
}

static void state_keys_text(const struct json_value *keys, char *out,
                            size_t cap)
{
    if (keys && keys->type == JSON_ARR && keys->num_children > 0) {
        size_t kl = 0;
        out[0] = '\0';
        for (size_t i = 0; i < keys->num_children; i++) {
            const char *k = json_get_str(json_at(keys, i));
            int n = snprintf(out + kl, cap - kl, "%s%s", i ? "," : "",
                             k ? k : "");
            if (n < 0 || (size_t)n >= cap - kl)
                break;
            kl += (size_t)n;
        }
    } else if (keys && keys->type == JSON_STR) {
        snprintf(out, cap, "%s", json_get_str(keys));
    } else {
        snprintf(out, cap, "-");
    }
}

static void render_statecatalog(struct buf *b,
                                const struct zcl_cli_render_env *e,
                                const struct json_value *root)
{
    int64_t count = json_get_int(json_get(root, "count"));
    char head[256];
    snprintf(head, sizeof(head),
             "%lld dumpstate subsystems — z23 ops state "
             "--subsystem=<name>",
             (long long)count);
    emit_header(b, e, head);
    buf_putc(b, '\n');

    const struct json_value *subs = json_get(root, "subsystems");
    size_t total = subs && subs->type == JSON_ARR ? subs->num_children : 0;
    size_t rows = total > e->max_rows ? e->max_rows : total;
    if (rows > 24)
        rows = 24;
    const char *headers[4] = { "NAME", "COST", "KEYS", "DESCRIPTION" };
    const char *cellbuf[24 * 4];
    char keybuf[24][64];
    for (size_t r = 0; r < rows; r++) {
        const struct json_value *s = json_at(subs, r);
        cellbuf[r * 4 + 0] = json_get_str(json_get(s, "name"));
        cellbuf[r * 4 + 1] = json_get_str(json_get(s, "cost"));
        state_keys_text(json_get(s, "accepted_keys"), keybuf[r],
                        sizeof(keybuf[r]));
        cellbuf[r * 4 + 2] = keybuf[r];
        cellbuf[r * 4 + 3] = json_get_str(json_get(s, "description"));
    }
    if (rows > 0)
        emit_table(b, e, 4, headers, cellbuf, rows);
    if (total > rows)
        emit_more_footer(b, total - rows);
}

/* Error prose is never cut: wrap at spaces (a word longer than the room
 * splits), continuation lines indented under the first. */
static void render_error_wrap(struct buf *b, const struct zcl_cli_render_env *e,
                              const char *lead, const char *dim_lead,
                              const char *text)
{
    size_t indent = strlen(lead) + strlen(dim_lead);
    size_t room = (size_t)e->width > indent + 1 ? (size_t)e->width - indent : 1;
    const char *s = text;
    buf_puts(b, lead);
    if (dim_lead[0])
        ansi_dim(b, e, dim_lead);
    for (;;) {
        size_t take = strlen(s);
        if (take > room) {
            take = room;
            while (take > 0 && s[take] != ' ')
                take--;
            if (take == 0) {
                take = room;
                while (take > 1 && ((unsigned char)s[take] & 0xC0) == 0x80)
                    take--;
            }
        }
        buf_putn(b, s, take);
        buf_putc(b, '\n');
        for (s += take; *s == ' '; s++)
            ;
        if (!*s)
            break;
        for (size_t i = 0; i < indent; i++)
            buf_putc(b, ' ');
    }
}

static const char *pairing_error_action(const struct json_value *err)
{
    static const char *const hints[][2] = {
        { "HOST_UNREACHABLE", "Check the sharing node and network, then retry z23 pair join." },
        { "NO_REDEMPTION_REPLY", "Check the sharing node is online, then ask for a fresh z23 pair invite." },
        { "REDEMPTION_REFUSED", "The invite may have expired or been used. Ask for a fresh z23 pair invite." },
        { "JOIN_BUSY", "Wait for the other pairing attempt to finish, then retry z23 pair join." },
    };
    const char *code = json_get_str(json_get(err, "code"));
    for (size_t i = 0; code && i < sizeof(hints) / sizeof(hints[0]); i++)
        if (strcmp(code, hints[i][0]) == 0)
            return hints[i][1];
    return NULL;
}

static void render_error_next_action(struct buf *b,
                                     const struct zcl_cli_render_env *e,
                                     const struct json_value *err)
{
    const char *action = err ? json_get_str(json_get(err, "next_action")) : NULL;
    /* The JSON fallback text names no command; the run: line has it. */
    if (!action || !action[0] ||
        strcmp(action, "follow the first next command") == 0)
        action = pairing_error_action(err);
    if (action)
        render_error_wrap(b, e, "", "next: ", action);
}

static void render_error_head(struct buf *b, const struct zcl_cli_render_env *e,
                              const char *code, const char *phase)
{
    if (e->ansi)
        buf_puts(b, "\033[1;31m");
    buf_puts(b, "error:");
    if (e->ansi)
        buf_puts(b, "\033[0m");
    buf_putc(b, ' ');
    ansi_bold(b, e, code ? code : "UNKNOWN");
    if (phase && phase[0])
        buf_printf(b, " (%s)", phase);
    buf_putc(b, '\n');
}

static void render_error_message(struct buf *b,
                                 const struct zcl_cli_render_env *e,
                                 const char *message)
{
    if (message && message[0])
        render_error_wrap(b, e, "  ", "", message);
}

static void render_error_evidence(struct buf *b,
                                  const struct zcl_cli_render_env *e,
                                  const struct json_value *err,
                                  const char *command)
{
    const char *evidence = err ? json_get_str(json_get(err, "evidence")) : NULL;
    if (evidence && evidence[0] && command &&
        strcmp(evidence, command) != 0) {
        size_t room = (size_t)e->width > 2 ? (size_t)e->width - 2 : 1;
        buf_puts(b, "  ");
        ansi_dim(b, e, "at: ");
        buf_puts_trunc(b, evidence, room > 4 ? room - 4 : 1);
        buf_putc(b, '\n');
    }
}

static void error_search_suggestion(const char *code,
                                    const struct json_value *first,
                                    char *suggestion, size_t cap)
{
    if (code && strcmp(code, "UNKNOWN_COMMAND") == 0 && first &&
        first->type == JSON_OBJ)
        next_as_shell(first, suggestion, cap);
}

static void error_table_suggestion(const char *code, const char *command,
                                   const struct json_value *first,
                                   char *suggestion, size_t cap)
{
    const char *fmt = suggestion[0] ? NULL : error_suggestion_for(code);
    if (fmt) {
        if (strchr(fmt, '%'))
            snprintf(suggestion, cap, fmt,
                     (command && command[0]) ? command : "<path>");
        else
            snprintf(suggestion, cap, "%s", fmt);
    } else if (!suggestion[0]) {
        if (first && first->type == JSON_OBJ)
            next_as_shell(first, suggestion, cap);
    }
}

static void render_error_run(struct buf *b, const struct zcl_cli_render_env *e,
                             const char *suggestion)
{
    if (suggestion[0]) {
        if (e->ansi)
            buf_puts(b, "\033[32m");
        buf_puts(b, "run:");
        if (e->ansi)
            buf_puts(b, "\033[0m");
        buf_putc(b, ' ');
        if (e->ansi)
            buf_puts(b, "\033[1m");
        /* Keep the command intact so terminal wrapping preserves copyable bytes. */
        buf_puts(b, suggestion);
        if (e->ansi)
            buf_puts(b, "\033[0m");
        buf_putc(b, '\n');
    }
}

static void render_error(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *root)
{
    const struct json_value *err = json_get(root, "error");
    const char *code = err ? json_get_str(json_get(err, "code")) : NULL;
    const char *message = err ? json_get_str(json_get(err, "message")) : NULL;
    const char *phase = err ? json_get_str(json_get(err, "phase")) : NULL;
    const char *command = json_get_str(json_get(root, "command"));

    render_error_head(b, e, code, phase);
    render_error_message(b, e, message);
    render_error_evidence(b, e, err, command);

    render_error_next_action(b, e, err);

    char suggestion[512];
    suggestion[0] = '\0';
    /* UNKNOWN_COMMAND's envelope next[0] carries the operator's actual
     * query — a concrete "search <typo>" beats the table's generic one. */
    const struct json_value *next = json_get(root, "next");
    const struct json_value *first =
        next && next->type == JSON_ARR ? json_at(next, 0) : NULL;
    error_search_suggestion(code, first, suggestion, sizeof(suggestion));
    error_table_suggestion(code, command, first, suggestion,
                           sizeof(suggestion));
    render_error_run(b, e, suggestion);
}

/* Leaves whose ok=true envelope data renders as a human tree. Extend by
 * adding a path here — everything else keeps the canonical JSON even on a
 * TTY (the registry document IS its human form for discovery leaves). */
static bool tree_render_leaf(const char *command_path)
{
    return command_path &&
           (strcmp(command_path, "ops.state") == 0 ||
            strcmp(command_path, "ops.logs") == 0 ||
            strcmp(command_path, "discover.onboard") == 0);
}

/* `z23 join` is the first command a stranger runs after install. The
 * canonical JSON keeps `joined` as this process's flags (often false);
 * the TTY recipe names what was written where, what it costs, how to
 * restart (by hand or as a service) and how to stop again, instead of
 * dumping a wall of keys that reads like failure. Nothing is truncated:
 * prose wraps, the path and commands continue copyably. */
static void render_zcode_join(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *root)
{
    emit_header(b, e, "join");
    buf_putc(b, '\n');
    const struct json_value *data = json_get(root, "data");
    bool swarm = json_get_bool(json_get(data, "swarm_member"));
    bool process_joined = json_get_bool(json_get(data, "joined"));
    emit_kv_wrap(b, e, 7, "do",
                 swarm ? "this node will host C23 packages after restart"
                       : "package hosting was not written");
    /* buildworker=1 is written only when a C23 compiler was found. */
    if (swarm)
        emit_kv_wrap(b, e, 7, "means",
                     json_get_bool(json_get(data, "config_build_worker"))
                         ? "it stores, serves and builds C23 packages for "
                           "others (disk, CPU)"
                         : "it stores and serves C23 packages for others "
                           "(disk); no C23 compiler, so it builds none");
    emit_kv_wrap(b, e, 7, "wrote",
                 json_get_str(json_get(data, "wrote_flags")));
    emit_kv_command(b, e, 7, "file",
                    json_get_str(json_get(data, "config_file")));
    emit_kv_wrap(b, e, 7, "now",
                 process_joined
                     ? "this process already has the join flags"
                     : "this process has not loaded those flags yet");
    emit_kv_wrap(b, e, 7, "next",
                 "restart the node: Ctrl-C, then run z23 again");
    emit_kv_command(b, e, 7, "service",
                    json_get_str(json_get(data, "restart_command")));
    {
        const char *dd = json_get_str(json_get(data, "datadir"));
        char then[4700];
        if (dd && dd[0])
            (void)snprintf(then, sizeof(then),
                           "z23 zcode package offered -datadir=%s", dd);
        else
            (void)snprintf(then, sizeof(then),
                           "z23 zcode package offered");
        emit_kv_command(b, e, 7, "then", then);
    }
    if (swarm)
        emit_kv_wrap(b, e, 7, "stop",
                     "set packagehost=0 buildworker=0 in the file, then "
                     "restart");
}

/* Join's typed next command. A one-shot CLI has no engine, so the JSON
 * used to dump live:false / serving_ready:false as if join had failed.
 * The recipe names that vantage and the one next action. */
static void render_zcode_offered(struct buf *b, const struct zcl_cli_render_env *e,
                                 const struct json_value *root)
{
    emit_header(b, e, "offered");
    buf_putc(b, '\n');
    const struct json_value *data = json_get(root, "data");
    bool live = json_get_bool(json_get(data, "live"));
    bool serving = json_get_bool(json_get(data, "serving_ready"));
    char peers[32];
    (void)snprintf(peers, sizeof(peers), "%lld",
                   (long long)json_get_int(json_get(data, "peer_count")));
    emit_kv(b, e, 6, "live", live ? "yes" : "no");
    emit_kv(b, e, 6, "serve", serving ? "ready" : "not ready");
    emit_kv(b, e, 6, "peers", peers);
    emit_kv(b, e, 6, "now",
            live ? "resident engine is up"
                 : "this CLI is not the hosting engine");
    const char *next = json_get_str(json_get(data, "next_command"));
    const char *then = next ? strstr(next, ", then ") : NULL;
    if (then) {
        emit_kv_command_n(b, e, 6, "next", next, (size_t)(then - next));
        emit_kv_command(b, e, 6, "then", then + strlen(", then "));
    } else {
        emit_kv_command(b, e, 6, "next", next);
    }
}

/* zcode.guide is a recipe: one next action, one copyable start, the journey. */
static void render_zcode_guide(struct buf *b, const struct zcl_cli_render_env *e,
                               const struct json_value *root)
{
    emit_header(b, e, "zcode.guide");
    buf_putc(b, '\n');
    const struct json_value *data = json_get(root, "data");
    const char *mission = json_get_str(json_get(data, "mission"));
    const char *next = json_get_str(json_get(data, "next_action"));
    const char *journey = json_get_str(json_get(data, "journey"));
    const char *keep = json_get_str(json_get(data, "continue_rule"));
    if (mission && mission[0])
        emit_kv(b, e, 4, "do", mission);
    if (next && next[0])
        emit_kv(b, e, 4, "next", next);
    emit_kv(b, e, 4, "run",
            json_get_str(json_get(data, "start_command")));
    if (journey && journey[0])
        emit_kv(b, e, 4, "then", journey);
    if (keep && keep[0])
        emit_kv(b, e, 4, "keep", keep);
}

static void yardsale_stories(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *layers, size_t rows)
{
    for (size_t r = 0; r < rows; r++) {
        const struct json_value *row = json_at(layers, r);
        const char *story = json_get_str(json_get(row, "user_story"));
        const char *id = json_get_str(json_get(row, "id"));
        if (!story || !story[0] || !id || !id[0])
            continue;
        buf_putc(b, '\n');
        emit_kv(b, e, 4, id, story);
    }
}

/* yardsale.guide is the money/content/software layer map: story, plan, test. */
static void render_yardsale_guide(struct buf *b, const struct zcl_cli_render_env *e,
                                  const struct json_value *root)
{
    emit_header(b, e, "yardsale.guide");
    buf_putc(b, '\n');
    const struct json_value *data = json_get(root, "data");
    const char *mission = json_get_str(json_get(data, "mission"));
    const char *next = json_get_str(json_get(data, "next_action"));
    const char *keep = json_get_str(json_get(data, "continue_rule"));
    if (mission && mission[0])
        emit_kv(b, e, 4, "do", mission);
    if (next && next[0])
        emit_kv(b, e, 4, "next", next);
    emit_kv(b, e, 4, "run",
            json_get_str(json_get(data, "start_command")));
    if (keep && keep[0])
        emit_kv(b, e, 4, "keep", keep);

    const struct json_value *layers = json_get(data, "layers");
    size_t n = layers && layers->type == JSON_ARR ? layers->num_children : 0;
    if (n == 0)
        return;
    buf_putc(b, '\n');
    size_t rows = n > 8 ? 8 : n;
    const char *headers[4] = { "LAYER", "PLAN", "TEST", "EXPECT" };
    const char *cellbuf[8 * 4];
    for (size_t r = 0; r < rows; r++) {
        const struct json_value *row = json_at(layers, r);
        cellbuf[r * 4 + 0] = json_get_str(json_get(row, "id"));
        cellbuf[r * 4 + 1] = json_get_str(json_get(row, "plan_command"));
        cellbuf[r * 4 + 2] = json_get_str(json_get(row, "test_group"));
        cellbuf[r * 4 + 3] = json_get_str(json_get(row, "expected"));
    }
    emit_table(b, e, 4, headers, cellbuf, rows);
    yardsale_stories(b, e, layers, rows);
}

static void code_guide_strings(struct buf *b, const struct zcl_cli_render_env *e,
                               const struct json_value *items, const char *label)
{
    if (!items || items->type != JSON_ARR) return;
    size_t count = items->num_children < 16 ? items->num_children : 16;
    for (size_t i = 0; i < count; ++i) {
        const char *value = json_get_str(json_at(items, i));
        if (value && value[0]) {
            if (!strcmp(label, "next")) emit_kv_command(b, e, 6, label, value);
            else emit_kv_wrap(b, e, 6, label, value);
        }
    }
    if (items->num_children > count) emit_kv_wrap(b, e, 6, "more", "Additional items omitted from text.");
}
static void code_guide_owners(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *owners)
{
    if (!owners || owners->type != JSON_ARR) return;
    size_t count = owners->num_children < 16 ? owners->num_children : 16;
    for (size_t i = 0; i < count; ++i) {
        const struct json_value *owner = json_at(owners, i);
        const char *file = json_get_str(json_get(owner, "file"));
        if (file && file[0]) emit_kv_wrap(b, e, 6, "owner", file);
        code_guide_strings(b, e, json_get(owner, "rules"), "rule");
    }
    if (owners->num_children > count) emit_kv_wrap(b, e, 6, "more", "Additional owners omitted from text.");
}
/* One fact: topic.key, the claim, and the literal a gate re-proves. */
static void code_guide_fact(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *fact)
{
    const char *topic = json_get_str(json_get(fact, "topic"));
    const char *key = json_get_str(json_get(fact, "key"));
    const char *claim = json_get_str(json_get(fact, "claim"));
    const char *anchor = json_get_str(json_get(fact, "anchor"));
    char name[128];
    if (topic && key && snprintf(name, sizeof name, "%s.%s", topic, key) > 0)
        emit_kv_wrap(b, e, 6, "fact", name);
    if (claim && claim[0]) emit_kv_wrap(b, e, 6, "claim", claim);
    if (anchor && anchor[0]) emit_kv_wrap(b, e, 6, "anchor", anchor);
}

/* The orientation facts, each with the literal a gate re-proves, then how
 * many more the paths name than the rows shown. */
static void code_guide_facts(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *data)
{
    const struct json_value *facts = json_get(data, "facts");
    if (facts && facts->type == JSON_ARR) {
        size_t count = facts->num_children < 16 ? facts->num_children : 16;
        for (size_t i = 0; i < count; ++i)
            code_guide_fact(b, e, json_at(facts, i));
        if (facts->num_children > count)
            emit_kv_wrap(b, e, 6, "more", "Additional facts omitted from text.");
    }
    const struct json_value *facts_total = json_get(data, "facts_total");
    if (facts_total && facts_total->type == JSON_INT) {
        char note[160];
        if (snprintf(note, sizeof note,
                     "%lld orientation facts name these paths; dev agent orient "
                     "--query=<path> lists them all.",
                     (long long)json_get_int(facts_total)) > 0)
            emit_kv_wrap(b, e, 6, "note", note);
    }
}
static void code_guide_lessons(struct buf *b, const struct zcl_cli_render_env *e,
                               const struct json_value *lessons)
{
    if (!lessons || lessons->type != JSON_ARR) return;
    size_t count = lessons->num_children < 16 ? lessons->num_children : 16;
    for (size_t i = 0; i < count; ++i) {
        const struct json_value *lesson = json_at(lessons, i);
        const char *slug = json_get_str(json_get(lesson, "slug"));
        const char *rule = json_get_str(json_get(lesson, "rule"));
        if (slug && slug[0]) emit_kv_wrap(b, e, 6, "lesson", slug);
        if (rule && rule[0]) emit_kv_wrap(b, e, 6, "rule", rule);
    }
    if (lessons->num_children > count) emit_kv_wrap(b, e, 6, "more", "Additional lessons omitted from text.");
}
static void code_guide_provenance(struct buf *b, const struct zcl_cli_render_env *e,
                                  const struct json_value *data)
{
    const char *revision = json_get_str(json_get(data, "source_revision"));
    if (revision && revision[0]) emit_kv_wrap(b, e, 6, "source", revision);
    if (json_get_bool(json_get(data, "source_revision_unavailable")))
        emit_kv_wrap(b, e, 6, "source", "HEAD unavailable");
    const struct json_value *failure = json_get(data, "previous_failure");
    const char *failure_status = json_get_str(json_get(failure, "status"));
    const char *failure_source = json_get_str(json_get(failure, "source"));
    const char *failure_binding = json_get_str(json_get(failure, "revision_binding"));
    if (failure_status && failure_status[0])
        emit_kv_wrap(b, e, 6, "failure", failure_status);
    if (failure_source && failure_source[0])
        emit_kv_wrap(b, e, 6, "evidence", failure_source);
    if (failure_binding && failure_binding[0])
        emit_kv_wrap(b, e, 6, "binding", failure_binding);
    code_guide_strings(b, e, json_get(failure, "failed_groups"), "failed_test");
}
/* The notes under the sections: what was unmapped, unavailable, capped or cut. */
static void code_guide_notes(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *data)
{
    const struct json_value *unmapped = json_get(data, "tests_unmapped");
    const char *unavailable = json_get_str(json_get(data, "lessons_unavailable"));
    if (unmapped && unmapped->type == JSON_BOOL && json_get_bool(unmapped))
        emit_kv_wrap(b, e, 6, "note", "Some tests could not be mapped.");
    if (unavailable && unavailable[0]) emit_kv_wrap(b, e, 6, "wiki", unavailable);
    const struct json_value *capped = json_get(data, "lessons_capped");
    const struct json_value *truncated = json_get(data, "truncated");
    if (capped && capped->type == JSON_BOOL && json_get_bool(capped))
        emit_kv_wrap(b, e, 6, "note", "Wiki lessons are capped.");
    const char *more_cmd = json_get_str(json_get(data, "lessons_more_command"));
    if (more_cmd && more_cmd[0])
        emit_kv_wrap(b, e, 6, "more lessons", more_cmd);
    if (truncated && truncated->type == JSON_BOOL && json_get_bool(truncated))
        emit_kv_wrap(b, e, 6, "note", "Guide is truncated; some context omitted.");
    code_guide_strings(b, e, json_get(data, "cut"), "cut");
}
static void render_code_guide_brief(struct buf *b, const struct zcl_cli_render_env *e,
                                    const struct json_value *data)
{
    code_guide_provenance(b, e, data);
    code_guide_owners(b, e, json_get(data, "owners"));
    code_guide_strings(b, e, json_get(data, "tests"), "test");
    code_guide_facts(b, e, data);
    code_guide_lessons(b, e, json_get(data, "lessons"));
    code_guide_strings(b, e, json_get(data, "next"), "next");
    code_guide_notes(b, e, data);
}

/* Legacy code.guide retains its copyable recipe. */
static void render_code_guide(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *root)
{
    emit_header(b, e, "code.guide");
    buf_putc(b, '\n');
    const struct json_value *data = json_get(root, "data");
    const char *schema = json_get_str(json_get(data, "schema"));
    if (schema && !strcmp(schema, "zcl.code_guide_brief.v1")) {
        render_code_guide_brief(b, e, data);
        return;
    }
    emit_kv(b, e, 6, "run",
            json_get_str(json_get(data, "start_command")));
    emit_kv(b, e, 6, "prove",
            json_get_str(json_get(data, "proof_command")));
    emit_kv(b, e, 6, "lint",
            json_get_str(json_get(data, "lint_command")));
    emit_kv(b, e, 6, "push",
            json_get_str(json_get(data, "push_command")));
    const char *never = json_get_str(json_get(data, "never"));
    if (never && never[0]) {
        buf_putc(b, '\n');
        emit_kv(b, e, 6, "never", never);
    }
}

/* Who is connected: address, direction, advertised height, kind.
 * Lifecycle, bytes, ping, and services stay behind JSON. */
static void peer_row_cells(const struct json_value *row, char *dir, char *h,
                           char *kind, const char **cells)
{
    const struct json_value *inb = json_get(row, "inbound");
    const struct json_value *z23 = json_get(row, "zclassic23");
    const struct json_value *bean = json_get(row, "magicbean");
    const struct json_value *ht = json_get(row, "startingheight");
    bool inbound = inb && inb->type == JSON_BOOL && json_get_bool(inb);
    bool is_z23 = z23 && z23->type == JSON_BOOL && json_get_bool(z23);
    bool is_bean = bean && bean->type == JSON_BOOL && json_get_bool(bean);
    snprintf(dir, 4, "%s", inbound ? "in" : "out");
    if (ht && ht->type == JSON_INT)
        snprintf(h, 12, "%lld", (long long)json_get_int(ht));
    else
        snprintf(h, 12, "?");
    snprintf(kind, 8, "%s", is_z23 ? "z23" : (is_bean ? "bean" : "other"));
    cells[0] = json_get_str(json_get(row, "addr"));
    cells[1] = dir;
    cells[2] = h;
    cells[3] = kind;
}

static void render_peer_list(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *items = data ? json_get(data, "items") : NULL;
    const struct json_value *page = data ? json_get(data, "_page") : NULL;
    int64_t total = page ? json_get_int(json_get(page, "total_items")) : 0;
    size_t n = items && items->type == JSON_ARR ? items->num_children : 0;
    char head[96];
    if (total > (int64_t)n)
        snprintf(head, sizeof(head), "peers — %zu of %lld connected", n,
                 (long long)total);
    else
        snprintf(head, sizeof(head), "peers — %zu connected", n);
    emit_header(b, e, head);
    buf_putc(b, '\n');

    size_t rows = n > e->max_rows ? e->max_rows : n;
    if (rows > 24)
        rows = 24;
    const char *headers[4] = { "ADDR", "DIR", "HEIGHT", "KIND" };
    const char *cellbuf[24 * 4];
    char dirbuf[24][4];
    char hbuf[24][12];
    char kindbuf[24][8];
    for (size_t r = 0; r < rows; r++)
        peer_row_cells(json_at(items, r), dirbuf[r], hbuf[r], kindbuf[r],
                       &cellbuf[r * 4]);
    if (rows > 0)
        emit_table(b, e, 4, headers, cellbuf, rows);
    if (n > rows)
        emit_more_footer(b, n - rows);

    const char *cont = page ? json_get_str(json_get(page, "continue")) : NULL;
    if (cont && cont[0]) {
        buf_putc(b, '\n');
        emit_hint_line(b, e, "run: ", cont);
    }
}

static void render_data_tree(struct buf *b,
                             const struct zcl_cli_render_env *e,
                             const struct json_value *root,
                             const char *command_path)
{
    char head[192];
    snprintf(head, sizeof(head), "%s", command_path ? command_path : "");
    emit_header(b, e, head);
    buf_putc(b, '\n');

    const struct json_value *data = json_get(root, "data");
    struct tree_ctx ctx = {
        .b = b, .e = e, .lines = 0,
        .max_lines = e->max_rows * 3, .truncated = false,
    };
    if (data && data->type == JSON_OBJ)
        emit_tree_object(&ctx, data, 0);
    else if (data && data->type == JSON_ARR)
        emit_tree_array(&ctx, "items", data, 0);
    else {
        char val[256];
        scalar_text(data, val, sizeof(val));
        buf_printf(b, "  %s\n", val);
    }
    if (ctx.truncated)
        buf_puts(b, "... (truncated, pipe to JSON for full)\n");
}

/* ── lab.run: a receipt read like a person ─────────────────────────── */

enum { LAB_TEXT_LINES = 3, LAB_LINE_MAX = 512 };

static const char *lab_str(const struct json_value *v)
{
    const char *s = json_get_str(v);
    return s ? s : "";
}

/* Wall time in plain units: whole ms under 100 ms, else seconds. */
static void lab_fmt_wall(char *out, size_t cap, int64_t us)
{
    if (us < 100000)
        (void)snprintf(out, cap, "%lld ms", (long long)((us + 500) / 1000));
    else
        (void)snprintf(out, cap, "%.2f s", (double)us / 1e6);
}

/* Length of dst[0..w) with a trailing incomplete UTF-8 sequence dropped,
 * so a cut never leaves half a character. */
static size_t lab_whole_chars(const char *dst, size_t w)
{
    size_t j = w;
    while (j > 0 && ((unsigned char)dst[j - 1] & 0xC0) == 0x80)
        j--;
    if (j == 0 || (unsigned char)dst[j - 1] < 0xC0)
        return w;
    unsigned char lead = (unsigned char)dst[j - 1];
    size_t need = (lead & 0xE0) == 0xC0 ? 2 : (lead & 0xF0) == 0xE0 ? 3 : 4;
    return w - (j - 1) < need ? j - 1 : w;
}

/* The one sanitizer for text that came from the program, the compiler or
 * the user (output, diagnostics, file names). Control bytes, DEL and the
 * two-byte C1 forms (CSI included) become visible \xNN escapes, so no
 * escape sequence reaches the terminal. A cut at the buffer end is marked
 * with the same ellipsis the width truncation uses. */
static void lab_clean(char *dst, size_t cap, const char *s, size_t n)
{
    size_t w = 0;
    bool cut = false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        bool esc = c < 0x20 || c == 0x7F;
        char piece[8] = { (char)c, '\0' };
        size_t pl = 1;
        if (c == 0xC2 && i + 1 < n && (unsigned char)s[i + 1] >= 0x80 &&
            (unsigned char)s[i + 1] <= 0x9F) {
            c = (unsigned char)s[++i];
            esc = true;
        }
        if (esc)
            pl = (size_t)snprintf(piece, sizeof(piece), "\\x%02x", c);
        if (w + pl + 4 > cap) {
            cut = true;
            break;
        }
        memcpy(dst + w, piece, pl);
        w += pl;
    }
    if (cut) {
        w = lab_whole_chars(dst, w);
        memcpy(dst + w, "…", 3);
        w += 3;
    }
    dst[w] = '\0';
}

/* Up to LAB_TEXT_LINES lines of a captured stream, sanitized; says when
 * the stream or the line count was cut short. */
static void lab_emit_text(struct buf *b, const struct zcl_cli_render_env *e,
                          const char *key, const char *text, bool cut)
{
    const char *p = text ? text : "";
    int shown = 0;
    while (*p && shown < LAB_TEXT_LINES) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[LAB_LINE_MAX];
        lab_clean(line, sizeof(line), p, len);
        emit_kv(b, e, 7, shown == 0 ? key : "", line);
        shown++;
        p += len + (nl ? 1 : 0);
    }
    if (*p || cut)
        emit_kv(b, e, 7, "", "… (more output not shown)");
}

/* The label every diagnostic row carries: its own severity. */
static const char *lab_sev_label(const char *sev)
{
    if (!sev)
        return "diagnostic";
    if (strcmp(sev, "error") == 0)
        return "error";
    if (strcmp(sev, "warning") == 0)
        return "warning";
    if (strcmp(sev, "note") == 0)
        return "note";
    return "diagnostic";
}

/* The first diagnostics of a failed compile, errors before notes. */
static int lab_emit_diagnostics(struct buf *b,
                                const struct zcl_cli_render_env *e,
                                const struct json_value *diags)
{
    int shown = 0;
    for (int pass = 0; pass < 2 && diags && diags->type == JSON_ARR; pass++) {
        for (size_t i = 0; i < diags->num_children && shown < LAB_TEXT_LINES; i++) {
            const struct json_value *d = &diags->children[i];
            const char *sev = json_get_str(json_get(d, "severity"));
            if ((sev && strcmp(sev, "error") == 0) != (pass == 0))
                continue;
            const char *m = lab_str(json_get(d, "message"));
            char msg[LAB_LINE_MAX], line[LAB_LINE_MAX + 48];
            lab_clean(msg, sizeof(msg), m, strlen(m));
            (void)snprintf(line, sizeof(line), "%lld:%lld %s",
                           (long long)json_get_int(json_get(d, "line")),
                           (long long)json_get_int(json_get(d, "col")), msg);
            emit_kv(b, e, 7, lab_sev_label(sev), line);
            shown++;
        }
    }
    return shown;
}

/* A compile that failed without a parsed diagnostic (never started, timed
 * out, or only raw compiler output) still says why. */
static void lab_emit_compile_reason(struct buf *b,
                                    const struct zcl_cli_render_env *e,
                                    const struct json_value *comp)
{
    if (lab_emit_diagnostics(b, e, json_get(comp, "diagnostics")) > 0)
        return;
    const char *d = lab_str(json_get(comp, "detail"));
    const char *tail = lab_str(json_get(comp, "raw_tail"));
    if (d[0])
        lab_emit_text(b, e, "error", d, false);
    else if (tail[0])
        lab_emit_text(b, e, "error", tail, false);
    else
        emit_kv(b, e, 7, "error", "no compiler message was recorded");
}

/* The `ran` row, only for a run that happened: exit, signal, timeout or
 * disk limit stated plainly. */
static void lab_emit_ran(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *run)
{
    char wall[32], line[160], sig[64];
    lab_fmt_wall(wall, sizeof(wall), json_get_int(json_get(run, "wall_us")));
    const char *sn = lab_str(json_get(run, "signal_name"));
    lab_clean(sig, sizeof(sig), sn, strlen(sn));
    if (json_get_bool(json_get(run, "timed_out")))
        (void)snprintf(line, sizeof(line), "timed out, stopped after %s", wall);
    else if (json_get_bool(json_get(run, "disk_exceeded")))
        (void)snprintf(line, sizeof(line), "stopped: disk limit exceeded after %s", wall);
    else if (sig[0])
        (void)snprintf(line, sizeof(line), "killed by %s after %s", sig, wall);
    else
        (void)snprintf(line, sizeof(line), "exit %lld in %s, %.1f MB peak",
                       (long long)json_get_int(json_get(run, "exit_code")),
                       wall,
                       (double)json_get_int(json_get(run, "max_rss_kb")) / 1024.0);
    emit_kv(b, e, 7, "ran", line);
}

/* What the sandbox held, claimed only for the fields the receipt carries
 * and only for a program that ran. */
static void lab_emit_sandbox(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *conf)
{
    const struct json_value *net = json_get(conf, "network");
    const struct json_value *seccomp = json_get(conf, "seccomp");
    const char *fs = json_get_str(json_get(conf, "filesystem"));
    const char *proc = json_get_str(json_get(conf, "processes"));
    char line[LAB_LINE_MAX], fsc[96];
    size_t w = 0;
    line[0] = '\0';
    if (net && net->type == JSON_STR)
        w += (size_t)snprintf(line + w, sizeof(line) - w, "%s",
                              strcmp(net->val.s, "denied") == 0
                                  ? "no network" : "network open");
    if (fs) {
        lab_clean(fsc, sizeof(fsc), fs, strlen(fs));
        w += (size_t)snprintf(line + w, sizeof(line) - w, "%s%s",
                              w ? ", " : "", fsc);
    }
    if (proc && strncmp(proc, "no fork", 7) == 0)
        w += (size_t)snprintf(line + w, sizeof(line) - w, "%s%s",
                              w ? ", " : "", "no fork");
    if (seccomp && seccomp->type == JSON_BOOL && !seccomp->val.b)
        (void)snprintf(line + w, sizeof(line) - w, "%s%s", w ? ", " : "",
                       "seccomp off");
    if (line[0])
        emit_kv(b, e, 7, "sandbox", line);
}

/* A sanitizer finding is stated plainly with its first quoted line. */
static void lab_emit_sanitizer(struct buf *b,
                               const struct zcl_cli_render_env *e,
                               const struct json_value *san)
{
    int64_t n = json_get_int(json_get(san, "findings"));
    if (n <= 0)
        return;
    char count[48];
    (void)snprintf(count, sizeof(count), "%lld sanitizer finding%s",
                   (long long)n, n == 1 ? "" : "s");
    emit_kv(b, e, 7, "caught", count);
    const char *first = json_get_str(json_get(san, "first"));
    if (first && first[0])
        lab_emit_text(b, e, "", first, false);
}

/* The rows after a run that happened. */
static void lab_emit_ran_rows(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *data)
{
    const struct json_value *run = json_get(data, "run");
    lab_emit_ran(b, e, run);
    lab_emit_sandbox(b, e, json_get(data, "confinement"));
    lab_emit_sanitizer(b, e, json_get(data, "sanitizer"));
    const char *out = json_get_str(json_get(run, "stdout"));
    if (out && out[0])
        lab_emit_text(b, e, "output", out,
                      json_get_bool(json_get(run, "stdout_truncated")));
    const char *err = json_get_str(json_get(run, "stderr"));
    if (err && err[0])
        lab_emit_text(b, e, "stderr", err,
                      json_get_bool(json_get(run, "stderr_truncated")));
}

/* The `built` row: only claims sanitizers when the receipt says so. */
static void lab_emit_built(struct buf *b, const struct zcl_cli_render_env *e,
                           const struct json_value *comp,
                           const struct json_value *san)
{
    char wall[32], line[160];
    lab_fmt_wall(wall, sizeof(wall), json_get_int(json_get(comp, "wall_us")));
    const struct json_value *en = json_get(san, "enabled");
    const char *st = lab_str(json_get(san, "status"));
    const char *what = "failed";
    if (json_get_bool(json_get(comp, "ok")))
        what = strcmp(st, "unavailable") == 0
                   ? "strict C23, sanitizers unavailable"
               : !en || en->type != JSON_BOOL ? "strict C23"
               : en->val.b ? "strict C23, sanitizers on"
                           : "strict C23, sanitizers off";
    (void)snprintf(line, sizeof(line), "%s (%s)", what, wall);
    emit_kv(b, e, 7, "built", line);
}

static void render_lab_run(struct buf *b, const struct zcl_cli_render_env *e,
                           const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *comp = json_get(data, "compile");
    char file[LAB_LINE_MAX], head[LAB_LINE_MAX + 16], line[160];
    const char *f = lab_str(json_get(data, "file"));
    lab_clean(file, sizeof(file), f, strlen(f));
    (void)snprintf(head, sizeof(head), "lab run  %s", file);
    emit_header(b, e, head);
    lab_emit_built(b, e, comp, json_get(data, "sanitizer"));
    if (!json_get_bool(json_get(comp, "ok"))) {
        lab_emit_compile_reason(b, e, comp);
        emit_kv(b, e, 7, "ran", "did not run: the program did not compile");
    } else if (!json_get_bool(json_get(json_get(data, "run"), "ran"))) {
        const char *d = lab_str(json_get(comp, "detail"));
        char dc[96];
        lab_clean(dc, sizeof(dc), d, strlen(d));
        (void)snprintf(line, sizeof(line), "did not run%s%s",
                       dc[0] ? ": " : " (no run was recorded)", dc);
        emit_kv(b, e, 7, "ran", line);
    } else {
        lab_emit_ran_rows(b, e, data);
    }
    const char *root_hex = lab_str(json_get(data, "root"));
    if (root_hex[0] && json_get_bool(json_get(json_get(data, "run"), "ran"))) {
        char hex[40];
        lab_clean(hex, sizeof(hex), root_hex, strnlen(root_hex, 12));
        (void)snprintf(line, sizeof(line), "%s%s", hex,
                       json_get_bool(json_get(json_get(data, "cache"), "hit"))
                           ? " (cached)" : "");
        emit_kv(b, e, 7, "receipt", line);
    }
}

/* z23 app list for a human: the apps `app open` can start come first, each
 * with the command that opens it; an app not built yet shows its build
 * hint instead. Then the manifest-only apps and the copies. The canonical
 * JSON keeps every field. */
static void app_list_copy_names(char *out, size_t cap,
                                const struct json_value *arr)
{
    size_t len = 0;
    out[0] = '\0';
    for (size_t i = 0; arr && arr->type == JSON_ARR && i < arr->num_children;
         i++) {
        const struct json_value *it = json_at(arr, i);
        const char *s = json_get_str(json_get(it, "name"));
        int n = snprintf(out + len, cap - len, "%s%s", len ? ", " : "",
                         s ? s : "");
        if (n < 0 || (size_t)n >= cap - len)
            break;
        len += (size_t)n;
    }
}

static bool app_list_copy_rows(struct buf *b,
                               const struct zcl_cli_render_env *e,
                               const struct json_value *copies)
{
    bool labeled = false;
    for (size_t i = 0; copies && copies->type == JSON_ARR &&
                       i < copies->num_children; i++) {
        if (json_get(json_at(copies, i), "build_mode")) {
            labeled = true;
            break;
        }
    }
    for (size_t i = 0; labeled && i < copies->num_children; i++) {
        const struct json_value *copy = json_at(copies, i);
        const char *name = lab_str(json_get(copy, "name"));
        const char *mode = json_get_str(json_get(copy, "build_mode"));
        char label[512];
        if (mode && strcmp(mode, "none") == 0)
            (void)snprintf(label, sizeof(label), "%s (none)", name);
        else if (mode && (strcmp(mode, "recipe") == 0 ||
                          strcmp(mode, "makefile") == 0))
            (void)snprintf(label, sizeof(label), "%s (%s, %s)", name, mode,
                           json_get_bool(json_get(copy, "cross_device_portable"))
                               ? "portable" : "host-only");
        else
            (void)snprintf(label, sizeof(label), "%s", name);
        emit_kv_wrap(b, e, 10, i ? "" : "your copies", label);
    }
    return labeled;
}

/* App hints escape spaces in shell words with backslashes. Keep the
 * arguments, including an explicit datadir, when shortening the program. */
static const char *app_list_word_end(const char *word)
{
    while (*word && *word != ' ') {
        if (*word == '\\' && word[1])
            word++;
        word++;
    }
    return word;
}

enum { APP_LIST_COMMAND_CAP = 4224 };

static void app_list_command(struct buf *b, const struct zcl_cli_render_env *e,
                             const char *key, const char *command)
{
    char short_command[APP_LIST_COMMAND_CAP];
    const char *tail = app_list_word_end(command);
    if (*tail) {
        int n = snprintf(short_command, sizeof(short_command), "z23%s", tail);
        if (n > 0 && (size_t)n < sizeof(short_command))
            command = short_command;
    }
    if (strcmp(key, "next") == 0 && strlen(command) + 6 <= (size_t)e->width)
        emit_hint_line(b, e, "next: ", command);
    else
        emit_kv_command(b, e, 5, key, command);
}

/* True when the row can be opened now: installed, or a kept version that
 * is checked when opened. */
static bool app_list_openable(const struct json_value *it)
{
    const char *source = json_get_str(json_get(it, "source"));
    return (source && strcmp(source, "kept") == 0) ||
           json_get_bool(json_get(it, "installed"));
}

/* The first build hint among launchable rows that are not built yet. */
static const char *app_list_first_build(const struct json_value *launch)
{
    for (size_t i = 0; launch && launch->type == JSON_ARR &&
                       i < launch->num_children; i++) {
        const struct json_value *it = json_at(launch, i);
        const char *hint = lab_str(json_get(it, "build_hint"));
        if (hint[0] && !app_list_openable(it))
            return hint;
    }
    return NULL;
}

/* The next command for a tasks/open verb, scoped to the first openable
 * row: the program path and explicit datadir become a pasteable
 * `z23 ... app open <id>`; a kept row lends its own open command. */
static const char *app_list_next_open(char *open, size_t cap,
                                      const char *args, const char *verb,
                                      const struct json_value *first,
                                      const char *next)
{
    const char *id = lab_str(json_get(first, "id"));
    const char *command = lab_str(json_get(first, "open"));
    if (*id && id[strspn(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                             "0123456789_.:@+-")] == '\0') {
        int n = snprintf(open, cap, "z23%.*s app open %s",
                         (int)(verb - args), args, id);
        if (n > 0 && (size_t)n < cap)
            return open;
    } else if (*command) {
        return command;
    }
    return next;
}

static void app_list_next(struct buf *b, const struct zcl_cli_render_env *e,
                          const struct json_value *data,
                          const struct json_value *first,
                          const struct json_value *launch)
{
    const char *next = lab_str(json_get(data, "next"));
    if (!*next)
        return;
    const char *args = app_list_word_end(next);
    const char *verb = args;
    if (strncmp(verb, " -datadir=", 10) == 0)
        verb = app_list_word_end(verb + 1);
    char open[APP_LIST_COMMAND_CAP];
    if (strncmp(verb, " app tasks ", 11) == 0 ||
        strncmp(verb, " app open ", 10) == 0) {
        if (!first) {
            /* No app is openable yet: the build hint is the honest next
             * step, emitted verbatim (never the z23 program rewrite). */
            const char *build = app_list_first_build(launch);
            if (build) {
                buf_putc(b, '\n');
                if (strlen(build) + 6 <= (size_t)e->width)
                    emit_hint_line(b, e, "next: ", build);
                else
                    emit_kv_command(b, e, 5, "next", build);
                return;
            }
        } else {
            next = app_list_next_open(open, sizeof(open), args, verb, first,
                                      next);
        }
    }
    buf_putc(b, '\n');
    app_list_command(b, e, "next", next);
}

static void app_list_web_rows(struct buf *b, const struct zcl_cli_render_env *e,
                              const struct json_value *apps)
{
    if (json_size(apps) == 0)
        return;
    buf_putc(b, '\n');
    emit_header(b, e, "web apps");
    emit_kv_wrap(b, e, 0, "", "your node serves these while it runs "
                              "(-httpsport sets the port)");
    for (size_t i = 0; i < json_size(apps); i++) {
        const char *id = json_get_str(json_at(apps, i));
        if (!id || !*id)
            continue;
        char url[512];
        (void)snprintf(url, sizeof(url), "https://127.0.0.1:8443/%s", id);
        emit_kv_wrap(b, e, 0, "", url);
    }
}

/* One launchable row: the id and its state, then the command that opens
 * an openable row or, for an app not built yet, the command that builds
 * it (an open command on an unbuilt row would fail not_installed).
 * Returns whether the row is openable now. */
static bool app_list_row(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *it)
{
    const char *id = json_get_str(json_get(it, "id"));
    const char *cmd = json_get_str(json_get(it, "open"));
    const char *source = json_get_str(json_get(it, "source"));
    bool openable = app_list_openable(it);
    const char *state = source && strcmp(source, "kept") == 0
        ? "kept version; checked when opened"
        : (openable ? "installed" : "not installed yet");
    char row[512];
    (void)snprintf(row, sizeof(row), "%s - %s", id ? id : "?", state);
    emit_kv_wrap(b, e, 0, "", row);
    if (openable && cmd && cmd[0])
        app_list_command(b, e, "open", cmd);
    else if (!openable) {
        /* A build hint is its own command, not a z23 program path: emit
         * it verbatim so a word like `make` is never rewritten. */
        const char *hint = lab_str(json_get(it, "build_hint"));
        if (hint[0])
            emit_kv_command(b, e, 5, "build", hint);
    }
    return openable;
}

static void render_app_list(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *launch = json_get(data, "launchable");
    const struct json_value *first = NULL;
    char names[256];
    emit_header(b, e, "apps you can open");
    buf_putc(b, '\n');
    for (size_t i = 0; launch && launch->type == JSON_ARR &&
                       i < launch->num_children; i++) {
        const struct json_value *it = json_at(launch, i);
        if (app_list_row(b, e, it) && !first)
            first = it;
    }
    app_list_web_rows(b, e, json_get(data, "apps"));
    const struct json_value *copies = json_get(data, "copies");
    if (!app_list_copy_rows(b, e, copies)) {
        app_list_copy_names(names, sizeof(names), copies);
        if (names[0])
            emit_kv(b, e, 10, "your copies", names);
    }
    app_list_next(b, e, data, first, launch);
}

/* z23 app open for a human: the envelope's own sentence, one line. The
 * launch and raise message lives in data (app_render puts it there), so a
 * top-level lookup would silently drop it. */
static void render_app_open(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *root)
{
    const char *msg = json_get_str(json_get(json_get(root, "data"), "message"));
    if (!msg || !msg[0])
        msg = "app opened";
    buf_puts_trunc(b, msg, (size_t)e->width);
    buf_putc(b, '\n');
}

/* ── app menu leaves: short readable blocks ────────────────────────── */

/* One kv row when the string field is present and non-empty. */
static void app_kv_field(struct buf *b, const struct zcl_cli_render_env *e,
                         size_t kw, const char *key,
                         const struct json_value *data, const char *field)
{
    const char *s = lab_str(json_get(data, field));
    if (s[0])
        emit_kv(b, e, kw, key, s);
}

static const char *app_yes_no(const struct json_value *v)
{
    return json_get_bool(v) ? "yes" : "no";
}

/* Wrap identifiers and paths without dropping bytes at column boundaries.
 * Replace non-printable bytes before they reach the terminal. */
static void emit_ascii_row(struct buf *b, const struct zcl_cli_render_env *e,
                           size_t kw, const char *key, const char *value)
{
    char line[512];
    size_t width = (size_t)e->width;
    size_t room = width > kw + 4 ? width - kw - 4 : 1;
    if (room >= sizeof(line))
        room = sizeof(line) - 1;
    for (size_t len = strlen(value); len > 0; key = "") {
        size_t take = len > room ? room : len;
        for (size_t i = 0; i < take; i++) {
            unsigned char c = (unsigned char)value[i];
            line[i] = c >= 0x20 && c <= 0x7e ? (char)c : '?';
        }
        line[take] = '\0';
        emit_kv(b, e, kw, key, line);
        value += take;
        len -= take;
    }
}

static void render_card_summary(struct buf *b, const struct zcl_cli_render_env *e,
                                const char *summary)
{
    char line[768];
    snprintf(line, sizeof(line), "%s", summary);
    menu_ascii(line);
    emit_kv_wrap(b, e, 10, "Summary", line);
}

static void render_card_row(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *row, bool local)
{
    emit_ascii_row(b, e, 10, "ID", lab_str(json_get(row, "id")));
    if (local) {
        emit_ascii_row(b, e, 10, "Difficulty", lab_str(json_get(row, "difficulty")));
        emit_ascii_row(b, e, 10, "Time", lab_str(json_get(row, "time")));
    } else {
        emit_ascii_row(b, e, 10, "Name", lab_str(json_get(row, "name")));
        emit_ascii_row(b, e, 10, "Level", lab_str(json_get(row, "level")));
        emit_ascii_row(b, e, 10, "Status", lab_str(json_get(row, "state")));
    }
    render_card_summary(b, e, lab_str(json_get(row, local ? "summary" : "outcome")));
}

static void render_work_list(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *root)
{
    struct zcl_cli_render_env plain = *e;
    plain.ansi = false;
    if (plain.width > 80)
        plain.width = 80;
    const struct json_value *data = json_get(root, "data");
    bool local = strcmp(lab_str(json_get(data, "source")), "local_catalog") == 0;
    const struct json_value *rows = json_get(data, "cards");
    buf_puts(b, local ? "Starter cards (local catalog)\n" : "Work cards (live board)\n");
    if (json_size(rows) == 0)
        buf_puts(b, "No cards to show.\n");
    for (size_t i = 0; i < json_size(rows); i++) {
        buf_puts(b, "\n");
        render_card_row(b, &plain, json_at(rows, i), local);
    }
    if (local)
        emit_kv_wrap(b, &plain, 0, "",
            "See docs/work/VOLUNTEER_CARDS.md for details. Check for claims before starting.");
}

/* z23 app discover <link> without --offer: the room's offer lines, one
 * sanitized row each, capped like every other list. Offer text arrives
 * from the network, so it reaches the terminal only through the ASCII row
 * sanitizer that replaces control bytes. */
static void app_discover_list(struct buf *b,
                              const struct zcl_cli_render_env *e,
                              const struct json_value *data)
{
    const struct json_value *lines = json_get(data, "lines");
    size_t n = lines && lines->type == JSON_ARR ? lines->num_children : 0;
    char head[96];
    (void)snprintf(head, sizeof(head),
                   "app discover: %zu offer%s, nothing stored",
                   n, n == 1 ? "" : "s");
    emit_header(b, e, head);
    buf_putc(b, '\n');
    emit_ascii_row(b, e, 12, "source", lab_str(json_get(data, "source")));
    buf_putc(b, '\n');
    if (n == 0)
        buf_puts(b, "  no offers yet\n");
    for (size_t i = 0; i < n && i < e->max_rows; i++) {
        const char *line = json_get_str(json_at(lines, i));
        if (line && line[0])
            emit_ascii_row(b, e, 0, "", line);
    }
    if (n > e->max_rows)
        emit_more_footer(b, n - e->max_rows);
}

/* z23 app discover --offer: the one signed post that was verified and
 * handed to the node's board, plus the command that completes the
 * journey. Every value is network text, so it goes through the sanitizer. */
static void render_app_discover(struct buf *b,
                                const struct zcl_cli_render_env *e,
                                const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    if (json_get(data, "lines")) {
        app_discover_list(b, e, data);
        return;
    }
    emit_header(b, e, "app discover: offer ingested");
    buf_putc(b, '\n');
    emit_ascii_row(b, e, 12, "name", lab_str(json_get(data, "name")));
    emit_ascii_row(b, e, 12, "publisher", lab_str(json_get(data, "publisher")));
    emit_ascii_row(b, e, 12, "root", lab_str(json_get(data, "root")));
    emit_ascii_row(b, e, 12, "offer", lab_str(json_get(data, "offer_id")));
    emit_kv(b, e, 12, "board",
            json_get_bool(json_get(data, "stored")) ? "stored" : "not stored");
    const char *next = lab_str(json_get(data, "next"));
    if (next[0]) {
        buf_putc(b, '\n');
        emit_kv_command(b, e, 12, "next", next);
    }
}

static void render_app_onboard(struct buf *b, const struct zcl_cli_render_env *e,
                               const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *platform = json_get(data, "platform");
    const struct json_value *caps = json_get(data, "capabilities");
    const struct json_value *reasons = json_get(caps, "refusal_reason");
    emit_header(b, e, "Get started with Z23 apps");
    buf_putc(b, '\n');
    emit_kv(b, e, 15, "OS", lab_str(json_get(platform, "os")));
    emit_kv(b, e, 15, "Architecture", lab_str(json_get(platform, "arch")));
    emit_ascii_row(b, e, 15, "App data", lab_str(json_get(data, "datadir")));
    buf_puts(b, "\nPlatform support and build confinement\n");
    for (size_t i = 0; i < json_size(caps); ++i) {
        const struct json_value *cap = json_at(caps, i);
        if (cap->type != JSON_BOOL) continue;
        emit_kv(b, e, 15, caps->keys[i],
                json_get_bool(cap) ? "available" :
                lab_str(json_get(reasons, caps->keys[i])));
    }
    buf_puts(b, "\nPlay and native confirmation windows require a desktop session.\n"
                "Install and play → Create a copy → Remix with AI → Build and preview\n"
                "Keep → Share a file → Receive\n"
                "Keep and Share require consent. Receiving a copy executes nothing.\n");
    if (json_get_bool(json_get(caps, "mcp"))) {
        const struct json_value *setup = json_get(data, "mcp_setup");
        buf_puts(b, "\nMCP setup uses z23 from the client's PATH.\n\nClaude Code\n");
        buf_puts(b, lab_str(json_get(setup, "claude_cmd")));
        buf_puts(b, "\n\nCodex config.toml\n");
        buf_puts(b, lab_str(json_get(setup, "codex_toml")));
    }
}

/* Build form and whether another device can build it.
 * A missing or empty field leaves its line out. */
static void build_portability_rows(struct buf *b,
                                   const struct zcl_cli_render_env *e,
                                   size_t kw, const struct json_value *data)
{
    const struct json_value *portable =
        json_get(data, "cross_device_portable");
    emit_ascii_row(b, e, kw, "build mode",
                   lab_str(json_get(data, "build_mode")));
    if (portable && portable->type == JSON_BOOL)
        emit_kv(b, e, kw, "portable", app_yes_no(portable));
}

static void bundle_field(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *data, const char *label,
                         const char *field)
{
    emit_ascii_row(b, e, 12, label, lab_str(json_get(data, field)));
}

static void bundle_count(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *data, const char *label,
                         const char *field)
{
    const struct json_value *n = json_get(data, field);
    if (!n || n->type != JSON_INT)
        return;
    char value[32];
    (void)snprintf(value, sizeof(value), "%lld", (long long)json_get_int(n));
    emit_ascii_row(b, e, 12, label, value);
}

static void bundle_header(struct buf *b, const struct zcl_cli_render_env *e,
                          const struct json_value *data, const char *title)
{
    buf_puts(b, title);
    buf_puts(b, "\n\n");
    bundle_field(b, e, data, "name", "name");
    bundle_field(b, e, data, "signer", "publisher_fingerprint");
}

static bool bundle_is_plan(const struct json_value *data)
{
    return strcmp(lab_str(json_get(data, "stage")), "plan") == 0;
}

static void bundle_plan(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *data, const char *status)
{
    emit_kv(b, e, 12, "plan", status);
    bundle_field(b, e, data, "plan ID", "plan_id");
}

static void render_bundle_sign(struct buf *b, const struct zcl_cli_render_env *e,
                               const struct json_value *root)
{
    struct zcl_cli_render_env plain = *e;
    plain.ansi = false;
    const struct json_value *data = json_get(root, "data");
    bool plan = bundle_is_plan(data);
    bundle_header(b, &plain, data, "zcode bundle sign");
    if (plan)
        bundle_plan(b, &plain, data, "share file not written");
    bundle_field(b, &plain, data, "file", plan ? "output" : "share_file");
    bundle_field(b, &plain, data, "package root", "package_root");
    bundle_count(b, &plain, data, "source bytes", "bytes");
    build_portability_rows(b, &plain, 12, data);
    bundle_field(b, &plain, data, "next", "next");
}

static void render_bundle_verify(struct buf *b, const struct zcl_cli_render_env *e,
                                 const struct json_value *root)
{
    struct zcl_cli_render_env plain = *e;
    plain.ansi = false;
    const struct json_value *data = json_get(root, "data");
    const struct json_value *verified = json_get(data, "verified");
    bundle_header(b, &plain, data, "zcode bundle verify");
    if (verified && verified->type == JSON_BOOL)
        emit_kv(b, &plain, 12, "signature",
                json_get_bool(verified) ? "verified" : "invalid");
    bundle_field(b, &plain, data, "package root", "package_root");
    bundle_field(b, &plain, data, "release ID", "release_id");
    bundle_field(b, &plain, data, "parent root", "parent_release_root");
    bundle_count(b, &plain, data, "files", "files");
    build_portability_rows(b, &plain, 12, data);
    bundle_field(b, &plain, data, "next", "next");
}

static void render_bundle_receive(struct buf *b, const struct zcl_cli_render_env *e,
                                  const struct json_value *root)
{
    struct zcl_cli_render_env plain = *e;
    plain.ansi = false;
    const struct json_value *data = json_get(root, "data");
    bool plan = bundle_is_plan(data);
    bundle_header(b, &plain, data, "zcode bundle receive");
    if (plan) {
        bundle_plan(b, &plain, data, "nothing written yet");
        emit_kv_wrap(b, &plain, 12, "trust", "check signer and package root");
    }
    /* The preview includes its destination in the confirmation text. */
    bundle_field(b, &plain, data, "destination", "destination");
    bundle_field(b, &plain, data, "package root", "package_root");
    bundle_field(b, &plain, data, "trust record", "trust_record");
    build_portability_rows(b, &plain, 12, data);
    bundle_field(b, &plain, data, "next", "next");
}

static void app_portability_rows(struct buf *b,
                                 const struct zcl_cli_render_env *e,
                                 size_t kw, const struct json_value *data)
{
    build_portability_rows(b, e, kw, data);
    const char *note = lab_str(json_get(data, "cross_device_note"));
    if (note[0])
        emit_kv_wrap(b, e, kw, "note", note);
}

/* z23 app inspect <app>: what the registry knows, and how to build it. */
static void render_app_inspect(struct buf *b,
                               const struct zcl_cli_render_env *e,
                               const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    char head[160];
    (void)snprintf(head, sizeof(head), "app %s", lab_str(json_get(data, "app_id")));
    emit_header(b, e, head);
    buf_putc(b, '\n');
    app_kv_field(b, e, 9, "status", data, "status");
    app_kv_field(b, e, 9, "source", data, "source");
    app_kv_field(b, e, 9, "authority", data, "authority");
    app_kv_field(b, e, 9, "manifest", data, "manifest");
    app_kv_field(b, e, 9, "program", data, "path");
    if (json_get(data, "build_mode")) {
        app_kv_field(b, e, 12, "build mode", data, "build_mode");
        emit_kv(b, e, 12, "cross-device",
                app_yes_no(json_get(data, "cross_device_portable")));
    }
    const char *hint = lab_str(json_get(data, "build_hint"));
    if (hint[0]) {
        buf_putc(b, '\n');
        emit_kv_command(b, e, 9, "build", hint);
    }
}

/* The exact command that confirms an app.seed plan: the leaf takes no
 * --yes, so the plan_id and confirm go in --input. */
static bool app_seed_confirm_cmd(char *out, size_t cap, const char *app,
                                 const char *plan_id)
{
    if (!app[0] || !plan_id[0] || strpbrk(app, "'\"\\") ||
        strpbrk(plan_id, "'\"\\"))
        return false;
    int n = snprintf(out, cap, "z23 app seed --input='{\"app\":\"%s\","
                     "\"plan_id\":\"%s\",\"confirm\":true}'", app, plan_id);
    return n > 0 && (size_t)n < cap;
}

static void app_seed_plan_rows(struct buf *b,
                               const struct zcl_cli_render_env *e,
                               const struct json_value *data)
{
    char line[160];
    (void)snprintf(line, sizeof(line), "%lld files from %s",
                   (long long)json_get_int(json_get(data, "file_count")),
                   lab_str(json_get(data, "source")));
    emit_kv(b, e, 9, "package", line);
    if (json_get_bool(json_get(data, "existing")))
        emit_kv(b, e, 9, "state", "already published by this owner; "
                "confirming writes nothing");
    else if (lab_str(json_get(data, "key_note"))[0])
        emit_kv(b, e, 9, "key", "a new publisher key is made when you confirm");
    app_kv_field(b, e, 9, "key file", data, "key_path");
    app_kv_field(b, e, 9, "plan_id", data, "plan_id");
}

/* z23 app seed <app>: the plan says what will be published and gives the
 * exact confirming command; a confirmed seed shows the release it made. */
static void render_app_seed(struct buf *b, const struct zcl_cli_render_env *e,
                            const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const char *app = lab_str(json_get(data, "app"));
    bool plan = strcmp(lab_str(json_get(data, "stage")), "plan") == 0;
    char head[160], cmd[512];
    (void)snprintf(head, sizeof(head), plan ? "app seed %s  (plan, nothing written yet)"
                                            : "app seed %s", app);
    emit_header(b, e, head);
    buf_putc(b, '\n');
    if (plan)
        app_seed_plan_rows(b, e, data);
    else {
        app_kv_field(b, e, 9, "stage", data, "stage");
        app_kv_field(b, e, 9, "release", data, "release_id");
        app_kv_field(b, e, 9, "publisher", data, "publisher");
        emit_kv(b, e, 9, "existing", app_yes_no(json_get(data, "existing")));
    }
    if (plan && app_seed_confirm_cmd(cmd, sizeof(cmd), app,
                                     lab_str(json_get(data, "plan_id")))) {
        buf_putc(b, '\n');
        emit_kv_command(b, e, 9, "publish", cmd);
    } else if (!plan) {
        const char *next = lab_str(json_get(data, "next"));
        if (next[0]) {
            buf_putc(b, '\n');
            emit_kv(b, e, 9, "next", next);
        }
    }
}

/* z23 app share <copy>: what the copy publishes as and the next command. */
static void render_app_share_copy(struct buf *b,
                                  const struct zcl_cli_render_env *e,
                                  const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    bool plan = strcmp(lab_str(json_get(data, "stage")), "plan") == 0;
    char head[160];
    (void)snprintf(head, sizeof(head), plan ? "app share %s  (plan, nothing written yet)"
                                            : "app share %s",
                   lab_str(json_get(data, "copy")));
    emit_header(b, e, head);
    buf_putc(b, '\n');
    app_kv_field(b, e, 12, "publishes as", data, "publishes_as");
    app_kv_field(b, e, 12, "file", data, "output");
    if (plan) {
        emit_kv(b, e, 12, "saves first", app_yes_no(json_get(data, "saves_first")));
        emit_kv(b, e, 12, "new key", app_yes_no(json_get(data, "makes_key")));
    } else {
        app_kv_field(b, e, 12, "stage", data, "stage");
    }
    if (lab_str(json_get(data, "build_mode"))[0])
        app_portability_rows(b, e, 12, data);
    const char *next = lab_str(json_get(data, "next"));
    if (next[0]) {
        buf_putc(b, '\n');
        emit_kv_command(b, e, 12, "next", next);
    }
}

/* Name in the receive header. "app receive " is 12 columns, so the label
 * stays at most 24 and a 40-column header never grows an ellipsis. A short
 * copy wins. With no copy, the bundle file contributes only its basename
 * (text after the last '/' or '\\'); a missing or longer name is "bundle".
 * The full path still prints on the file line below. */
static const char *app_receive_label(const struct json_value *data)
{
    const char *copy = lab_str(json_get(data, "copy"));
    if (copy[0] != '\0')
        return strlen(copy) <= (size_t)24 ? copy : "bundle";
    const char *file = lab_str(json_get(data, "file"));
    const char *base = file;
    for (const char *p = file; *p != '\0'; ++p)
        if (*p == '/' || *p == '\\')
            base = p + 1;
    if (base[0] != '\0' && strlen(base) <= (size_t)24)
        return base;
    return "bundle";
}

/* The confirming command. `preview_next` stands in when `next` is absent. */
static void app_receive_next(struct buf *b,
                             const struct zcl_cli_render_env *e,
                             const struct json_value *data)
{
    const char *next = lab_str(json_get(data, "next"));
    if (!next[0])
        next = lab_str(json_get(data, "preview_next"));
    if (!next[0])
        return;
    buf_putc(b, '\n');
    emit_kv_command(b, e, 12, "next", next);
}

/* z23 app receive <bundle>: the file, where it lands, and the next command.
 * The header stays within a narrow terminal; a plan says nothing is written
 * yet on its own line, and long paths wrap instead of clipping. */
static void render_app_receive_copy(struct buf *b,
                                    const struct zcl_cli_render_env *e,
                                    const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    bool plan = strcmp(lab_str(json_get(data, "stage")), "plan") == 0;
    const char *file = lab_str(json_get(data, "file"));
    const char *dest = lab_str(json_get(data, "destination"));
    char head[160];
    (void)snprintf(head, sizeof(head), "app receive %s",
                   app_receive_label(data));
    emit_header(b, e, head);
    buf_putc(b, '\n');
    if (plan)
        emit_kv(b, e, 12, "plan", "nothing written yet");
    if (file[0])
        emit_kv_wrap(b, e, 12, "file", file);
    if (dest[0])
        emit_kv_wrap(b, e, 12, "destination", dest);
    if (!plan)
        app_kv_field(b, e, 12, "stage", data, "stage");
    app_portability_rows(b, e, 12, data);
    app_receive_next(b, e, data);
}

/* z23 app tasks: the saved list, one line per task. */
static void render_app_tasks(struct buf *b, const struct zcl_cli_render_env *e,
                             const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *tasks = json_get(data, "tasks");
    size_t n = tasks && tasks->type == JSON_ARR ? tasks->num_children : 0;
    char line[160];
    emit_header(b, e, "tasks");
    buf_putc(b, '\n');
    (void)snprintf(line, sizeof(line), "%s, revision %lld",
                   lab_str(json_get(data, "save_state")),
                   (long long)json_get_int(json_get(data, "revision")));
    emit_kv(b, e, 6, "saved", line);
    app_kv_field(b, e, 6, "folder", data, "data_directory");
    buf_putc(b, '\n');
    if (n == 0)
        buf_puts(b, "  no tasks yet\n");
    for (size_t i = 0; i < n && i < e->max_rows; i++) {
        const struct json_value *t = json_at(tasks, i);
        char id[24];
        (void)snprintf(id, sizeof(id), "%lld",
                       (long long)json_get_int(json_get(t, "id")));
        (void)snprintf(line, sizeof(line), "[%c] %s",
                       json_get_bool(json_get(t, "done")) ? 'x' : ' ',
                       lab_str(json_get(t, "title")));
        emit_kv(b, e, 3, id, line);
    }
    if (n > e->max_rows)
        emit_more_footer(b, n - e->max_rows);
}

/* z23 app service list: one row per service binding. */
static void render_app_service_list(struct buf *b,
                                    const struct zcl_cli_render_env *e,
                                    const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *items = json_get(data, "services");
    size_t n = items && items->type == JSON_ARR ? items->num_children : 0;
    size_t rows = n > e->max_rows ? e->max_rows : n;
    const char *headers[3] = { "SERVICE", "VERSION", "COMMANDS" };
    const char *cells[24 * 3];
    char head[64];
    if (rows > 24)
        rows = 24;
    (void)snprintf(head, sizeof(head), "app services: %zu", n);
    emit_header(b, e, head);
    buf_putc(b, '\n');
    for (size_t r = 0; r < rows; r++) {
        const struct json_value *it = json_at(items, r);
        cells[r * 3] = lab_str(json_get(it, "service"));
        cells[r * 3 + 1] = lab_str(json_get(it, "version"));
        cells[r * 3 + 2] = lab_str(json_get(it, "command_prefix"));
    }
    if (rows > 0)
        emit_table(b, e, 3, headers, cells, rows);
    if (n > rows)
        emit_more_footer(b, n - rows);
}

/* z23 app transaction-types list: the counts, then one row per type. */
static void render_app_tx_types(struct buf *b,
                                const struct zcl_cli_render_env *e,
                                const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *items = json_get(data, "transaction_types");
    size_t n = items && items->type == JSON_ARR ? items->num_children : 0;
    size_t rows = n > e->max_rows ? e->max_rows : n;
    const char *headers[3] = { "TYPE", "STATUS", "BUILDER" };
    const char *cells[24 * 3];
    char head[128];
    if (rows > 24)
        rows = 24;
    (void)snprintf(head, sizeof(head),
                   "transaction types: %lld (%lld ready, %lld process only)",
                   (long long)json_get_int(json_get(data, "transaction_type_count")),
                   (long long)json_get_int(json_get(data, "ready_count")),
                   (long long)json_get_int(json_get(data, "process_only_count")));
    emit_header(b, e, head);
    buf_putc(b, '\n');
    for (size_t r = 0; r < rows; r++) {
        const struct json_value *it = json_at(items, r);
        const char *builder = lab_str(json_get(it, "builder_command"));
        cells[r * 3] = lab_str(json_get(it, "id"));
        cells[r * 3 + 1] = lab_str(json_get(it, "availability"));
        cells[r * 3 + 2] = builder[0] ? builder : "-";
    }
    if (rows > 0)
        emit_table(b, e, 3, headers, cells, rows);
    if (n > rows)
        emit_more_footer(b, n - rows);
}

static void render_fleet_landing(struct buf *b, const struct zcl_cli_render_env *env,
                                 const struct json_value *root)
{
    (void)env;
    if (!json_get_bool(json_get(root, "ok")) ||
        strcmp(json_get_str(json_get(root, "data_schema")), "zcl.dev_fleet_landing.v1"))
        return;
    const char *screen = json_get_str(json_get(json_get(root, "data"), "screen"));
    if (!screen || !*screen) return;
    for (const unsigned char *p = (const unsigned char *)screen; *p; ++p) {
        if ((*p < 0x20 && *p != '\n') || *p == 0x7f ||
            (*p == 0xc2 && p[1] >= 0x80 && p[1] <= 0x9f)) return;
    }
    size_t n = strlen(screen);
    buf_putn(b, screen, n);
    if (screen[n - 1] != '\n') buf_putc(b, '\n');
}

static void render_discover_doctor(struct buf *b, const struct zcl_cli_render_env *env,
                                   const struct json_value *root)
{
    const struct json_value *data = json_get(root, "data");
    const struct json_value *checks = json_get(data, "checks");
    const struct json_value *summary = json_get(data, "summary");
    const struct json_value *next = json_get(data, "next");
    emit_header(b, env, "Z23 host readiness");
    for (size_t i = 0; i < json_size(checks); i++) {
        const struct json_value *check = json_at(checks, i);
        const char *fix = lab_str(json_get(check, "fix"));
        buf_printf(b, "  [%s] %s\n", lab_str(json_get(check, "status")),
                   lab_str(json_get(check, "id")));
        buf_printf(b, "    %s\n", lab_str(json_get(check, "summary")));
        if (*fix)
            buf_printf(b, "    Fix: %s\n", fix);
    }
    buf_printf(b, "\n  Lab: %s   App preview: %s\n",
               json_get_bool(json_get(summary, "ready_for_lab")) ? "ready" : "needs attention",
               json_get_bool(json_get(summary, "ready_for_apps_preview")) ? "ready" : "needs attention");
    for (size_t i = 0; i < json_size(next); i++)
        emit_hint_line(b, env, "  Next: ", lab_str(json_at(next, i)));
}

/* Recipe renderers for ok=true envelopes, keyed by command path. */
typedef void (*recipe_fn)(struct buf *, const struct zcl_cli_render_env *,
                          const struct json_value *);
static const struct {
    const char *command_path;
    recipe_fn render;
} recipe_table[] = {
    { "discover.doctor", render_discover_doctor },
    { "dev.fleet.landing", render_fleet_landing },
    { "zcode.node.join", render_zcode_join },
    { "join", render_zcode_join },
    { "zcode.package.offered", render_zcode_offered },
    { "zcode.package.bundle.sign", render_bundle_sign },
    { "zcode.package.bundle.verify", render_bundle_verify },
    { "zcode.package.bundle.receive", render_bundle_receive },
    { "zcode.guide", render_zcode_guide },
    { "yardsale.guide", render_yardsale_guide },
    { "core.network.peers.list", render_peer_list },
    { "lab.run", render_lab_run },
    { "work.list", render_work_list },
    { "app.discover", render_app_discover },
    { "app.list", render_app_list },
    { "app.onboard", render_app_onboard },
    { "app.open", render_app_open },
    { "app.inspect", render_app_inspect },
    { "app.seed", render_app_seed },
    { "app.share-copy", render_app_share_copy },
    { "app.receive-copy", render_app_receive_copy },
    { "app.tasks", render_app_tasks },
    { "app.service.list", render_app_service_list },
    { "app.transaction-types.list", render_app_tx_types },
};

static recipe_fn recipe_for(const char *command_path)
{
    for (size_t i = 0; command_path && i < sizeof(recipe_table) /
                                              sizeof(recipe_table[0]); i++)
        if (strcmp(command_path, recipe_table[i].command_path) == 0)
            return recipe_table[i].render;
    return NULL;
}

/* ── entry points ──────────────────────────────────────────────────── */

/* code.guide has its own layout; wiki and PCN shapes use their data_schema.
 * False means "not mine" so the caller falls through. */
static bool render_guide_or_wiki(struct buf *b,
                                 const struct zcl_cli_render_env *e,
                                 const struct json_value *root,
                                 const char *command_path)
{
    if (command_path && strcmp(command_path, "code.guide") == 0) {
        render_code_guide(b, e, root);
        return true;
    }
    if (b->overflow || b->len > 0)
        return false;
    b->len = zcl_cli_render_wiki(root, e, b->p, b->cap);
    if (b->len == 0)
        b->len = zcl_cli_render_pcn(root, e, b->p, b->cap);
    return b->len > 0;
}

static bool render_volunteer(struct buf *b, const struct zcl_cli_render_env *env,
                           const struct json_value *root, const char *command_path)
{
    size_t n;
    if (b->overflow || b->len > 0)
        return false;
    n = zcl_cli_render_contrib(root, command_path, env, b->p, b->cap);
    if (n == 0)
        n = zcl_cli_render_bundle_handoff(root, command_path, env, b->p, b->cap);
    if (n == 0)
        return false;
    b->len = n;
    return true;
}

static bool render_enrol(struct buf *b, const struct zcl_cli_render_env *env,
                         const struct json_value *root, const char *command_path)
{
    if (b->overflow || b->len > 0)
        return false;
    b->len = zcl_cli_render_enrol(root, command_path, env, b->p, b->cap);
    return b->len > 0;
}

/* Shape-keyed success cards (supply, sync status, validation status,
 * blockers): any alias producing the schema gets the same card; the
 * chain lives in cli_render_status.c and returns 0 when none matches. */
static bool render_card(struct buf *b, const struct zcl_cli_render_env *env,
                        const struct json_value *root)
{
    if (b->overflow || b->len > 0)
        return false;
    b->len = zcl_cli_render_core_card(root, env, b->p, b->cap);
    return b->len > 0;
}

static bool render_api(struct buf *b, const struct zcl_cli_render_env *env,
                       const struct json_value *root, const char *command_path)
{
    if (b->overflow || b->len > 0)
        return false;
    b->len = zcl_cli_render_api(root, command_path, env, b->p, b->cap);
    if (b->len == 0)
        b->len = zcl_cli_render_board(root, command_path, env, b->p, b->cap);
    if (b->len == 0)
        b->len = zcl_cli_render_work(root, command_path, env, b->p, b->cap);
    if (b->len == 0)
        b->len = zcl_cli_render_fleet(root, command_path, env, b->p, b->cap);
    return b->len > 0;
}

size_t zcl_cli_render_wallet_words(const char *phrase, int width, char *out, size_t cap)
{
    if (!phrase || !out || !cap) return 0;
    struct buf b = {.p = out, .cap = cap};
    const unsigned columns = width >= 80 ? 4u : 2u;
    buf_puts(&b, "Save these 24 recovery words\n");
    buf_puts(&b, "Keep them private and offline.\n\n");
    for (unsigned i = 0; i < 24; ++i) {
        const size_t len = strspn(phrase, "abcdefghijklmnopqrstuvwxyz");
        const char delimiter = i == 23 ? '\0' : ' ';
        if (!len || len > 12 || phrase[len] != delimiter) return 0;
        buf_printf(&b, "%2u. %-12.*s%s", i + 1, (int)len, phrase,
                   (i + 1) % columns ? "  " : "\n");
        phrase += len + (delimiter == ' ');
    }
    return b.overflow ? 0 : b.len;
}

static void render_wallet_setup_value(struct buf *b, const char *text, int width)
{
    int column = 0;
    width = width >= 80 ? 80 : 40;
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        bool plain = *p >= 32 && *p <= 126 && *p != '\\';
        int bytes = plain ? 1 : 4;
        if (column + bytes > width) {
            buf_putc(b, '\n');
            column = 0;
        }
        if (plain) buf_putc(b, (char)*p);
        else buf_printf(b, "\\x%02x", (unsigned)*p);
        column += bytes;
    }
    buf_putc(b, '\n');
}

static bool render_wallet_setup(struct buf *b, const struct zcl_cli_render_env *env,
                                const struct json_value *data)
{
    const char *dir = json_get_str(json_get(data, "datadir"));
    const char *addr = json_get_str(json_get(data, "first_shielded_address"));
    if (!dir || !addr || strncmp(addr, "zs", 2) || json_get(data, "phrase") ||
        !json_get_bool(json_get(data, "encrypted_at_rest")))
        return false;
    buf_puts(b, "Wallet encrypted and ready\n\nDatadir\n");
    render_wallet_setup_value(b, dir, env->width);
    buf_puts(b, "\nFirst shielded receive address\n");
    render_wallet_setup_value(b, addr, env->width);
    buf_puts(b, "\nNext commands\n"
                 "Use -datadir=DIR with each command.\n"
                 "  z23 start\n"
                 "  z23 status\n"
                 "  z23 core wallet backup now\n\n"
                 "The 24 words will never be shown again.\n");
    return true;
}

static bool render_result(struct buf *b, const struct zcl_cli_render_env *env,
                          const struct json_value *root, const char *command_path)
{
    const struct json_value *okv = json_get(root, "ok");
    if (render_volunteer(b, env, root, command_path))
        return true;
    if (zcl_cli_is_bundle_handoff(command_path))
        return false;
    if (okv && okv->type == JSON_BOOL && !json_get_bool(okv)) {
        render_error(b, env, root);
        return true;
    }
    if (command_path && strcmp(command_path, "core.wallet.setup") == 0)
        return render_wallet_setup(b, env, json_get(root, "data"));
    if (render_guide_or_wiki(b, env, root, command_path)) return true;
    if (render_enrol(b, env, root, command_path))
        return true;
    if (render_card(b, env, root))
        return true;
    if (render_api(b, env, root, command_path))
        return true;
    recipe_fn recipe = recipe_for(command_path);
    if (recipe) {
        recipe(b, env, root);
        return true;
    }
    if (tree_render_leaf(command_path)) {
        render_data_tree(b, env, root, command_path);
        return true;
    }
    b->len = zcl_cli_render_fallback(root, command_path, env, b->p, b->cap);
    return b->len > 0;
}

static bool render_document(struct buf *b, const struct zcl_cli_render_env *env,
                            const struct json_value *root, const char *command_path)
{
    static const struct { const char *schema; recipe_fn render; } schemas[] = {
        {"zcl.command_menu.v1", render_menu},
        {"zcl.command_search.v1", render_search},
        {"zcl.command_spec.v1", render_spec},
        {"zcl.command_schema.v1", render_schema_doc},
        {"zcl.state_catalog.v2", render_statecatalog},
    };
    const char *schema = json_get_str(json_get(root, "schema"));
    if (!schema) return false;
    if (strcmp(schema, "zcl.result.v1") == 0)
        return render_result(b, env, root, command_path);
    for (size_t i = 0; i < sizeof(schemas) / sizeof(schemas[0]); i++) {
        if (strcmp(schema, schemas[i].schema) != 0) continue;
        schemas[i].render(b, env, root);
        return true;
    }
    return false;
}

size_t zcl_cli_render_doc(const char *doc, size_t doc_len,
                          const char *command_path,
                          const struct zcl_cli_render_env *env,
                          char *out, size_t cap)
{
    if (!doc || !env || !env->human || !out || cap == 0)
        return 0;

    struct json_value root;
    if (!json_read(&root, doc, doc_len) || root.type != JSON_OBJ) {
        json_free(&root);
        return 0;
    }

    struct buf b = { .p = out, .cap = cap, .len = 0, .overflow = false };
    out[0] = '\0';

    bool handled = render_document(&b, env, &root, command_path);
    json_free(&root);
    if (!handled || b.overflow || b.len == 0)
        return 0;
    return b.len;
}

/* A value runs to the space before the next key=; spaces stay inside it. */
static const char *brief_val_end(const char *s)
{
    for (size_t k; *s; s++)
        if (*s == ' ' && (k = strspn(s + 1, "abcdefghijklmnopqrstuvwxyz_"
                                            "0123456789")) > 0 &&
            s[1 + k] == '=')
            break;
    return s;
}

static bool brief_args_ok(const char *line, const struct zcl_cli_render_env *env,
                          const char *out, size_t cap)
{
    return line && env && out && cap != 0;
}

static int brief_field_color(const char *key, const char *val)
{
    if (strcmp(key, "sync") == 0)
        return strcmp(val, "synced") == 0 ? 32 : 33;
    if (strcmp(key, "blocker") == 0 || strcmp(key, "blocker_head") == 0)
        return strcmp(val, "none") == 0 ? 32 : 31;
    return 0;
}

static void brief_put_value(struct buf *b, const struct zcl_cli_render_env *env,
                            const char *key, const char *val)
{
    int color = brief_field_color(key, val);
    if (color && env->ansi)
        ansi_color(b, env, color, val);
    else
        buf_puts(b, val);
}

size_t zcl_cli_render_brief(const char *line,
                            const struct zcl_cli_render_env *env,
                            char *out, size_t cap)
{
    if (!brief_args_ok(line, env, out, cap))
        return 0;
    struct buf b = { .p = out, .cap = cap, .len = 0, .overflow = false };
    out[0] = '\0';
    const char *p = line;
    while (*p) {
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        const char *eq = strchr(p, '=');
        const char *end = eq ? brief_val_end(eq) : NULL;
        char key[48], val[96];
        /* A field this renderer cannot carry whole (no key=, or a key or
         * value over its buffer) yields 0: the caller prints the exact
         * plain line instead of a partial one. */
        if (!eq || (size_t)(eq - p) >= sizeof(key) ||
            (size_t)(end - eq - 1) >= sizeof(val))
            return 0;
        snprintf(key, sizeof(key), "%.*s", (int)(eq - p), p);
        snprintf(val, sizeof(val), "%.*s", (int)(end - eq - 1), eq + 1);
        ansi_dim(&b, env, key);
        buf_putc(&b, '=');
        brief_put_value(&b, env, key, val);
        if (*end)
            buf_putc(&b, ' ');
        p = *end ? end + 1 : end;
    }
    return b.overflow ? 0 : b.len;
}

size_t zcl_cli_render_start_hint(const struct zcl_cli_render_env *env,
                                 char *out, size_t cap)
{
    static const char hint[] =
        "start: z23 wiki \xC2\xB7 z23 lab run hello.c \xC2\xB7 z23 app "
        "\xC2\xB7 z23 card\n";
    if (!env || !out || cap == 0)
        return 0;
    out[0] = '\0';
    if (!env->human || cap <= sizeof(hint) - 1)
        return 0;
    memcpy(out, hint, sizeof(hint));
    return sizeof(hint) - 1;
}
