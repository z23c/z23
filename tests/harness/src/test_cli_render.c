/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_cli_render — the terminal-lane human presentation layer
 * (tools/command/cli_render.c, terminal-lane rules in cli_render.h).
 *
 * The lane's prime directive is: machines get canonical JSON, humans get
 * beauty. These tests prove both halves:
 *
 *   1. Unit: the renderers themselves — table alignment, terminal-width
 *      capping, row caps with the "... (N more, pipe to JSON for full)"
 *      footer, NO_COLOR / TERM=dumb ANSI suppression, error-block
 *      suggestions, brief colorization — driven directly with fabricated
 *      canonical documents (the same pattern test_operator_ux uses for the
 *      brief/field-selector renderers).
 *
 *   2. End-to-end against the REAL built binary (the pattern
 *      test_cli_auth_robust uses): with stdout a PIPE (never a TTY), output
 *      is byte-identical with and without ZCL_HUMAN and equals the canonical
 *      document; ZCL_HUMAN=1 forces the human rendering without a pty. The
 *      e2e half skips (does not fail) when build/bin/zclassic23 is missing or
 *      stale.
 *
 * make t-fast ONLY=cli_render
 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"

#include "command/cli_render.h"
#include "command/cli_render_priv.h"
#include "command/lab_exec.h"
#include "command/native_command.h"
#include "command/native_app_compose.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "util/spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif
#include <unistd.h>

/* ── shared helpers ────────────────────────────────────────────────── */

/* Display columns of one line: every byte that is not a UTF-8
 * continuation byte and not part of an ANSI CSI sequence. */
static size_t cr_dwidth(const char *s, size_t n)
{
    size_t cols = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\033' && i + 1 < n && s[i + 1] == '[') {
            i += 2;
            while (i < n && !(s[i] >= 0x40 && s[i] <= 0x7e))
                i++;
            continue;
        }
        if (((unsigned char)s[i] & 0xC0) != 0x80)
            cols++;
    }
    return cols;
}

/* Widest line (display columns) in a rendered block. */
static size_t cr_max_line_width(const char *out)
{
    size_t widest = 0;
    const char *p = out;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        size_t w = cr_dwidth(p, len);
        if (w > widest)
            widest = w;
        p = nl ? nl + 1 : NULL;
    }
    return widest;
}

static bool cr_has_esc(const char *out)
{
    return strchr(out, '\033') != NULL;
}

/* Joins wrapped prose back into one line per key, in place: a continuation
 * line of a 7-wide key starts with 11 spaces (2 + 7 + 2). */
static void cr_unwrap_kv7(char *s)
{
    static const char cont[] = "\n           ";
    char *w = s;
    for (const char *r = s; *r;) {
        if (strncmp(r, cont, sizeof(cont) - 1) == 0) {
            *w++ = ' ';
            r += sizeof(cont) - 1;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
}

/* Strip ANSI CSI sequences (ESC '[' ... final-letter) in place. */
static void cr_strip_ansi(char *s)
{
    char *r = s, *w = s;
    while (*r) {
        if (*r == '\033' && r[1] == '[') {
            r += 2;
            while (*r && !(*r >= 0x40 && *r <= 0x7e))
                r++;
            if (*r)
                r++;
            continue;
        }
        *w++ = *r++;
    }
    *w = '\0';
}

static struct zcl_cli_render_env cr_env(int width, bool ansi)
{
    struct zcl_cli_render_env e = {
        .human = true, .ansi = ansi, .width = width, .max_rows = 24,
    };
    return e;
}

/* Recover one emit_kv_command value by removing only its shell continuation
 * pairs. Continuation lines begin at column zero, so no presentation bytes
 * can leak into the command being tested. */
static bool cr_recover_command(const char *rendered, const char *prefix,
                               char *out, size_t out_cap)
{
    if (out && out_cap > 0)
        out[0] = '\0';
    const char *p = strstr(rendered, prefix);
    if (!p || !out || out_cap == 0)
        return false;
    p += strlen(prefix);
    size_t used = 0;
    while (*p && *p != '\n') {
        if (p[0] == '\\' && p[1] == '\n') {
            p += 2;
            continue;
        }
        if (used + 1 >= out_cap)
            return false;
        out[used++] = *p++;
    }
    out[used] = '\0';
    return *p == '\n';
}

/* Save/restore the four variables zcl_cli_render_resolve reads, so the
 * resolution tests are hermetic regardless of the harness environment. */
struct cr_saved_env {
    char human[32]; bool human_set;
    char color[32]; bool color_set;
    char term[64];  bool term_set;
    char cols[32];  bool cols_set;
};

static void cr_save_env(struct cr_saved_env *s)
{
    const char *v;
    v = getenv("ZCL_HUMAN");
    s->human_set = v != NULL;
    if (v) snprintf(s->human, sizeof(s->human), "%s", v);
    v = getenv("NO_COLOR");
    s->color_set = v != NULL;
    if (v) snprintf(s->color, sizeof(s->color), "%s", v);
    v = getenv("TERM");
    s->term_set = v != NULL;
    if (v) snprintf(s->term, sizeof(s->term), "%s", v);
    v = getenv("COLUMNS");
    s->cols_set = v != NULL;
    if (v) snprintf(s->cols, sizeof(s->cols), "%s", v);
}

static void cr_restore_env(const struct cr_saved_env *s)
{
    if (s->human_set) setenv("ZCL_HUMAN", s->human, 1);
    else unsetenv("ZCL_HUMAN");
    if (s->color_set) setenv("NO_COLOR", s->color, 1);
    else unsetenv("NO_COLOR");
    if (s->term_set) setenv("TERM", s->term, 1);
    else unsetenv("TERM");
    if (s->cols_set) setenv("COLUMNS", s->cols, 1);
    else unsetenv("COLUMNS");
}

/* ── unit: environment resolution ──────────────────────────────────── */

static int test_env_resolution(void)
{
    int failures = 0;
    TEST("resolve: ZCL_HUMAN forces, NO_COLOR/TERM=dumb suppress ANSI, "
         "COLUMNS sets width") {
        struct cr_saved_env saved;
        cr_save_env(&saved);

        /* fd=-1 is never a TTY: without ZCL_HUMAN there is no human mode. */
        unsetenv("ZCL_HUMAN");
        struct zcl_cli_render_env e = zcl_cli_render_resolve(-1);
        ASSERT(!e.human);
        ASSERT(!e.ansi);

        /* Forced human, clean color environment → ANSI on. */
        setenv("ZCL_HUMAN", "1", 1);
        unsetenv("NO_COLOR");
        setenv("TERM", "xterm", 1);
        setenv("COLUMNS", "57", 1);
        e = zcl_cli_render_resolve(-1);
        ASSERT(e.human);
        ASSERT(e.ansi);
        ASSERT(e.width == 57);

        /* NO_COLOR presence (even empty) suppresses ANSI, keeps layout. */
        setenv("NO_COLOR", "", 1);
        e = zcl_cli_render_resolve(-1);
        ASSERT(e.human);
        ASSERT(!e.ansi);

        /* TERM=dumb suppresses ANSI too. */
        unsetenv("NO_COLOR");
        setenv("TERM", "dumb", 1);
        e = zcl_cli_render_resolve(-1);
        ASSERT(e.human);
        ASSERT(!e.ansi);

        /* ZCL_HUMAN=0 forces JSON even with everything else inviting. */
        setenv("ZCL_HUMAN", "0", 1);
        setenv("TERM", "xterm", 1);
        e = zcl_cli_render_resolve(-1);
        ASSERT(!e.human);

        /* Width is clamped into 40..240. */
        setenv("ZCL_HUMAN", "1", 1);
        setenv("COLUMNS", "3", 1);
        e = zcl_cli_render_resolve(-1);
        ASSERT(e.width == 40);
        setenv("COLUMNS", "9999", 1);
        e = zcl_cli_render_resolve(-1);
        ASSERT(e.width == 240);

        cr_restore_env(&saved);
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: menu table ──────────────────────────────────────────────── */

/* A fabricated branch menu with `nchildren` children. Caller frees. */
static size_t cr_menu_doc(int nchildren, char *out, size_t cap)
{
    size_t len = 0;
    int n = snprintf(out, cap,
                     "{\"schema\":\"zcl.command_menu.v1\",\"path\":\"ops\","
                     "\"summary\":\"Node diagnostics\","
                     "\"registry_digest\":\"sha256:abc\",\"children\":[");
    len += (size_t)n;
    for (int i = 0; i < nchildren; i++) {
        n = snprintf(out + len, cap - len,
                     "%s{\"path\":\"ops.child%d\",\"summary\":\"child number "
                     "%d with a summary\",\"risk\":\"read\",\"latency\":\"fast\","
                     "\"availability\":\"ready\"}",
                     i ? "," : "", i, i);
        len += (size_t)n;
    }
    n = snprintf(out + len, cap - len,
                 "],\"next\":{\"command\":\"discover.describe\","
                 "\"input\":{\"path\":\"ops.child0\"}}}");
    len += (size_t)n;
    return len;
}

static bool cr_ascii_lines_within(const char *out, size_t width);

static int test_menu_render(void)
{
    int failures = 0;
    TEST("menu renders an aligned bounded table with a next hint") {
        char doc[16384];
        size_t dlen = cr_menu_doc(6, doc, sizeof(doc));
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[16384];
        size_t n = zcl_cli_render_doc(doc, dlen, "ops", &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "ops — Node diagnostics") != NULL);
        ASSERT(strstr(out, "PATH") != NULL);
        ASSERT(strstr(out, "SUMMARY") != NULL);
        ASSERT(strstr(out, "ops.child0") != NULL);
        ASSERT(strstr(out, "next: z23 discover describe ops.child0")
               != NULL);
        ASSERT(!cr_has_esc(out));
        ASSERT(cr_max_line_width(out) <= 80);
        /* No row cap needed at 6 rows → no footer. */
        ASSERT(strstr(out, "more, pipe to JSON") == NULL);
        /* A branch menu needs no "open a branch" hint. */
        ASSERT(strstr(out, "branch: ") == NULL);
        ASSERT(strstr(out, "Everyday use:") == NULL);
        ASSERT(strstr(out, "Builders and internals:") == NULL);
        PASS();
    }
    TEST("root menu shows how to open core, only when it lists core") {
        static const char root[] =
            "{\"schema\":\"zcl.command_menu.v1\",\"path\":\"root\","
            "\"summary\":\"Z23\",\"children\":["
            "{\"path\":\"status\",\"summary\":\"s\",\"risk\":\"read\","
            "\"availability\":\"ready\"},"
            "{\"path\":\"core\",\"summary\":\"c\",\"risk\":\"read\","
            "\"availability\":\"ready\"}]}";
        /* A leaf listed first must never become the example. */
        static const char no_core[] =
            "{\"schema\":\"zcl.command_menu.v1\",\"path\":\"root\","
            "\"summary\":\"Z23\",\"children\":["
            "{\"path\":\"status\",\"summary\":\"s\",\"risk\":\"read\","
            "\"availability\":\"ready\"},"
            "{\"path\":\"lab\",\"summary\":\"l\",\"risk\":\"read\","
            "\"availability\":\"ready\"}]}";
        struct zcl_cli_render_env e = cr_env(40, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(root, strlen(root), "discover.help", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "branch: z23 discover help core\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(cr_max_line_width(out) <= 40);
        ASSERT(zcl_cli_render_doc(no_core, strlen(no_core), "discover.help",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "branch: ") == NULL);
        ASSERT(strstr(out, "Everyday use:") != NULL);
        ASSERT(strstr(out, "Builders and internals:") == NULL);
        PASS();
    }
    TEST("empty path groups every root even with a low row limit") {
        static const char doc[] =
            "{\"schema\":\"zcl.command_menu.v1\",\"path\":\"\",\"children\":["
            "{\"path\":\"new-root\",\"summary\":\"An unknown command\"},"
            "{\"path\":\"fleet\"},{\"path\":\"code\"},{\"path\":\"status\"}]}";
        static const char builders[] =
            "{\"schema\":\"zcl.command_menu.v1\",\"path\":\"\",\"children\":["
            "{\"path\":\"new-root\"}]}";
        struct zcl_cli_render_env e = cr_env(80, false);
        e.max_rows = 1;
        char out[4096];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "discover.help", &e,
                                  out, sizeof(out)) > 0);
        const char *everyday = strstr(out, "Everyday use:\n");
        const char *fleet = strstr(out, "fleet");
        const char *status = strstr(out, "status");
        const char *internals = strstr(out, "Builders and internals:\n");
        const char *unknown = strstr(out, "new-root - An unknown command");
        const char *code = strstr(out, "code");
        ASSERT(everyday && fleet && status && internals && unknown && code);
        ASSERT(everyday < fleet && fleet < status && status < internals);
        ASSERT(internals < unknown && unknown < code);
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(zcl_cli_render_doc(builders, strlen(builders), "discover.help",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "Everyday use:") == NULL);
        ASSERT(strstr(out, "Builders and internals:\n") != NULL);
        ASSERT(strstr(out, "new-root") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    } _test_next:;
    return failures;
}

static int test_menu_row_cap(void)
{
    int failures = 0;
    TEST("menu caps rows at max_rows with the exact N-more footer") {
        char doc[32768];
        size_t dlen = cr_menu_doc(30, doc, sizeof(doc));
        struct zcl_cli_render_env e = cr_env(100, false);
        char out[16384];
        size_t n = zcl_cli_render_doc(doc, dlen, "ops", &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "ops.child23") != NULL);   /* 24 rows shown */
        ASSERT(strstr(out, "ops.child24") == NULL);
        ASSERT(strstr(out, "... (6 more, pipe to JSON for full)") != NULL);
        ASSERT(cr_max_line_width(out) <= 100);
        PASS();
    }
    TEST("app menu leads with the person journey and hides no leaf") {
        /* 26 children: journey verbs scattered among agent leaves. */
        static const char *const names[26] = {
            "adopt", "list", "invoke", "open", "keep", "copy", "edit",
            "save", "auth", "build", "account", "share", "receive",
            "agent1", "agent2", "agent3", "agent4", "agent5", "agent6",
            "agent7", "agent8", "agent9", "agent10", "agent11", "agent12",
            "agent13"
        };
        char doc[16384];
        size_t len = (size_t)snprintf(
            doc, sizeof(doc),
            "{\"schema\":\"zcl.command_menu.v1\",\"path\":\"app\","
            "\"summary\":\"Apps\",\"children\":[");
        for (int i = 0; i < 26; i++)
            len += (size_t)snprintf(
                doc + len, sizeof(doc) - len,
                "%s{\"path\":\"app.%s\",\"summary\":\"does %s\","
                "\"risk\":\"read\",\"availability\":\"ready\"}",
                i ? "," : "", names[i], names[i]);
        len += (size_t)snprintf(
            doc + len, sizeof(doc) - len,
            "],\"next\":{\"command\":\"discover.describe\","
            "\"input\":{\"path\":\"app.list\"}}}");
        struct zcl_cli_render_env e = cr_env(60, false);
        char out[16384];
        size_t n = zcl_cli_render_doc(doc, len, "app", &e, out, sizeof(out));
        ASSERT(n > 0);
        const char *heading = strstr(out, "make and share an app");
        const char *agents = strstr(out, "for agents and tools:");
        ASSERT(heading != NULL);
        ASSERT(agents != NULL);
        ASSERT(heading < agents);
        static const char *const journey[7] = {
            "app.list", "app.open", "app.copy", "app.save", "app.build",
            "app.share", "app.receive"
        };
        const char *prev = heading;
        for (int i = 0; i < 7; i++) {
            const char *p = strstr(out, journey[i]);
            ASSERT(p != NULL);
            ASSERT(p > prev && p < agents);
            prev = p;
        }
        ASSERT(strstr(agents, "auth") != NULL);
        ASSERT(strstr(agents, "account") != NULL);
        ASSERT(strstr(agents, "agent13") != NULL);
        ASSERT(strstr(agents, "adopt") != NULL);
        ASSERT(strstr(out, "more, pipe to JSON") == NULL);
        ASSERT(strstr(out, "next: z23 discover describe app.list") != NULL);
        ASSERT(cr_max_line_width(out) <= 60);
        PASS();
    } _test_next:;
    return failures;
}

static int test_menu_width_and_ansi(void)
{
    int failures = 0;
    TEST("menu truncates to a narrow width; ANSI only when allowed") {
        char doc[16384];
        size_t dlen = cr_menu_doc(4, doc, sizeof(doc));

        struct zcl_cli_render_env e = cr_env(44, false);
        char out[16384];
        size_t n = zcl_cli_render_doc(doc, dlen, "ops", &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_max_line_width(out) <= 44);
        ASSERT(strstr(out, "…") != NULL); /* U+2026 marks a truncated cell */

        e = cr_env(80, true);
        n = zcl_cli_render_doc(doc, dlen, "ops", &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_has_esc(out));
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: error blocks ────────────────────────────────────────────── */

static int test_error_render(void)
{
    int failures = 0;
    TEST("error envelope renders code + message + curated suggestion") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.state\","
            "\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":"
            "\"MISSING_SUBSYSTEM\",\"message\":\"subsystem is required\","
            "\"phase\":\"normalize\",\"retryable\":false,\"mutated\":false,"
            "\"evidence\":\"ops.state\",\"blockers\":[]},\"next\":[{\"command\":"
            "\"discover.describe\",\"input\":{\"path\":\"ops.state\"},"
            "\"reason\":\"inspect the subsystem input contract\"}]}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "ops.state", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "error:") != NULL);
        ASSERT(strstr(out, "MISSING_SUBSYSTEM") != NULL);
        ASSERT(strstr(out, "subsystem is required") != NULL);
        /* The curated table wins over the envelope's discover.describe
         * next — the registry's suggestion is the generic contract link,
         * the table's is the actionable one (statecatalog). */
        ASSERT(strstr(out, "run: z23 statecatalog") != NULL);
        ASSERT(!cr_has_esc(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_error_explicit_action(const char *name, const char *next)
{
    int failures = 0;
    TEST(name) {
        char doc[1024];
        int len = snprintf(doc, sizeof(doc),
            "{\"schema\":\"zcl.result.v1\",\"command\":\"code.owner\","
            "\"ok\":false,\"status\":\"failed\",\"error\":{"
            "\"code\":\"NOT_IN_A_CHECKOUT\",\"message\":\"checkout required\","
            "\"next_action\":\"cd into a Z23 checkout and rerun\"},"
            "\"next\":%s}", next);
        ASSERT(len > 0 && (size_t)len < sizeof(doc));
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, (size_t)len, "code.owner", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "NOT_IN_A_CHECKOUT") != NULL);
        ASSERT(strstr(out, "checkout required") != NULL);
        ASSERT(strstr(out, "next: cd into a Z23 checkout and rerun") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        ASSERT(!cr_has_esc(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_error_profile_command_complete(void)
{
    int failures = 0;
    TEST("error recovery preserves the complete same-profile shell command") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.get\","
            "\"ok\":false,\"status\":\"failed\",\"error\":{"
            "\"code\":\"BOARD_UNREADABLE\",\"message\":\"The catalog is unavailable.\"},"
            "\"next\":[{\"command\":\"app.library\",\"input\":{"
            "\"datadir\":\"/fixture/private profile with spaces and \\\"quotes\\\"/long-saved-copy\"},"
            "\"reason\":\"Browse saved apps\"}]}";
        const char *expected =
            "run: z23 app library --input='{\"datadir\":\"/fixture/private profile with spaces and \\\"quotes\\\"/long-saved-copy\"}'";
        const int widths[] = {40, 80};
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            struct zcl_cli_render_env e = cr_env(widths[i], false);
            char out[4096];
            ASSERT(zcl_cli_render_doc(doc, strlen(doc), "app.get", &e, out, sizeof(out)) > 0);
            ASSERT(strstr(out, expected) != NULL);
            ASSERT(strstr(out, "\xe2\x80\xa6") == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_error_unknown_command_uses_envelope_query(void)
{
    int failures = 0;
    TEST("UNKNOWN_COMMAND suggestion carries the operator's real query") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.stat\","
            "\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":"
            "\"UNKNOWN_COMMAND\",\"message\":\"no such command under this "
            "branch\",\"phase\":\"resolve\",\"retryable\":false,"
            "\"mutated\":false,\"blockers\":[]},\"next\":[{\"command\":"
            "\"discover.search\",\"input\":{\"query\":\"stat\"},\"reason\":"
            "\"search for the intended command\"}]}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "ops.stat", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "run: z23 discover search stat") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_error_ansi_and_unknown_schema_fallback(void)
{
    int failures = 0;
    TEST("ANSI error block; unrecognized schema returns 0 (JSON fallback)") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.state\","
            "\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":"
            "\"MISSING_SUBSYSTEM\",\"message\":\"subsystem is required\","
            "\"phase\":\"normalize\",\"retryable\":false,\"mutated\":false,"
            "\"blockers\":[]},\"next\":[]}";
        struct zcl_cli_render_env e = cr_env(80, true);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "ops.state", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_has_esc(out));
        char stripped[4096];
        snprintf(stripped, sizeof(stripped), "%s", out);
        cr_strip_ansi(stripped);
        ASSERT(strstr(stripped, "error: MISSING_SUBSYSTEM (normalize)")
               != NULL);

        /* An otherwise unclaimed result gets a terminal summary. */
        const char *okdoc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"core.status\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{\"x\":1}}";
        n = zcl_cli_render_doc(okdoc, strlen(okdoc), "core.status", &e,
                               out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(zcl_cli_render_doc(okdoc, strlen(okdoc), NULL, &e,
                                  out, sizeof(out)) == 0);
        const char *unknown = "{\"schema\":\"zcl.unknown.v99\",\"ok\":true}";
        ASSERT(zcl_cli_render_doc(unknown, strlen(unknown), "core.status", &e,
                                  out, sizeof(out)) == 0);

        /* A human=false environment never renders. */
        e.human = false;
        n = zcl_cli_render_doc(doc, strlen(doc), "ops.state", &e, out,
                               sizeof(out));
        ASSERT(n == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_result_dispatch_precedence(void)
{
    int failures = 0;
    TEST("app open prints its sentence on a terminal, nothing for a pipe") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.open\","
            "\"ok\":true,\"data\":{\"message\":"
            "\"skycombat opened as pid 42 in 900 ms\"}}";
        const char *want = "skycombat opened as pid 42 in 900 ms";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[1024];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "app.open", &e, out,
                                      sizeof(out));
        ASSERT(n > 0 && out[0] != '{' && strstr(out, want) != NULL);
        e.human = false;
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "app.open", &e, out,
                                  sizeof(out)) == 0);
        PASS();
    }
    TEST("result dispatch preserves error, guide and wiki precedence") {
        const char *wiki =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.wiki_node.v1\",\"data\":{"
            "\"path\":\"\",\"title\":\"Unique wiki title\","
            "\"children_total\":0,\"children\":[]}}";
        const char *error =
            "{\"schema\":\"zcl.result.v1\",\"ok\":false,"
            "\"data_schema\":\"zcl.wiki_node.v1\",\"data\":{"
            "\"title\":\"Unique wiki title\"},\"error\":{"
            "\"code\":\"DISPATCH_TEST\",\"message\":\"refused\","
            "\"phase\":\"resolve\"},\"next\":[]}";
        const char *nonbool =
            "{\"schema\":\"zcl.result.v1\",\"ok\":\"false\","
            "\"data_schema\":\"zcl.wiki_node.v1\",\"data\":{"
            "\"path\":\"\",\"title\":\"Unique wiki title\","
            "\"children_total\":0,\"children\":[]}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char plain[4096], selected[4096];
        size_t n = zcl_cli_render_doc(wiki, strlen(wiki), NULL, &e, plain, sizeof(plain));
        ASSERT(n > 0 && strstr(plain, "Unique wiki title") != NULL);
        ASSERT(zcl_cli_render_doc(wiki, strlen(wiki), "lab.run", &e, selected, sizeof(selected)) == n);
        ASSERT(strcmp(plain, selected) == 0);
        ASSERT(zcl_cli_render_doc(nonbool, strlen(nonbool), NULL, &e, selected, sizeof(selected)) == n);
        ASSERT(strcmp(plain, selected) == 0);
        ASSERT(zcl_cli_render_doc(wiki, strlen(wiki), "code.guide", &e, selected, sizeof(selected)) > 0);
        ASSERT(strstr(selected, "code.guide") != NULL && strstr(selected, "Unique wiki title") == NULL);
        ASSERT(zcl_cli_render_doc(error, strlen(error), "code.guide", &e, selected, sizeof(selected)) > 0);
        ASSERT(strstr(selected, "DISPATCH_TEST") != NULL && strstr(selected, "Unique wiki title") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

#define CR_RESULT "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"

static int test_universal_fallback_render(void)
{
    int failures = 0;
    TEST("fallback renders nested results and sanitizes terminal text") {
        const char *doc = CR_RESULT
            "{\"state\":\"good\\u001b\",\"records\":[{\"host\":\"one\\nsecond\"},"
            "{\"host\":\"two\"}]},\"message\":\"Ready\","
            "\"next\":[{\"command\":\"fleet.machines\"}]}";
        struct zcl_cli_render_env env = {.human = true, .width = 40, .max_rows = 1};
        char out[4096];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fixture.leaf", &env,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "fixture.leaf\n  Ready\n") != NULL);
        ASSERT(strstr(out, "good?") && !cr_has_esc(out));
        ASSERT(strstr(out, "records:") && strstr(out, "[0]"));
        ASSERT(strstr(out, "second") && strstr(out, "(1 more, --json for full)"));
        ASSERT(strstr(out, "next: z23 fleet machines") != NULL);
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fixture.leaf", &env, out, 8) == 0);
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), NULL, &env, out, sizeof(out)) == 0);
        env.human = false;
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fixture.leaf", &env,
                                  out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_enrol_cards_render(void)
{
    int failures = 0;
    TEST("enrollment cards preserve commands and safe QR geometry") {
        static const struct {
            const char *path;
            const char *doc;
            const char *expected;
        } cases[] = {
            {"fleet.invite", CR_RESULT "{\"schema\":\"zcl.fleet.invite.v1\","
             "\"name\":\"desk\",\"join_command\":\"z23 fleet join TOKEN\"}}",
             "\n  z23 fleet join TOKEN\n"},
            {"fleet.invite", CR_RESULT "{\"schema\":\"zcl.fleet.invite.v1\","
             "\"name\":\"desk\",\"qr_ascii\":\"\\u2580\\n\\u2584\"}}",
             "\xe2\x96\x80\n\xe2\x96\x84\n"},
            {"fleet.join", CR_RESULT "{\"schema\":\"zcl.fleet.join.v1\","
             "\"admit_command\":\"z23 fleet admit RECEIPT\","
             "\"qr_ascii\":\"top\\nbottom\\u001b\"}}",
             "\n  z23 fleet admit RECEIPT\n"},
            {"fleet.admit", CR_RESULT "{\"schema\":\"zcl.fleet.admit.v1\","
             "\"worker_role_granted\":true,\"signing_key_why\":\"no signing key\"}}",
             "Roles: worker=yes, signer=no\n  Signer: no signing key\n"},
            {"fleet.machines", CR_RESULT "{\"schema\":\"zcl.fleet.machines.v1\","
             "\"total\":0,\"machines\":[]}}", "next: z23 fleet invite --name <box>"},
            {"fleet.machines", CR_RESULT "{\"schema\":\"zcl.fleet.machines.v1\","
             "\"total\":2,\"truncated\":true,\"next_offset\":1,\"machines\":["
             "{\"verified\":{\"name\":\"workstation\",\"relay_port\":9876}}]}}",
             "Next: z23 fleet machines --offset 1"},
        };
        const struct zcl_cli_render_env env = {.human = true, .width = 40, .max_rows = 1};
        char out[4096];
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ASSERT(zcl_cli_render_doc(cases[i].doc, strlen(cases[i].doc),
                                      cases[i].path, &env, out, sizeof(out)) > 0);
            ASSERT(strstr(out, cases[i].expected) != NULL);
            ASSERT(!cr_has_esc(out) && !strstr(out, "bottom"));
        }
        ASSERT(strstr(out, "workstation") && strstr(out, "9876"));
        const struct zcl_cli_render_env machine = {.human = false};
        ASSERT(zcl_cli_render_doc(cases[4].doc, strlen(cases[4].doc),
                                  cases[4].path, &machine, out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

#undef CR_RESULT
static int test_fleet_landing_screen(void)
{
    int failures = 0;
    TEST("landing renders its complete screen only for a human") {
        const char *doc = "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.dev_fleet_landing.v1\","
            "\"data\":{\"screen\":\"Landing #42 on r1\\nIn progress\"}}";
        const char *path = "dev.fleet.landing";
        const char *want = "Landing #42 on r1\nIn progress\n";
        char out[128];
        struct zcl_cli_render_env e = cr_env(80, true);
        ASSERT_EQ(zcl_cli_render_doc(doc, strlen(doc), path, &e, out, sizeof(out)), strlen(want));
        ASSERT(strcmp(out, want) == 0);
        ASSERT_EQ(zcl_cli_render_doc(doc, strlen(doc), path, &e, out, strlen(want)), 0);
        ASSERT_EQ(zcl_cli_render_doc(doc, strlen(doc), "dev.land.status", &e, out, sizeof(out)), 0);
        const char *bad[] = {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"other\",\"data\":{\"screen\":\"x\"}}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.dev_fleet_landing.v1\",\"data\":{}}",
            ("{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data_schema\":\"zcl.dev_fleet_landing.v1\","
             "\"data\":{\"screen\":\"before\\u001b[2Jafter\"}}")
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
            ASSERT_EQ(zcl_cli_render_doc(bad[i], strlen(bad[i]), path, &e, out, sizeof(out)), 0);
        e.human = false;
        ASSERT_EQ(zcl_cli_render_doc(doc, strlen(doc), path, &e, out, sizeof(out)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dispatch_fallback_boundaries(void)
{
    int failures = 0;
    TEST("dispatch refuses malformed schemas and preserves output fallback") {
        const char *bad = "{\"schema\":42,\"ok\":true,\"data\":{}}";
        const char *wiki = "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.wiki_node.v1\",\"data\":{\"path\":\"\","
            "\"title\":\"Wiki title\",\"children_total\":0,\"children\":[]}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(bad, strlen(bad), "lab.run", &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_doc(wiki, strlen(wiki), NULL, &e, out, 1) == 0);
        e.human = false;
        out[0] = 'x';
        ASSERT(zcl_cli_render_doc(wiki, strlen(wiki), NULL, &e, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'x');
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: ops.state data tree ─────────────────────────────────────── */

static int test_data_tree_render(void)
{
    int failures = 0;
    TEST("ops.state data renders as an aligned bounded kv tree") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.state\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"subsystem\":\"reducer_frontier\",\"state\":{"
            "\"hstar\":3176325,\"served_floor\":3176325,"
            "\"stages\":{\"utxo_apply\":3176325,\"tip_finalize\":3176325},"
            "\"tags\":[\"a\",\"b\"]}}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "ops.state", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "ops.state") != NULL);
        ASSERT(strstr(out, "hstar") != NULL);
        ASSERT(strstr(out, "3176325") != NULL);
        ASSERT(strstr(out, "utxo_apply") != NULL);
        ASSERT(strstr(out, "a, b") != NULL); /* short scalar array inlines */
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: zcode.guide data tree ───────────────────────────────────── */

/* zcode.guide is the one obvious next action a new reader is told to run,
 * so it must not answer in raw JSON on a terminal. */
static int test_app_hint_shell_words(void)
{
    int failures = 0;
    TEST("app hints preserve shell words and refuse truncated or multiline commands") {
        const char *datadir = "/fixture/my apps/it's $(printf BAD);*";
        const char *target = "/fixture/friend's game;$(printf BAD).z23share";
        char hint[1024];
        ASSERT(zcl_app_hint(hint, sizeof(hint), "/plain/data", "open %s", "kept:my-game"));
        ASSERT_STR_EQ(hint, "z23 -datadir=/plain/data app open kept:my-game");
        ASSERT(zcl_app_hint(hint, sizeof(hint), datadir, "open %s --yes", target));
#if !defined(_WIN32)
        char script[1300], output[1024], expected[1024];
        (void)snprintf(script, sizeof(script), "z23() { printf '%%s\\n' \"$@\"; }; %s", hint);
        (void)snprintf(expected, sizeof(expected), "-datadir=%s\napp\nopen\n%s\n--yes\n", datadir, target);
        const char *argv[] = {"/bin/sh", "-c", script, NULL};
        ASSERT_EQ(zcl_spawn_capture(argv, output, sizeof(output), 5000), 0);
        ASSERT_STR_EQ(output, expected);
        struct json_value encoded = {0};
        char json_hint[2048], doc[3072], rendered[4096];
        json_set_str(&encoded, hint);
        size_t encoded_len = json_write(&encoded, json_hint, sizeof(json_hint));
        json_free(&encoded);
        ASSERT(encoded_len < sizeof(json_hint));
        int doc_len = snprintf(doc, sizeof(doc),
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.list\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{\"launchable\":[{"
            "\"id\":\"kept:my-game\",\"source\":\"kept\",\"open\":%s}]}}", json_hint);
        ASSERT(doc_len > 0 && (size_t)doc_len < sizeof(doc));
        struct zcl_cli_render_env e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(doc, (size_t)doc_len, "app.list", &e, rendered, sizeof(rendered)) > 0);
        const char *command = strstr(rendered, "z23 ");
        ASSERT(command != NULL && strstr(command, "\\\n") != NULL);
        ASSERT(cr_max_line_width(rendered) <= 40);
        (void)snprintf(script, sizeof(script), "z23() { printf '%%s\\n' \"$@\"; }; %s", command);
        ASSERT_EQ(zcl_spawn_capture(argv, output, sizeof(output), 5000), 0);
        ASSERT_STR_EQ(output, expected);
#endif
        ASSERT(!zcl_app_hint(hint, 12, datadir, "open %s", target));
        ASSERT(hint[0] == '\0');
        ASSERT(!zcl_app_hint(hint, sizeof(hint), "/bad\npath", "open %s", "game"));
        ASSERT(hint[0] == '\0');
        ASSERT(!zcl_app_hint(hint, sizeof(hint), NULL, "open %s", "bad\tname"));
        ASSERT(hint[0] == '\0');
        ASSERT(zcl_app_hint(hint, sizeof(hint), NULL, "open %s", ""));
        ASSERT_STR_EQ(hint, "z23 app open ''");
        PASS();
    } _test_next:;
    return failures;
}

static int test_app_hint_program_path(void)
{
    int failures = 0;
    TEST("app hints start with the program path the user ran") {
        char hint[256];
        zcl_app_set_program("build/bin/z23");
        ASSERT(zcl_app_hint(hint, sizeof(hint), NULL, "build"));
        ASSERT_STR_EQ(hint, "build/bin/z23 app build");
        ASSERT(zcl_app_hint(hint, sizeof(hint), "/d", "open %s", "x"));
        ASSERT_STR_EQ(hint, "build/bin/z23 -datadir=/d app open x");
        zcl_app_set_program("/my bin/z23");
        ASSERT(zcl_app_hint(hint, sizeof(hint), NULL, "build"));
        ASSERT_STR_EQ(hint, "/my\\ bin/z23 app build");
        zcl_app_set_program("/abs/path/build/bin/z23");
        ASSERT(zcl_app_hint_neutral(hint, sizeof(hint), NULL, "open %s", "X"));
        ASSERT_STR_EQ(hint, "z23 app open X");
        ASSERT(zcl_app_hint(hint, sizeof(hint), NULL, "open %s", "X"));
        ASSERT_STR_EQ(hint, "/abs/path/build/bin/z23 app open X");
        zcl_app_set_program("z23");
        ASSERT(zcl_app_hint(hint, sizeof(hint), NULL, "build"));
        ASSERT_STR_EQ(hint, "z23 app build");
        zcl_app_set_program("bad\nname");
        ASSERT(zcl_app_hint(hint, sizeof(hint), NULL, "build"));
        ASSERT_STR_EQ(hint, "z23 app build");
        zcl_app_set_program(NULL);
        PASS();
    } _test_next:;
    zcl_app_set_program(NULL);
    return failures;
}

static int test_guide_tree_render(void)
{
    int failures = 0;
    TEST("zcode.guide renders a copyable start, not JSON keys") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"zcode.guide\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"mission\":\"Tell Z23 what you want C23 software to do.\","
            "\"next_action\":\"Describe the behavior you want.\","
            "\"start_command\":\"z23 zcode work start . \\\"<desired behavior>\\\"\","
            "\"journey\":\"reuse C23 -> create only missing code -> build\","
            "\"continue_rule\":\"Follow the next_safe_command.\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "zcode.guide", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "zcode.guide") != NULL);
        ASSERT(strstr(out, "z23 zcode work start .") != NULL);
        ASSERT(strstr(out, "Describe the behavior you want.") != NULL);
        ASSERT(strstr(out, "reuse C23") != NULL);
        ASSERT(strstr(out, "next_safe_command") != NULL);
        ASSERT(strstr(out, "next_action") == NULL);
        ASSERT(strstr(out, "continue_rule") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL); /* not the raw envelope */
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.list leads with the launchable app and a pasteable open") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.list\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"apps\":[\"blog\",\"social\",\"yardsale\"],\"count\":3,"
            "\"launchable\":[{\"id\":\"skycombat\",\"installed\":true,"
            "\"open\":\"/long/launch/directory/z23 -datadir=/d/z app open skycombat\"}],"
            "\"copies\":[],"
            "\"next\":\"z23 -datadir=/d/z app open skycombat\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "app.list", &e, out,
                                      sizeof(out));
        ASSERT(n > 0);
        const char *sky = strstr(out, "skycombat");
        const char *blog = strstr(out, "blog");
        ASSERT(sky != NULL && blog != NULL && sky < blog);
        ASSERT(strstr(out, "z23 -datadir=/d/z app open skycombat") != NULL);
        ASSERT(strstr(out, "next: z23 -datadir=/d/z app open skycombat") != NULL);
        ASSERT(strstr(out, "/long/launch/directory/") == NULL);
        ASSERT(strstr(out, "social") != NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.list names blog as a web app the node serves, with its URL") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.list\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"apps\":[\"blog\"],\"count\":1,"
            "\"launchable\":[{\"id\":\"skycombat\",\"installed\":true,"
            "\"open\":\"/long/launch\\\\ directory/deeply/nested/inside/a/checkout/build/bin/z23 "
            "-datadir=/default/profile app open skycombat\"},"
            "{\"id\":\"tasks\",\"open\":\"z23 app open tasks\"}],"
            "\"copies\":[],"
            "\"next\":\"/long/launch\\\\ directory/build/bin/z23 app tasks list\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "app.list", &e, out,
                                      sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "web app") != NULL);
        ASSERT(strstr(out, "your node serves") != NULL);
        ASSERT(strstr(out, "https://127.0.0.1:8443/blog\n") != NULL);
        ASSERT(strstr(out, "next: z23 app open skycombat\n") != NULL);
        ASSERT(strstr(out, "app tasks list") == NULL);
        ASSERT(strstr(out, "/long/launch") == NULL);
        ASSERT(strstr(out, "other apps") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    }
    TEST("app.list shows kept versions with an open command and deferred validation") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.list\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{\"launchable\":[{"
            "\"id\":\"kept:my-game\",\"source\":\"kept\","
            "\"validation\":\"required-on-open\","
            "\"open\":\"z23 -datadir=/d/z app open kept:my-game\"}]}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "app.list", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "kept:my-game") != NULL);
        ASSERT(strstr(out, "kept version; checked when opened") != NULL);
        ASSERT(strstr(out, "z23 -datadir=/d/z app open kept:my-game") != NULL);
        ASSERT(strstr(out, "installed") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("yardsale.guide renders layered stories, not JSON keys") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"yardsale.guide\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"mission\":\"Pay ZCL and sell a 1/1 collectible.\","
            "\"next_action\":\"See whether this node holds confirmed ZCL.\","
            "\"start_command\":\"z23 vault list\","
            "\"continue_rule\":\"Follow commit_input.\","
            "\"layers\":["
            "{\"id\":\"pay_zcl\",\"user_story\":\"Pay confirmed ZCL.\","
            "\"plan_command\":\"vault.intent.plan\","
            "\"test_group\":\"test_simnet_wallet_import_backup\","
            "\"expected\":\"simnet_confirmed\"},"
            "{\"id\":\"sapling\",\"user_story\":\"Shield value.\","
            "\"plan_command\":\"vault.intent.plan\","
            "\"test_group\":\"test_simnet_shielded_wallet_e2e\","
            "\"expected\":\"simnet_confirmed\"}"
            "]}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "yardsale.guide", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "yardsale.guide") != NULL);
        ASSERT(strstr(out, "z23 vault list") != NULL);
        ASSERT(strstr(out, "pay_zcl") != NULL);
        ASSERT(strstr(out, "vault.intent.plan") != NULL);
        ASSERT(strstr(out, "Pay confirmed ZCL.") != NULL);
        ASSERT(strstr(out, "sapling") != NULL);
        ASSERT(strstr(out, "next_action") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("join renders the file fact and one next action, not JSON keys") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"zcode.node.join\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"joined\":false,"
            "\"swarm_member\":true,"
            "\"wrote_flags\":\"packagehost=1 buildworker=1\","
            "\"config_build_worker\":true,"
            "\"config_file\":\"./test-tmp/join-ux/z23.conf\","
            "\"datadir\":\"./test-tmp/join-ux\","
            "\"restart_command\":\"systemctl --user restart z23-node\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "zcode.node.join",
                                      &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "join") != NULL);
        ASSERT(strstr(out, "this node will host C23 packages after restart")
               != NULL);
        ASSERT(strstr(out, "packagehost=1 buildworker=1") != NULL);
        ASSERT(strstr(out, "this process has not loaded those flags yet")
               != NULL);
        ASSERT(strstr(out, "systemctl --user restart z23-node") != NULL);
        ASSERT(strstr(out, "z23 zcode package offered") != NULL);
        ASSERT(strstr(out, "-datadir=./test-tmp/join-ux") != NULL);
        /* A newcomer sees the file written, the cost, a by-hand restart
         * beside the service one, and how to stop. */
        ASSERT(strstr(out, "./test-tmp/join-ux/z23.conf") != NULL);
        ASSERT(strstr(out, "(disk, CPU)") != NULL);
        ASSERT(strstr(out, "Ctrl-C, then run z23 again") != NULL);
        ASSERT(strstr(out, "set packagehost=0 buildworker=0 in the file")
               != NULL);
        ASSERT(strstr(out, "\xE2\x80\xA6") == NULL); /* nothing truncated */
        ASSERT(strstr(out, "\"joined\"") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        n = zcl_cli_render_doc(doc, strlen(doc), "join", &e, out,
                               sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "this node will host C23 packages after restart")
               != NULL);
        PASS();
    }
    TEST("join at 40 columns cuts nothing; no compiler means no builds") {
        static const char conf[] =
            "./test-tmp/join-ux-a-long-datadir-0123456789abcdef/z23.conf";
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"zcode.node.join\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"joined\":false,\"swarm_member\":true,"
            "\"wrote_flags\":\"packagehost=1 buildworker=0\","
            "\"config_build_worker\":false,"
            "\"config_file\":\"./test-tmp/join-ux-a-long-datadir-"
            "0123456789abcdef/z23.conf\","
            "\"datadir\":\"./test-tmp/join-ux\","
            "\"restart_command\":\"systemctl --user restart z23-node\"}}";
        struct zcl_cli_render_env e = cr_env(40, false);
        char out[8192], file[256];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "zcode.node.join", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_max_line_width(out) <= 40);
        ASSERT(strstr(out, "\xE2\x80\xA6") == NULL);
        ASSERT(cr_recover_command(out, "  file     ", file, sizeof(file)));
        ASSERT(strcmp(file, conf) == 0);
        char cmd[256];
        ASSERT(cr_recover_command(out, "  service  ", cmd, sizeof(cmd)));
        ASSERT(strcmp(cmd, "systemctl --user restart z23-node") == 0);
        ASSERT(cr_recover_command(out, "  then     ", cmd, sizeof(cmd)));
        ASSERT(strcmp(cmd, "z23 zcode package offered "
                           "-datadir=./test-tmp/join-ux") == 0);
        /* Every prose line survives wrapping whole, word for word. */
        cr_unwrap_kv7(out);
        ASSERT(strstr(out, "  do       this node will host C23 packages "
                           "after restart\n") != NULL);
        ASSERT(strstr(out, "  means    it stores and serves C23 packages "
                           "for others (disk); no C23 compiler, so it "
                           "builds none\n") != NULL);
        ASSERT(strstr(out, "  wrote    packagehost=1 buildworker=0\n")
               != NULL);
        ASSERT(strstr(out, "  now      this process has not loaded those "
                           "flags yet\n") != NULL);
        ASSERT(strstr(out, "  next     restart the node: Ctrl-C, then run "
                           "z23 again\n") != NULL);
        ASSERT(strstr(out, "  stop     set packagehost=0 buildworker=0 in "
                           "the file, then restart\n") != NULL);
        ASSERT(strstr(out, "CPU") == NULL);
        PASS();
    }
    TEST("offered renders two reconstructable commands at narrow width") {
        static const char restart[] =
            "systemctl --user restart z23-node";
        static const char offered[] =
            "z23 zcode package offered "
            "-datadir=./test-tmp/offered-ux-copyable-"
            "0123456789abcdefghijklmnopqrstuvwxyz";
        const char *doc =
            "{\"schema\":\"zcl.result.v1\","
            "\"command\":\"zcode.package.offered\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"live\":false,\"serving_ready\":false,\"peer_count\":0,"
            "\"next_command\":\"systemctl --user restart z23-node, then "
            "z23 zcode package offered "
            "-datadir=./test-tmp/offered-ux-copyable-"
            "0123456789abcdefghijklmnopqrstuvwxyz\"}}";
        struct zcl_cli_render_env e = cr_env(40, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc),
                                      "zcode.package.offered", &e, out,
                                      sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "offered") != NULL);
        ASSERT(strstr(out, "this CLI is not the") != NULL);
        char recovered_restart[128], recovered_offered[256];
        ASSERT(cr_recover_command(out, "  next    ", recovered_restart,
                                  sizeof(recovered_restart)));
        ASSERT(cr_recover_command(out, "  then    ", recovered_offered,
                                  sizeof(recovered_offered)));
        ASSERT(strcmp(recovered_restart, restart) == 0);
        ASSERT(strcmp(recovered_offered, offered) == 0);
        ASSERT(strstr(out, "systemctl --user restart") != NULL);
        ASSERT(strstr(out, "z23 zcode package offered") != NULL);
        ASSERT(strstr(out, "offered-ux-copyable") != NULL);
        ASSERT(strstr(out, "\\\n") != NULL);
        ASSERT(strstr(out, "not ready") != NULL);
        ASSERT(strstr(recovered_restart, "…") == NULL);
        ASSERT(strstr(recovered_offered, "…") == NULL);
        ASSERT(strstr(out, "\"live\"") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 40);
        PASS();
    }
    TEST("code.guide renders a four-step recipe, not JSON keys") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"code.guide\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"start_command\":\"z23 code impact <file.c>\","
            "\"proof_command\":\"make lint-fast\","
            "\"lint_command\":\"make lint-fast\","
            "\"push_command\":\"git push origin HEAD:main\","
            "\"never\":\"test_zcl\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "code.guide", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "code.guide") != NULL);
        ASSERT(strstr(out, "z23 code impact <file.c>") != NULL);
        ASSERT(strstr(out, "git push origin HEAD:main") != NULL);
        ASSERT(strstr(out, "start_command") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("peers.list renders a kind table and a copyable continue") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\","
            "\"command\":\"core.network.peers.list\",\"ok\":true,"
            "\"data\":{\"items\":["
            "{\"addr\":\"203.0.113.10:8033\",\"inbound\":false,"
            "\"startingheight\":100,\"zclassic23\":true,\"magicbean\":false}"
            "],\"_page\":{\"total_items\":28,\"included\":1,\"truncated\":true,"
            "\"continue\":\"z23 core network peers list --cursor=2\"}}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc),
                                      "core.network.peers.list", &e, out,
                                      sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "peers") != NULL);
        ASSERT(strstr(out, "203.0.113.10:8033") != NULL);
        ASSERT(strstr(out, "z23") != NULL);
        ASSERT(strstr(out, "z23 core network peers list --cursor=2") != NULL);
        ASSERT(strstr(out, "lifecycle") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_brief(void)
{
    int failures = 0;
    TEST("code.guide renders populated and empty brief data") {
        const char *doc = "{\"schema\":\"zcl.result.v1\",\"command\":\"code.guide\",\"ok\":true,\"data\":{"
            "\"schema\":\"zcl.code_guide_brief.v1\","
            "\"source_revision\":\"0123456789abcdef0123456789abcdef01234567\","
            "\"previous_failure\":{\"status\":\"recorded\",\"source\":\".cache/test-timing/last-run.json\","
            "\"revision_binding\":\"unbound_last_run\",\"failed_groups\":[\"code_impact\"]},"
            "\"owners\":[{\"file\":\"tools/AGENTS.md\",\"rules\":[\"Use C23\"]}],"
            "\"tests\":[\"cli_render\"],\"lessons\":[{\"slug\":\"lesson-one\",\"rule\":\"Check first\"}],"
            "\"next\":[\"make lint-fast\"],\"tests_unmapped\":true,\"lessons_unavailable\":\"wiki unavailable\",\"lessons_capped\":true,\"truncated\":true,\"cut\":[\"owner_rules\"]}}";
        const char *empty = "{\"schema\":\"zcl.result.v1\",\"command\":\"code.guide\",\"ok\":true,\"data\":{"
            "\"schema\":\"zcl.code_guide_brief.v1\",\"owners\":[],\"lessons_capped\":false,\"truncated\":false}}";
        struct zcl_cli_render_env e = cr_env(80, false); char out[8192];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "code.guide", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "tools/AGENTS.md") && strstr(out, "Use C23") && strstr(out, "cli_render"));
        ASSERT(strstr(out, "lesson-one") && strstr(out, "Check first") && strstr(out, "make lint-fast"));
        ASSERT(strstr(out, "capped") && strstr(out, "truncated") && strstr(out, "owner_rules"));
        ASSERT(strstr(out, "mapped") && strstr(out, "wiki unavailable"));
        ASSERT(strstr(out, "0123456789abcdef0123456789abcdef01234567"));
        ASSERT(strstr(out, "unbound_last_run") && strstr(out, "code_impact"));
        ASSERT(strstr(out, ".cache/test-timing/last-run.json"));
        ASSERT(!strstr(out, "prove") && cr_max_line_width(out) <= 80);
        ASSERT(zcl_cli_render_doc(empty, strlen(empty), "code.guide", &e, out, sizeof(out)) > 0);
        ASSERT(!strstr(out, "capped") && !strstr(out, "truncated") && !strstr(out, "prove"));
        const char *long_doc = "{\"schema\":\"zcl.result.v1\",\"command\":\"code.guide\",\"ok\":true,\"data\":{"
            "\"schema\":\"zcl.code_guide_brief.v1\",\"owners\":[{\"file\":\"owner\",\"rules\":[\"Alpha beta gamma delta epsilon zeta eta theta iota kappa lambda omega\"]}],"
            "\"next\":[\"make very-long-command WITH=abcdefghijklmnopqrstuvwxyz0123456789 END=yes\"]}}";
        e = cr_env(40, false); char recovered[256];
        ASSERT(zcl_cli_render_doc(long_doc, strlen(long_doc), "code.guide", &e, out, sizeof(out)) > 0);
        ASSERT(cr_max_line_width(out) <= 40 && !strstr(out, "\xE2\x80\xA6"));
        ASSERT(cr_recover_command(out, "  next    ", recovered, sizeof(recovered)));
        ASSERT(!strcmp(recovered, "make very-long-command WITH=abcdefghijklmnopqrstuvwxyz0123456789 END=yes"));
        char *w = out;
        for (const char *r = out; *r;) {
            if (!strncmp(r, "\n          ", 11)) { *w++ = ' '; r += 11; }
            else *w++ = *r++;
        }
        *w = 0;
        ASSERT(strstr(out, "Alpha beta gamma delta epsilon zeta eta theta iota kappa lambda omega"));
        PASS();
    } _test_next:;
    return failures;
}


/* The orientation facts and their count render as text an editor reads. */
static int test_code_guide_brief_facts(void)
{
    int failures = 0;
    TEST("code.guide renders orientation facts, their anchor and the count") {
        const char *doc = "{\"schema\":\"zcl.result.v1\",\"command\":\"code.guide\",\"ok\":true,\"data\":{"
            "\"schema\":\"zcl.code_guide_brief.v1\","
            "\"facts\":[{\"topic\":\"landing.queue\",\"key\":\"agentq_requeue_cap\","
            "\"claim\":\"Requeues while under three attempts\",\"anchor\":\"r->attempt < 3\"}],"
            "\"facts_total\":34}}";
        const char *none = "{\"schema\":\"zcl.result.v1\",\"command\":\"code.guide\",\"ok\":true,\"data\":{"
            "\"schema\":\"zcl.code_guide_brief.v1\",\"owners\":[]}}";
        struct zcl_cli_render_env e = cr_env(80, false); char out[2048];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "code.guide", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "landing.queue.agentq_requeue_cap"));
        ASSERT(strstr(out, "r->attempt < 3"));
        ASSERT(strstr(out, "Requeues while under three attempts"));
        ASSERT(strstr(out, "34 orientation facts") && strstr(out, "dev agent orient"));
        ASSERT(cr_max_line_width(out) <= 80);
        ASSERT(zcl_cli_render_doc(none, strlen(none), "code.guide", &e, out, sizeof(out)) > 0);
        ASSERT(!strstr(out, "anchor") && !strstr(out, "orient"));
        PASS();
    } _test_next:;
    return failures;
}


/* ── unit: brief colorization ──────────────────────────────────────── */
static int test_brief_render(void)
{
    int failures = 0;
    TEST("brief line: ANSI accents on a TTY, byte-identical plain copy "
         "without") {
        const char *line =
            "hstar=100 gap=0 peer_best=100 sync=synced blocker=none "
            "blocker_age=unknown conditions=0 peers=8 rss_mb=512";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[1024];
        size_t n = zcl_cli_render_brief(line, &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strcmp(out, line) == 0); /* plain copy, byte-identical */

        e = cr_env(80, true);
        n = zcl_cli_render_brief(line, &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_has_esc(out));
        cr_strip_ansi(out);
        ASSERT(strcmp(out, line) == 0); /* accents add zero visible change */
        PASS();
    } _test_next:;
    return failures;
}

static int test_brief_spaced_value(void)
{
    int failures = 0;
    TEST("brief line: a value with spaces (next_action) survives whole") {
        const char *line =
            "sync=unknown blocker=STATUS_SOURCE_UNAVAILABLE "
            "next_action=z23 core status brief";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[1024];
        size_t n = zcl_cli_render_brief(line, &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strcmp(out, line) == 0);
        e = cr_env(80, true);
        n = zcl_cli_render_brief(line, &e, out, sizeof(out));
        ASSERT(n > 0);
        cr_strip_ansi(out);
        ASSERT(strcmp(out, line) == 0);
        PASS();
    }
    TEST("brief line: a field it cannot carry whole renders nothing") {
        /* 0 makes the caller print the exact plain line, never a partial. */
        char longv[256], line[320];
        memset(longv, 'x', sizeof(longv) - 1);
        longv[sizeof(longv) - 1] = '\0';
        snprintf(line, sizeof(line), "sync=unknown next_action=%s blocker=none",
                 longv);
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[1024];
        ASSERT(zcl_cli_render_brief(line, &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_brief("no fields at all", &e, out,
                                    sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: lab.run human view ──────────────────────────────────────── */

/* Recorded zcl.lab_run.v1 envelopes (compiler_id and raw_tail trimmed). */
#define LAB_ENV_HEAD \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"lab.run\",\"ok\":true," \
    "\"status\":\"passed\",\"data_schema\":\"zcl.lab_run.v1\",\"data\":{" \
    "\"root\":\"5e400b25a20170bd7fcd8b41e88f2583a25da49d1f37bf1ae38b7359\"," \
    "\"kind\":\"run\",\"file\":\"%s\","
#define LAB_CONF \
    "\"sanitizer\":{\"enabled\":true,\"status\":\"enabled\",\"findings\":0," \
    "\"first\":\"\"},\"confinement\":{\"landlock\":true,\"pidns\":true," \
    "\"seccomp\":true,\"network\":\"denied\",\"filesystem\":" \
    "\"private workdir\",\"processes\":\"no fork; threads only\"}," \
    "\"cache\":{\"hit\":false}}}"

static int cr_lab_width = 80;

static size_t cr_lab_render_file(const char *file, const char *body,
                                 bool human, char *out, size_t cap)
{
    char doc[4096];
    snprintf(doc, sizeof(doc), LAB_ENV_HEAD "%s", file, body);
    struct zcl_cli_render_env e = cr_env(cr_lab_width, false);
    e.human = human;
    return zcl_cli_render_doc(doc, strlen(doc), "lab.run", &e, out, cap);
}

static size_t cr_lab_render(const char *body, bool human, char *out,
                            size_t cap)
{
    return cr_lab_render_file("x.c", body, human, out, cap);
}

static int test_lab_run_render(void)
{
    int failures = 0;
    char out[4096];
    TEST("lab.run pass reads as a short plain-words view") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":260000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":0,\"signal\":0,"
            "\"signal_name\":\"\",\"timed_out\":false,\"wall_us\":19000,"
            "\"max_rss_kb\":6656,\"stdout\":\"hello, lab\\n\","
            "\"stdout_truncated\":false,\"stderr\":\"\","
            "\"stderr_truncated\":false}," LAB_CONF, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "lab run  x.c") != NULL);
        ASSERT(strstr(out, "strict C23, sanitizers on (0.26 s)") != NULL);
        ASSERT(strstr(out, "exit 0 in 19 ms, 6.5 MB peak") != NULL);
        ASSERT(strstr(out, "no network, private workdir, no fork") != NULL);
        ASSERT(strstr(out, "output") != NULL && strstr(out, "hello, lab") != NULL);
        ASSERT(strstr(out, "receipt  5e400b25a201") != NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        PASS();
    }
    TEST("lab.run compile failure shows diagnostics and did not run") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":false,\"wall_us\":368000,\"diagnostics\":["
            "{\"line\":1,\"col\":25,\"severity\":\"note\",\"message\":\"a note\"},"
            "{\"line\":1,\"col\":25,\"severity\":\"error\","
            "\"message\":\"'undefined_symbol' undeclared\"}]},"
            "\"run\":{\"ran\":false,\"exit_code\":-1,\"signal\":0,"
            "\"signal_name\":\"\",\"timed_out\":false,\"wall_us\":0,"
            "\"max_rss_kb\":0,\"stdout\":\"\",\"stderr\":\"\"},"
            "\"sanitizer\":{\"enabled\":false,\"findings\":0},"
            "\"confinement\":{},\"cache\":{\"hit\":false}}}", true, out,
            sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "failed (0.37 s)") != NULL);
        ASSERT(strstr(out, "1:25 'undefined_symbol' undeclared") != NULL);
        ASSERT(strstr(out, "did not run") != NULL);
        ASSERT(strstr(out, "sandbox") == NULL);
        ASSERT(strstr(out, "receipt") == NULL);
        PASS();
    }
    TEST("lab.run failed compile with only a warning does not label it error") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":false,\"wall_us\":368000,\"diagnostics\":["
            "{\"line\":1,\"col\":25,\"severity\":\"warning\","
            "\"message\":\"'unused_value' set but not used\"}]},"
            "\"run\":{\"ran\":false,\"exit_code\":-1,\"signal\":0,"
            "\"signal_name\":\"\",\"timed_out\":false,\"wall_us\":0,"
            "\"max_rss_kb\":0,\"stdout\":\"\",\"stderr\":\"\"},"
            "\"sanitizer\":{\"enabled\":false,\"findings\":0},"
            "\"confinement\":{},\"cache\":{\"hit\":false}}}", true, out,
            sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "did not run") != NULL);
        char *m = strstr(out, "1:25 'unused_value' set but not used");
        ASSERT(m != NULL);
        char seg[256];
        const char *ls = m;
        while (ls > out && ls[-1] != '\n')
            ls--;
        (void)snprintf(seg, sizeof(seg), "%.*s", (int)(m - ls), ls);
        ASSERT(strstr(seg, "warning") != NULL);
        ASSERT(strstr(seg, "error") == NULL);
        PASS();
    }
    TEST("lab.run labels every diagnostic row with its own severity") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":false,\"wall_us\":368000,\"diagnostics\":["
            "{\"line\":1,\"col\":2,\"severity\":\"error\",\"message\":\"first_problem\"},"
            "{\"line\":3,\"col\":4,\"severity\":\"warning\",\"message\":\"second_problem\"},"
            "{\"line\":5,\"col\":6,\"severity\":\"note\",\"message\":\"third_problem\"}]},"
            "\"run\":{\"ran\":false,\"exit_code\":-1,\"signal\":0,"
            "\"signal_name\":\"\",\"timed_out\":false,\"wall_us\":0,"
            "\"max_rss_kb\":0,\"stdout\":\"\",\"stderr\":\"\"},"
            "\"sanitizer\":{\"enabled\":false,\"findings\":0},"
            "\"confinement\":{},\"cache\":{\"hit\":false}}}", true, out,
            sizeof(out));
        ASSERT(n > 0);
        static const char *const msg[] = {"1:2 first_problem",
                                          "3:4 second_problem", "5:6 third_problem"};
        static const char *const label[] = {"error", "warning", "note"};
        for (int i = 0; i < 3; i++) {
            const char *m = strstr(out, msg[i]);
            ASSERT(m != NULL);
            const char *ls = m;
            while (ls > out && ls[-1] != '\n')
                ls--;
            char seg[256];
            (void)snprintf(seg, sizeof(seg), "%.*s", (int)(m - ls), ls);
            ASSERT(strstr(seg, label[i]) != NULL);
        }
        PASS();
    }
    TEST("lab.run nonzero exit is stated with stderr, long stdout cut") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":3,\"signal\":0,"
            "\"signal_name\":\"\",\"timed_out\":false,\"wall_us\":6788,"
            "\"max_rss_kb\":6656,\"stdout\":\"a\\nb\\nc\\nd\\ne\\n\","
            "\"stdout_truncated\":false,\"stderr\":\"oops\\n\","
            "\"stderr_truncated\":false}," LAB_CONF, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "exit 3 in 7 ms") != NULL);
        ASSERT(strstr(out, "stderr") != NULL && strstr(out, "oops") != NULL);
        ASSERT(strstr(out, "more output not shown") != NULL);
        ASSERT(strstr(out, "  d\n") == NULL);
        PASS();
    }
    TEST("lab.run signal and sanitizer finding are stated plainly") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":-1,\"signal\":11,"
            "\"signal_name\":\"SIGSEGV\",\"timed_out\":false,\"wall_us\":900,"
            "\"max_rss_kb\":6656,\"stdout\":\"\",\"stderr\":\"\"},"
            "\"sanitizer\":{\"enabled\":true,\"findings\":1,\"first\":"
            "\"ub.c:9:7: runtime error: signed integer overflow\\n\"},"
            "\"confinement\":{\"network\":\"denied\",\"seccomp\":true},"
            "\"cache\":{\"hit\":true}}}", true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "killed by SIGSEGV after 1 ms") != NULL);
        ASSERT(strstr(out, "1 sanitizer finding") != NULL);
        ASSERT(strstr(out, "signed integer overflow") != NULL);
        ASSERT(strstr(out, "(cached)") != NULL);
        PASS();
    }
    TEST("lab.run that did not run claims no exit, peak or sandbox") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":false,\"exit_code\":-1,\"wall_us\":0,"
            "\"max_rss_kb\":0,\"stdout\":\"\",\"stderr\":\"\"},"
            LAB_CONF, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "did not run") != NULL);
        ASSERT(strstr(out, "exit ") == NULL);
        ASSERT(strstr(out, "MB peak") == NULL);
        ASSERT(strstr(out, "sandbox") == NULL);
        ASSERT(strstr(out, "receipt") == NULL);
        PASS();
    }
    TEST("lab.run real-shape sanitizer receipt: finding, exit 1, real sandbox") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[],"
            "\"raw_tail\":\"\",\"detail\":\"\"},"
            "\"run\":{\"ran\":true,\"exit_code\":1,\"signal\":0,"
            "\"signal_name\":\"\",\"timed_out\":false,\"disk_exceeded\":false,"
            "\"wall_us\":900,\"max_rss_kb\":2048,\"stdout\":\"\","
            "\"stdout_truncated\":false,\"stderr\":\"ub.c:9:7: runtime error: "
            "signed integer overflow\\nSUMMARY: UndefinedBehaviorSanitizer\\n\","
            "\"stderr_truncated\":false},"
            "\"sanitizer\":{\"enabled\":true,\"status\":\"enabled\","
            "\"findings\":2,\"first\":\"ub.c:9:7: runtime error: signed "
            "integer overflow\"},"
            "\"confinement\":{\"landlock\":true,\"pidns\":true,"
            "\"landlock_abi\":4,\"seccomp\":true,\"no_new_privs\":true,"
            "\"network\":\"denied\",\"filesystem\":\"private workdir\","
            "\"processes\":\"no fork; threads only\","
            "\"signals\":\"own PID namespace\"},\"cache\":{\"hit\":false}}}",
            true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "sanitizers on") != NULL);
        ASSERT(strstr(out, "exit 1 in 1 ms") != NULL);
        ASSERT(strstr(out, "2 sanitizer findings") != NULL);
        ASSERT(strstr(out, "signed integer overflow") != NULL);
        ASSERT(strstr(out, "no network, private workdir, no fork") != NULL);
        ASSERT(strstr(out, "receipt  5e400b25a201") != NULL);
        PASS();
    }
    TEST("lab.run unavailable sanitizers are not reported as off or on") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":0,\"wall_us\":900,"
            "\"max_rss_kb\":1024,\"stdout\":\"\",\"stderr\":\"\"},"
            "\"sanitizer\":{\"enabled\":false,\"status\":\"unavailable\","
            "\"findings\":0,\"first\":\"\"},\"confinement\":{},"
            "\"cache\":{\"hit\":false}}}", true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "sanitizers unavailable") != NULL);
        ASSERT(strstr(out, "sanitizers off") == NULL);
        PASS();
    }
    TEST("lab.run compile that never produced diagnostics still says why") {
        size_t n = cr_lab_render(
            "\"compile\":{\"ok\":false,\"wall_us\":5000,\"diagnostics\":[],"
            "\"raw_tail\":\"\",\"detail\":\"compile exceeded 8000 ms\"},"
            "\"run\":{\"ran\":false},\"sanitizer\":{\"enabled\":false},"
            "\"confinement\":{},\"cache\":{\"hit\":false}}}", true, out,
            sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "error") != NULL);
        ASSERT(strstr(out, "compile exceeded 8000 ms") != NULL);
        ASSERT(strstr(out, "did not run") != NULL);
        n = cr_lab_render(
            "\"compile\":{\"ok\":false,\"wall_us\":5000,\"diagnostics\":[],"
            "\"raw_tail\":\"cc1: out of memory\\n\",\"detail\":\"\"},"
            "\"run\":{\"ran\":false},\"sanitizer\":{\"enabled\":false}}}",
            true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "cc1: out of memory") != NULL);
        n = cr_lab_render(
            "\"compile\":{\"ok\":false,\"wall_us\":5000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":false},\"sanitizer\":{\"enabled\":false}}}",
            true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "no compiler message was recorded") != NULL);
        PASS();
    }
    TEST("lab.run escapes control bytes in file, diagnostic and output") {
        size_t n = cr_lab_render_file("a\\u001b[31mb\\u0007.c",
            "\"compile\":{\"ok\":false,\"wall_us\":2000,\"diagnostics\":["
            "{\"line\":1,\"col\":2,\"severity\":\"error\","
            "\"message\":\"bad \\u001b[31mred\\u0007\"}]},"
            "\"run\":{\"ran\":false},\"sanitizer\":{\"enabled\":false}}}",
            true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strchr(out, '\033') == NULL && strchr(out, '\a') == NULL);
        ASSERT(strstr(out, "a\\x1b[31mb\\x07.c") != NULL);
        ASSERT(strstr(out, "bad \\x1b[31mred\\x07") != NULL);
        n = cr_lab_render(
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":0,\"wall_us\":900,"
            "\"max_rss_kb\":1024,\"stdout\":\"\\u001b[31mred\\u0007\\n\","
            "\"stderr\":\"\\u009b2J\"}," LAB_CONF, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strchr(out, '\033') == NULL && strchr(out, '\a') == NULL);
        ASSERT(strstr(out, "\\x1b[31mred\\x07") != NULL);
        ASSERT(strstr(out, "\\x9b2J") != NULL);
        PASS();
    }
    TEST("lab.run long output lines end with the cut marker") {
        char longline[700];
        memset(longline, 'z', sizeof(longline) - 1);
        longline[sizeof(longline) - 1] = '\0';
        char body[1600];
        snprintf(body, sizeof(body),
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":0,\"wall_us\":900,"
            "\"max_rss_kb\":1024,\"stdout\":\"%s\\nshort\\n\","
            "\"stderr\":\"\"}," LAB_CONF, longline);
        char big[8192];
        size_t n = cr_lab_render(body, true, big, sizeof(big));
        ASSERT(n > 0);
        ASSERT(strstr(big, "z\xE2\x80\xA6\n") != NULL);
        ASSERT(cr_max_line_width(big) <= 80);
        PASS();
    }
    TEST("lab.run cut never splits a multi-byte character") {
        char wide[1000];
        wide[0] = '\0';
        for (int i = 0; i < 300; i++)
            strcat(wide, "\xE2\x82\xAC"); /* € x300, longer than the buffer */
        char body[2048];
        snprintf(body, sizeof(body),
            "\"compile\":{\"ok\":true,\"wall_us\":2000,\"diagnostics\":[]},"
            "\"run\":{\"ran\":true,\"exit_code\":0,\"wall_us\":900,"
            "\"max_rss_kb\":1024,\"stdout\":\"%s\",\"stderr\":\"\"},"
            LAB_CONF, wide);
        char big[8192];
        cr_lab_width = 240;
        size_t n = cr_lab_render(body, true, big, sizeof(big));
        cr_lab_width = 80;
        ASSERT(n > 0);
        ASSERT(strstr(big, "\xE2\x82\xAC\xE2\x80\xA6\n") != NULL);
        PASS();
    }
    TEST("lab.run non-human mode renders nothing, so JSON stays canonical") {
        size_t n = cr_lab_render("\"compile\":{\"ok\":true}}}", false, out,
                                 sizeof(out));
        ASSERT(n == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: bare-z23 first-steps line ───────────────────────────────── */

static int test_start_hint(void)
{
    int failures = 0;
    TEST("start hint: three verbs for a human, nothing for machine output") {
        char out[128];
        struct zcl_cli_render_env e = cr_env(80, false);
        size_t n = zcl_cli_render_start_hint(&e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_EQ(n, strlen(out));
        ASSERT(strcmp(out, "start: z23 wiki \xC2\xB7 z23 lab run hello.c "
                           "\xC2\xB7 z23 app \xC2\xB7 z23 card\n") == 0);
        ASSERT(!cr_has_esc(out));

        e.human = false;
        ASSERT_EQ(zcl_cli_render_start_hint(&e, out, sizeof(out)), (size_t)0);
        ASSERT_EQ(out[0], '\0');

        e.human = true;
        ASSERT_EQ(zcl_cli_render_start_hint(&e, out, 8), (size_t)0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── end-to-end against the real binary ────────────────────────────── */

#define CR_BIN "build/bin/zclassic23"

static bool cr_bin_fresh(const char **stale_out)
{
    static const char *const witnesses[] = {
        "tools/command/cli_render.c",
        "tools/command/cli_render_enrol.c",
        "tools/command/cli_render_fallback.c",
        "tools/command/native_command.c",
        "engine/entry/main.c",
        "engine/entry/main_cli_modes.c",
        "engine/composition/commands/lab.def",
        "engine/composition/src/args.c",
        "tools/command/native_lab_command.c",
        NULL,
    };
    struct stat st;
    if (stat(CR_BIN, &st) != 0)
        return false;
    long bin_mt = (long)st.st_mtime;
    for (size_t i = 0; witnesses[i]; i++) {
        if (stat(witnesses[i], &st) != 0)
            continue;
        if ((long)st.st_mtime > bin_mt) {
            if (stale_out)
                *stale_out = witnesses[i];
            return false;
        }
    }
    return true;
}

/* Fork/exec CR_BIN with a full custom envp, capture stdout+stderr.
 * Same shape as test_cli_auth_robust.c's car_run. */
static int cr_run_at(char *const argv[], char *const envp[], char *out,
                     size_t cap, const char *directory)
{
#if defined(_WIN32)
    if (directory)
        return -1;
    /* No fork/execve: CreateProcess with a custom environment block and a
     * captured pipe. CreateProcess resolves the extension-less CR_BIN to
     * zclassic23.exe. */
    return test_spawn_capture_env(
        (const char *const *)argv, (const char *const *)envp, out, cap);
#else
    int pipefd[2];
    if (pipe(pipefd) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        if (directory && chdir(directory) != 0)
            _exit(126);
        execve(argv[0], argv, envp);
        _exit(127);
    }
    close(pipefd[1]);
    size_t pos = 0;
    char buf[4096];
    ssize_t r;
    while ((r = read(pipefd[0], buf, sizeof(buf))) > 0) {
        size_t take = (size_t)r;
        size_t room = (pos + 1 < cap) ? (cap - 1 - pos) : 0;
        if (take > room)
            take = room;
        if (take > 0) {
            memcpy(out + pos, buf, take);
            pos += take;
        }
    }
    out[pos < cap ? pos : cap - 1] = 0;
    close(pipefd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid)
        return -1;
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return -100;
#endif
}

static int cr_run(char *const argv[], char *const envp[], char *out, size_t cap)
{
    return cr_run_at(argv, envp, out, cap, NULL);
}

/* envp: HOME, PATH, the service-lookup suppressor, plus up to two extra
 * "KEY=VALUE" strings (NULL to skip). Static scratch, single-threaded. */
static char cr_env_home[600];
static char cr_env_x1[128];
static char cr_env_x2[128];
static char *cr_envp[8];

static char *const *cr_build_envp(const char *home, const char *x1,
                                  const char *x2)
{
    size_t i = 0;
    snprintf(cr_env_home, sizeof(cr_env_home), "HOME=%s", home);
    cr_envp[i++] = cr_env_home;
    cr_envp[i++] = (char *)"PATH=/usr/bin:/bin:/usr/local/bin";
    cr_envp[i++] = (char *)"ZCL_CLI_TEST_NO_SERVICE_LOOKUP=1";
    if (x1) {
        snprintf(cr_env_x1, sizeof(cr_env_x1), "%s", x1);
        cr_envp[i++] = cr_env_x1;
    }
    if (x2) {
        snprintf(cr_env_x2, sizeof(cr_env_x2), "%s", x2);
        cr_envp[i++] = cr_env_x2;
    }
    cr_envp[i] = NULL;
    return cr_envp;
}

static int test_e2e_fleet_machines_card(const char *home)
{
    int failures = 0;
    TEST("e2e: fleet machines renders a card and preserves explicit JSON") {
        char *argv[] = {(char *)CR_BIN, (char *)"fleet", (char *)"machines",
                        NULL, NULL};
        char out[8192];
        ASSERT(cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=1", "NO_COLOR=1"),
                      out, sizeof(out)) == 0);
        ASSERT(strstr(out, "Fleet machines (0)") && strstr(out, "No machines enrolled"));
        ASSERT(cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                      out, sizeof(out)) == 0);
        ASSERT(out[0] == '{' && strstr(out, "zcl.fleet.machines.v1"));
        argv[3] = (char *)"--json";
        ASSERT(cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=1", NULL),
                      out, sizeof(out)) == 0);
        ASSERT(out[0] == '{' && strstr(out, "zcl.fleet.machines.v1"));
        argv[3] = (char *)"--format";
        char *format_argv[] = {argv[0], argv[1], argv[2], argv[3], (char *)"json", NULL};
        ASSERT(cr_run(format_argv, cr_build_envp(home, "ZCL_HUMAN=1", NULL),
                      out, sizeof(out)) == 0);
        ASSERT(out[0] == '{' && strstr(out, "zcl.fleet.machines.v1"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_e2e_pipe_byte_identity(const char *home)
{
    int failures = 0;
    TEST("e2e: piped stdout is byte-identical with/without ZCL_HUMAN") {
        char *argv[] = { (char *)CR_BIN, (char *)"discover",
                         (char *)"search", (char *)"status", NULL };
        char plain[8192], forced_off[8192];
        int rc1 = cr_run(argv, cr_build_envp(home, NULL, NULL), plain,
                         sizeof(plain));
        int rc2 = cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                         forced_off, sizeof(forced_off));
        ASSERT(rc1 == 0 && rc2 == 0);
        ASSERT(strcmp(plain, forced_off) == 0); /* THE prime directive */
        ASSERT(strncmp(plain, "{\"schema\":\"zcl.command_search.v1\"", 33)
               == 0);

        /* Same proof for a branch menu and an error envelope. */
        char *margv[] = { (char *)CR_BIN, (char *)"ops", NULL };
        int mrc1 = cr_run(margv, cr_build_envp(home, NULL, NULL), plain,
                          sizeof(plain));
        int mrc2 = cr_run(margv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                          forced_off, sizeof(forced_off));
        ASSERT(mrc1 == 0 && mrc2 == 0);
        ASSERT(strcmp(plain, forced_off) == 0);

        char *eargv[] = { (char *)CR_BIN, (char *)"discover",
                          (char *)"search", NULL };
        int erc1 = cr_run(eargv, cr_build_envp(home, NULL, NULL), plain,
                          sizeof(plain));
        int erc2 = cr_run(eargv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                          forced_off, sizeof(forced_off));
        ASSERT(erc1 == 2 && erc2 == 2); /* exit code unchanged too */
        ASSERT(strcmp(plain, forced_off) == 0);
        ASSERT(strstr(plain, "\"code\":\"MISSING_QUERY\"") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_e2e_forced_human(const char *home)
{
    int failures = 0;
    TEST("e2e: ZCL_HUMAN=1 forces the human rendering deterministically") {
        char *argv[] = { (char *)CR_BIN, (char *)"discover",
                         (char *)"search", (char *)"status", NULL };
        char out[8192];
        int rc = cr_run(argv,
                        cr_build_envp(home, "ZCL_HUMAN=1", "NO_COLOR=1"),
                        out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(out[0] != '{');             /* not the JSON document */
        ASSERT(strstr(out, "PATH") != NULL);
        ASSERT(strstr(out, "next: z23 discover describe") != NULL);
        ASSERT(!cr_has_esc(out));          /* NO_COLOR honored */

        /* ANSI appears when the terminal allows it. */
        rc = cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=1", "TERM=xterm"),
                    out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(cr_has_esc(out));

        /* Human error block with the suggestion line. */
        char *eargv[] = { (char *)CR_BIN, (char *)"discover",
                          (char *)"search", NULL };
        rc = cr_run(eargv, cr_build_envp(home, "ZCL_HUMAN=1", "NO_COLOR=1"),
                    out, sizeof(out));
        ASSERT(rc == 2);
        ASSERT(strstr(out, "error:") != NULL);
        ASSERT(strstr(out, "MISSING_QUERY") != NULL);
        ASSERT(strstr(out, "run: z23 discover search") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_e2e_welcome(const char *home)
{
    int failures = 0;
    TEST("e2e: bare binary shows the welcome card and preserves piped status") {
        char *argv[] = { (char *)CR_BIN, NULL };
        char out[8192];
        ASSERT_EQ(cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=1", NULL),
                         out, sizeof(out)), 0);
        ASSERT(strncmp(out, "Welcome to Z23!", 15) == 0);
        ASSERT(out[0] != '{');
        ASSERT(strstr(out, "\"schema\":") == NULL);
        ASSERT(strstr(out, "\"mutated\":false") == NULL);
        ASSERT(strstr(out, "mutated:false") == NULL);
        ASSERT(strstr(out, "Stopped") != NULL);
        ASSERT(strstr(out, "z23 start") != NULL);
        ASSERT(strstr(out, "z23 lab run --demo") != NULL);
        ASSERT(strstr(out, "z23 app list") != NULL);
        ASSERT(strstr(out, "z23 card") != NULL);
        ASSERT(strstr(out, "z23 --help") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        for (const unsigned char *p = (const unsigned char *)out; *p; ++p)
            ASSERT(*p == '\n' || *p == '\r' || (*p >= ' ' && *p <= '~'));
        ASSERT_EQ(cr_run(argv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                         out, sizeof(out)), ZCL_COMMAND_EXIT_TRANSIENT);
        ASSERT(strstr(out, "\"schema\":\"zcl.cli_local_instances.v1\"") != NULL);
        ASSERT(strstr(out, "start:") == NULL);
        char explicit_status[8192];
        char *status_argv[] = { (char *)CR_BIN, (char *)"status",
                                (char *)"--next", NULL };
        ASSERT_EQ(cr_run(status_argv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                         explicit_status, sizeof(explicit_status)), ZCL_COMMAND_EXIT_TRANSIENT);
        ASSERT_STR_EQ(out, explicit_status);
        PASS();
    } _test_next:;
    return failures;
}

static int test_e2e_start(const char *home)
{
    int failures = 0;
    TEST("e2e: start reaches the foreground node option parser") {
        char out[8192], datadir[PATH_MAX + 12];
        snprintf(datadir, sizeof(datadir), "--datadir=%s", home);
        char *argv[] = { (char *)CR_BIN, (char *)"start", datadir,
                         (char *)"--help", NULL };
        ASSERT_EQ(cr_run(argv, cr_build_envp(home, NULL, NULL), out,
                         sizeof(out)), 0);
        ASSERT(strstr(out, "start") && strstr(out, "foreground"));
        argv[3] = (char *)"--rpcport=70000";
        ASSERT_EQ(cr_run(argv, cr_build_envp(home, NULL, NULL), out,
                         sizeof(out)), 1);
        ASSERT(strstr(out, "Invalid port option: -rpcport=70000") != NULL);
        ASSERT(strstr(out, "UNKNOWN_COMMAND") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
static int test_e2e_lab_demo(const char *home)
{
    int failures = 0;
    char cwd[PATH_MAX] = {0};
    TEST("e2e: lab run --demo runs confined from an empty working directory") {
        char binary[PATH_MAX], out[16384];
        ASSERT(realpath(CR_BIN, binary) != NULL);
        ASSERT(test_mkdtemp(cwd, sizeof(cwd), "cli_render_lab_demo"));
        char *argv[] = { binary, (char *)"lab", (char *)"run",
                         (char *)"--demo", NULL };
        int rc = cr_run_at(argv, cr_build_envp(home, "ZCL_HUMAN=0", NULL),
                           out, sizeof(out), cwd);
        ASSERT(strstr(out, "LAB_FILE_NOT_FOUND") == NULL);
        if (lab_confinement_available()) {
            ASSERT_EQ(rc, 0);
            ASSERT(strstr(out, "\"stdout\":\"Hello, world!\\n\"") != NULL);
            ASSERT(strstr(out, "\"exit_code\":0") != NULL);
        } else {
            ASSERT(rc != 0);
            ASSERT(strstr(out, "LAB_UNCONFINED") != NULL);
        }
        PASS();
    } _test_next:;
    if (cwd[0])
        test_cleanup_tmpdir(cwd);
    return failures;
}
#endif

static int test_e2e_width_and_row_cap(const char *home)
{
    int failures = 0;
    TEST("e2e: narrow terminal caps every line; statecatalog caps rows") {
        char *argv[] = { (char *)CR_BIN, (char *)"ops", NULL };
        char out[16384];
        int rc = cr_run(argv,
                        cr_build_envp(home, "ZCL_HUMAN=1", "COLUMNS=48"),
                        out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(cr_max_line_width(out) <= 48);

        char *cargv[] = { (char *)CR_BIN, (char *)"statecatalog", NULL };
        rc = cr_run(cargv, cr_build_envp(home, "ZCL_HUMAN=1", "NO_COLOR=1"),
                    out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strstr(out, "dumpstate subsystems") != NULL);
        ASSERT(strstr(out, "more, pipe to JSON for full") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    } _test_next:;
    return failures;
}

/* A defined non-null scalar stands in for dirty stack storage without
 * invoking undefined behavior in the mutant. Removing the parser's init
 * leaves JSON_INT here when absent/empty input short-circuits json_read. */
static int test_next_input_cleanup(const char *name, const char *input)
{
    int failures = 0;
    TEST(name) {
        struct json_value parsed = {.type = JSON_INT, .val.i = 42};
        bool accepted = zcl_native_next_input_read_for_test(input, &parsed);
        ASSERT(!accepted);
        ASSERT(parsed.type == JSON_NULL);
        ASSERT(parsed.val.i == 0);
        ASSERT(parsed.keys == NULL);
        ASSERT(parsed.children == NULL);
        ASSERT(parsed.num_children == 0);
        ASSERT(parsed.children_cap == 0);
        json_free(&parsed);
        PASS();
    } _test_next:;
    return failures;
}

/* ── app menu leaves: a readable block on a terminal ───────────────── */

#define CR_PLAN_ID \
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

/* Wrap a handler's data object in the result envelope and render it as the
 * terminal form of `command`. Returns the rendered length (0 = raw JSON). */
static size_t cr_app_render_w(int width, const char *command,
                              const char *data, char *out, size_t cap)
{
    char doc[8192];
    (void)snprintf(doc, sizeof(doc),
                   "{\"schema\":\"zcl.result.v1\",\"command\":\"%s\","
                   "\"ok\":true,\"status\":\"passed\",\"data\":%s,"
                   "\"next\":[]}", command, data);
    struct zcl_cli_render_env e = cr_env(width, false);
    return zcl_cli_render_doc(doc, strlen(doc), command, &e, out, cap);
}

#define cr_app_render(...) cr_app_render_w(80, __VA_ARGS__)

static int test_app_menu_render(void)
{
    int failures = 0;
    char out[4096];
    TEST("app.inspect reads as a short block, not the raw envelope") {
        size_t n = cr_app_render("app.inspect",
            "{\"app_id\":\"skycombat\",\"status\":\"not-installed\","
            "\"source\":\"builtin\",\"authority\":\"launch-registry\","
            "\"path\":\"/h/skycombat\","
            "\"build_hint\":\"z23 app build skycombat\"}", out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "skycombat") != NULL);
        ASSERT(strstr(out, "not-installed") != NULL);
        ASSERT(strstr(out, "z23 app build skycombat") != NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.list shows copy build modes and preserves minimal copy rows") {
        size_t n = cr_app_render("app.list",
            "{\"launchable\":[],\"copies\":["
            "{\"name\":\"my-app\",\"build_mode\":\"recipe\","
            "\"cross_device_portable\":true},"
            "{\"name\":\"my-make\",\"build_mode\":\"makefile\","
            "\"cross_device_portable\":false},"
            "{\"name\":\"my-none\",\"build_mode\":\"none\","
            "\"cross_device_portable\":false},"
            "{\"name\":\"legacy\"}]}", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "my-app (recipe, portable)") != NULL);
        ASSERT(strstr(out, "my-make (makefile, host-only)") != NULL);
        ASSERT(strstr(out, "my-none (none)") != NULL);
        ASSERT(strstr(out, "my-none (none, host-only)") == NULL);
        ASSERT(strstr(out, "legacy") != NULL);
        ASSERT(strstr(out, "legacy (") == NULL);
        for (const unsigned char *p = (const unsigned char *)out; *p; p++)
            ASSERT(*p < 128);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.list keeps a copy action and scopes a synthesized open") {
        size_t n = cr_app_render("app.list",
            "{\"launchable\":[{\"id\":\"skycombat\"}],"
            "\"next\":\"/checkout/z23 app copy skycombat\"}", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "next: z23 app copy skycombat\n") != NULL);
        ASSERT(strstr(out, "/checkout/") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render("app.list",
            "{\"launchable\":[{\"id\":\"skycombat\",\"installed\":true}],"
            "\"next\":\"z23 -datadir=/custom\\\\ profile app tasks list\"}",
            out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "next: z23 -datadir=/custom\\ profile app open skycombat\n")
               != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    }
    TEST("app.list keeps two long copy names and build tags whole at 80 columns") {
        size_t n = cr_app_render("app.list",
            "{\"launchable\":[],\"copies\":["
            "{\"name\":\"recipe-copy-abcdefghijklmnopqrst\","
            "\"build_mode\":\"recipe\",\"cross_device_portable\":true},"
            "{\"name\":\"makefile-copy-abcdefghijklmnopqr\","
            "\"build_mode\":\"makefile\",\"cross_device_portable\":false}]}",
            out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "recipe-copy-abcdefghijklmnopqrst (recipe, portable)") != NULL);
        ASSERT(strstr(out, "makefile-copy-abcdefghijklmnopqr (makefile, host-only)") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.inspect shows a portable recipe copy") {
        size_t n = cr_app_render("app.inspect",
            "{\"app_id\":\"my-app\",\"build_mode\":\"recipe\","
            "\"cross_device_portable\":true}", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "build mode") != NULL);
        ASSERT(strstr(out, "recipe") != NULL);
        ASSERT(strstr(out, "cross-device") != NULL);
        ASSERT(strstr(out, "yes") != NULL);
        PASS();
    }
    TEST("app.inspect shows a host-local makefile copy") {
        size_t n = cr_app_render("app.inspect",
            "{\"app_id\":\"my-make\",\"build_mode\":\"makefile\","
            "\"cross_device_portable\":false}", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "build mode") != NULL);
        ASSERT(strstr(out, "makefile") != NULL);
        ASSERT(strstr(out, "cross-device") != NULL);
        ASSERT(strstr(out, "no") != NULL);
        PASS();
    }
    TEST("app.inspect shows a copy with no build mode") {
        size_t n = cr_app_render("app.inspect",
            "{\"app_id\":\"my-none\",\"build_mode\":\"none\","
            "\"cross_device_portable\":false}", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "build mode") != NULL);
        ASSERT(strstr(out, "none") != NULL);
        ASSERT(strstr(out, "cross-device") != NULL);
        ASSERT(strstr(out, "no") != NULL);
        PASS();
    }
    TEST("app.seed plan says what happens and the exact confirming command") {
        /* wide, so the pasteable command is on one line */
        size_t n = cr_app_render_w(240, "app.seed",
            "{\"stage\":\"plan\",\"app\":\"skycombat\",\"source\":\"/s\","
            "\"package_root\":\"" CR_PLAN_ID "\",\"release_id\":\"\","
            "\"file_count\":42,\"existing\":false,\"publisher\":\"\","
            "\"key_path\":\"/h/.z23/zcode_publisher.key\","
            "\"plan_id\":\"" CR_PLAN_ID "\","
            "\"next\":\"repeat with this plan_id and confirm:true to "
            "publish\"}", out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "skycombat") != NULL);
        ASSERT(strstr(out, "42") != NULL);
        ASSERT(strstr(out, "plan_id") != NULL);
        ASSERT(strstr(out, "z23 app seed --input='{\"app\":\"skycombat\","
                           "\"plan_id\":\"" CR_PLAN_ID "\","
                           "\"confirm\":true}'") != NULL);
        ASSERT(strstr(out, "repeat with this plan_id") == NULL);
        PASS();
    }
    TEST("app.share-copy plan names the copy, where it goes and the next step") {
        size_t n = cr_app_render("app.share-copy",
            "{\"stage\":\"plan\",\"copy\":\"skycombat-1\","
            "\"output\":\"/h/skycombat-1.zapp\",\"name\":\"me/skycombat\","
            "\"publishes_as\":\"me/skycombat\",\"saves_first\":false,"
            "\"makes_key\":true,\"plan_id\":\"" CR_PLAN_ID "\","
            "\"executed\":false,"
            "\"next\":\"z23 app share skycombat-1 --yes\"}",
            out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "skycombat-1") != NULL);
        ASSERT(strstr(out, "/h/skycombat-1.zapp") != NULL);
        ASSERT(strstr(out, "z23 app share skycombat-1 --yes") != NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(strstr(out, "build mode") == NULL);
        ASSERT(strstr(out, "portable") == NULL);
        ASSERT(strstr(out, "note") == NULL);
        PASS();
    }
    TEST("app.tasks lists each task with its done mark") {
        size_t n = cr_app_render("app.tasks",
            "{\"data_directory\":\"/h/apps\",\"save_state\":\"Saved\","
            "\"revision\":3,\"can_undo\":true,\"storage_us\":900,"
            "\"tasks\":[{\"id\":1,\"title\":\"buy milk\",\"done\":true},"
            "{\"id\":2,\"title\":\"write tests\",\"done\":false}]}",
            out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "buy milk") != NULL);
        ASSERT(strstr(out, "write tests") != NULL);
        ASSERT(strstr(out, "Saved") != NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        n = cr_app_render("app.tasks",
            "{\"data_directory\":\"/h/apps\",\"save_state\":\"Saved\","
            "\"revision\":0,\"can_undo\":false,\"tasks\":[]}", out,
            sizeof(out));
        ASSERT(n > 0 && strstr(out, "no tasks") != NULL);
        PASS();
    }
    TEST("app.service.list gives one line per service with its version") {
        size_t n = cr_app_render("app.service.list",
            "{\"services\":[{\"service\":\"reference\",\"display_name\":"
            "\"Reference Service\",\"version\":\"0.1.0\",\"binding_id\":1,"
            "\"command_prefix\":\"app.service.reference\"}],\"count\":1,"
            "\"schema\":\"zcl.service_binding_catalog.v1\"}", out,
            sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "reference") != NULL);
        ASSERT(strstr(out, "0.1.0") != NULL);
        ASSERT(strstr(out, "app.service.reference") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.transaction-types.list shows counts and one row per type") {
        size_t n = cr_app_render("app.transaction-types.list",
            "{\"schema\":\"zcl.transaction_types.index.v2\","
            "\"transaction_type_count\":2,\"ready_count\":1,"
            "\"process_only_count\":1,\"transaction_types\":["
            "{\"id\":\"coinbase_reward\",\"family\":\"base_zcl\","
            "\"availability\":\"process_only\",\"builder_command\":\"\"},"
            "{\"id\":\"transparent_t_to_t\",\"family\":\"base_zcl\","
            "\"availability\":\"ready\","
            "\"builder_command\":\"vault.intent.plan\"}]}", out,
            sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "coinbase_reward") != NULL);
        ASSERT(strstr(out, "transparent_t_to_t") != NULL);
        ASSERT(strstr(out, "vault.intent.plan") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: PCN dashboard, diagnostics and placement ────────────────── */

static bool cr_pure_ascii(const char *out)
{
    for (const unsigned char *p = (const unsigned char *)out; *p; ++p)
        if (*p > 0x7e)
            return false;
    return true;
}

static bool cr_ascii_lines_within(const char *out, size_t width)
{
    const char *p = out;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > width)
            return false;
        for (size_t i = 0; i < len; ++i)
            if ((unsigned char)p[i] < 0x20 || (unsigned char)p[i] > 0x7e)
                return false;
        p = nl ? nl + 1 : p + len;
    }
    return true;
}

/* Product onboarding quickstart: the surfaces a first-time user meets --
 * app open's own sentence, the build hint for an unbuilt app, discover's
 * offer lines -- and the pipe contract scripts depend on. */
static int test_app_onboarding_render(void)
{
    int failures = 0;
    char out[4096];
    TEST("app.open prints the sentence the launch reply carries in data") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.open\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"status\":\"already_open\",\"id\":\"skycombat\","
            "\"raise\":\"sigusr1\","
            "\"message\":\"skycombat is already open; its window was raised\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "app.open", &e, out,
                                      sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "skycombat is already open; its window was raised")
               != NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        e.human = false;
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "app.open", &e, out,
                                  sizeof(out)) == 0);
        PASS();
    }
    TEST("app.list builds an unbuilt app, never suggests its failing open") {
        size_t n = cr_app_render("app.list",
            "{\"launchable\":[{\"id\":\"skycombat\",\"installed\":false,"
            "\"open\":\"/checkout/build/bin/z23 app open skycombat\","
            "\"build_hint\":\"make game\"}],"
            "\"next\":\"z23 -datadir=/d app tasks list\"}", out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "skycombat - not installed yet") != NULL);
        ASSERT(strstr(out, "  build  make game") != NULL);
        ASSERT(strstr(out, "make game") != NULL);
        ASSERT(strstr(out, "app open skycombat") == NULL);
        ASSERT(strstr(out, "next: make game\n") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    TEST("app.list points next at the first installed app, not an unbuilt one") {
        size_t n = cr_app_render("app.list",
            "{\"launchable\":[{\"id\":\"skycombat\",\"installed\":false,"
            "\"build_hint\":\"make game\"},"
            "{\"id\":\"tasks\",\"installed\":true,"
            "\"open\":\"/checkout/build/bin/z23 app open tasks\"}],"
            "\"next\":\"z23 -datadir=/d/z app tasks list\"}", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "skycombat - not installed yet") != NULL);
        ASSERT(strstr(out, "  build  make game") != NULL);
        ASSERT(strstr(out, "tasks - installed") != NULL);
        ASSERT(strstr(out, "next: z23 -datadir=/d/z app open tasks\n") != NULL);
        ASSERT(strstr(out, "app open skycombat") == NULL);
        PASS();
    }
    TEST("app.discover prints offer lines for a human, nothing for a pipe") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.discover\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"lines\":[\"game abc12345 00112233445566778899aabb 5m ago "
            "offer=00112233445566778899aabb\"],"
            "\"count\":1,\"stored\":false,"
            "\"source\":\"abcdefghijklmnopqrstuv234567abcdefghijklmnopqrst.onion\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "app.discover", &e,
                                      out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "game abc12345") != NULL);
        ASSERT(strstr(out, "offer=00112233445566") != NULL);
        ASSERT(strstr(out, "\"lines\"") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        e.human = false;
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "app.discover", &e, out,
                                  sizeof(out)) == 0);
        PASS();
    }
    TEST("app.discover neutralizes control bytes from network offer lines") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"app.discover\","
            "\"ok\":true,\"status\":\"passed\",\"data\":{"
            "\"lines\":[\"bad\\u001b[2Jname 12345678 0011223344556677 5m ago "
            "offer=aabb\"],"
            "\"count\":1,\"stored\":false,\"source\":\"x234567.onion\"}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "app.discover", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(!cr_has_esc(out));
        ASSERT(strstr(out, "bad?") != NULL);
        PASS();
    }
    TEST("app.discover shows the ingested offer and its completing command") {
        size_t n = cr_app_render("app.discover",
            "{\"offer_id\":\"aabbccddeeff00112233445566778899aabbccddeeff0011\","
            "\"name\":\"game\",\"root\":\"root123\",\"publisher\":\"pub123\","
            "\"ingested\":true,\"stored\":true,"
            "\"next\":\"z23 app get game --root=root123 --publisher=pub123 "
            "--offer=aabb\"}", out, sizeof(out));
        ASSERT(n > 0 && out[0] != '{');
        ASSERT(strstr(out, "offer ingested") != NULL);
        ASSERT(strstr(out, "game") != NULL);
        ASSERT(strstr(out, "stored") != NULL);
        ASSERT(strstr(out, "z23 app get game") != NULL);
        ASSERT(strstr(out, "\"offer_id\"") == NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        PASS();
    }
    _test_next:;
    return failures;
}

/* app.share-copy and app.receive-copy: build form and portability. */
static int test_app_share_receive_render(void)
{
    int failures = 0;
    char out[4096];
    char cmd[256];
    TEST("app.share-copy plan shows a portable recipe") {
        size_t n = cr_app_render("app.share-copy",
            "{\"stage\":\"plan\",\"copy\":\"skycombat-1\","
            "\"output\":\"/h/skycombat-1.zapp\","
            "\"publishes_as\":\"me/skycombat\",\"saves_first\":false,"
            "\"makes_key\":true,\"build_mode\":\"recipe\","
            "\"cross_device_portable\":true,"
            "\"cross_device_note\":\"recipe: builds portably on Linux, "
            "macOS and Windows with Z23\","
            "\"next\":\"z23 app share skycombat-1 --yes\"}",
            out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(out[0] != '{');
        ASSERT(strstr(out, "app share skycombat-1  (plan, nothing written yet)") != NULL);
        ASSERT(strstr(out, "publishes as  me/skycombat") != NULL);
        ASSERT(strstr(out, "file          /h/skycombat-1.zapp") != NULL);
        ASSERT(strstr(out, "saves first   no") != NULL);
        ASSERT(strstr(out, "new key       yes") != NULL);
        ASSERT(strstr(out, "build mode    recipe") != NULL);
        ASSERT(strstr(out, "portable      yes") != NULL);
        ASSERT(strstr(out, "note          recipe: builds portably on Linux, "
                           "macOS and Windows with Z23") != NULL);
        ASSERT(strstr(out, "z23 app share skycombat-1 --yes") != NULL);
        ASSERT(strstr(out, "cross-device") == NULL);
        ASSERT(strstr(out, "\"schema\"") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    }
    TEST("app.share-copy commit shows a host-only makefile note") {
        const char *data =
            "{\"stage\":\"commit\",\"copy\":\"host-1\","
            "\"output\":\"/h/host-1.zapp\",\"publishes_as\":\"me/host\","
            "\"build_mode\":\"makefile\",\"cross_device_portable\":false,"
            "\"cross_device_note\":\"makefile: requires a compatible host "
            "build toolchain on the receiving device\","
            "\"next\":\"z23 app share host-1 --yes\"}";
        size_t n = cr_app_render("app.share-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(out[0] != '{');
        ASSERT(strstr(out, "app share host-1") != NULL);
        ASSERT(strstr(out, "(plan, nothing written yet)") == NULL);
        ASSERT(strstr(out, "stage         commit") != NULL);
        ASSERT(strstr(out, "saves first") == NULL);
        ASSERT(strstr(out, "new key") == NULL);
        ASSERT(strstr(out, "build mode    makefile") != NULL);
        ASSERT(strstr(out, "portable      no") != NULL);
        ASSERT(strstr(out, "note          makefile: requires a compatible "
                           "host build toolchain on the") != NULL);
        ASSERT(strstr(out, "receiving device") != NULL);
        ASSERT(strstr(out, "z23 app share host-1 --yes") != NULL);
        ASSERT(strstr(out, "cross-device") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.share-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "build mode    makefile") != NULL);
        ASSERT(strstr(out, "portable      no") != NULL);
        ASSERT(strstr(out, "makefile: requires a") != NULL);
        ASSERT(strstr(out, "compatible host build") != NULL);
        ASSERT(strstr(out, "toolchain on the") != NULL);
        ASSERT(strstr(out, "receiving device") != NULL);
        ASSERT(cr_recover_command(out, "  next          ", cmd, sizeof(cmd)));
        ASSERT(strcmp(cmd, "z23 app share host-1 --yes") == 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    }
    TEST("app.receive-copy plan shows a portable recipe at 80 and 40") {
        const char *next =
            "z23 -datadir=/h/data app open friend.z23share --plan-id="
            CR_PLAN_ID " --yes";
        const char *data =
            "{\"stage\":\"plan\",\"file\":\"friend.z23share\","
            "\"copy\":\"friend\",\"destination\":\"/h/copies/friend\","
            "\"publisher\":\"pub-keep-out\",\"package\":\"pkg\","
            "\"version\":\"1.0.0\",\"customized\":false,\"received\":false,"
            "\"build_mode\":\"recipe\",\"cross_device_portable\":true,"
            "\"cross_device_note\":\"recipe: builds portably on Linux, "
            "macOS and Windows with Z23\","
            "\"plan_id\":\"" CR_PLAN_ID "\",\"executed\":false,"
            "\"next\":\"z23 -datadir=/h/data app open friend.z23share "
            "--plan-id=" CR_PLAN_ID " --yes\"}";
        size_t n = cr_app_render("app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(out[0] != '{');
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(strstr(out, "file          friend.z23share") != NULL);
        ASSERT(strstr(out, "destination   /h/copies/friend") != NULL);
        ASSERT(strstr(out, "  stage") == NULL);
        ASSERT(strstr(out, "build mode    recipe") != NULL);
        ASSERT(strstr(out, "portable      yes") != NULL);
        ASSERT(strstr(out, "note          recipe: builds portably on Linux, "
                           "macOS and Windows with Z23") != NULL);
        ASSERT(cr_recover_command(out, "  next          ", cmd, sizeof(cmd)));
        ASSERT(strcmp(cmd, next) == 0);
        ASSERT(strstr(out, "pub-keep-out") == NULL);
        ASSERT(strstr(out, "1.0.0") == NULL);
        ASSERT(strstr(out, "cross-device") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(strstr(out, "nothing written yet") != NULL);
        ASSERT(strstr(out, "file          friend.z23share") != NULL);
        ASSERT(strstr(out, "destination   /h/copies/friend") != NULL);
        ASSERT(strstr(out, "build mode    recipe") != NULL);
        ASSERT(strstr(out, "portable      yes") != NULL);
        ASSERT(strstr(out, "recipe: builds portably") != NULL);
        ASSERT(strstr(out, "on Linux, macOS and") != NULL);
        ASSERT(strstr(out, "Windows with Z23") != NULL);
        ASSERT(cr_recover_command(out, "  next          ", cmd, sizeof(cmd)));
        ASSERT(strcmp(cmd, next) == 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    }
    TEST("app.receive-copy wraps long file and destination at 80 and 40") {
        char file[96], dest[96], data[384];
        memset(file, 'x', 70);
        file[70] = '\0';
        memset(dest, 'y', 70);
        dest[70] = '\0';
        int wrote = snprintf(data, sizeof(data),
                             "{\"stage\":\"plan\",\"copy\":\"friend\","
                             "\"file\":\"/srv/in/%sENDFILE\","
                             "\"destination\":\"/srv/copies/%sENDDEST\"}",
                             file, dest);
        ASSERT(wrote > 0 && wrote < (int)sizeof(data));
        size_t n = cr_app_render("app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "ENDFILE") != NULL);
        ASSERT(strstr(out, "ENDDEST") != NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "nothing written yet") != NULL);
        ASSERT(strstr(out, "ENDFILE") != NULL);
        ASSERT(strstr(out, "ENDDEST") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    }
    TEST("app.receive-copy commit shows a host-only makefile at 80 and 40") {
        const char *data =
            "{\"stage\":\"commit\",\"file\":\"friend.z23share\","
            "\"copy\":\"friend\",\"destination\":\"/h/copies/friend\","
            "\"build_mode\":\"makefile\",\"cross_device_portable\":false,"
            "\"cross_device_note\":\"makefile: requires a compatible host "
            "build toolchain on the receiving device\","
            "\"received\":true,\"next\":\"z23 app build friend\"}";
        size_t n = cr_app_render("app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(out[0] != '{');
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "nothing written yet") == NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(strstr(out, "file          friend.z23share") != NULL);
        ASSERT(strstr(out, "destination   /h/copies/friend") != NULL);
        ASSERT(strstr(out, "stage         commit") != NULL);
        ASSERT(strstr(out, "build mode    makefile") != NULL);
        ASSERT(strstr(out, "portable      no") != NULL);
        ASSERT(strstr(out, "note          makefile: requires a compatible "
                           "host build toolchain on the") != NULL);
        ASSERT(strstr(out, "receiving device") != NULL);
        ASSERT(strstr(out, "z23 app build friend") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "nothing written yet") == NULL);
        ASSERT(strstr(out, "stage         commit") != NULL);
        ASSERT(strstr(out, "build mode    makefile") != NULL);
        ASSERT(strstr(out, "portable      no") != NULL);
        ASSERT(strstr(out, "makefile: requires a") != NULL);
        ASSERT(strstr(out, "compatible host build") != NULL);
        ASSERT(strstr(out, "toolchain on the") != NULL);
        ASSERT(strstr(out, "receiving device") != NULL);
        ASSERT(strstr(out, "z23 app build friend") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    }
    TEST("app.receive-copy uses the file name and preview_next when absent") {
        const char *kept =
            "{\"stage\":\"commit\",\"received\":true,"
            "\"file\":\"drop.z23share\","
            "\"destination\":\"/h/drop\",\"build_mode\":\"none\","
            "\"cross_device_portable\":false,"
            "\"preview_next\":\"z23 app tasks\"}";
        size_t n = cr_app_render("app.receive-copy", kept, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive drop.z23share\n") != NULL);
        ASSERT(strstr(out, "nothing written yet") == NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(strstr(out, "stage         commit") != NULL);
        ASSERT(strstr(out, "build mode    none") != NULL);
        ASSERT(strstr(out, "portable      no") != NULL);
        ASSERT(strstr(out, "note") == NULL);
        ASSERT(strstr(out, "  next          z23 app tasks") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.receive-copy", kept, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive drop.z23share\n") != NULL);
        ASSERT(strstr(out, "stage         commit") != NULL);
        ASSERT(strstr(out, "  next          z23 app tasks") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        n = cr_app_render("app.receive-copy", "{\"stage\":\"plan\"}",
                          out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive bundle\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(strstr(out, "file") == NULL);
        ASSERT(strstr(out, "destination") == NULL);
        ASSERT(strstr(out, "build mode") == NULL);
        ASSERT(strstr(out, "portable") == NULL);
        ASSERT(strstr(out, "note") == NULL);
        ASSERT(strstr(out, "next") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.receive-copy", "{\"stage\":\"plan\"}",
                            out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive bundle\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "nothing written yet") != NULL);
        ASSERT(strstr(out, "(plan") == NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    }
    TEST("app.receive-copy omits empty and wrong-type fields") {
        const char *data =
            "{\"stage\":\"plan\",\"copy\":\"friend\","
            "\"file\":\"\",\"destination\":false,"
            "\"build_mode\":\"\","
            "\"cross_device_portable\":\"yes\","
            "\"cross_device_note\":123,"
            "\"next\":\"\"}";
        size_t n = cr_app_render("app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(out[0] != '{');
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "file") == NULL);
        ASSERT(strstr(out, "destination") == NULL);
        ASSERT(strstr(out, "build mode") == NULL);
        ASSERT(strstr(out, "portable") == NULL);
        ASSERT(strstr(out, "note") == NULL);
        ASSERT(strstr(out, "yes") == NULL);
        ASSERT(strstr(out, "123") == NULL);
        ASSERT(strstr(out, "false") == NULL);
        ASSERT(strstr(out, "next") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        n = cr_app_render_w(40, "app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "app receive friend\n") != NULL);
        ASSERT(strstr(out, "  plan          nothing written yet\n") != NULL);
        ASSERT(strstr(out, "nothing written yet") != NULL);
        ASSERT(strstr(out, "file") == NULL);
        ASSERT(strstr(out, "destination") == NULL);
        ASSERT(strstr(out, "build mode") == NULL);
        ASSERT(strstr(out, "yes") == NULL);
        ASSERT(strstr(out, "123") == NULL);
        ASSERT(strstr(out, "false") == NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    }
    TEST("app.receive-copy keeps a 60-character file path ASCII at width 40") {
        /* No copy. The path is 60 ASCII bytes and its basename is longer
         * than 24, so the header is the short placeholder and the path
         * wraps on the file lines instead of growing an ellipsis. */
        char file[64];
        char data[160];
        char glued[96];
        memset(file, 'a', 60);
        memcpy(file, "/in/", 4);
        file[60] = '\0';
        ASSERT(strlen(file) == 60u);
        int wrote = snprintf(data, sizeof(data),
                             "{\"stage\":\"commit\",\"file\":\"%s\"}", file);
        ASSERT(wrote > 0 && wrote < (int)sizeof(data));
        size_t n = cr_app_render_w(40, "app.receive-copy", data, out, sizeof(out));
        ASSERT(n > 0u);
        ASSERT(strstr(out, "app receive bundle\n") != NULL);
        ASSERT(strstr(out, "\xE2\x80\xA6") == NULL);
        for (const unsigned char *p = (const unsigned char *)out; *p; ++p)
            ASSERT((*p >= 0x20 && *p <= 0x7e) || *p == '\n');
        const char *row = strstr(out, "  file          ");
        ASSERT(row != NULL);
        size_t g = 0;
        while (row != NULL && g < sizeof(glued)) {
            const char *val = row + 16; /* "  " + 12-column key + "  " */
            const char *nl = strchr(val, '\n');
            ASSERT(nl != NULL);
            size_t take = (size_t)(nl - val);
            ASSERT(g + take < sizeof(glued));
            memcpy(glued + g, val, take);
            g += take;
            row = nl + 1;
            if (strncmp(row, "                ", 16) != 0)
                break;
        }
        glued[g] = '\0';
        ASSERT(strcmp(glued, file) == 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    } _test_next:;
    return failures;
}

static int test_zcode_bundle_render(void)
{
    int failures = 0;
    static const struct {
        const char *leaf, *data, *mode, *portable, *detail, *extra;
    } cases[] = {
        {"sign", "{\"stage\":\"plan\",\"name\":\"orbit\","
         "\"plan_id\":\"abc123\","
         "\"output\":\"/out/orbit.z23share\",\"publisher_fingerprint\":\"abc123\","
         "\"build_mode\":\"recipe\",\"cross_device_portable\":true}",
         "recipe", "yes", "plan          share file not written", "plan ID       abc123"},
        {"sign", "{\"stage\":\"commit\",\"name\":\"orbit\","
         "\"share_file\":\"/out/orbit.z23share\",\"bytes\":1024,"
         "\"package_root\":\"" CR_PLAN_ID "\",\"publisher_fingerprint\":\"abc123\","
         "\"build_mode\":\"makefile\",\"cross_device_portable\":false}",
         "makefile", "no", "source bytes  1024", "/out/orbit.z23share"},
        {"sign", "{\"stage\":\"commit\",\"name\":\"orbit\","
         "\"share_file\":\"/out/orbit.z23share\",\"bytes\":0,"
         "\"publisher_fingerprint\":\"abc123\","
         "\"build_mode\":\"none\",\"cross_device_portable\":false}",
         "none", "no", "source bytes  0", "/out/orbit.z23share"},
        {"verify", "{\"stage\":\"verify\",\"name\":\"orbit\",\"verified\":true,"
         "\"publisher_fingerprint\":\"abc123\",\"package_root\":\"" CR_PLAN_ID "\","
         "\"release_id\":\"release123\",\"parent_release_root\":\"parent123\","
         "\"files\":17,\"build_mode\":\"recipe\",\"cross_device_portable\":true}",
         "recipe", "yes", "signature     verified", "parent root   parent123"},
        {"verify", "{\"stage\":\"verify\",\"name\":\"orbit\",\"verified\":true,"
         "\"publisher_fingerprint\":\"abc123\",\"package_root\":\"" CR_PLAN_ID "\","
         "\"files\":0,\"build_mode\":\"none\",\"cross_device_portable\":false}",
         "none", "no", "signature     verified", "files         0"},
        {"receive", "{\"stage\":\"plan\",\"name\":\"orbit\","
         "\"publisher_fingerprint\":\"abc123\","
         "\"plan_id\":\"abc123\",\"next\":\"check publisher abc123 and root root123 "
         "with the sender, then: z23 zcode package bundle receive "
         "--input='{\\\"file\\\":\\\"/in/orbit.z23share\\\","
         "\\\"destination\\\":\\\"/out/orbit\\\",\\\"plan_id\\\":\\\"abc123\\\","
         "\\\"trust_publisher\\\":\\\"abc123\\\",\\\"trust_root\\\":\\\"root123\\\","
         "\\\"confirm\\\":true}'\","
         "\"build_mode\":\"recipe\",\"cross_device_portable\":true}",
         "recipe", "yes", "plan          nothing written yet", "/out/orbit"},
        {"receive", "{\"stage\":\"commit\",\"name\":\"orbit\","
         "\"publisher_fingerprint\":\"abc123\",\"destination\":\"/out/orbit\","
         "\"trust_record\":\"/trust/abc123\","
         "\"build_mode\":\"makefile\",\"cross_device_portable\":false}",
         "makefile", "no", "trust record  /trust/abc123", "destination   /out/orbit"},
    };
    TEST("bundle replies render plan, commit and verification at 80 and 40 columns") {
        char command[64], expected[64], out[4096];
        const int widths[] = {80, 40};
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            for (size_t w = 0; w < sizeof(widths) / sizeof(widths[0]); w++) {
                (void)snprintf(command, sizeof(command), "zcode.package.bundle.%s",
                               cases[i].leaf);
                size_t n = cr_app_render_w(widths[w], command, cases[i].data,
                                           out, sizeof(out));
                ASSERT(n > 0u && n == strlen(out));
                (void)snprintf(expected, sizeof(expected), "zcode bundle %s\n",
                               cases[i].leaf);
                ASSERT(strncmp(out, expected, strlen(expected)) == 0);
                ASSERT(strstr(out, "name          orbit\n") != NULL);
                ASSERT(strstr(out, "signer        abc123\n") != NULL);
                (void)snprintf(expected, sizeof(expected), "build mode    %s\n",
                               cases[i].mode);
                ASSERT(strstr(out, expected) != NULL);
                (void)snprintf(expected, sizeof(expected), "portable      %s\n",
                               cases[i].portable);
                ASSERT(strstr(out, expected) != NULL);
                ASSERT(strstr(out, cases[i].detail) != NULL);
                ASSERT(strstr(out, cases[i].extra) != NULL);
                ASSERT(cr_ascii_lines_within(out, (size_t)widths[w]));
            }
        }
        PASS();
    }
    TEST("bundle rows wrap long values and replace non-printable bytes") {
        char out[4096];
        const char *data = "{\"stage\":\"commit\",\"name\":\"orbit\","
                           "\"destination\":\"abcdefghijklmnopqrstuvwx"
                           "\\u00e9\\n/end\","
                           "\"publisher_fingerprint\":\"" CR_PLAN_ID "\"}";
        size_t n = cr_app_render_w(40, "zcode.package.bundle.receive", data,
                                   out, sizeof(out));
        ASSERT(n > 0u && cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "destination   abcdefghijklmnopqrstuvwx\n"
                           "                ??" "?/end\n") != NULL);
        ASSERT(strstr(out, &CR_PLAN_ID[48]) != NULL);
        n = cr_app_render_w(80, "zcode.package.bundle.receive", data,
                            out, sizeof(out));
        ASSERT(n > 0u && cr_ascii_lines_within(out, 80));
        ASSERT(strstr(out, "abcdefghijklmnopqrstuvwx??" "?/end\n") != NULL);
        ASSERT(strstr(out, CR_PLAN_ID) != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* Collapse one rendered table line to single-spaced cells, starting at
 * first_cell inside the line and stopping at its newline, so a header
 * or a row can be compared to its cells in exact column order. */
static void cr_collapse_cells(char *out, size_t cap, const char *first_cell)
{
    size_t n = 0;
    bool gap = false;
    for (; first_cell && *first_cell && *first_cell != '\n' && n + 1 < cap;
         ++first_cell) {
        if (*first_cell == ' ') {
            gap = true;
        } else {
            if (gap && n > 0)
                out[n++] = ' ';
            gap = false;
            out[n++] = *first_cell;
        }
    }
    out[n] = '\0';
}

static int test_pcn_vitals_render(void)
{
    int failures = 0;
    TEST("PCN vitals renders local, GPU, degraded and no-route machines") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":["
            "{\"label\":\"local\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\",\"spare_cores_centi\":800,"
            "\"mem_avail_mib\":4096,\"jobs_running\":1,\"jobs_queued\":2,\"rtt_ms\":0},"
            "{\"label\":\"gpu-box\",\"source\":\"live\",\"reachable\":true,"
            "\"transport\":\"ssh_tunnel\",\"link_health\":\"fast\",\"spare_cores_centi\":1200,"
            "\"mem_free_mib\":8192,\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"amd\","
            "\"gpu_vram_mb\":16384,\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":12},"
            "{\"label\":\"slow-box\",\"source\":\"live\",\"reachable\":true,"
            "\"transport\":\"udp_direct\",\"link_health\":\"slow\",\"spare_cores_centi\":200,"
            "\"mem_avail_mib\":1024,\"gpu_count\":2,\"gpu_available\":true,\"gpu_vendor\":\"nvidia\","
            "\"gpu_vram_mb\":null,\"jobs_running\":3,\"jobs_queued\":4,\"rtt_ms\":350,"
            "\"slow_reason\":\"high round-trip latency (>=250ms)\"},"
            "{\"label\":\"isolated\",\"source\":\"no_route\",\"reachable\":false,"
            "\"error\":\"NO_ROUTE\",\"transport\":\"unrouted\",\"link_health\":\"unrouted\","
            "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\",\"gpu_vram_mb\":null,"
            "\"slow_reason\":\"no tunnel route configured\"}],"
            "\"note\":\"Live PCN measurements.\"}}";
        const char *adversarial =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[{\"label\":\"hostile\",\"source\":\"live\",\"reachable\":true,"
            "\"transport\":\"udp_\\u001b[31m\\u20ac\",\"link_health\":\"fast\","
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"am\\u001bd\\u20ac\",\"gpu_vram_mb\":16384}],"
            "\"note\":\"A long PCN note that wraps cleanly at forty columns without raw bytes.\"}}";
        struct zcl_cli_render_env e = cr_env(160, false);
        char out[8192];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.table", &e,
                                      out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Z23 Personal Compute Network machines") != NULL);
        ASSERT(strstr(out, "local") && strstr(out, "ok local"));
        ASSERT(strstr(out, "8.00") && strstr(out, "12.00") && strstr(out, "2.00"));
        ASSERT(strstr(out, "amd 16384M") && strstr(out, "2x nvidia"));
        ASSERT(strstr(out, "none") == NULL);
        ASSERT(strstr(out, "1/2") && strstr(out, "3/4"));
        ASSERT(strstr(out, "degraded udp_direct") != NULL);
        ASSERT(strstr(out, "high round-trip latency (>=250ms)") != NULL);
        ASSERT(strstr(out, "no_route unrouted") && strstr(out, "NO_ROUTE"));
        ASSERT(strstr(out, "machines: 3 reachable / 4 total") != NULL);
        ASSERT(strstr(out, "gpus:") == NULL);
        ASSERT(strstr(out, "note: Live PCN measurements.") != NULL);
        ASSERT(cr_max_line_width(out) <= 160);
        for (const unsigned char *p = (const unsigned char *)out; *p; ++p)
            ASSERT(*p == '\n' || (*p >= 0x20 && *p <= 0x7e));
        ASSERT(zcl_cli_render_doc(adversarial, strlen(adversarial),
                                  "fleet.vitals.table", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "ok udp_?[31m???") != NULL);
        ASSERT(strstr(out, "am?d??? 16384M") != NULL);
        ASSERT(cr_ascii_lines_within(out, 160));
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(adversarial, strlen(adversarial),
                                  "fleet.vitals.table", &e, out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.table", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.table", &e,
                                  out, 16) == 0);
        e.human = false;
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.table", &e,
                                  out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_vitals_spare_header(void)
{
    int failures = 0;
    TEST("PCN vitals table labels spare cores at 40 and 80 columns") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":["
            "{\"label\":\"a\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":1250,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"b\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":0,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"c\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-5599,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"d\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-1,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0}]}}";
        const char *extreme =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":["
            "{\"label\":\"a\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":1250,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"b\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":0,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"c\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-5599,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"d\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-1,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"e\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-9223372036854775808,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0}]}}";
        const int widths[] = {80, 40};
        char out[8192];
        char cells[256];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
            struct zcl_cli_render_env e = cr_env(widths[i], false);
            ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.table",
                                      &e, out, sizeof(out)) > 0);
            ASSERT(strstr(out, "SPARE") != NULL);
            ASSERT(strstr(out, "CPU") == NULL);
            /* +1250, 0, -5599 and -1 stay exact at both widths. */
            ASSERT(strstr(out, "12.50") != NULL);
            ASSERT(strstr(out, "0.00") != NULL);
            ASSERT(strstr(out, "busy(0.00)") == NULL);
            ASSERT(strstr(out, "busy(12.50)") == NULL);
            ASSERT(strstr(out, "busy(-55.99)") != NULL);
            ASSERT(strstr(out, "busy(-0.01)") != NULL);
            ASSERT(strstr(out, "next:") == NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)widths[i]));
            if (widths[i] >= 80) {
                cr_collapse_cells(cells, sizeof(cells), strstr(out, "MACHINE"));
                ASSERT(strcmp(cells,
                              "MACHINE STATUS/LINK SPARE RAM_MIB GPU RUN/Q "
                              "RTT_MS DETAIL") == 0);
            }
            /* INT64_MIN is exact at 80. At 40 the cell is clipped inside
             * the column; the render must still be ASCII and in width. */
            ASSERT(zcl_cli_render_doc(extreme, strlen(extreme),
                                      "fleet.vitals.table", &e, out,
                                      sizeof(out)) > 0);
            ASSERT(strstr(out, "12.50") != NULL);
            ASSERT(strstr(out, "0.00") != NULL);
            ASSERT(strstr(out, "busy(-55.99)") != NULL);
            ASSERT(strstr(out, "busy(-0.01)") != NULL);
            ASSERT(strstr(out, "next:") == NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)widths[i]));
            if (widths[i] >= 80)
                ASSERT(strstr(out, "busy(-92233720368547758.08)") != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int cr_count_substr(const char *hay, const char *needle);

static int test_pcn_vitals_roster_hint(void)
{
    int failures = 0;
    TEST("PCN vitals table hints at the roster only for one machine") {
        const char *busy =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[{\"label\":\"local\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-5599,\"mem_avail_mib\":4096,"
            "\"jobs_running\":1,\"jobs_queued\":2,\"rtt_ms\":0}]}}";
        const char *idle =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[{\"label\":\"local\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":1250,\"mem_avail_mib\":4096,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0}]}}";
        const char *zero =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[{\"label\":\"local\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":0,\"mem_avail_mib\":4096,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0}]}}";
        const char *two =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":["
            "{\"label\":\"a\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":1250,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":0},"
            "{\"label\":\"b\",\"source\":\"live\",\"reachable\":true,"
            "\"transport\":\"ssh_tunnel\",\"link_health\":\"fast\","
            "\"spare_cores_centi\":-5599,\"mem_avail_mib\":1,"
            "\"jobs_running\":0,\"jobs_queued\":0,\"rtt_ms\":4}]}}";
        const char *none =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[]}}";
        const char *hint = "next: z23 fleet vitals table --machines=roster\n";
        const char *hint_head = "next: z23 fleet vitals table\n";
        const char *hint_tail = "  --machines=roster\n";
        const char *preset =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"next\":\"keep the measured box\","
            "\"rows\":[{\"label\":\"local\",\"source\":\"local\",\"reachable\":true,"
            "\"transport\":\"local\",\"link_health\":\"local\","
            "\"spare_cores_centi\":-5599,\"mem_avail_mib\":4096,"
            "\"jobs_running\":1,\"jobs_queued\":2,\"rtt_ms\":0}]}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(busy, strlen(busy), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "SPARE") != NULL);
        ASSERT(strstr(out, "CPU") == NULL);
        ASSERT(strstr(out, "busy(-55.99)") != NULL);
        ASSERT(cr_count_substr(out, hint) == 1);
        ASSERT(cr_count_substr(out, "next:") == 1);
        ASSERT(strstr(out, hint_tail) == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(busy, strlen(busy), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "SPARE") != NULL);
        ASSERT(strstr(out, "busy(-55.99)") != NULL);
        ASSERT(strstr(out, hint) == NULL);
        ASSERT(cr_count_substr(out, hint_head) == 1);
        ASSERT(cr_count_substr(out, hint_tail) == 1);
        ASSERT(cr_count_substr(out, "--machines=roster") == 1);
        ASSERT(strstr(out, "next: z23 fleet vitals table --") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        e = cr_env(80, false);
        ASSERT(zcl_cli_render_doc(idle, strlen(idle), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "12.50") != NULL);
        ASSERT(strstr(out, "busy(") == NULL);
        ASSERT(cr_count_substr(out, hint) == 1);
        ASSERT(zcl_cli_render_doc(zero, strlen(zero), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "0.00") != NULL);
        ASSERT(strstr(out, "busy(") == NULL);
        ASSERT(cr_count_substr(out, hint) == 1);
        ASSERT(zcl_cli_render_doc(preset, strlen(preset), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "next: keep the measured box\n") != NULL);
        ASSERT(cr_count_substr(out, "next:") == 1);
        ASSERT(strstr(out, "--machines=roster") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(preset, strlen(preset), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "next: keep the measured box\n") != NULL);
        ASSERT(cr_count_substr(out, "next:") == 1);
        ASSERT(strstr(out, "--machines=roster") == NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        e = cr_env(80, false);
        ASSERT(zcl_cli_render_doc(two, strlen(two), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "12.50") != NULL);
        ASSERT(strstr(out, "busy(-55.99)") != NULL);
        ASSERT(strstr(out, "next:") == NULL);
        ASSERT(zcl_cli_render_doc(none, strlen(none), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "SPARE") != NULL);
        ASSERT(strstr(out, "next:") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_vitals_gpu_summary(void)
{
    int failures = 0;
    TEST("PCN vitals renders optional cluster GPU readiness") {
        const char *summary =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[],\"gpu_machines_available\":2,\"gpu_total_count\":3,"
            "\"gpu_max_vram_mb\":24576}}";
        const char *single =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[],\"gpu_machines_available\":1,\"gpu_total_count\":2,"
            "\"gpu_max_vram_mb\":null}}";
        const char *zero =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{"
            "\"rows\":[],\"gpu_machines_available\":0,\"gpu_total_count\":0}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(summary, strlen(summary), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "gpus: 3 across 2 machines (max 24576M)\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(zcl_cli_render_doc(single, strlen(single), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "gpus: 2 across 1 machine\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(zcl_cli_render_doc(zero, strlen(zero), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "gpus: none available\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(summary, strlen(summary), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "gpus: 3 across 2 machines (max 24576M)\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(single, strlen(single), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(zero, strlen(zero), "fleet.vitals.table",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_gpu_unavailable(void)
{
    int failures = 0;
    TEST("PCN GPU independently refuses false, none and absent counts") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.table\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_table.v1\",\"data\":{\"rows\":["
            "{\"label\":\"false\",\"reachable\":true,\"transport\":\"local\","
            "\"gpu_available\":false,\"gpu_count\":1,\"gpu_vendor\":\"nvidia\"},"
            "{\"label\":\"none\",\"reachable\":true,\"transport\":\"local\","
            "\"gpu_available\":true,\"gpu_count\":1,\"gpu_vendor\":\"none\"},"
            "{\"label\":\"missing\",\"reachable\":true,\"transport\":\"local\","
            "\"gpu_available\":1,\"gpu_vendor\":\"nvidia\"},"
            "{\"label\":\"null\",\"reachable\":true,\"transport\":\"local\","
            "\"gpu_available\":true,\"gpu_count\":null,\"gpu_vendor\":\"nvidia\"},"
            "{\"label\":\"wrong\",\"reachable\":true,\"transport\":\"local\","
            "\"gpu_available\":true,\"gpu_count\":\"1\",\"gpu_vendor\":\"nvidia\"}]}}";
        struct zcl_cli_render_env e = cr_env(100, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.table", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "false") && strstr(out, "missing") && strstr(out, "null"));
        ASSERT(strstr(out, "wrong") && strstr(out, "machines: 5 reachable / 5 total"));
        ASSERT(strstr(out, "nvidia") == NULL);
        ASSERT(strstr(out, "1x") == NULL);
        ASSERT(cr_ascii_lines_within(out, 100));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_machines_empty(void)
{
    static const char doc[] =
        "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.mesh.machines\","
        "\"ok\":true,\"data_schema\":\"zcl.mesh.machines.v1\",\"data\":{"
        "\"observed_at\":2000,\"total\":0,\"returned\":0,"
        "\"truncated\":false,\"machines\":[]}}";
    int failures = 0;
    TEST("machines empty card teaches two-step pairing at 40 and 80 columns") {
        char out[8192];
        for (int width = 40; width <= 80; width += 40) {
            struct zcl_cli_render_env env = cr_env(width, false);
            size_t n = zcl_cli_render_doc(doc, strlen(doc), "machines", &env,
                                          out, sizeof(out));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT(strstr(out, "No machines are paired yet") != NULL);
            ASSERT(strstr(out, "On the machine to share:\n  z23 pair\n") != NULL);
            ASSERT(strstr(out, "On this machine:\n"
                               "  z23 pair join --token <token>\n") != NULL);
            ASSERT(strstr(out, "single-use token privately") != NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)width));
        }
        struct zcl_cli_render_env pipe = cr_env(80, false);
        pipe.human = false;
        snprintf(out, sizeof(out), "%s", doc);
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "machines", &pipe,
                                  out, sizeof(out)) == 0);
        ASSERT_STR_EQ(out, doc);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_machines_fleet(void)
{
    static const char doc[] =
        "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.mesh.machines\","
        "\"ok\":true,\"data_schema\":\"zcl.mesh.machines.v1\",\"data\":{"
        "\"observed_at\":2000,\"total\":4,\"returned\":4,"
        "\"truncated\":false,\"machines\":["
        "{\"pairing_id\":"
        "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"label\":\"Desk\\u001b[31m\",\"auth_mode\":\"owner_key\","
        "\"pairing_state\":\"active\",\"live_reachability\":\"online\","
        "\"observation_state\":\"fresh\",\"observed_unix\":1995,"
        "\"tip_height\":123456,\"peers\":7,\"tor_state\":\"connected\","
        "\"onion_address\":\"hidden-service-address.onion\","
        "\"secret\":\"TOPSECRET-DO-NOT-PRINT\","
        "\"peer_master_pubkey\":"
        "\"1111111111111111111111111111111111111111111111111111111111111111\","
        "\"peer_noise_fingerprint\":"
        "\"2222222222222222222222222222222222222222222222222222222222222222\"},"
        "{\"pairing_id\":"
        "\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\","
        "\"auth_mode\":\"zid_chain\",\"pairing_state\":\"active\","
        "\"live_reachability\":\"unreachable\","
        "\"observation_state\":\"unknown\","
        "\"tor_state\":\"hidden-service-address.onion\","
        "\"live_detail\":\"TOPSECRET-DO-NOT-PRINT\\noffline\"},"
        "{\"pairing_id\":"
        "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"label\":\"Old laptop\",\"auth_mode\":\"owner_key\","
        "\"pairing_state\":\"expired\",\"observation_state\":\"stale\","
        "\"observed_unix\":1000},"
        "{\"pairing_id\":"
        "\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
        "\"label\":\"Revoked laptop\",\"auth_mode\":\"zid_chain\","
        "\"pairing_state\":\"revoked\",\"observation_state\":\"stale\","
        "\"observed_unix\":1000}]}}";
    static const char bad[] =
        "{\"data_schema\":\"zcl.mesh.machines.v1\",\"data\":{"
        "\"total\":1,\"returned\":1,\"truncated\":false,\"machines\":[{"
        "\"pairing_id\":"
        "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"auth_mode\":\"other\",\"pairing_state\":\"active\","
        "\"observation_state\":\"unknown\"}]}}";
    int failures = 0;
    TEST("machines fleet card is honest redacted ASCII at 40 and 80 columns") {
        char out[8192];
        for (int width = 40; width <= 80; width += 40) {
            struct zcl_cli_render_env env = cr_env(width, false);
            size_t n = zcl_cli_render_doc(doc, strlen(doc), "machines", &env,
                                          out, sizeof(out));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT(strstr(out, "Z23 machines (4 paired)") != NULL);
            ASSERT(strstr(out, "Desk?[31m") != NULL);
            ASSERT(strstr(out, "pair fedcba987654") != NULL);
            ASSERT(strstr(out, "auth owner_key | pairing active") != NULL);
            ASSERT(strstr(out, "auth zid_chain | pairing active") != NULL);
            ASSERT(strstr(out, "pairing expired") != NULL);
            ASSERT(strstr(out, "pairing revoked") != NULL);
            ASSERT(strstr(out, "live online") != NULL);
            ASSERT(strstr(out, "receipt fresh, observed 5s ago") != NULL);
            ASSERT(strstr(out, "tip 123456 | peers 7 | Tor connected") != NULL);
            const char *offline = strstr(out, "offline: unreachable");
            ASSERT(offline != NULL);
            ASSERT(strstr(offline, "waiting for first check") != NULL);
            ASSERT(strstr(offline, "tip ") == NULL);
            ASSERT(strstr(offline, "peers ") == NULL);
            ASSERT(strstr(offline, "Tor ") == NULL);
            ASSERT(strstr(out, "next: z23 pair\n") != NULL);
            ASSERT(strstr(out, ".onion") == NULL);
            ASSERT(strstr(out, "TOPSECRET-DO-NOT-PRINT") == NULL);
            ASSERT(strstr(out, "1111111111111111") == NULL);
            ASSERT(strstr(out, "2222222222222222") == NULL);
            ASSERT(strstr(out, "fedcba9876543210fedcba9876543210") == NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)width));
        }
        struct zcl_cli_render_env env = cr_env(80, false);
        env.human = false;
        snprintf(out, sizeof(out), "%s", doc);
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "machines", &env,
                                  out, sizeof(out)) == 0);
        ASSERT_STR_EQ(out, doc);
        env.human = true;
        struct json_value root = {0};
        ASSERT(json_read(&root, bad, strlen(bad)));
        ASSERT(zcl_cli_render_pcn(&root, &env, out, sizeof(out)) == 0);
        json_free(&root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_machines_alias(void)
{
    int failures = 0;
    TEST("machines and pair aliases enter native registry dispatch") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        ASSERT(zcl_native_command_is_root("machines"));
        ASSERT(zcl_native_command_is_root("pair"));
        const char *words[] = { "machines" };
        size_t consumed = 0;
        bool alias = false;
        char invoked[ZCL_COMMAND_MAX_PATH];
        const struct zcl_command_spec *spec = zcl_command_registry_resolve_words(
            reg, words, 1, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(spec != NULL);
        ASSERT_STR_EQ(spec->path, "ops.mesh.machines");
        ASSERT_EQ(consumed, 1);
        ASSERT(alias);
        ASSERT_STR_EQ(invoked, "machines");
        alias = false;
        ASSERT(zcl_command_registry_find(reg, "pair", &alias) != NULL);
        ASSERT(alias);
        const char *join_words[] = { "pair", "join" };
        consumed = 0;
        alias = false;
        spec = zcl_command_registry_resolve_words(
            reg, join_words, 2, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(spec != NULL);
        ASSERT_STR_EQ(spec->path, "ops.mesh.pair.join");
        ASSERT_EQ(consumed, 2);
        ASSERT(alias);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_pairing_render(void)
{
    static const struct {
        const char *doc;
        const char *title;
        const char *detail;
        size_t identifier_len;
    } cases[] = {
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.fleet_nodes_table.v1\",\"data\":{"
            "\"node_count\":0,\"pairing_count\":0,\"rows\":[]"
            "}}",
            "Paired machines", "No paired machines yet -- run",
            0,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.fleet_nodes_table.v1\",\"data\":{"
            "\"node_count\":1,\"pairing_count\":1,\"rows\":[{"
            "\"peer_master_fingerprint\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"pairings\":[{"
            "\"pairing_id\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"peer_noise_fingerprint\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"state\":\"revoked\",\"capability_mask\":3,\"expires_at\":1700000000}]}]"
            "}}",
            "State: revoked", "Scope: Confined terminal",
            64,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.plan.v1\",\"data\":{"
            "\"peer_addr\":\"host:8023\",\"peer_noise_fingerprint_sha3\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"peer_master_pubkey\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"pairing_id\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"would_expire_at\":1700000000,\"capability_mask\":1"
            "}}",
            "Pairing preview", "--fingerprint",
            64,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.commit.v1\",\"data\":{"
            "\"pairing\":{\"pairing_id\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"peer_master_fingerprint\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"peer_noise_fingerprint\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"state\":\"active\",\"capability_mask\":1,\"expires_at\":1700000000}"
            "}}",
            "State: active", "Next: z23 ops mesh pair list",
            64,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.list.v1\",\"data\":{"
            "\"total\":1,\"truncated\":false,\"pairings\":[{\"pairing_id\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"peer_master_fingerprint\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"peer_noise_fingerprint\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"state\":\"expired\",\"capability_mask\":1,\"expires_at\":1700000000}]"
            "}}",
            "Machine pairings: 1", "State: expired",
            64,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.revoke.v1\",\"data\":{"
            "\"status\":\"planned\",\"state\":\"active\",\"pairing_id\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
            ",\"expires_at\":1700000000,\"confirmation\":"
            "\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\""
            "}}",
            "Revoke pairing preview", "Confirmation:",
            112,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.ops_mesh_join_status.v1\",\"data\":{"
            "\"endpoint\":\"host:8023\",\"state\":\"active\",\"peered\":true"
            "}}",
            "Peer handshake complete", "Next: z23 ops mesh pair plan",
            0,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.ops_mesh_join_status.v1\",\"data\":{"
            "\"endpoint\":\"host:8023\",\"state\":\"\",\"peered\":false"
            "}}",
            "Peer handshake pending", "join_status",
            0,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.invite.v1\",\"data\":{"
            "\"capability\":\"status_read\",\"expires_at\":4102444800,"
            "\"invite_token\":\"z23pair1:"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
            "127.0.0.1:8033\"}}",
            "Machine pairing invite", "Grant: Read machine status",
            0,
        },
        {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.join.v1\",\"data\":{"
            "\"capability\":\"status_read\",\"expires_at\":1700000000,"
            "\"pairing_id\":"
            "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}",
            "Machine paired", "Grant: Read machine status",
            64,
        },
    };
    int failures = 0;
    TEST("PCN pairing cards preserve fingerprints and tokens at 40 and 80 columns") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            for (int width = 40; width <= 80; width += 40) {
                struct zcl_cli_render_env e = cr_env(width, false);
                const char *doc = cases[i].doc;
                char out[1024];
                ASSERT(zcl_cli_render_doc(doc, strlen(doc), NULL, &e,
                                          out, sizeof(out)) > 0);
                char *join = strstr(out, "z23 pair join --token '");
                if (strcmp(cases[i].title, "Machine pairing invite") == 0) {
                    ASSERT(join != NULL);
                    ASSERT(strstr(out, "Expires in "));
                }
                if (join) {
                    ASSERT(strcmp(join, "z23 pair join --token 'z23pair1:"
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
                        "127.0.0.1:8033' --name laptop\n") == 0);
                    *join = '\0';
                }
                ASSERT(cr_ascii_lines_within(out, (size_t)width));
                ASSERT(strstr(out, cases[i].title) != NULL);
                ASSERT(strstr(out, cases[i].detail) != NULL);
                if (i == 0 && width == 80)
                    ASSERT(strstr(out, "No paired machines yet -- run z23 ops mesh pair plan"));
                if (cases[i].identifier_len == 64) {
                    const char *fingerprint = width == 80
                        ? "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        : "0123456789abcdef0123456789abcdef01234567\n89abcdef0123456789abcdef";
                    ASSERT(strstr(out, fingerprint) != NULL);
                }
                if (cases[i].identifier_len == 112) {
                    const char *token = width == 80
                        ? "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\nfedcba9876543210fedcba9876543210"
                        : "fedcba9876543210fedcba9876543210fedcba98\n"
                          "76543210fedcba9876543210fedcba9876543210\nfedcba9876543210fedcba9876543210";
                    ASSERT(strstr(out, token) != NULL);
                }
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_pairing_refuse(void)
{
    const char *valid = "{\"data_schema\":\"zcl.ops_mesh_join_status.v1\","
        "\"data\":{\"endpoint\":\"host:8023\",\"state\":\"active\",\"peered\":true}}";
    const char *bad[] = {
        "{\"data_schema\":\"zcl.ops_mesh_join_status.v1\","
        "\"data\":{\"endpoint\":\"host:8023\",\"state\":\"active\",\"peered\":\"true\"}}",
        "{\"data_schema\":\"zcl.ops_mesh_join_status.v2\","
        "\"data\":{\"endpoint\":\"host:8023\",\"state\":\"active\",\"peered\":true}}",
        "{\"data\":{\"schema\":\"zcl.ops_mesh_join_status.v1\","
        "\"endpoint\":\"host:8023\",\"state\":\"active\",\"peered\":true}}",
    };
    int failures = 0;
    TEST("PCN pairing cards decline machine output, short buffers and malformed shapes") {
        struct zcl_cli_render_env e = cr_env(40, false);
        struct json_value root = {0};
        char out[256];
        ASSERT(json_read(&root, valid, strlen(valid)));
        e.human = false;
        size_t machine = zcl_cli_render_pcn(&root, &e, out, sizeof(out));
        e.human = true;
        size_t short_buffer = zcl_cli_render_pcn(&root, &e, out, 8);
        json_free(&root);
        ASSERT_EQ(machine, 0);
        ASSERT_EQ(short_buffer, 0);
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            ASSERT(json_read(&root, bad[i], strlen(bad[i])));
            size_t wrote = zcl_cli_render_pcn(&root, &e, out, sizeof(out));
            json_free(&root);
            ASSERT_EQ(wrote, 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_compile_pairing(void)
{
    static const struct {
        const char *leaf;
        const char *data;
        const char *title;
        const char *detail;
        const char *next;
    } cases[] = {
        {"invite", "\"capability\":\"status_read+compile\","
            "\"invite_token\":\"z23pair1:"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:"
            "[::1]:8033\"",
            "Machine pairing invite", "Read machine status + run confined C23 compiles",
            "[::1]:8033' --name laptop\n"},
        {"join", "\"capability\":\"status_read\",\"remote_capability_mask\":65,"
            "\"pairing_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"",
            "Machine paired", "The inviting machine grants confined C23 compiles.",
            "Next: z23 machines"},
        {"join", "\"capability\":\"compile\","
            "\"pairing_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"",
            "Machine paired", "Run confined C23 compiles", "Next: z23 machines"},
    };
    int failures = 0;
    TEST("PCN compile pairing renders the grant and leaves machine output to JSON") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char doc[768], out[1024];
            int n = snprintf(doc, sizeof(doc),
                "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
                "\"data_schema\":\"zcl.mesh.pairing.%s.v1\","
                "\"data\":{\"expires_at\":4102444800,%s}}", cases[i].leaf, cases[i].data);
            ASSERT(n > 0 && (size_t)n < sizeof(doc));
            struct zcl_cli_render_env e = cr_env(80, false);
            ASSERT(zcl_cli_render_doc(doc, (size_t)n, NULL, &e, out, sizeof(out)) > 0);
            ASSERT(strstr(out, cases[i].title) == out);
            ASSERT(strstr(out, cases[i].detail) && strstr(out, cases[i].next));
            ASSERT(strstr(out, "No shell access or fabric signer approval."));
            ASSERT(strstr(out, "Expires in "));
            e.human = false;
            ASSERT_EQ(zcl_cli_render_doc(doc, (size_t)n, NULL, &e, out, sizeof(out)), 0);
        }
        static const char expired[] = "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.mesh.pairing.invite.v1\",\"data\":{"
            "\"capability\":\"status_read+compile\",\"expires_at\":1}}";
        static const char unreachable[] = "{\"schema\":\"zcl.result.v1\",\"ok\":false,"
            "\"command\":\"ops.mesh.pair.join\",\"error\":{"
            "\"code\":\"HOST_UNREACHABLE\",\"message\":\"Could not reach the issuing node.\"}}";
        char out[1024];
        struct zcl_cli_render_env e = cr_env(100, false);
        ASSERT(zcl_cli_render_doc(expired, strlen(expired), NULL, &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "Expired.") && strstr(out, "run z23 pair invite again"));
        ASSERT(strstr(out, "z23 pair join --token") == NULL);
        ASSERT(zcl_cli_render_doc(unreachable, strlen(unreachable), NULL, &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "next: Check the sharing node and network"));
        ASSERT(strstr(out, "run: Check") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_link_render(void)
{
    int failures = 0;
    TEST("PCN link diagnostics render healthy and degraded measurements") {
        const char *healthy =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.probe\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_link_probe.v1\",\"data\":{"
            "\"mode\":\"loopback\",\"transport\":\"udp_loopback\","
            "\"link_health\":\"fast\",\"rtt_us\":1800,\"loss_pct_x100\":0,"
            "\"slow_reason\":null,\"recommended_backoff_ms\":0}}";
        const char *degraded =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.probe\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_link_probe.v1\",\"data\":{"
            "\"mode\":\"probe\",\"transport\":\"udp_direct\",\"rtt_us\":275000,"
            "\"loss_pct_x100\":625,\"link_health\":\"degraded\","
            "\"slow_reason\":\"packet loss detected (>=5%) on the long haul path\","
            "\"recommended_backoff_ms\":1000}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(healthy, strlen(healthy), "fleet.link.probe", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "mode: loopback") != NULL);
        ASSERT(strstr(out, "peer:") == NULL);
        ASSERT(strstr(out, "transport: udp_loopback") != NULL);
        ASSERT(strstr(out, "link health: fast") && strstr(out, "rtt: 1.80 ms"));
        ASSERT(strstr(out, "packet loss: 0.00%") != NULL);
        ASSERT(strstr(out, "recommended backoff") == NULL);
        ASSERT(zcl_cli_render_doc(degraded, strlen(degraded), "fleet.link.probe", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "mode: probe") && strstr(out, "peer:") == NULL);
        ASSERT(strstr(out, "rtt: 275.00 ms") != NULL);
        ASSERT(strstr(out, "link health: degraded") != NULL);
        ASSERT(strstr(out, "packet loss: 6.25%") != NULL);
        ASSERT(strstr(out, "slow reason: packet loss detected (>=5%) on the long haul path") != NULL);
        ASSERT(strstr(out, "recommended backoff: 1000 ms") != NULL);
        ASSERT(cr_max_line_width(out) <= 80);
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(healthy, strlen(healthy), "fleet.link.probe", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(degraded, strlen(degraded), "fleet.link.probe", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "slow reason: packet loss detected (>=5%~") != NULL);
        PASS();
    } _test_next:;
    return failures + test_pcn_pairing_render() + test_pcn_pairing_refuse()
           + test_pcn_compile_pairing();
}

static int test_pcn_route_render(void)
{
    int failures = 0;
    TEST("PCN route renders producer states and hostile input") {
        const char *onion =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.route\","
            "\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_link_route.v1\","
            "\"selected\":\"onion\",\"has_route\":true,\"reason\":\"onion_only\","
            "\"policy_refusal\":\"onion_only\",\"onion_only_enforced\":true,"
            "\"probe_due\":false,\"probe_transport\":null,\"next_probe_at_ms\":0}}";
        const char *direct =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.route\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_link_route.v1\",\"data\":{"
            "\"selected\":\"direct_udp\",\"has_route\":true,\"reason\":\"direct_selected\","
            "\"policy_refusal\":\"none\",\"onion_only_enforced\":false,"
            "\"probe_due\":false,\"probe_transport\":null,\"next_probe_at_ms\":0}}";
        const char *fallback =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.route\","
            "\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_link_route.v1\","
            "\"selected\":\"onion\",\"has_route\":true,\"reason\":\"direct_allowed\","
            "\"policy_refusal\":\"none\",\"onion_only_enforced\":false,"
            "\"probe_due\":true,\"probe_transport\":\"direct_udp\",\"next_probe_at_ms\":1200}}";
        const char *unreachable =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.route\","
            "\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_link_route.v1\","
            "\"selected\":null,\"has_route\":false,\"reason\":\"all_unreachable\","
            "\"policy_refusal\":\"none\",\"onion_only_enforced\":false,"
            "\"probe_due\":false,\"probe_transport\":null,\"next_probe_at_ms\":5000}}";
        const char *hostile =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.link.route\","
            "\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_link_route.v1\","
            "\"selected\":\"on\\u001b[31m\\u20ac_with_a_very_long_transport_name\","
            "\"has_route\":true,\"reason\":\"hostile_\\u001b[2J\\u20ac_reason_that_is_too_long\","
            "\"policy_refusal\":\"refusal_\\u001b\\u20ac\",\"onion_only_enforced\":true,"
            "\"probe_due\":true,\"probe_transport\":\"onion\\u001b\\u20ac\","
            "\"next_probe_at_ms\":999999}}";
        struct zcl_cli_render_env e = cr_env(100, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(onion, strlen(onion), "fleet.link.route", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "Z23 Personal Compute Network route") != NULL);
        ASSERT(strstr(out, "selected: onion") != NULL);
        ASSERT(strstr(out, "reason: onion_only") != NULL);
        ASSERT(strstr(out, "policy: onion_only (onion_only)") != NULL);
        ASSERT(strstr(out, "probe: idle\n") != NULL);
        ASSERT(strstr(out, "next_probe_at_ms:") == NULL);
        ASSERT(cr_ascii_lines_within(out, 100));
        ASSERT(zcl_cli_render_doc(direct, strlen(direct), "fleet.link.route", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "selected: direct_udp") != NULL);
        ASSERT(strstr(out, "policy: direct_allowed") != NULL);
        ASSERT(strstr(out, "probe: idle\n") != NULL);
        ASSERT(strstr(out, "next_probe_at_ms:") == NULL);
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(fallback, strlen(fallback), "fleet.link.route",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "selected: onion") != NULL);
        ASSERT(strstr(out, "policy: direct_allowed") != NULL);
        ASSERT(strstr(out, "probe: due (direct_udp)\n") != NULL);
        ASSERT(strstr(out, "next_probe_at_ms: 1200\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(unreachable, strlen(unreachable),
                                  "fleet.link.route", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "selected: none") != NULL);
        ASSERT(strstr(out, "reason: all_unreachable") != NULL);
        ASSERT(strstr(out, "probe: idle\n") != NULL);
        ASSERT(strstr(out, "next_probe_at_ms: 5000\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(hostile, strlen(hostile), "fleet.link.route",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "selected: on?[31m???") != NULL);
        ASSERT(strstr(out, "reason: hostile_?[2J???") != NULL);
        ASSERT(strstr(out, "~\n") != NULL);
        ASSERT(strstr(out, "policy: onion_only (refusal_???" "?)") != NULL);
        ASSERT(strstr(out, "next_probe_at_ms: 999999\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_place_render(void)
{
    int failures = 0;
    TEST("PCN placement renders rankings, exclusions and no selection only") {
        const char *placed =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data_schema\":\"zcl.dev_job.v1\",\"data\":{"
            "\"candidate_count\":3,\"eligible_count\":1,"
            "\"selected\":{\"peer\":\"fast-box-with-a-very-long-machine-name\",\"score\":795},"
            "\"ranking\":["
            "{\"peer\":\"fast-box-with-a-very-long-machine-name\",\"eligible\":true,\"score\":795},"
            "{\"peer\":\"small-box\",\"eligible\":false,\"exclude_reason\":\"insufficient_memory\"},"
            "{\"peer\":\"isolated\",\"eligible\":false,\"exclude_reason\":\"no_route\"}]}}";
        const char *none =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data_schema\":\"zcl.dev_job.v1\",\"data\":{"
            "\"candidate_count\":2,\"eligible_count\":0,"
            "\"selected\":null,\"advice\":\"no eligible peer available\","
            "\"ranking\":["
            "{\"peer\":\"small-box\",\"eligible\":false,\"exclude_reason\":\"insufficient_memory\","
            "\"spare_cores_centi\":100,\"jobs_queued\":0,\"rtt_ms\":5},"
            "{\"peer\":\"off-box\",\"eligible\":false,\"exclude_reason\":\"unreachable\","
            "\"spare_cores_centi\":100,\"jobs_queued\":0,\"rtt_ms\":0}]}}";
        const char *started =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data_schema\":\"zcl.dev_job.v1\",\"data\":{"
            "\"operation\":\"start\",\"job_id\":\"job-1\",\"state\":\"started\"}}";
        const char *waiting =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data_schema\":\"zcl.dev_job.v1\",\"data\":{"
            "\"operation\":\"wait\",\"job_id\":\"job-1\",\"state\":\"running\"}}";
        struct zcl_cli_render_env e = cr_env(100, false);
        char out[4096];
        char cells[256];
        ASSERT(zcl_cli_render_doc(placed, strlen(placed), "dev.fleet.job", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "selected: fast-box-with-a-very-long-machine-name (score=795)") != NULL);
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "MACHINE"));
        ASSERT(strcmp(cells, "MACHINE ELIGIBILITY GPU SCORE") == 0);
        ASSERT(strstr(out, "ARCH") == NULL);
        ASSERT(strstr(out, "eligible") && strstr(out, "insufficient_memory"));
        ASSERT(strstr(out, "no_route") != NULL);
        ASSERT(zcl_cli_render_doc(none, strlen(none), "dev.fleet.job", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(strstr(out, "selected: none\n") != NULL);
        ASSERT(strstr(out, "advice: no eligible peer available\n") != NULL);
        ASSERT(strstr(out, "unreachable") && strstr(out, "insufficient_memory"));
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "off-box"));
        ASSERT(strcmp(cells, "off-box unreachable - -") == 0);
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(placed, strlen(placed), "dev.fleet.job", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "selected: fast-box-with-a-very-long-mac~") != NULL);
        ASSERT(zcl_cli_render_doc(none, strlen(none), "dev.fleet.job", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(zcl_cli_render_doc(started, strlen(started), "dev.fleet.job", &e,
                                  out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_doc(waiting, strlen(waiting), "dev.fleet.job", &e,
                                  out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_place_gpu_render(void)
{
    int failures = 0;
    TEST("PCN placement renders the live GPU ranking and NO_ELIGIBLE_PEER error") {
        const char *constrained =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data_schema\":\"zcl.dev_job.v1\",\"data\":{"
            "\"candidate_count\":4,\"eligible_count\":1,"
            "\"selected\":{\"peer\":\"gpu24\",\"peer_binary\":\"gpu24\","
            "\"arch\":\"x86_64\",\"score\":795,"
            "\"spare_cores_centi\":1200,\"jobs_queued\":0,\"rtt_ms\":12,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":24576,"
            "\"reason\":\"score 795: 1200 spare centi-cores, 0 queued, 12 ms rtt\"},"
            "\"ranking\":["
            "{\"peer\":\"gpu24\",\"arch\":\"x86_64\",\"eligible\":true,\"score\":795,"
            "\"spare_cores_centi\":1200,\"jobs_queued\":0,\"rtt_ms\":12,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":24576},"
            "{\"peer\":\"gpu-unk\",\"eligible\":false,\"exclude_reason\":\"insufficient_vram\","
            "\"spare_cores_centi\":800,\"jobs_queued\":0,\"rtt_ms\":20,"
            "\"gpu_count\":2,\"gpu_available\":true,\"gpu_vram_mb\":0},"
            "{\"peer\":\"cpu-fast\",\"eligible\":false,\"exclude_reason\":\"no_gpu\","
            "\"spare_cores_centi\":900,\"jobs_queued\":0,\"rtt_ms\":8,"
            "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vram_mb\":0},"
            "{\"peer\":\"gpu8\",\"eligible\":false,\"exclude_reason\":\"insufficient_vram\","
            "\"spare_cores_centi\":400,\"jobs_queued\":0,\"rtt_ms\":15,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vram_mb\":8192}]}}";
        /* A constrained all-excluded placement never answers ok:true with
         * GPU exclusions: the producer fails with NO_ELIGIBLE_PEER, and
         * render_result takes the error path before pcn_place() runs. */
        const char *all_excluded =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":false,\"status\":\"failed\",\"error\":{"
            "\"code\":\"NO_ELIGIBLE_PEER\",\"error_code\":\"NO_ELIGIBLE_PEER\","
            "\"message\":\"no eligible peer available\",\"phase\":\"validate\","
            "\"current_state\":\"REQUEST_FAILED\",\"retryable\":false,"
            "\"human_action_required\":false,"
            "\"next_action\":\"follow the first next command\","
            "\"mutated\":false,\"evidence\":\"dev.fleet.job\","
            "\"blockers\":[]},"
            "\"next\":[{\"command\":\"discover.describe\","
            "\"input\":{\"path\":\"dev.fleet.job\"},"
            "\"reason\":\"inspect this command's contract and availability\"}]}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        char cells[256];
        ASSERT(zcl_cli_render_doc(constrained, strlen(constrained),
                                  "dev.fleet.job", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "selected: gpu24 (x86_64, score=795)") != NULL);
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "MACHINE"));
        ASSERT(strcmp(cells, "MACHINE ELIGIBILITY GPU ARCH SCORE") == 0);
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "\n  gpu24") + 1);
        ASSERT(strcmp(cells, "gpu24 eligible 1x 24576M x86_64 795") == 0);
        ASSERT(strstr(out, "2x gpu") != NULL);
        ASSERT(strstr(out, "1x 8192M") != NULL);
        ASSERT(strstr(out, "no_gpu") && strstr(out, "insufficient_vram"));
        ASSERT(strstr(out, "advice:") == NULL);
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "\n  cpu-fast") + 1);
        ASSERT(strcmp(cells, "cpu-fast no_gpu - - -") == 0);
        ASSERT(cr_ascii_lines_within(out, 80));
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(constrained, strlen(constrained),
                                  "dev.fleet.job", &e, out, sizeof(out)) > 0);
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "MACH"));
        ASSERT(strstr(cells, "ARCH") != NULL && strstr(cells, "SCORE") != NULL);
        cr_collapse_cells(cells, sizeof(cells), strstr(out, "\n  gpu24") + 1);
        ASSERT(strstr(cells, "gpu24") != NULL && strstr(cells, "x86_64 795") != NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        e = cr_env(100, false);
        ASSERT(zcl_cli_render_doc(all_excluded, strlen(all_excluded),
                                  "dev.fleet.job", &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "error: NO_ELIGIBLE_PEER (validate)\n") != NULL);
        ASSERT(strstr(out, "  no eligible peer available\n") != NULL);
        ASSERT(strstr(out, "run: z23 discover describe dev.fleet.job\n") != NULL);
        /* The error block wins: no placement table leaks through. */
        ASSERT(strstr(out, "selected:") == NULL);
        ASSERT(strstr(out, "advice:") == NULL);
        ASSERT(strstr(out, "MACHINE") == NULL);
        ASSERT(cr_ascii_lines_within(out, 100));
        PASS();
    }

    TEST("PCN placement clamps advice at 40 columns and sanitizes hostile bytes") {
        const char *hostile =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data_schema\":\"zcl.dev_job.v1\",\"data\":{"
            "\"candidate_count\":2,\"eligible_count\":0,\"selected\":null,"
            "\"advice\":\"no eligible peer \\u20ac\\u001b[2Javailable: widen the "
            "constraints and retry\","
            "\"ranking\":["
            "{\"peer\":\"gpu\\u20acbox\\u001b[31m\",\"eligible\":false,"
            "\"exclude_reason\":\"insufficient_vram\",\"spare_cores_centi\":800,"
            "\"jobs_queued\":0,\"rtt_ms\":20,\"gpu_count\":1,"
            "\"gpu_available\":true,\"gpu_vram_mb\":24576},"
            "{\"peer\":\"cpu\\u20acflat\",\"eligible\":false,"
            "\"exclude_reason\":\"no\\u001b[32m_gpu\",\"spare_cores_centi\":900,"
            "\"jobs_queued\":0,\"rtt_ms\":8,\"gpu_count\":0,"
            "\"gpu_available\":false,\"gpu_vram_mb\":0}]}}";
        struct zcl_cli_render_env e = cr_env(100, false);
        char out[4096];
        ASSERT(zcl_cli_render_doc(hostile, strlen(hostile),
                                  "dev.fleet.job", &e, out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 100));
        for (const unsigned char *p = (const unsigned char *)out; *p; ++p)
            ASSERT(*p == '\n' || (*p >= 0x20 && *p <= 0x7e));
        ASSERT(strstr(out, "selected: none\n") != NULL);
        ASSERT(strstr(out, "gpu???box?[31m") != NULL);
        ASSERT(strstr(out, "cpu???flat") != NULL);
        ASSERT(strstr(out, "no?[32m_gpu") != NULL);
        ASSERT(strstr(out, "1x 24576M") != NULL);
        ASSERT(strstr(out, "advice: no eligible peer ????[2Javailable: widen "
                      "the constraints and retry\n") != NULL);
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(hostile, strlen(hostile),
                                  "dev.fleet.job", &e, out, sizeof(out)) > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        for (const unsigned char *p = (const unsigned char *)out; *p; ++p)
            ASSERT(*p == '\n' || (*p >= 0x20 && *p <= 0x7e));
        ASSERT(strstr(out, "selected: none\n") != NULL);
        ASSERT(strstr(out, "advice: no eligible peer ????[2Javailab~\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_vitals_read_gpu(void)
{
    int failures = 0;
    TEST("PCN vitals read renders a GPU box with arch in pure ASCII") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.read\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_read.v1\",\"data\":{"
            "\"schema\":\"zcl.fleet_vitals_read.v1\",\"host\":\"gpu-box\","
            "\"arch\":\"x86_64\",\"cpus\":16,\"load1_centi\":125,"
            "\"load5_centi\":80,\"load15_centi\":40,\"cpu_busy_pct\":12,"
            "\"cpu_idle_pct\":88,\"mem_avail_mib\":12000,\"mem_total_mib\":32000,"
            "\"mem_used_mib\":20000,\"disk_free_mib\":80000,"
            "\"disk_total_mib\":200000,\"disk_used_mib\":120000,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"nvidia\","
            "\"gpu_vram_mb\":24576}}";
        struct zcl_cli_render_env e = cr_env(100, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.read", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(n == strlen(out));
        ASSERT(strstr(out, "Z23 Personal Compute Network vitals") != NULL);
        ASSERT(strstr(out, "host: gpu-box\n") != NULL);
        ASSERT(strstr(out, "arch: x86_64\n") != NULL);
        ASSERT(strstr(out, "cpu: 12% busy, 16 cores, load 1.25 / 0.80 / 0.40\n") != NULL);
        ASSERT(strstr(out, "memory: 12000 / 32000 MiB avail/total\n") != NULL);
        ASSERT(strstr(out, "disk: 80000 / 200000 MiB free/total\n") != NULL);
        ASSERT(strstr(out, "gpu: nvidia 24576M\n") != NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 100));
        e = cr_env(40, false);
        ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.vitals.read", &e,
                                  out, sizeof(out)) > 0);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_vitals_read_cpu(void)
{
    int failures = 0;
    TEST("PCN vitals read renders a CPU-only box and null VRAM as the table does") {
        const char *cpu =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.read\","
            "\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_vitals_read.v1\","
            "\"host\":\"cpu-box\",\"cpus\":null,\"load1_centi\":null,"
            "\"load5_centi\":null,\"load15_centi\":null,\"cpu_busy_pct\":null,"
            "\"mem_avail_mib\":null,\"mem_total_mib\":null,"
            "\"disk_free_mib\":null,\"disk_total_mib\":null,"
            "\"gpu_count\":0,\"gpu_available\":false,\"gpu_vendor\":\"none\","
            "\"gpu_vram_mb\":null}}";
        const char *null_vram =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.vitals.read\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_vitals_read.v1\",\"data\":{"
            "\"host\":\"gpu-unk\",\"cpus\":8,\"load1_centi\":100,"
            "\"cpu_busy_pct\":3,\"mem_avail_mib\":1024,\"mem_total_mib\":4096,"
            "\"disk_free_mib\":2048,\"disk_total_mib\":8192,"
            "\"gpu_count\":1,\"gpu_available\":true,\"gpu_vendor\":\"nvidia\","
            "\"gpu_vram_mb\":null}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[4096];
        size_t n = zcl_cli_render_doc(cpu, strlen(cpu), "fleet.vitals.read", &e,
                                      out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(n == strlen(out));
        ASSERT(strstr(out, "host: cpu-box\n") != NULL);
        ASSERT(strstr(out, "arch:") == NULL);
        ASSERT(strstr(out, "cpu: - busy, - cores, load - / - / -\n") != NULL);
        ASSERT(strstr(out, "memory: - / - MiB avail/total\n") != NULL);
        ASSERT(strstr(out, "disk: - / - MiB free/total\n") != NULL);
        ASSERT(strstr(out, "gpu: -\n") != NULL);
        ASSERT(strstr(out, "nvidia") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        n = zcl_cli_render_doc(null_vram, strlen(null_vram), "fleet.vitals.read",
                               &e, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "gpu: 1x nvidia\n") != NULL);
        ASSERT(strstr(out, "arch:") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_doctor_ok(void)
{
    int failures = 0;
    TEST("PCN doctor renders live nested and legacy flat compute at 80 and 40") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.doctor\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_doctor.v1\",\"data\":{"
            "\"schema\":\"zcl.fleet_doctor.v1\",\"state\":\"ok\",\"next\":\"\","
            "\"connected_peers\":4,\"hybrid_peers\":3,\"machines_total\":2,"
            "\"pairings_total\":1,\"wiki_pages\":7,\"pcn_compute\":{"
            "\"arch\":\"x86_64\",\"gpu_available\":true,\"gpu_count\":2,"
            "\"gpu_vram_mb\":24576},\"checks\":["
            "{\"name\":\"node\",\"state\":\"ok\","
            "\"detail\":\"A node is running and answered.\",\"next\":\"\"},"
            "{\"name\":\"mail\",\"state\":\"unknown\","
            "\"detail\":\"Agent mail is optional and informational.\","
            "\"next\":\"\",\"informational\":true}]}}";
        const char *flat =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.doctor\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_doctor.v1\",\"data\":{"
            "\"state\":\"ok\",\"next\":\"\",\"local_arch\":\"aarch64\","
            "\"local_gpu_available\":false,\"checks\":[]}}";
        const int widths[] = {80, 40};
        char out[8192];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
            struct zcl_cli_render_env e = cr_env(widths[i], false);
            size_t n = zcl_cli_render_doc(doc, strlen(doc), "fleet.doctor", &e,
                                          out, sizeof(out));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT(strstr(out, "fleet doctor\nstate: ok\n") != NULL);
            ASSERT(strstr(out, "peers: 4 (3 hybrid)") != NULL);
            ASSERT(strstr(out, "machines: 2") != NULL);
            ASSERT(strstr(out, "pairings: 1") != NULL);
            ASSERT(strstr(out, "wiki: 7") != NULL);
            ASSERT(strstr(out, "compute: x86_64  gpu 2x 24576 MiB\n") != NULL);
            ASSERT(strstr(out, "  node  ok\n") != NULL);
            ASSERT(strstr(out, "A node is running and answered.") != NULL);
            ASSERT(strstr(out, "  mail  unknown [info]\n") != NULL);
            ASSERT(strstr(out, "Agent mail is optional and") != NULL);
            ASSERT(strstr(out, "next:\n") == NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)widths[i]));
            ASSERT(zcl_cli_render_doc(flat, strlen(flat), "fleet.doctor", &e,
                                      out, sizeof(out)) > 0);
            ASSERT(strstr(out, "compute: aarch64  gpu unavailable\n") != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_doctor_warn(void)
{
    int failures = 0;
    TEST("PCN doctor wraps blocked details and warnings in pure ASCII") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.doctor\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_doctor.v1\",\"data\":{"
            "\"schema\":\"zcl.fleet_doctor.v1\",\"state\":\"blocked\","
            "\"next\":\"z23 core status\",\"connected_peers\":0,"
            "\"hybrid_peers\":0,\"machines_total\":0,\"pairings_total\":0,"
            "\"wiki_pages\":0,\"checks\":[{\"name\":\"node\","
            "\"state\":\"blocked\",\"detail\":\"No node \\u20ac\\u001b answered; "
            "retry after checking the RPC endpoint and waiting for the local "
            "service to become ready ENDDETAIL.\",\"next\":\"z23 core status\","
            "\"warning\":\"The selected endpoint did not respond before the "
            "deadline; inspect its status before retrying ENDWARN.\"},"
            "{\"name\":\"rpc\",\"state\":\"fail\",\"detail\":\"RPC failed.\","
            "\"next\":\"z23 core status\"}]}}";
        const int widths[] = {80, 40};
        char out[8192];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
            struct zcl_cli_render_env e = cr_env(widths[i], false);
            size_t n = zcl_cli_render_doc(doc, strlen(doc), "fleet.doctor", &e,
                                          out, sizeof(out));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT(strstr(out, "state: blocked\n") != NULL);
            ASSERT(strstr(out, "next: z23 core status\n") != NULL);
            ASSERT(strstr(out, "  node  blocked\n") != NULL);
            ASSERT(strstr(out, "  rpc  fail\n") != NULL);
            ASSERT(strstr(out, "No node ???? answered;") != NULL);
            ASSERT(strstr(out, "ENDDETAIL.") != NULL);
            ASSERT(strstr(out, "warning: The selected endpoint") != NULL);
            ASSERT(strstr(out, "ENDWARN.") != NULL);
            ASSERT(strstr(out, "  node: z23 core status\n") == NULL);
            ASSERT(strstr(out, "\nnext:\n") == NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)widths[i]));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_doctor_legacy(void)
{
    int failures = 0;
    TEST("PCN doctor legacy payload omits local compute at 80 and 40") {
        const char *doc =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.doctor\","
            "\"ok\":true,\"data\":{\"schema\":\"zcl.fleet_doctor.v1\","
            "\"state\":\"degraded\",\"next\":\"\",\"connected_peers\":1,"
            "\"hybrid_peers\":0,\"machines_total\":1,\"pairings_total\":0,"
            "\"wiki_pages\":0,\"checks\":[{\"name\":\"pairing\","
            "\"state\":\"missing\",\"detail\":\"No machine is paired.\","
            "\"next\":\"\"}]}}";
        const int widths[] = {80, 40};
        char out[4096];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
            struct zcl_cli_render_env e = cr_env(widths[i], false);
            ASSERT(zcl_cli_render_doc(doc, strlen(doc), "fleet.doctor", &e,
                                      out, sizeof(out)) > 0);
            ASSERT(strstr(out, "state: degraded\n") != NULL);
            ASSERT(strstr(out, "No machine is paired.") != NULL);
            ASSERT(strstr(out, "compute:") == NULL);
            ASSERT(strstr(out, "next:\n") == NULL);
            ASSERT(cr_ascii_lines_within(out, (size_t)widths[i]));
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Join spaces and newlines so a wrapped sentence can be matched whole. */
static void cr_collapse_ws(char *out, size_t cap, const char *in)
{
    size_t n = 0;
    bool gap = false;
    if (cap == 0)
        return;
    for (; in && *in && n + 1 < cap; ++in) {
        if (*in == ' ' || *in == '\n') {
            gap = true;
            continue;
        }
        if (gap && n != 0)
            out[n++] = ' ';
        gap = false;
        out[n++] = *in;
    }
    out[n] = '\0';
}

static int cr_count_substr(const char *hay, const char *needle)
{
    int count = 0;
    size_t len = needle ? strlen(needle) : 0;
    if (!hay || len == 0)
        return 0;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + len, needle))
        count++;
    return count;
}

static int test_pcn_doctor_delegate_wrap(void)
{
    int failures = 0;
    TEST("PCN doctor wraps FD_NEXT_DELEGATE_MISSING at width 40 and 80") {
        /* Exact FD_NEXT_DELEGATE_MISSING text from native_fleet_doctor.c. */
        static const char hint[] =
            "anchor the master key first (z23 core identity anchor, "
            "once the node folds it), then z23 zcode network delegate "
            "with seed_file while the node runs";
        const char *fmt =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.doctor\","
            "\"ok\":true,\"data_schema\":\"zcl.fleet_doctor.v1\",\"data\":{"
            "\"schema\":\"zcl.fleet_doctor.v1\",\"state\":\"fail\","
            "\"next\":\"%s\",\"checks\":[{\"name\":\"delegation\","
            "\"state\":\"missing\",\"detail\":\"No ZID delegation is loaded.\","
            "\"next\":\"%s\"}]}}";
        const int widths[] = {40, 80};
        char doc[2048];
        char out[8192];
        char flat[8192];
        int wrote = snprintf(doc, sizeof(doc), fmt, hint, hint);
        ASSERT(wrote > 0);
        ASSERT((size_t)wrote < sizeof(doc));
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            struct zcl_cli_render_env e = cr_env(widths[i], false);
            size_t n = zcl_cli_render_doc(doc, strlen(doc), "fleet.doctor", &e,
                                          out, sizeof(out));
            ASSERT(n > 0);
            ASSERT(n == strlen(out));
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, (size_t)widths[i]));
            ASSERT(strstr(out, "seed_file") != NULL);
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "z23 zcode network delegate") != NULL);
            ASSERT(cr_count_substr(flat, hint) == 1);
            ASSERT(strstr(out, "\nnext:\n") == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pcn_read_doctor_refuse(void)
{
    int failures = 0;
    TEST("PCN vitals read and doctor refuse unknown shapes and accept verdict") {
        const char *unknown =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.nope.v1\",\"data\":{}}";
        const char *not_object =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.fleet_doctor.v1\",\"data\":[]}";
        const char *null_data =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.fleet_vitals_read.v1\",\"data\":null}";
        const char *by_verdict =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
            "\"schema\":\"zcl.fleet_doctor.v1\",\"verdict\":\"degraded\","
            "\"checks\":[]}}";
        struct zcl_cli_render_env e = cr_env(80, false);
        char out[2048];
        ASSERT(zcl_cli_render_doc(unknown, strlen(unknown), "fleet.doctor", &e,
                                  out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_doc(not_object, strlen(not_object), "fleet.doctor",
                                  &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_doc(null_data, strlen(null_data),
                                  "fleet.vitals.read", &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_doc(by_verdict, strlen(by_verdict), "fleet.doctor",
                                  &e, out, sizeof(out)) > 0);
        ASSERT(strstr(out, "state: degraded\n") != NULL);
        ASSERT(cr_pure_ascii(out));
        e.human = false;
        ASSERT(zcl_cli_render_doc(by_verdict, strlen(by_verdict), "fleet.doctor",
                                  &e, out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── unit: fleet.contrib agree, status and verify ─────────────────── */

static const char contrib_pledge[] =
    "I certify (DCO 1.1) that I authored my contributions to Z23 or have "
    "the legal right to submit them under Apache License 2.0 with no "
    "proprietary or incompatible copyleft code. I grant a perpetual, "
    "worldwide, non-exclusive, no-charge, royalty-free, irrevocable "
    "copyright and patent license under Apache License 2.0 (LICENSE "
    "Sections 2, 3, and 5) so Z23 stays open source and free with "
    "attribution to me.";

static const char contrib_accept[] =
    "z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true";

static const char contrib_required[] =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.contrib.agree\","
    "\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"AGREE_REQUIRED\","
    "\"message\":\"Read and explicitly accept the pledge.\",\"phase\":\"execute\","
    "\"facts\":{\"pledge\":\""
    "I certify (DCO 1.1) that I authored my contributions to Z23 or have "
    "the legal right to submit them under Apache License 2.0 with no "
    "proprietary or incompatible copyleft code. I grant a perpetual, "
    "worldwide, non-exclusive, no-charge, royalty-free, irrevocable "
    "copyright and patent license under Apache License 2.0 (LICENSE "
    "Sections 2, 3, and 5) so Z23 stays open source and free with "
    "attribution to me.\",\"next_command\":"
    "\"z23 fleet contrib agree --name=\\\"Your Name\\\" --accept_apache_2_0=true\","
    "\"license\":\"Apache-2.0\",\"dco_version\":\"1.1\"}}}";

static const char contrib_agreed[] =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.contrib.agree\","
    "\"ok\":true,\"data\":{\"agreed\":true,\"name\":\"Jane Doe\","
    "\"email\":\"jane@example.org\","
    "\"grant_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
    "\"receipt_path\":\"contrib/apache2-grant.json\","
    "\"signed_off_by\":\"Signed-off-by: Jane Doe <jane@example.org>\","
    "\"license_grant_trailer\":\"License-Grant: Apache-2.0 zcl.contrib_license_grant.v1:0123456789abcdef\","
    "\"board_post_line\":\"Jane Doe signed the Apache-2.0 + DCO 1.1 pledge (grant 0123456789abcdef).\"}}";

static const char contrib_named[] =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{\"agreed\":true,"
    "\"verified\":true,\"name\":\"Jane Doe\",\"email\":\"\","
    "\"grant_sha256\":\"abcdefabcdefabcd\","
    "\"receipt_path\":\"contrib/apache2-grant.json\","
    "\"signed_off_by\":\"Signed-off-by: Jane Doe\"}}";

static const char contrib_pending_doc[] =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.contrib.status\","
    "\"ok\":true,\"data\":{\"agreed\":false,\"pledge\":\""
    "I certify (DCO 1.1) that I authored my contributions to Z23 or have "
    "the legal right to submit them under Apache License 2.0 with no "
    "proprietary or incompatible copyleft code. I grant a perpetual, "
    "worldwide, non-exclusive, no-charge, royalty-free, irrevocable "
    "copyright and patent license under Apache License 2.0 (LICENSE "
    "Sections 2, 3, and 5) so Z23 stays open source and free with "
    "attribution to me.\",\"next_command\":"
    "\"z23 fleet contrib agree --name=\\\"Your Name\\\" --accept_apache_2_0=true\"}}";

static const char contrib_verified[] =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.contrib.verify\","
    "\"ok\":true,\"data\":{\"verified\":true,\"name\":\"Jane Doe\","
    "\"email\":\"jane@example.org\","
    "\"grant_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
    "\"receipt_path\":\"contrib/apache2-grant.json\","
    "\"signed_off_by\":\"Signed-off-by: Jane Doe <jane@example.org>\","
    "\"license_grant_trailer\":\"License-Grant: Apache-2.0 zcl.contrib_license_grant.v1:0123456789abcdef\"}}";

static const char contrib_tampered[] =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.contrib.verify\","
    "\"ok\":false,\"error\":{\"code\":\"GRANT_BAD_TEXT_HASH\","
    "\"message\":\"Cannot verify the contributor license receipt.\","
    "\"phase\":\"execute\"}}";

static const char contrib_hostile[] =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{\"agreed\":true,"
    "\"name\":\"Ann\\u001b[31m\\u00e9\\u0007\","
    "\"email\":\"a@b.c\","
    "\"grant_sha256\":\"0123456789abcdefXXXX\","
    "\"receipt_path\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\","
    "\"pledge\":\"line1\\nline2\\u001b[2J\"}}";

static size_t contrib_at(const char *path, const char *doc, int width, bool ansi,
                         char *out, size_t cap)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    return zcl_cli_render_doc(doc, strlen(doc), path, &e, out, cap);
}

static bool contrib_screen_ok(const char *out, size_t n, int width)
{
    return n != 0u && n == strlen(out) && cr_pure_ascii(out) &&
           cr_ascii_lines_within(out, (size_t)width) && strchr(out, '\033') == NULL;
}

/* License-Grant stays one token. At 40 columns the schema:hash breaks after
 * the colon so the copy-paste id is not sliced (v1:0 / 1234...). */
static bool contrib_grant_lines_ok(const char *out, int width)
{
    if (!strstr(out, "License-Grant: Apache-2.0\n"))
        return false;
    if (strstr(out, "License-\n") != NULL)
        return false;
    if (width > 40)
        return true;
    return strstr(out, "zcl.contrib_license_grant.v1:\n") != NULL &&
           strstr(out, "\n          0123456789abcdef\n") != NULL &&
           strstr(out, "v1:0") == NULL;
}

static int test_contrib_human(void)
{
    int failures = 0;
    const int widths[] = {40, 80};
    TEST("fleet.contrib auto-set hint and auto-created mode at 40 and 80") {
        const char *auto_agreed =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
            "\"agreed\":true,\"auto_created\":true,\"name\":\"Jane Doe\","
            "\"grant_sha256\":\"0123456789abcdef\"}}";
        char out[8192];
        char flat[8192];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            size_t n = contrib_at("fleet.contrib.agree", contrib_required,
                                  widths[i], false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "auto: export ZCL_CONTRIB_ACCEPT_APACHE_2_0=1") != NULL);
            ASSERT(strstr(out, "Nothing was written yet.\n") != NULL);
            n = contrib_at("fleet.contrib.status", contrib_pending_doc,
                           widths[i], false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "auto: export ZCL_CONTRIB_ACCEPT_APACHE_2_0=1") != NULL);
            ASSERT(strstr(flat, contrib_accept) != NULL);
            n = contrib_at("fleet.contrib.agree", auto_agreed, widths[i],
                           false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Mode: auto-created via ZCL_CONTRIB_ACCEPT_APACHE_2_0") != NULL);
            if (widths[i] == 80)
                ASSERT(strstr(out, "Mode:     auto-created via ZCL_CONTRIB_ACCEPT_APACHE_2_0\n") != NULL);
            n = contrib_at("fleet.contrib.agree", contrib_agreed, widths[i],
                           false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            ASSERT(strstr(out, "Mode:") == NULL);
        }
        PASS();
    }
    TEST("fleet.contrib.agree consent and agreed screens at 40 and 80") {
        char out[8192];
        char flat[8192];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            size_t n = contrib_at("fleet.contrib.agree", contrib_required,
                                  widths[i], false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Z23 Contributor Apache-2.0 & DCO Agreement") != NULL);
            ASSERT(strstr(flat, "AGREED") == NULL);
            ASSERT(strstr(flat, contrib_pledge) != NULL);
            ASSERT(strstr(flat, contrib_accept) != NULL);
            ASSERT(strstr(out, "Nothing was written yet.\n") != NULL);
            n = contrib_at("fleet.contrib.agree", contrib_agreed, widths[i],
                           true, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Z23 Contributor Apache-2.0 & DCO Agreement: AGREED") != NULL);
            ASSERT(strstr(flat, "License: Apache-2.0 (DCO 1.1, irrevocable; SLH-DSA-SHAKE-128s)") != NULL);
            ASSERT(strstr(out, "Credit:   Jane Doe <jane@example.org>") != NULL);
            ASSERT(strstr(out, "Grant ID: 0123456789abcdef\n") != NULL);
            ASSERT(strstr(out, "0123456789abcdef0123") == NULL);
            ASSERT(strstr(out, "Receipt:  contrib/apache2-grant.json") != NULL);
            ASSERT(strstr(flat, "Signed-off-by: Jane Doe <jane@example.org>") != NULL);
            ASSERT(strstr(flat, "License-Grant: Apache-2.0") != NULL);
            ASSERT(contrib_grant_lines_ok(out, widths[i]));
            if (widths[i] >= 80) {
                ASSERT(strstr(out, "Trailers: Signed-off-by: Jane Doe <jane@example.org>\n"
                                   "          License-Grant: Apache-2.0\n") != NULL);
                ASSERT(strstr(flat, "zcl.contrib_license_grant.v1:0123456789abcdef") != NULL);
            }
            ASSERT(strstr(flat, "Jane Doe signed the Apache-2.0 + DCO 1.1 pledge "
                                "(grant 0123456789abcdef).") != NULL);
            ASSERT(strstr(out, "Nothing was written yet.") == NULL);
        }
        ASSERT(strstr(out, "License:  Apache-2.0 (DCO 1.1, irrevocable; SLH-DSA-SHAKE-128s)\n") != NULL);
        PASS();
    }
    TEST("fleet.contrib.status agreed and not yet agreed at 40 and 80") {
        char out[8192];
        char flat[8192];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            size_t n = contrib_at("fleet.contrib.status", contrib_named,
                                  widths[i], false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Z23 Contributor Apache-2.0 & DCO Agreement: AGREED") != NULL);
            ASSERT(strstr(out, "Credit:   Jane Doe\n") != NULL);
            ASSERT(strstr(out, "Credit:   Jane Doe <") == NULL);
            ASSERT(strstr(out, "Grant ID: abcdefabcdefabcd\n") != NULL);
            ASSERT(strstr(out, "Board:") == NULL);
            ASSERT(strstr(flat, "Signed-off-by: Jane Doe") != NULL);
            n = contrib_at("fleet.contrib.status", contrib_pending_doc,
                           widths[i], false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Z23 Contributor Apache-2.0 & DCO Agreement: NOT YET AGREED") != NULL);
            ASSERT(strstr(flat, contrib_pledge) != NULL);
            ASSERT(strstr(flat, "next: ") != NULL);
            ASSERT(strstr(flat, contrib_accept) != NULL);
            ASSERT(strstr(out, "Grant ID:") == NULL);
            ASSERT(strstr(out, "License:") == NULL);
            ASSERT(strstr(out, "Nothing was written yet.") == NULL);
        }
        ASSERT(strstr(out, "next: z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true\n") != NULL);
        PASS();
    }
    TEST("fleet.contrib.verify verified and tampered failure at 40 and 80") {
        char out[8192];
        char flat[8192];
        for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            size_t n = contrib_at("fleet.contrib.verify", contrib_verified,
                                  widths[i], false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Z23 Contributor Apache-2.0 & DCO Agreement: VERIFIED") != NULL);
            ASSERT(strstr(flat, "AGREED") == NULL);
            ASSERT(strstr(out, "Credit:   Jane Doe <jane@example.org>") != NULL);
            ASSERT(strstr(out, "Grant ID: 0123456789abcdef\n") != NULL);
            ASSERT(strstr(out, "Board:") == NULL);
            ASSERT(strstr(flat, "Signed-off-by: Jane Doe <jane@example.org>") != NULL);
            ASSERT(strstr(flat, "License-Grant: Apache-2.0") != NULL);
            ASSERT(contrib_grant_lines_ok(out, widths[i]));
            if (widths[i] >= 80) {
                ASSERT(strstr(out, "Trailers: Signed-off-by: Jane Doe <jane@example.org>\n"
                                   "          License-Grant: Apache-2.0\n") != NULL);
                ASSERT(strstr(flat, "zcl.contrib_license_grant.v1:0123456789abcdef") != NULL);
            }
            n = contrib_at("fleet.contrib.verify", contrib_tampered, widths[i],
                           false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, widths[i]));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Z23 Contributor Apache-2.0 & DCO Agreement: FAILED (GRANT_BAD_TEXT_HASH)") != NULL);
            ASSERT(strstr(flat, "Cannot verify the contributor license receipt.") != NULL);
            ASSERT(strstr(out, "Nothing was written yet.") == NULL);
        }
        ASSERT(strstr(out, "Z23 Contributor Apache-2.0 & DCO Agreement: FAILED (GRANT_BAD_TEXT_HASH)\n") != NULL);
        PASS();
    }
    TEST("contrib renderer sanitizes untrusted text and leaves other errors") {
        char out[8192];
        char flat[8192];
        const char *bad_name =
            "{\"schema\":\"zcl.result.v1\",\"command\":\"fleet.contrib.agree\","
            "\"ok\":false,\"error\":{\"code\":\"BAD_NAME\","
            "\"message\":\"Supply a name of 1 to 96 printable ASCII characters.\","
            "\"phase\":\"execute\"}}";
        const char *messy =
            "{\"schema\":\"zcl.result.v1\",\"ok\":false,\"error\":{"
            "\"code\":\"AGREE_REQUIRED\",\"message\":\"Read and explicitly accept the pledge.\","
            "\"facts\":{\"pledge\":\"line1\\nline2\\u001b[2Jkeep\","
            "\"next_command\":\"z23 fleet contrib agree --name=\\\"A\\u0001\\\" --accept_apache_2_0=true\"}}}";
        size_t n = contrib_at("fleet.contrib.agree", contrib_hostile, 40, true,
                              out, sizeof(out));
        ASSERT(contrib_screen_ok(out, n, 40));
        cr_collapse_ws(flat, sizeof(flat), out);
        ASSERT(strstr(flat, "Ann?[31m??? <a@b.c>") != NULL);
        ASSERT(strstr(out, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") != NULL);
        n = contrib_at("fleet.contrib.agree", messy, 40, false, out, sizeof(out));
        ASSERT(contrib_screen_ok(out, n, 40));
        cr_collapse_ws(flat, sizeof(flat), out);
        ASSERT(strstr(flat, "line1?line2?[2Jkeep") != NULL);
        ASSERT(strstr(flat, "z23 fleet contrib agree --name=\"A?\" --accept_apache_2_0=true") != NULL);
        struct zcl_cli_render_env quiet = cr_env(80, false);
        quiet.human = false;
        ASSERT(zcl_cli_render_doc(contrib_agreed, strlen(contrib_agreed),
                                  "fleet.contrib.agree", &quiet, out,
                                  sizeof(out)) == 0);
        {
            struct json_value root = {0};
            struct zcl_cli_render_env human = cr_env(80, false);
            bool parsed = json_read(&root, contrib_agreed, strlen(contrib_agreed));
            size_t declined = zcl_cli_render_contrib(&root, "ops.state", &human,
                                                    out, sizeof(out));
            json_free(&root);
            ASSERT(parsed);
            ASSERT(declined == 0u);
        }
        n = contrib_at("ops.state", contrib_agreed, 80, false, out, sizeof(out));
        ASSERT(n != 0u);
        ASSERT(strstr(out, "Z23 Contributor Apache-2.0") == NULL);
        n = contrib_at("fleet.contrib.agree", bad_name, 80, false, out,
                       sizeof(out));
        ASSERT(n != 0u);
        ASSERT(strstr(out, "error:") != NULL);
        ASSERT(strstr(out, "BAD_NAME") != NULL);
        ASSERT(strstr(out, "Nothing was written yet.") == NULL);
        PASS();
    }
    TEST("contrib receipt path longer than 767 bytes is kept") {
        const size_t qn = 800;
        char path[808];
        char doc[1200];
        char out[8192];
        size_t i;
        size_t qs = 0;
        int wrote;
        for (i = 0; i < qn; ++i)
            path[i] = 'q';
        memcpy(path + qn, "TAIL99", 7);
        wrote = snprintf(doc, sizeof(doc),
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
            "\"agreed\":true,\"name\":\"Ada\",\"email\":\"ada@ex.org\","
            "\"grant_sha256\":\"0123456789abcdef\","
            "\"receipt_path\":\"%s\"}}", path);
        ASSERT(wrote > 0 && (size_t)wrote < sizeof(doc));
        {
            size_t got = contrib_at("fleet.contrib.agree", doc, 40, false,
                                    out, sizeof(out));
            ASSERT(contrib_screen_ok(out, got, 40));
            ASSERT(strstr(out, "TAIL99") != NULL);
            for (const char *s = out; *s; ++s)
                if (*s == 'q')
                    ++qs;
            ASSERT(qs == qn);
        }
        PASS();
    }
    TEST("contrib License-Grant stays whole for a 15-character name at width 40") {
        const char *edge =
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{\"agreed\":true,"
            "\"name\":\"abcdefghijklmno\",\"email\":\"a@b.c\","
            "\"grant_sha256\":\"0123456789abcdef\","
            "\"signed_off_by\":\"Signed-off-by: abcdefghijklmno <a@b.c>\","
            "\"license_grant_trailer\":\"License-Grant: Apache-2.0 "
            "zcl.contrib_license_grant.v1:0123456789abcdef\"}}";
        char out[8192];
        size_t n = contrib_at("fleet.contrib.agree", edge, 40, false,
                              out, sizeof(out));
        ASSERT(contrib_screen_ok(out, n, 40));
        ASSERT(strstr(out, "Credit:   abcdefghijklmno <a@b.c>\n") != NULL);
        ASSERT(strstr(out, "\n          License-Grant: Apache-2.0\n") != NULL);
        ASSERT(strstr(out, "License-Grant:\n") == NULL);
        ASSERT(strstr(out, "\n          Apache-2.0") == NULL);
        ASSERT(contrib_grant_lines_ok(out, 40));
        PASS();
    } _test_next:;
    return failures;
}

#define HANDOFF_DOC(data) "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":" data "}"
#define HANDOFF_SHA "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define HANDOFF_PATH "test-tmp/a path that must remain whole at forty columns/" HANDOFF_SHA ".bundle"

static int test_bundle_handoff(void)
{
    static const struct {
        const char *command, *doc, *title, *fields[7];
    } cases[] = {
        {"dev.land.send", HANDOFF_DOC("{\"lane\":\"volunteer\",\"commit\":\"" HANDOFF_SHA
            "\",\"bundle\":\"" HANDOFF_PATH "\",\"bundle_sha256\":\"" HANDOFF_SHA
            "\",\"offer\":\"patch.offer\",\"license_grant\":\"verified\","
            "\"license_grant_auto_created\":true,\"ready\":\"READY volunteer\","
            "\"next_action\":\"Offer the bundle\"}"), "Z23 Patch Bundle Ready",
            {"Lane:     volunteer", "Commit:   " HANDOFF_SHA, "Bundle:   " HANDOFF_PATH,
             "Offer:    patch.offer", "License:  VERIFIED (auto-created)",
             "READY:    READY volunteer", "Next:     Offer the bundle"}},
        {"dev.land.send", HANDOFF_DOC("{\"bundle\":\"patch\",\"bundle_sha256\":\"" HANDOFF_SHA
            "\",\"license_grant\":\"verified\",\"license_grant_sha256\":\"" HANDOFF_SHA "\"}"),
            "Z23 Patch Bundle Ready", {"License:  VERIFIED (" HANDOFF_SHA ")"}},
        {"dev.land.send", HANDOFF_DOC("{\"bundle\":\"patch\",\"bundle_sha256\":\"" HANDOFF_SHA
            "\",\"license_grant\":\"missing\",\"license_grant_hint\":\"Attach a grant\"}"),
            "Z23 Patch Bundle Ready", {"License:  MISSING", "Hint:     Attach a grant"}},
        {"fleet.bundle.offer", HANDOFF_DOC("{\"root\":\"" HANDOFF_SHA "\",\"sha256\":\"" HANDOFF_SHA
            "\",\"size\":42,\"announced\":2}"), "Z23 Bundle Offered",
            {"Root:     " HANDOFF_SHA, "Size:     42 bytes", "SHA256:   " HANDOFF_SHA,
             "Announced: 2 (peers notified)", "Next:     z23 zcode package peers --root=" HANDOFF_SHA}},
        {"fleet.bundle.offer", HANDOFF_DOC("{\"root\":\"" HANDOFF_SHA "\",\"size\":42,\"announced\":0}"),
            "Z23 Bundle Offered", {"Announced: 0 (local only -- retry if needed)"}},
        {"fleet.bundle.fetch", HANDOFF_DOC("{\"out\":\"" HANDOFF_PATH "\",\"sha256\":\"" HANDOFF_SHA
            "\",\"size\":42,\"source\":\"board_post\",\"post_id\":\"" HANDOFF_SHA "\"}"),
            "Z23 Bundle Fetched", {"File:     " HANDOFF_PATH, "Size:     42 bytes",
                                  "SHA256:   " HANDOFF_SHA, "Source:   board_post (" HANDOFF_SHA ")"}},
        {"fleet.bundle.fetch", HANDOFF_DOC("{\"path\":\"" HANDOFF_PATH "\",\"sha256\":\"" HANDOFF_SHA
            "\",\"size\":42,\"source\":\"swarm\"}"),
            "Z23 Bundle Fetched", {"File:     " HANDOFF_PATH, "Source:   swarm"}},
        {"zcode.package.peers", HANDOFF_DOC("{\"served_count\":2,\"last_served_peer\":\"peer-1\","
            "\"last_served_at\":\"2026-12-05T12:00:00Z\",\"last_served_bytes\":42}"),
            "Z23 Bundle Pickup Status", {"Status:   SERVED (2x, full bundle serialized)\n",
                "Last by:  peer-1 at 2026-12-05T12:00:00Z (42 bytes)"}},
        {"zcode.package.peers", HANDOFF_DOC("{\"served_count\":0}"), "Z23 Bundle Pickup Status",
            {"Status:   WAITING FOR PICKUP (served_count=0)\n"}},
    };
    int failures = 0;
    TEST("bundle handoff renders complete ASCII fields at 40 and 80 columns") {
        char out[4096];
        for (int width = 40; width <= 80; width += 40) {
            for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
                size_t n = contrib_at(cases[i].command, cases[i].doc, width, true, out, sizeof(out));
                ASSERT(n > 0 && n == strlen(out) && cr_pure_ascii(out));
                ASSERT(strncmp(out, cases[i].title, strlen(cases[i].title)) == 0);
                for (size_t j = 0; j < 7u && cases[i].fields[j]; ++j)
                    ASSERT(strstr(out, cases[i].fields[j]) != NULL);
                ASSERT(contrib_at(cases[i].command, cases[i].doc, width, false, out, n) == 0);
                struct zcl_cli_render_env env = cr_env(width, false);
                env.human = false;
                ASSERT(zcl_cli_render_doc(cases[i].doc, strlen(cases[i].doc),
                                          cases[i].command, &env, out, sizeof(out)) == 0);
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_bundle_handoff_fallback(void)
{
    int failures = 0;
    TEST("bundle handoff declines unrecognized shapes") {
        static const struct { const char *command, *doc; } unknown[] = {
            {"dev.land.send", HANDOFF_DOC("{\"commit\":\"" HANDOFF_SHA "\"}")},
            {"fleet.bundle.offer", HANDOFF_DOC("{\"root\":false}")},
            {"fleet.bundle.offer", HANDOFF_DOC("{\"root\":\"a\"}")},
            {"fleet.bundle.fetch", HANDOFF_DOC("{\"state\":\"pending\",\"path\":\"patch\"}")},
            {"zcode.package.peers", HANDOFF_DOC("{\"peers\":[]}")},
            {"zcode.package.peers", HANDOFF_DOC("{\"served_count\":\"0\"}")},
            {"zcode.package.peers", HANDOFF_DOC("{\"served_count\":1}")},
            {"fleet.bundle.fetch", "{\"schema\":\"zcl.result.v1\",\"ok\":false}"},
        };
        char out[4096];
        for (size_t i = 0; i < sizeof(unknown) / sizeof(unknown[0]); ++i)
            ASSERT(contrib_at(unknown[i].command, unknown[i].doc, 40, false, out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_contrib_submission_cards(void)
{
    int failures = 0;
    static const struct { const char *command, *doc, *expected; } cases[] = {
        {"contrib.submit", HANDOFF_DOC("{\"dry_run\":true,\"transport\":\"inline_board_post\","
          "\"bundle_bytes\":12288,\"bundle_sha256\":\"" HANDOFF_SHA "\",\"grant_id\":\"" HANDOFF_SHA "\"}"),
          "PREVIEW"},
        {"fleet.contrib.watch", HANDOFF_DOC("{\"state\":\"landed\",\"room\":\"contrib\","
          "\"matches\":2,\"ref\":\"" HANDOFF_SHA "\",\"latest_reply\":{\"text\":\"landed\\u001b[31m\\u00e9\"},"
          "\"next\":\"z23 contrib watch --ref " HANDOFF_SHA "\"}"), "landed"},
    };
    TEST("contribution submit and watch fit ASCII terminals at 40 and 80 columns") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            for (size_t width = 40; width <= 80; width += 40) {
                char out[4096];
                size_t n = contrib_at(cases[i].command, cases[i].doc, width, false, out, sizeof(out));
                ASSERT(contrib_screen_ok(out, n, width));
                ASSERT(strstr(out, cases[i].expected));
                ASSERT(!strstr(out, "\"data\""));
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

#undef HANDOFF_PATH
#undef HANDOFF_SHA
#undef HANDOFF_DOC

static int test_contrib_github_cards(void)
{
    int failures = 0;
    const char *doc =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
        "\"agreed\":true,\"verified\":true,\"name\":\"Jane Doe\","
        "\"email\":\"jane@example.org\","
        "\"github\":\"markisyourfriend\","
        "\"grant_sha256\":\"0123456789abcdef\","
        "\"receipt_path\":\"contrib/apache2-grant.json\","
        "\"signed_off_by\":\"Signed-off-by: Jane Doe <jane@example.org>\","
        "\"co_authored_by_trailer\":\"Co-authored-by: Jane Doe <jane@example.org>\"}}";
    const char *submit =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{\"dry_run\":true,"
        "\"transport\":\"package_swarm\",\"bundle_bytes\":12289,"
        "\"bundle_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"grant_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"credit\":\"Jane Doe <jane@example.org> (github: @markisyourfriend)\"}}";
    TEST("contrib github, co-authored-by and handoff credit at 40 and 80") {
        char out[8192];
        char flat[8192];
        for (int width = 40; width <= 80; width += 40) {
            size_t n = contrib_at("fleet.contrib.agree", doc, width, false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, width));
            ASSERT(strstr(out, "github:   @markisyourfriend\n") != NULL);
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Co-authored-by: Jane Doe <jane@example.org>") != NULL);
            if (width == 80)
                ASSERT(strstr(out, "co_authored_by: Co-authored-by: Jane Doe"
                                   " <jane@example.org>\n") != NULL);
            n = contrib_at("fleet.contrib.status", doc, width, false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, width));
            ASSERT(strstr(out, "github:   @markisyourfriend\n") != NULL);
            n = contrib_at("fleet.contrib.verify", doc, width, false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, width));
            ASSERT(strstr(out, "github:   @markisyourfriend\n") != NULL);
            n = contrib_at("fleet.contrib.agree", contrib_required, width, false,
                           out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, width));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "--github=<handle>") != NULL);
            n = contrib_at("fleet.contrib.status", contrib_pending_doc, width, false,
                           out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, width));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "--github=<handle>") != NULL);
            if (width == 80)
                ASSERT(strstr(flat, "users.noreply.github.com") != NULL);
            n = contrib_at("fleet.contrib.submit", submit, width, false, out, sizeof(out));
            ASSERT(contrib_screen_ok(out, n, width));
            cr_collapse_ws(flat, sizeof(flat), out);
            ASSERT(strstr(flat, "Credit: Jane Doe <jane@example.org>"
                               " (github: @markisyourfriend)") != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* ── group entry ───────────────────────────────────────────────────── */

static int test_wallet_setup_cards(void)
{
    int failures = 0;
    const char *phrase = "abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const char *doc = "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":{"
        "\"datadir\":\"/fixture/long-name-for-a-new-wallet-setup\\u001b\","
        "\"first_shielded_address\":\"zsaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"encrypted_at_rest\":true,\"passphrase\":\"secret-fixture\"}}";
    TEST_CASE("wallet setup cards use printable ASCII at 40 and 80 columns") {
        char out[700];
        for (int width = 40; width <= 80; width += 40) {
            ASSERT(zcl_cli_render_wallet_words(phrase, width, out, sizeof(out)) > 0);
            ASSERT(cr_ascii_lines_within(out, (size_t)width));
            ASSERT(strstr(out, " 1. abandon") && strstr(out, "24. art"));
            struct zcl_cli_render_env env = cr_env(width, true);
            ASSERT(zcl_cli_render_doc(doc, strlen(doc), "core.wallet.setup",
                                      &env, out, sizeof(out)) > 0);
            ASSERT(cr_ascii_lines_within(out, (size_t)width));
            ASSERT(strstr(out, "Wallet encrypted and ready") && strstr(out, "zsaaaa") &&
                   strstr(out, "z23 start") && strstr(out, "z23 status") &&
                   strstr(out, "z23 core wallet backup now") &&
                   strstr(out, "The 24 words will never be shown again."));
            ASSERT(!strstr(out, "secret-fixture") && !strstr(out, "abandon"));
        }
    } TEST_END
    return failures;
}

/* ── zcl.chain_supply.v1 balance sheet card (cli_render_supply.c) ──── */

/* conservation_ok=true, both pools monitored, both roots present. The
 * zat arithmetic is self-consistent (subsidy - unclaimed = pool sum). */
static const char *const SUPPLY_VERIFIED_DOC =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"command\":\"core.chain.supply\","
    "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{"
    "\"height\":123456,"
    "\"bestblock\":\"00000c0f8dd1bbefe12c73e8a35a4b6f3c1d2b7f3a6e9f4f8b0f7a2c1e8c9b7d\","
    "\"sapling_root\":\"56e8f9a01234567890abcdef1234567890abcdef1234567890abcdef12345678\","
    "\"transactions\":2345,\"utxo_count\":12345,"
    "\"scheduled_subsidy_zat\":154320000000000,"
    "\"scheduled_subsidy_zcl\":\"1543200.00000000\","
    "\"transparent_zat\":100000000000000,\"transparent_zcl\":\"1000000.00000000\","
    "\"sprout_zat\":1200000000000,\"sprout_zcl\":\"12000.00000000\","
    "\"sprout_monitored\":true,"
    "\"sapling_zat\":1000000000000,\"sapling_zcl\":\"10000.00000000\","
    "\"sapling_monitored\":true,"
    "\"circulating_zat\":102320000000000,\"circulating_zcl\":\"1023200.00000000\","
    "\"unclaimed_and_burned_zat\":52000000000000,"
    "\"unclaimed_and_burned_zcl\":\"52000.00000000\","
    "\"overclaimed_zat\":0,\"overclaimed_zcl\":\"0.00000000\","
    "\"pools_monitored\":true,\"conservation_ok\":true,"
    "\"equation\":\"scheduled_subsidy_zat - unclaimed_and_burned_zat == "
    "transparent_zat + sprout_zat + sapling_zat\","
    "\"_page\":{\"total\":1,\"returned\":1}}}";

static const char SUPPLY_VERIFIED_WANT[] =
    "Supply Accounting (height 123456, conservation: VERIFIED)\n"
    "  bestblock: 00000c0f8dd1bbefe12c73e8a35a4b6f3c1d2b7f3a6e9f4f8b0f7a2c1e8c9b7d\n"
    "  sapling root: 56e8f9a01234567890abcdef1234567890abcdef1234567890abcdef12345678\n"
    "  Scheduled subsidy:   1543200.00000000 ZCL (154320000000000 zat)\n"
    "  Circulating supply:  1023200.00000000 ZCL (102320000000000 zat)\n"
    "  Transparent UTXOs:   1000000.00000000 ZCL (100000000000000 zat, 12345 UTXOs)\n"
    "  Sprout pool:         12000.00000000 ZCL (1200000000000 zat)\n"
    "  Sapling pool:        10000.00000000 ZCL (1000000000000 zat)\n"
    "  Unclaimed / burned:  52000.00000000 ZCL (52000000000000 zat)\n"
    "  Overclaimed:         0.00000000 ZCL (0 zat)\n";

static size_t supply_card(const char *doc, int width, bool ansi,
                          char *out, size_t cap)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    struct json_value root;
    size_t n;

    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = zcl_cli_render_supply(&root, &e, out, cap);
    json_free(&root);
    return n;
}

static int test_supply_card_verified(void)
{
    int failures = 0;
    char out[8192];
    char stripped[8192];
    size_t n;

    TEST("supply card renders the verified balance sheet, exact amounts") {
        n = supply_card(SUPPLY_VERIFIED_DOC, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, SUPPLY_VERIFIED_WANT);
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        /* every zatoshi present, no pagination noise */
        ASSERT(strstr(out, "(154320000000000 zat)") &&
               strstr(out, "12345 UTXOs)") && strstr(out, "(0 zat)"));
        ASSERT(strstr(out, "_page") == NULL && strstr(out, "total") == NULL);

        n = supply_card(SUPPLY_VERIFIED_DOC, 80, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mSupply Accounting\033[0m") != NULL);
        ASSERT(strstr(out, "\033[32mVERIFIED\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mbestblock:\033[0m") != NULL);
        strcpy(stripped, out);
        cr_strip_ansi(stripped);
        ASSERT_STR_EQ(stripped, SUPPLY_VERIFIED_WANT);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_dispatch(void)
{
    int failures = 0;
    char out[8192];
    char direct[8192];
    struct zcl_cli_render_env e = cr_env(80, false);
    struct zcl_cli_render_env machine = cr_env(80, false);
    size_t n;

    TEST("supply card reaches the card through zcl_cli_render_doc") {
        n = zcl_cli_render_doc(SUPPLY_VERIFIED_DOC, strlen(SUPPLY_VERIFIED_DOC),
                               "core.chain.supply", &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(supply_card(SUPPLY_VERIFIED_DOC, 80, false, direct,
                           sizeof(direct)) == n);
        ASSERT_STR_EQ(out, direct);

        machine.human = false;
        memset(out, 'Q', sizeof(out));
        n = zcl_cli_render_doc(SUPPLY_VERIFIED_DOC, strlen(SUPPLY_VERIFIED_DOC),
                               "core.chain.supply", &machine, out,
                               sizeof(out));
        ASSERT(n == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_wrap(void)
{
    int failures = 0;
    char out[8192];
    size_t n;

    TEST("supply card wraps exact amounts instead of truncating them") {
        n = supply_card(SUPPLY_VERIFIED_DOC, 60, false, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_ascii_lines_within(out, 60));
        ASSERT(strstr(out, "  Transparent UTXOs:   1000000.00000000 ZCL\n"
                           "                       (100000000000000 zat, "
                           "12345 UTXOs)\n") != NULL);
        ASSERT(strstr(out, "(1200000000000 zat)") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_unmonitored(void)
{
    int failures = 0;
    static const char doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
        "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{"
        "\"height\":130,"
        "\"bestblock\":\"00120f0f8dd1bbefe12c73e8a35a4b6f3c1d2b7f3a6e9f4f8b0f7a2c1e8c9b7d\","
        "\"transactions\":7,\"utxo_count\":300,"
        "\"scheduled_subsidy_zat\":162500000000,"
        "\"scheduled_subsidy_zcl\":\"1625.00000000\","
        "\"transparent_zat\":160000000000,\"transparent_zcl\":\"1600.00000000\","
        "\"sprout_zat\":0,\"sprout_zcl\":\"0.00000000\",\"sprout_monitored\":false,"
        "\"sapling_zat\":0,\"sapling_zcl\":\"0.00000000\","
        "\"sapling_monitored\":false,"
        "\"circulating_zat\":160000000000,\"circulating_zcl\":\"1600.00000000\","
        "\"unclaimed_and_burned_zat\":2500000000,"
        "\"unclaimed_and_burned_zcl\":\"25.00000000\","
        "\"overclaimed_zat\":0,\"overclaimed_zcl\":\"0.00000000\","
        "\"pools_monitored\":false,\"conservation_ok\":false}}";
    static const char want[] =
        "Supply Accounting (height 130, conservation: CHECK)\n"
        "  bestblock: 00120f0f8dd1bbefe12c73e8a35a4b6f3c1d2b7f3a6e9f4f8b0f7a2c1e8c9b7d\n"
        "  Scheduled subsidy:   1625.00000000 ZCL (162500000000 zat)\n"
        "  Circulating supply:  1600.00000000 ZCL (160000000000 zat)\n"
        "  Transparent UTXOs:   1600.00000000 ZCL (160000000000 zat, 300 UTXOs)\n"
        "  Sprout pool:         (unmonitored)\n"
        "  Sapling pool:        (unmonitored)\n"
        "  Unclaimed / burned:  25.00000000 ZCL (2500000000 zat)\n"
        "  Overclaimed:         0.00000000 ZCL (0 zat)\n";
    char out[8192];
    size_t n;

    TEST("supply card shows CHECK and (unmonitored) pools, no root line") {
        n = supply_card(doc, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(strstr(out, "sapling root") == NULL);

        n = supply_card(doc, 80, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[33mCHECK\033[0m") != NULL);
        ASSERT(strstr(out, "\033[32mVERIFIED\033[0m") == NULL);
        cr_strip_ansi(out);
        ASSERT_STR_EQ(out, want);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_audit(void)
{
    int failures = 0;
    static const char complete[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
        "\"command\":\"core.chain.supply\","
        "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{"
        "\"height\":123456,"
        "\"bestblock\":\"00000c0f8dd1bbefe12c73e8a35a4b6f3c1d2b7f3a6e9f4f8b0f7a2c1e8c9b7d\","
        "\"utxo_count\":12345,"
        "\"scheduled_subsidy_zat\":154320000000000,"
        "\"scheduled_subsidy_zcl\":\"1543200.00000000\","
        "\"transparent_zat\":100000000000000,\"transparent_zcl\":\"1000000.00000000\","
        "\"sprout_zat\":1200000000000,\"sprout_zcl\":\"12000.00000000\","
        "\"sprout_monitored\":true,"
        "\"sapling_zat\":1000000000000,\"sapling_zcl\":\"10000.00000000\","
        "\"sapling_monitored\":true,"
        "\"circulating_zat\":102320000000000,\"circulating_zcl\":\"1023200.00000000\","
        "\"unclaimed_and_burned_zat\":52000000000000,"
        "\"unclaimed_and_burned_zcl\":\"52000.00000000\","
        "\"overclaimed_zat\":0,\"overclaimed_zcl\":\"0.00000000\","
        "\"conservation_ok\":true,"
        "\"block_audit\":{\"blocks_audited\":130,\"blocks_missing\":2,"
        "\"coinbase_minted_zat\":154320000000000,"
        "\"coinbase_minted_zcl\":\"1543200.00000000\","
        "\"under_subsidy_blocks\":1,\"under_subsidy_zat\":5000000000,"
        "\"under_subsidy_zcl\":\"50.00000000\","
        "\"burned_unspendable_zat\":3000000000,"
        "\"burned_unspendable_zcl\":\"30.00000000\","
        "\"op_return_outputs\":7,\"op_return_nonzero_outputs\":1,"
        "\"exact_provenance_complete\":true,"
        "\"unclaimed_coinbase_zat\":2000000000,"
        "\"unclaimed_coinbase_zcl\":\"20.00000000\","
        "\"residual_zat\":0}}}";
    static const char audit_want[] =
        "\nProvenance Audit\n"
        "  blocks audited:      130 (2 missing), exact provenance: complete\n"
        "  unclaimed coinbase:  20.00000000 ZCL (2000000000 zat)\n"
        "  under subsidy:       1 blocks (50.00000000 ZCL)\n"
        "  burned unspendable:  30.00000000 ZCL (3000000000 zat)\n"
        "  op_return nonzero:   1 outputs\n"
        "  residual:            0 zat";
    char out[8192];
    size_t n;

    TEST("supply card renders the full block audit provenance") {
        n = supply_card(complete, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(strstr(out, audit_want) != NULL);
        ASSERT(strstr(out, "unclaimed coinbase:  20.00000000 ZCL"
                           " (2000000000 zat)") != NULL);
        ASSERT(strstr(out, "residual:            0 zat") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_audit_partial(void)
{
    int failures = 0;
    static const char incomplete[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
        "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{"
        "\"height\":9,\"utxo_count\":1,"
        "\"scheduled_subsidy_zat\":0,\"scheduled_subsidy_zcl\":\"0.00000000\","
        "\"transparent_zat\":0,\"transparent_zcl\":\"0.00000000\","
        "\"sprout_zat\":0,\"sprout_zcl\":\"0.00000000\",\"sprout_monitored\":true,"
        "\"sapling_zat\":0,\"sapling_zcl\":\"0.00000000\",\"sapling_monitored\":true,"
        "\"circulating_zat\":0,\"circulating_zcl\":\"0.00000000\","
        "\"unclaimed_and_burned_zat\":0,\"unclaimed_and_burned_zcl\":\"0.00000000\","
        "\"overclaimed_zat\":0,\"overclaimed_zcl\":\"0.00000000\","
        "\"conservation_ok\":true,"
        "\"block_audit\":{\"blocks_audited\":40,\"blocks_missing\":3,"
        "\"under_subsidy_blocks\":0,\"under_subsidy_zat\":0,"
        "\"under_subsidy_zcl\":\"0.00000000\","
        "\"burned_unspendable_zat\":0,\"burned_unspendable_zcl\":\"0.00000000\","
        "\"op_return_outputs\":0,\"op_return_nonzero_outputs\":0,"
        "\"exact_provenance_complete\":false}}}";
    char out[8192];
    size_t n;

    TEST("incomplete provenance hides coinbase and residual rows") {
        n = supply_card(incomplete, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "exact provenance: incomplete") != NULL);
        ASSERT(strstr(out, "unclaimed coinbase") == NULL);
        ASSERT(strstr(out, "residual") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Supply Accounting Phase 3: audited span + sentinel pinpoints ──── */

/* Shared balance prefix for the Phase 3 fixtures: a conserved 707100-tip
 * snapshot (subsidy - unclaimed/burned == transparent + sprout + sapling).
 * The block_audit below covers only heights 707000..707100, so it can
 * never claim exact provenance. */
static const char SUPPLY_RANGE_HEAD[] =
    "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
    "\"command\":\"core.chain.supply\","
    "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{"
    "\"height\":707100,\"utxo_count\":12345,"
    "\"scheduled_subsidy_zat\":10000250000000,"
    "\"scheduled_subsidy_zcl\":\"100002.50000000\","
    "\"transparent_zat\":9999000000000,\"transparent_zcl\":\"99990.00000000\","
    "\"sprout_zat\":1200000000,\"sprout_zcl\":\"120.00000000\","
    "\"sprout_monitored\":true,"
    "\"sapling_zat\":1000000000,\"sapling_zcl\":\"100.00000000\","
    "\"sapling_monitored\":true,"
    "\"circulating_zat\":10000200000000,"
    "\"circulating_zcl\":\"100002.00000000\","
    "\"unclaimed_and_burned_zat\":50000000,"
    "\"unclaimed_and_burned_zcl\":\"0.50000000\","
    "\"overclaimed_zat\":0,\"overclaimed_zcl\":\"0.00000000\","
    "\"conservation_ok\":true,";

/* Pre-Phase 3 block_audit core: the legacy keys only. */
static const char SUPPLY_AUDIT_CORE[] =
    "\"block_audit\":{\"blocks_audited\":101,\"blocks_missing\":0,"
    "\"under_subsidy_blocks\":3,\"under_subsidy_zat\":120000000,"
    "\"under_subsidy_zcl\":\"1.20000000\","
    "\"burned_unspendable_zat\":30000000,"
    "\"burned_unspendable_zcl\":\"0.30000000\","
    "\"op_return_outputs\":7,\"op_return_nonzero_outputs\":1,";

static const char SUPPLY_AUDIT_END[] =
    "\"exact_provenance_complete\":false}}}";

/* Phase 3 keys exactly as supply_push_block_audit emits them for a
 * partial range: both span endpoints, the largest single-block
 * under-subsidy shortfall and the earliest burn. */
static const char SUPPLY_AUDIT_RANGE_KEYS[] =
    "\"audit_start_height\":707000,\"audit_end_height\":707100,"
    "\"max_shortfall_height\":707042,"
    "\"max_shortfall_zat\":50000000,\"max_shortfall_zcl\":\"0.50000000\","
    "\"first_burn_height\":707055,";

/* Hand-written or half-upgraded replies: one span endpoint only, and
 * both sentinel heights still at -1. */
static const char SUPPLY_AUDIT_SENTINEL_KEYS[] =
    "\"audit_start_height\":707000,"
    "\"max_shortfall_height\":-1,\"first_burn_height\":-1,";

static int test_supply_card_audit_range(void)
{
    int failures = 0;
    char range_doc[2048];
    char legacy_doc[2048];
    char sentinel_doc[2048];
    char plain[8192];
    char out[8192];
    int len;
    size_t n;

    len = snprintf(range_doc, sizeof(range_doc), "%s%s%s%s",
                   SUPPLY_RANGE_HEAD, SUPPLY_AUDIT_CORE,
                   SUPPLY_AUDIT_RANGE_KEYS, SUPPLY_AUDIT_END);
    ASSERT(len > 0 && (size_t)len < sizeof(range_doc));
    len = snprintf(legacy_doc, sizeof(legacy_doc), "%s%s%s",
                   SUPPLY_RANGE_HEAD, SUPPLY_AUDIT_CORE, SUPPLY_AUDIT_END);
    ASSERT(len > 0 && (size_t)len < sizeof(legacy_doc));
    len = snprintf(sentinel_doc, sizeof(sentinel_doc), "%s%s%s%s",
                   SUPPLY_RANGE_HEAD, SUPPLY_AUDIT_CORE,
                   SUPPLY_AUDIT_SENTINEL_KEYS, SUPPLY_AUDIT_END);
    ASSERT(len > 0 && (size_t)len < sizeof(sentinel_doc));

    TEST("partial range audit renders span, max shortfall, first burn") {
        static const char want[] =
            "\nProvenance Audit\n"
            "  blocks audited:      101 (0 missing), exact provenance: incomplete\n"
            "  audit range:         707000..707100\n"
            "  under subsidy:       3 blocks (1.20000000 ZCL)\n"
            "  max shortfall:       0.50000000 ZCL (50000000 zat @ h=707042)\n"
            "  burned unspendable:  0.30000000 ZCL (30000000 zat)\n"
            "  first burn height:   707055\n"
            "  op_return nonzero:   1 outputs\n";
        n = supply_card(range_doc, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        /* the audit is the final section: its rows are the output tail */
        ASSERT(n >= sizeof(want) - 1u);
        ASSERT(strcmp(out + n - (sizeof(want) - 1u), want) == 0);
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(strstr(out, "exact provenance: incomplete") != NULL);

        n = supply_card(range_doc, 80, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mProvenance Audit\033[0m") != NULL);
        snprintf(plain, sizeof(plain), "%s", out);
        cr_strip_ansi(plain);
        n = supply_card(range_doc, 80, false, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_STR_EQ(plain, out);
        PASS();
    }
    TEST("legacy audit without Phase 3 keys renders the old rows only") {
        n = supply_card(legacy_doc, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "blocks audited:") != NULL);
        ASSERT(strstr(out, "under subsidy:       3 blocks") != NULL);
        ASSERT(strstr(out, "burned unspendable:  0.30000000 ZCL") != NULL);
        ASSERT(strstr(out, "audit range") == NULL);
        ASSERT(strstr(out, "max shortfall") == NULL);
        ASSERT(strstr(out, "first burn height") == NULL);
        ASSERT(strstr(out, "h=") == NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    }
    TEST("negative sentinels and a lone endpoint print nothing new") {
        n = supply_card(legacy_doc, 80, false, plain, sizeof(plain));
        ASSERT(n > 0 && n == strlen(plain));
        n = supply_card(sentinel_doc, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, plain);
        ASSERT(strstr(out, "-1") == NULL);
        ASSERT(strstr(out, "audit range") == NULL);
        ASSERT(strstr(out, "max shortfall") == NULL);
        ASSERT(strstr(out, "first burn height") == NULL);
        PASS();
    }
    TEST("narrow width wraps the max shortfall row at the value column") {
        static const char wrapped[] =
            "  max shortfall:       0.50000000 ZCL\n"
            "                       (50000000 zat @ h=707042)\n";
        n = supply_card(range_doc, 60, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, wrapped) != NULL);
        ASSERT(strstr(out, "  max shortfall:       0.50000000 ZCL "
                           "(50000000 zat @ h=707042)\n") == NULL);
        /* the wrapped pair respects the width; the short span and burn
         * pin rows stay whole single lines */
        ASSERT(cr_max_line_width(wrapped) <= 60);
        ASSERT(strstr(out, "  audit range:         707000..707100\n") != NULL);
        ASSERT(strstr(out, "  first burn height:   707055\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_mode_and_missing_note(void)
{
    int failures = 0;
    static const char doc[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
        "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{"
        "\"height\":3346537,"
        "\"bestblock\":\"0000009267de\","
        "\"sprout_root\":\"112233445566\","
        "\"sapling_root\":\"4eb9a79b0605\","
        "\"utxo_count\":1341045,"
        "\"scheduled_subsidy_zat\":1052480742187500,"
        "\"scheduled_subsidy_zcl\":\"10524807.42187500\","
        "\"transparent_zat\":1047357437420702,"
        "\"transparent_zcl\":\"10473574.37420702\","
        "\"sprout_monitored\":true,\"sprout_zat\":0,\"sprout_zcl\":\"0.00000000\","
        "\"sapling_monitored\":true,\"sapling_zat\":0,\"sapling_zcl\":\"0.00000000\","
        "\"circulating_zat\":1047357437420702,"
        "\"circulating_zcl\":\"10473574.37420702\","
        "\"unclaimed_and_burned_zat\":5123304766798,"
        "\"unclaimed_and_burned_zcl\":\"51233.04766798\","
        "\"overclaimed_zat\":0,\"overclaimed_zcl\":\"0.00000000\","
        "\"pools_monitored\":true,\"conservation_ok\":true,"
        "\"conservation_mode\":\"partial_audit\","
        "\"block_audit\":{\"blocks_audited\":0,\"blocks_missing\":101,"
        "\"exact_provenance_complete\":false,"
        "\"bodies_missing\":true,"
        "\"bodies_missing_note\":\"local node lacks block bodies\","
        "\"under_subsidy_blocks\":0,\"under_subsidy_zat\":0,"
        "\"under_subsidy_zcl\":\"0.00000000\","
        "\"burned_unspendable_zat\":0,\"burned_unspendable_zcl\":\"0.00000000\","
        "\"op_return_nonzero_outputs\":0}}}";
    char out[8192];

    TEST("supply card renders conservation_mode, sprout_root, and bodies_missing_note") {
        size_t n = supply_card(doc, 100, false, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "conservation: VERIFIED (partial_audit))\n") != NULL);
        ASSERT(strstr(out, "  sprout root: 112233445566\n") != NULL);
        ASSERT(strstr(out, "  bodies note:         local node lacks block bodies\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_supply_card_refusals(void)
{
    int failures = 0;
    static const char wrong[] =
        "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
        "\"data_schema\":\"zcl.chain_tip.v1\",\"data\":{\"height\":1}}";
    char out[8192];
    char small[16];
    struct json_value root;
    size_t n;

    TEST("machines, wrong shapes, nulls and a tiny buffer return 0") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);

        machine.human = false;
        ASSERT(zcl_cli_render_supply(NULL, &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_supply(NULL, NULL, out, sizeof(out)) == 0);
        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, SUPPLY_VERIFIED_DOC,
                         strlen(SUPPLY_VERIFIED_DOC)));
        ASSERT(zcl_cli_render_supply(&root, &machine, out, sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_supply(&root, &e, NULL, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_supply(&root, &e, out, 0) == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(out, 'Q', sizeof(out));
        ASSERT(json_read(&root, wrong, strlen(wrong)));
        n = zcl_cli_render_supply(&root, &e, out, sizeof(out));
        ASSERT(n == 0);
        ASSERT(out[0] == 'Q');
        json_free(&root);

        memset(small, 'X', sizeof(small));
        ASSERT(json_read(&root, SUPPLY_VERIFIED_DOC,
                         strlen(SUPPLY_VERIFIED_DOC)));
        n = zcl_cli_render_supply(&root, &e, small, sizeof(small));
        ASSERT(n == 0);
        /* A refused render still leaves a usable NUL-terminated buffer
         * (vsnprintf may have written display bytes within cap). */
        ASSERT(small[0] == '\0');
        ASSERT(strlen(small) < sizeof(small));
        json_free(&root);
        PASS();
    } _test_next:;
    return failures;
}

/* ── zcl.blockers.v1 human card (cli_render_status.c) ──────────────── */

/* Envelope around one zcl.blockers.v1 data object. */
#define BLOCKERS_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.sync.blockers\"," \
    "\"ok\":true,\"data_schema\":\"zcl.blockers.v1\",\"data\":{" data "}}"

static const char BLOCKERS_NONE_DOC[] =
    BLOCKERS_DOC("\"blockers\":[],\"active_count\":0,"
                 "\"escape_dispatched_total\":0,\"rate_limit_ms\":250,"
                 "\"execution_locus\":\"target_node\"");

/* Two optional-service notices (explorer, naming): the core partition is
 * zero and both reasons carry trim-relevant padding. */
static const char BLOCKERS_OPTIONAL_DOC[] =
    BLOCKERS_DOC("\"blockers\":["
                 "{\"id\":\"explorer.index_lag\",\"owner\":\"explorer\","
                 "\"class\":\"dependency\",\"age_us\":1680000000,"
                 "\"reason\":\"Explorer room has not finished its initial "
                 "index build.\"},"
                 "{\"id\":\"naming.name_scan\",\"owner\":\"naming\","
                 "\"class\":\"resource\",\"age_us\":7200000000,"
                 "\"reason\":\"  Name history scan is waiting for spare disk "
                 "I/O.  \"}],"
                 "\"active_count\":2,\"escape_dispatched_total\":4,"
                 "\"rate_limit_ms\":250,\"execution_locus\":\"target_node\"");

/* One core blocker (hostile control byte in the reason) plus the explorer
 * notice from the optional fixture. */
static const char BLOCKERS_MIXED_DOC[] =
    BLOCKERS_DOC("\"blockers\":["
                 "{\"id\":\"headers_download_gap\",\"owner\":\"net\","
                 "\"class\":\"resource\",\"age_us\":300000000,"
                 "\"reason\":\"Peer set is \\u001b[31mbehind; waiting for "
                 "headers.\"},"
                 "{\"id\":\"explorer.index_lag\",\"owner\":\"explorer\","
                 "\"class\":\"dependency\",\"age_us\":1680000000,"
                 "\"reason\":\"Explorer room has not finished its initial "
                 "index build.\"}],"
                 "\"active_count\":2");

static size_t blockers_card(const char *doc, int width, bool ansi,
                            char *out, size_t cap)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    struct json_value root;
    size_t n;

    if (!json_read(&root, doc, strlen(doc)))
        return 0;
    n = zcl_cli_render_blockers(&root, &e, out, cap);
    json_free(&root);
    return n;
}

static int test_blockers_card_none(void)
{
    int failures = 0;
    char out[1024];
    TEST("blockers card: none active is three calm lines") {
        size_t n = blockers_card(BLOCKERS_NONE_DOC, 80, false, out,
                                 sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "Node blockers: none active\n"
                           "Core chain sync and services are clear.\n"
                           "next: z23 status\n");
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));
        ASSERT(strstr(out, "explain") == NULL);

        n = blockers_card(BLOCKERS_NONE_DOC, 80, true, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mNode blockers: none active\033[0m\n")
               != NULL);
        cr_strip_ansi(out);
        ASSERT(strstr(out, "Core chain sync and services are clear.\n")
               != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_blockers_card_optional(void)
{
    int failures = 0;
    char out[2048];
    TEST("blockers card: optional-only notices keep the core clear") {
        size_t n = blockers_card(BLOCKERS_OPTIONAL_DOC, 80, false, out,
                                 sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Node blockers (2 active: 0 core, 2 optional)\n")
               != NULL);
        ASSERT(strstr(out, "Core chain sync is clear; only optional services "
                           "have notices.\n") != NULL);
        ASSERT(strstr(out, "  [optional] explorer.index_lag (dependency, "
                           "28m)\n") != NULL);
        ASSERT(strstr(out, "    Explorer room has not finished its initial "
                           "index build.\n") != NULL);
        ASSERT(strstr(out, "  [optional] naming.name_scan (resource, 2h)\n")
               != NULL);
        ASSERT(strstr(out, "    Name history scan is waiting for spare disk "
                           "I/O.\n") != NULL);
        ASSERT(strstr(out, "next: z23 explain blockers\n") != NULL);
        ASSERT(strstr(out, "[core]") == NULL);
        ASSERT(strstr(out, "\"blockers\"") == NULL);
        ASSERT(strstr(out, "  \n") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));

        n = blockers_card(BLOCKERS_OPTIONAL_DOC, 40, false, out,
                          sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "  [optional] explorer.index_lag\n") != NULL);
        ASSERT(strstr(out, "(dependency, 28m)") != NULL);
        ASSERT(strstr(out, "    Explorer room has not finished its\n")
               != NULL);
        ASSERT(strstr(out, "initial index build.\n") != NULL);
        /* The wide row wraps at the last space inside 40 columns; the
         * collapsed text still carries it word for word. */
        char flat[2048];
        cr_collapse_ws(flat, sizeof(flat), out);
        ASSERT(strstr(flat, "[optional] naming.name_scan (resource, 2h)")
               != NULL);
        ASSERT(strstr(out, "spare disk I/O.\n") != NULL);
        ASSERT(strstr(out, "next: z23 explain blockers\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_blockers_card_mixed(void)
{
    int failures = 0;
    char out[2048];
    TEST("blockers card: core and optional rows partition honestly") {
        size_t n = blockers_card(BLOCKERS_MIXED_DOC, 80, false, out,
                                 sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Node blockers (2 active: 1 core, 1 optional)\n")
               != NULL);
        ASSERT(strstr(out, "Core chain or node health needs attention.\n")
               != NULL);
        ASSERT(strstr(out, "  [core] headers_download_gap (resource, 5m)\n")
               != NULL);
        ASSERT(strstr(out, "    Peer set is ?[31mbehind; waiting for "
                           "headers.\n") != NULL);
        ASSERT(strstr(out, "  [optional] explorer.index_lag (dependency, "
                           "28m)\n") != NULL);
        ASSERT(strstr(out, "next: z23 explain blockers\n") != NULL);
        ASSERT(!cr_has_esc(out));
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));

        n = blockers_card(BLOCKERS_MIXED_DOC, 40, false, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "  [core] headers_download_gap") != NULL);
        char flat[2048];
        cr_collapse_ws(flat, sizeof(flat), out);
        ASSERT(strstr(flat, "[core] headers_download_gap (resource, 5m)")
               != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_blockers_card_ages(void)
{
    int failures = 0;
    TEST("blockers card: age_us renders <1s, s, m, h, d, or nothing") {
        static const char doc[] =
            BLOCKERS_DOC("\"blockers\":["
                "{\"id\":\"age_fresh\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":500000,\"reason\":\"r\"},"
                "{\"id\":\"age_seconds\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":59000000,\"reason\":\"r\"},"
                "{\"id\":\"age_minutes\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":1680000000,\"reason\":\"r\"},"
                "{\"id\":\"age_hours\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":8280000000,\"reason\":\"r\"},"
                "{\"id\":\"age_days\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":172800000000,\"reason\":\"r\"},"
                "{\"id\":\"age_unknown\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"reason\":\"r\"},"
                "{\"id\":\"age_negative\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":-5,\"reason\":\"r\"}],"
                "\"active_count\":7");
        char out[2048];
        size_t n = blockers_card(doc, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Node blockers (7 active: 7 core, 0 optional)\n")
               != NULL);
        ASSERT(strstr(out, "  [core] age_fresh (transient, <1s)\n") != NULL);
        ASSERT(strstr(out, "  [core] age_seconds (transient, 59s)\n")
               != NULL);
        ASSERT(strstr(out, "  [core] age_minutes (transient, 28m)\n")
               != NULL);
        ASSERT(strstr(out, "  [core] age_hours (transient, 2h)\n") != NULL);
        ASSERT(strstr(out, "  [core] age_days (transient, 2d)\n") != NULL);
        ASSERT(strstr(out, "  [core] age_unknown (transient)\n") != NULL);
        ASSERT(strstr(out, "  [core] age_negative (transient)\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    } _test_next:;
    return failures;
}

static int test_blockers_card_more(void)
{
    int failures = 0;
    TEST("blockers card: eight rows, then the --json more footer") {
        char doc[3072];
        size_t len = (size_t)snprintf(doc, sizeof(doc),
            "{\"schema\":\"zcl.result.v1\",\"command\":\"core.sync.blockers\","
            "\"ok\":true,\"data_schema\":\"zcl.blockers.v1\",\"data\":{"
            "\"blockers\":[");
        for (int i = 0; i < 10; i++)
            len += (size_t)snprintf(doc + len, sizeof(doc) - len,
                "%s{\"id\":\"stall_%c\",\"owner\":\"net\","
                "\"class\":\"transient\",\"age_us\":%d,\"reason\":\"waiting\"}",
                i ? "," : "", 'a' + i, 1000000 + i);
        len += (size_t)snprintf(doc + len, sizeof(doc) - len,
                                "],\"active_count\":10}}");
        ASSERT(len > 0 && len < sizeof(doc));
        char out[4096];
        size_t n = blockers_card(doc, 80, false, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Node blockers (10 active: 10 core, 0 optional)\n")
               != NULL);
        ASSERT(strstr(out, "  [core] stall_h (transient, 1s)\n") != NULL);
        ASSERT(strstr(out, "  ... and 2 more (run z23 core sync blockers "
                           "--json)\n") != NULL);
        ASSERT(strstr(out, "stall_i") == NULL);
        ASSERT(strstr(out, "stall_j") == NULL);
        ASSERT(strstr(out, "next: z23 explain blockers\n") != NULL);
        ASSERT(cr_ascii_lines_within(out, 80));

        /* blockers_omitted counts rows the registry list itself dropped. */
        static const char omitted[] =
            BLOCKERS_DOC("\"blockers\":["
                "{\"id\":\"stall_a\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":1000000,\"reason\":\"waiting\"},"
                "{\"id\":\"stall_b\",\"owner\":\"net\",\"class\":"
                "\"transient\",\"age_us\":1000000,\"reason\":\"waiting\"}],"
                "\"active_count\":5,\"blockers_omitted\":3");
        n = blockers_card(omitted, 80, false, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "  [core] stall_b (transient, 1s)\n") != NULL);
        ASSERT(strstr(out, "  ... and 3 more (run z23 core sync blockers "
                           "--json)\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_blockers_card_refusals(void)
{
    int failures = 0;
    char out[512];
    TEST("blockers card declines machines, other shapes and short buffers") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        struct json_value root;
        ASSERT(json_read(&root, BLOCKERS_NONE_DOC, strlen(BLOCKERS_NONE_DOC)));
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_blockers(&root, &machine, out, sizeof(out))
               == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_blockers(NULL, &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_blockers(&root, &e, NULL, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_blockers(&root, &e, out, 0) == 0);
        ASSERT(zcl_cli_render_blockers(&root, &e, out, 16) == 0);
        ASSERT(out[0] == '\0' && strlen(out) < sizeof(out));
        json_free(&root);

        static const char *const wrong[] = {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.chain_tip.v1\",\"data\":{\"height\":1}}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.blockers.v1\",\"data\":[]}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.blockers.v1\"}",
        };
        for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
            ASSERT(json_read(&root, wrong[i], strlen(wrong[i])));
            memset(out, 'Q', sizeof(out));
            ASSERT(zcl_cli_render_blockers(&root, &e, out, sizeof(out))
                   == 0);
            ASSERT(out[0] == 'Q');
            json_free(&root);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_blockers_card_dispatch(void)
{
    int failures = 0;
    char out[2048];
    char direct[2048];
    TEST("blockers card renders through zcl_cli_render_doc for a human only") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        size_t n = zcl_cli_render_doc(BLOCKERS_OPTIONAL_DOC,
                                      strlen(BLOCKERS_OPTIONAL_DOC),
                                      "core.sync.blockers", &e, out,
                                      sizeof(out));
        ASSERT(n > 0 && n == strlen(out) && out[0] != '{');
        ASSERT(blockers_card(BLOCKERS_OPTIONAL_DOC, 80, false, direct,
                             sizeof(direct)) == n);
        ASSERT_STR_EQ(out, direct);
        ASSERT(strstr(out, "Node blockers (2 active: 0 core, 2 optional)")
               != NULL);
        ASSERT(strstr(out, "\"data_schema\"") == NULL);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(BLOCKERS_OPTIONAL_DOC,
                                  strlen(BLOCKERS_OPTIONAL_DOC),
                                  "core.sync.blockers", &machine, out,
                                  sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

#undef BLOCKERS_DOC

/* ── zcl.sync_status.v1 human card (cli_render_status.c) ───────────── */

/* Envelope around one zcl.sync_status.v1 data object. */
#define SYNC_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.sync.status\"," \
    "\"ok\":true,\"data_schema\":\"zcl.sync_status.v1\",\"data\":{" data "}}"

/* The at-tip reply a healthy node gives: clean integrity, no replay,
 * and all the machine telemetry (state_id, last_check_unix, _page)
 * present so the test proves none of it reaches the human card. */
static const char SYNC_AT_TIP_DOC[] = SYNC_DOC(
    "\"state\":\"at_tip\",\"state_id\":5,"
    "\"utxo_replay_active\":false,\"utxo_replay_height\":0,"
    "\"block_index_integrity\":{\"verdict\":\"ok\",\"action\":\"none\","
    "\"degraded\":false,\"unsafe_override\":false,"
    "\"last_check_unix\":1796763023},"
    "\"_page\":{\"view\":\"normal\",\"total_fields\":5,\"included\":5,"
    "\"truncated\":false}");

/* Mid-IBD with the UTXO replay running: the phase must be plain English
 * and the replay row must carry the height. */
static const char SYNC_REPLAY_DOC[] = SYNC_DOC(
    "\"state\":\"blocks_download\",\"state_id\":3,"
    "\"utxo_replay_active\":true,\"utxo_replay_height\":123456,"
    "\"block_index_integrity\":{\"verdict\":\"ok\",\"action\":\"none\","
    "\"degraded\":false,\"unsafe_override\":false,"
    "\"last_check_unix\":1796763023}");

/* At tip but the block index needs reconcile: the headline must name the
 * degradation and the next line must point at the blockers card. */
static const char SYNC_DEGRADED_DOC[] = SYNC_DOC(
    "\"state\":\"at_tip\",\"state_id\":5,"
    "\"utxo_replay_active\":false,\"utxo_replay_height\":0,"
    "\"block_index_integrity\":{\"verdict\":\"hash_mismatch\","
    "\"action\":\"reconcile_required\",\"degraded\":true,"
    "\"unsafe_override\":false,\"last_check_unix\":1796763023,"
    "\"reason\":\"Block index hash does not match its sidecar after a "
    "hard shutdown; reconcile required before trusting the tip.\"}");

/* An operator forced past a failed integrity check: the same degraded
 * contract, flagged through unsafe_override alone. */
static const char SYNC_UNSAFE_DOC[] = SYNC_DOC(
    "\"state\":\"headers_download\",\"state_id\":2,"
    "\"utxo_replay_active\":false,\"utxo_replay_height\":0,"
    "\"block_index_integrity\":{\"verdict\":\"tip_height_mismatch\","
    "\"action\":\"override\",\"degraded\":false,"
    "\"unsafe_override\":true,\"last_check_unix\":1796763023,"
    "\"reason\":\"Tip height forced past mismatch by operator override.\"}");

/* Render doc through the sync status card into out; false when the card
 * refuses (machine output, wrong shape, or a short buffer). */
static bool sync_card_try(const char *doc, int width, bool ansi,
                          char *out, size_t cap, size_t *len)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    struct json_value root;
    *len = 0;
    if (json_read(&root, doc, strlen(doc))) {
        *len = zcl_cli_render_sync_status(&root, &e, out, cap);
        json_free(&root);
    }
    return *len > 0;
}

static int test_sync_status_card_at_tip(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("sync status card: at tip is three calm lines, no telemetry") {
        ASSERT(sync_card_try(SYNC_AT_TIP_DOC, 80, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "Chain sync: caught up (at tip)\n"
                           "  integrity  ok\n"
                           "next: z23 status\n");
        ASSERT(strstr(out, "state_id") == NULL);
        ASSERT(strstr(out, "last_check_unix") == NULL);
        ASSERT(strstr(out, "1796763023") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(strstr(out, "replay") == NULL);
        ASSERT(strstr(out, "utxo_replay") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));

        ASSERT(sync_card_try(SYNC_AT_TIP_DOC, 40, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "Chain sync: caught up (at tip)\n") != NULL);
        ASSERT(strstr(out, "  integrity  ok\n") != NULL);

        ASSERT(sync_card_try(SYNC_AT_TIP_DOC, 80, true, out,
                             sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mChain sync: caught up (at tip)\033[0m\n")
               != NULL);
        cr_strip_ansi(out);
        ASSERT(strstr(out, "next: z23 status\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_sync_status_card_syncing(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("sync status card: syncing shows the phase and the live replay") {
        ASSERT(sync_card_try(SYNC_REPLAY_DOC, 80, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "Chain sync: syncing blocks\n"
                           "  integrity  ok\n"
                           "  replay     active at height 123456\n"
                           "next: z23 core sync blockers\n");
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(strstr(out, "state_id") == NULL);

        ASSERT(sync_card_try(SYNC_REPLAY_DOC, 40, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "  replay     active at height 123456\n")
               != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_sync_status_card_degraded(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("sync status card: degradation is named and points at blockers") {
        ASSERT(sync_card_try(SYNC_DEGRADED_DOC, 80, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Chain sync: at tip (integrity degraded)\n")
               != NULL);
        ASSERT(strstr(out, "  integrity  hash_mismatch (reconcile_required, "
                           "degraded)\n") != NULL);
        ASSERT(strstr(out, "    Block index hash does not match its sidecar "
                           "after a hard shutdown; reconcile\n") != NULL);
        ASSERT(strstr(out, "required before trusting the tip.\n") != NULL);
        ASSERT(strstr(out, "next: z23 core sync blockers\n") != NULL);
        ASSERT(strstr(out, "last_check_unix") == NULL);
        ASSERT(strstr(out, "1796763023") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));

        ASSERT(sync_card_try(SYNC_DEGRADED_DOC, 40, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "Chain sync: at tip (integrity degraded)\n")
               != NULL);
        ASSERT(strstr(out, "  integrity  hash_mismatch\n") != NULL);
        ASSERT(strstr(out, "(reconcile_required, degraded)\n") != NULL);
        char flat[2048];
        cr_collapse_ws(flat, sizeof(flat), out);
        ASSERT(strstr(flat, "Block index hash does not match its sidecar "
                            "after a hard shutdown; reconcile required "
                            "before trusting the tip.") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_sync_status_card_unsafe_override(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("sync status card: an unsafe override counts as degraded") {
        ASSERT(sync_card_try(SYNC_UNSAFE_DOC, 80, false, out,
                             sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "Chain sync: downloading headers\n") != NULL);
        ASSERT(strstr(out, "  integrity  tip_height_mismatch (override, "
                           "degraded)\n") != NULL);
        ASSERT(strstr(out, "    Tip height forced past mismatch by operator "
                           "override.\n") != NULL);
        ASSERT(strstr(out, "next: z23 core sync blockers\n") != NULL);
        ASSERT(strstr(out, "replay") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    } _test_next:;
    return failures;
}

static int test_sync_status_card_refusals(void)
{
    int failures = 0;
    char out[512];
    TEST("sync status card declines machines, other shapes, short buffers") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        struct json_value root;
        ASSERT(json_read(&root, SYNC_AT_TIP_DOC, strlen(SYNC_AT_TIP_DOC)));
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_sync_status(&root, &machine, out,
                                          sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_sync_status(NULL, &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_sync_status(&root, &e, NULL,
                                          sizeof(out)) == 0);
        ASSERT(zcl_cli_render_sync_status(&root, &e, out, 0) == 0);
        ASSERT(zcl_cli_render_sync_status(&root, &e, out, 16) == 0);
        ASSERT(out[0] == '\0' && strlen(out) < sizeof(out));
        json_free(&root);

        static const char *const wrong[] = {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.blockers.v1\",\"data\":{\"state\":"
            "\"at_tip\"}}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.sync_status.v1\",\"data\":[]}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.sync_status.v1\"}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
            "{\"state\":\"at_tip\"}}",
        };
        for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
            ASSERT(json_read(&root, wrong[i], strlen(wrong[i])));
            memset(out, 'Q', sizeof(out));
            ASSERT(zcl_cli_render_sync_status(&root, &e, out,
                                              sizeof(out)) == 0);
            ASSERT(out[0] == 'Q');
            json_free(&root);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_sync_status_card_dispatch(void)
{
    int failures = 0;
    char out[2048];
    char direct[2048];
    size_t n;
    TEST("sync status card renders through zcl_cli_render_doc, human only") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        n = zcl_cli_render_doc(SYNC_REPLAY_DOC, strlen(SYNC_REPLAY_DOC),
                               "core.sync.status", &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out) && out[0] != '{');
        size_t m;
        ASSERT(sync_card_try(SYNC_REPLAY_DOC, 80, false, direct,
                             sizeof(direct), &m));
        ASSERT(m == n);
        ASSERT_STR_EQ(out, direct);
        ASSERT(strstr(out, "Chain sync: syncing blocks\n") != NULL);
        ASSERT(strstr(out, "\"data_schema\"") == NULL);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(SYNC_REPLAY_DOC, strlen(SYNC_REPLAY_DOC),
                                  "core.sync.status", &machine, out,
                                  sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

#undef SYNC_DOC

/* ── everyday status card web row (cli_render_status.c) ───────────── */

/* A live, synced node: one row per card section, so every row position is
 * asserted. The url argument appends the explorer_url field the node
 * advertises, or nothing when it does not. */
#define STATUS_WEB_DOC(url) \
    "{\"synced\":true,\"can_send\":true," \
    "\"hstar\":3346934,\"header_height\":3346934,\"peer_count\":8," \
    "\"tor_state\":\"ready\",\"onion_service_ready\":true," \
    "\"spendable_zat\":1234567890," \
    "\"trust\":{\"history_check\":{\"state\":\"verified\",\"percent\":100}}," \
    "\"next_action\":\"z23 core status brief\"" url "}"

static const char STATUS_WEB_LOCAL_DOC[] =
    STATUS_WEB_DOC(",\"explorer_url\":\"https://127.0.0.1:8443/explorer\"");
static const char STATUS_WEB_PUBLIC_DOC[] =
    STATUS_WEB_DOC(",\"explorer_url\":\"https://z23.sh/explorer\"");
static const char STATUS_WEB_NONE_DOC[] = STATUS_WEB_DOC("");
static const char STATUS_WEB_EMPTY_DOC[] =
    STATUS_WEB_DOC(",\"explorer_url\":\"\"");
static const char STATUS_WEB_HTTP_DOC[] =
    STATUS_WEB_DOC(",\"explorer_url\":\"http://127.0.0.1:8332/explorer\"");

/* The card a node with no usable explorer_url renders: the docs with an
 * absent, empty or plain-http URL must stay byte-identical to it. */
static const char STATUS_WEB_BASE_CARD[] =
    "ZClassic node synced and ready\n"
    "  sync      [####################] 100.0%  block 3,346,934 of 3,346,934\n"
    "  verify    full history verified\n"
    "  network   8 peers connected, Tor onion ready\n"
    "  balance   12.34567890 ZCL spendable\n"
    "next: z23 core status brief\n";

/* Render doc through the everyday status card into out; false when the
 * card refuses (wrong shape or a short buffer). */
static bool status_card_try(const char *doc, int width, bool ansi,
                            char *out, size_t cap, size_t *len)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    struct json_value root;
    *len = 0;
    if (json_read(&root, doc, strlen(doc))) {
        *len = zcl_cli_render_status_card(&root, &e, NULL, out, cap);
        json_free(&root);
    }
    return *len > 0;
}

static int test_status_card_web_row(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("status card: explorer_url gets a clickable web row after verify") {
        ASSERT(status_card_try(STATUS_WEB_LOCAL_DOC, 80, false, out,
                               sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out,
            "ZClassic node synced and ready\n"
            "  sync      [####################] 100.0%  block 3,346,934 of 3,346,934\n"
            "  verify    full history verified\n"
            "  web       https://127.0.0.1:8443/explorer\n"
            "  network   8 peers connected, Tor onion ready\n"
            "  balance   12.34567890 ZCL spendable\n"
            "next: z23 core status brief\n");
        const char *verify = strstr(out, "  verify    full history verified\n");
        const char *web =
            strstr(out, "  web       https://127.0.0.1:8443/explorer\n");
        const char *wallet = strstr(out, "  balance   12.34567890 ZCL spendable\n");
        const char *next = strstr(out, "next: ");
        ASSERT(verify != NULL && web != NULL && wallet != NULL && next != NULL);
        ASSERT(verify < web && web < wallet && web < next);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));

        /* Narrow terminal: the row wraps and the URL stays whole. */
        ASSERT(status_card_try(STATUS_WEB_LOCAL_DOC, 40, false, out,
                               sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "https://127.0.0.1:8443/explorer\n") != NULL);

        ASSERT(status_card_try(STATUS_WEB_PUBLIC_DOC, 80, false, out,
                               sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out,
            "ZClassic node synced and ready\n"
            "  sync      [####################] 100.0%  block 3,346,934 of 3,346,934\n"
            "  verify    full history verified\n"
            "  web       https://z23.sh/explorer\n"
            "  network   8 peers connected, Tor onion ready\n"
            "  balance   12.34567890 ZCL spendable\n"
            "next: z23 core status brief\n");
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        PASS();
    } _test_next:;
    return failures;
}

static int test_status_card_web_fail_closed(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("status card: absent, empty or plain-http explorer_url adds no row") {
        const char *const docs[] = {
            STATUS_WEB_NONE_DOC, STATUS_WEB_EMPTY_DOC, STATUS_WEB_HTTP_DOC,
        };
        for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
            ASSERT(status_card_try(docs[i], 80, false, out, sizeof(out), &n));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT_STR_EQ(out, STATUS_WEB_BASE_CARD);
            ASSERT(strstr(out, "  web ") == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_status_card_web_no_node(void)
{
    int failures = 0;
    char out[2048];
    TEST("status card: the no-node card never advertises a web row") {
        struct json_value root;
        ASSERT(json_read(&root, STATUS_WEB_LOCAL_DOC,
                         strlen(STATUS_WEB_LOCAL_DOC)));
        struct zcl_cli_render_env e = cr_env(80, false);
        size_t n = zcl_cli_render_status_card(&root, &e,
                                              "No node answered on 127.0.0.1:8232.",
                                              out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strstr(out, "No node answered on 127.0.0.1:8232.\n") != NULL);
        ASSERT(strstr(out, "  web ") == NULL);
        ASSERT(strstr(out, "https://127.0.0.1:8443/explorer") == NULL);
        ASSERT(cr_pure_ascii(out));
        json_free(&root);
        PASS();
    } _test_next:;
    return failures;
}

#undef STATUS_WEB_DOC

/* ── zcl.validation_status.v1 human card (cli_render_status.c) ────── */

/* Envelope around one zcl.validation_status.v1 data object. */
#define VALIDATION_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.sync.validation\"," \
    "\"ok\":true,\"data_schema\":\"zcl.validation_status.v1\",\"data\":{" data "}}"

/* The reply a fully verified node gives: clean counters, the walk at
 * chain height, and percent_x10/_page telemetry present so the test
 * proves none of it reaches the human card. */
static const char VALIDATION_COMPLETE_DOC[] = VALIDATION_DOC(
    "\"state\":\"complete\",\"verified_height\":670000,"
    "\"chain_height\":670000,\"percent_x10\":1000,"
    "\"sigs_verified\":1234567,\"proofs_verified\":89012,"
    "\"blocks_per_sec\":0,\"script_verif_skipped_no_undo\":0,"
    "\"undo_missing_blocks\":0,\"verification_incomplete\":false,"
    "\"_page\":{\"view\":\"normal\",\"total_fields\":10,\"included\":10,"
    "\"truncated\":false}");

/* The history this card exists for: the walk reached chain height but
 * 1983257 transaction scripts were skipped for missing undo data, so
 * nothing here may claim full verification. */
static const char VALIDATION_SKIPPED_DOC[] = VALIDATION_DOC(
    "\"state\":\"complete\",\"verified_height\":669755,"
    "\"chain_height\":670000,\"percent_x10\":999,"
    "\"sigs_verified\":2514174,\"proofs_verified\":76423,"
    "\"blocks_per_sec\":0,\"script_verif_skipped_no_undo\":1983257,"
    "\"undo_missing_blocks\":0,\"verification_incomplete\":true,"
    "\"_page\":{\"view\":\"normal\",\"total_fields\":10,\"included\":10,"
    "\"truncated\":false}");

/* Mid-walk: 42.7% of the chain at 185 blocks per second. */
static const char VALIDATION_RUNNING_DOC[] = VALIDATION_DOC(
    "\"state\":\"running\",\"verified_height\":286000,"
    "\"chain_height\":670000,\"percent_x10\":427,"
    "\"sigs_verified\":900000,\"proofs_verified\":40000,"
    "\"blocks_per_sec\":185,\"script_verif_skipped_no_undo\":0,"
    "\"undo_missing_blocks\":0,\"verification_incomplete\":true");

/* This process watched blocks advance with unverified scripts: the
 * independent undo_missing_blocks tally is the named fact, next to the
 * still-short walk. */
static const char VALIDATION_UNDO_DOC[] = VALIDATION_DOC(
    "\"state\":\"running\",\"verified_height\":669999,"
    "\"chain_height\":670000,\"percent_x10\":999,"
    "\"sigs_verified\":2000000,\"proofs_verified\":90000,"
    "\"blocks_per_sec\":0,\"script_verif_skipped_no_undo\":0,"
    "\"undo_missing_blocks\":12,\"verification_incomplete\":true");

/* -nobgvalidation: the walk is off entirely, nothing was checked, and
 * the card must not pretend anything was. */
static const char VALIDATION_DISABLED_DOC[] = VALIDATION_DOC(
    "\"state\":\"disabled\",\"verified_height\":0,\"chain_height\":0,"
    "\"percent_x10\":0,\"sigs_verified\":0,\"proofs_verified\":0,"
    "\"blocks_per_sec\":0,\"script_verif_skipped_no_undo\":0,"
    "\"undo_missing_blocks\":0,\"verification_incomplete\":true");

/* Render doc through the validation card into out; false when the card
 * refuses (machine output, wrong shape, or a short buffer). */
static bool validation_card_try(const char *doc, int width, bool ansi,
                                char *out, size_t cap, size_t *len)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    struct json_value root;
    *len = 0;
    if (json_read(&root, doc, strlen(doc))) {
        *len = zcl_cli_render_validation_status(&root, &e, out, cap);
        json_free(&root);
    }
    return *len > 0;
}

static int test_validation_card_complete(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("validation card: truly complete is calm, honest, telemetry-free") {
        ASSERT(validation_card_try(VALIDATION_COMPLETE_DOC, 80, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "History validation: complete (100.0% verified)\n"
                           "  height    670000 / 670000 (100.0%)\n"
                           "  checked   1234567 signatures, 89012 shielded "
                           "proofs\n"
                           "next: z23 status\n");
        ASSERT(strstr(out, "warning") == NULL);
        ASSERT(strstr(out, "percent_x10") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));

        ASSERT(validation_card_try(VALIDATION_COMPLETE_DOC, 40, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "History validation: complete (100.0%\nverified)\n")
               != NULL);
        ASSERT(strstr(out, "  height    670000 / 670000 (100.0%)\n") != NULL);

        ASSERT(validation_card_try(VALIDATION_COMPLETE_DOC, 80, true, out,
                                   sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mHistory validation: complete (100.0% "
                           "verified)\033[0m\n") != NULL);
        cr_strip_ansi(out);
        ASSERT(strstr(out, "next: z23 status\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_validation_card_scripts_incomplete(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("validation card: skipped scripts are named, never overclaimed") {
        ASSERT(validation_card_try(VALIDATION_SKIPPED_DOC, 80, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "History validation: walk complete (scripts "
                           "incomplete)\n"
                           "  height    669755 / 670000 (99.9%)\n"
                           "  checked   2514174 signatures, 76423 shielded "
                           "proofs\n"
                           "  warning   verification incomplete\n"
                           "    1983257 tx scripts skipped (missing undo); "
                           "walk below chain height\n"
                           "next: z23 ops state bg_validation\n");
        ASSERT(strstr(out, "complete (100.0% verified)") == NULL);
        ASSERT(strstr(out, "1983257") != NULL);
        ASSERT(strstr(out, "percent_x10") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));

        ASSERT(validation_card_try(VALIDATION_SKIPPED_DOC, 40, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "History validation: walk complete\n"
                           "(scripts incomplete)\n") != NULL);
        ASSERT(strstr(out, "    1983257 tx scripts skipped (missing\n"
                           "undo); walk below chain height\n") != NULL);
        ASSERT(strstr(out, "next: z23 ops state bg_validation\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_validation_card_running(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("validation card: a running walk shows its live pace and gaps") {
        ASSERT(validation_card_try(VALIDATION_RUNNING_DOC, 80, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "History validation: running (42.7%)\n"
                           "  height    286000 / 670000 (42.7%)\n"
                           "  checked   900000 signatures, 40000 shielded "
                           "proofs (185 blk/s)\n"
                           "  warning   verification incomplete\n"
                           "    walk below chain height\n"
                           "next: z23 ops state bg_validation\n");
        ASSERT(strstr(out, "42.7%") != NULL);
        ASSERT(strstr(out, "185 blk/s") != NULL);
        ASSERT(strstr(out, "percent_x10") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));

        ASSERT(validation_card_try(VALIDATION_UNDO_DOC, 80, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "History validation: running (99.9%)\n"
                           "  height    669999 / 670000 (99.9%)\n"
                           "  checked   2000000 signatures, 90000 shielded "
                           "proofs\n"
                           "  warning   verification incomplete\n"
                           "    12 blocks missing undo; walk below chain "
                           "height\n"
                           "next: z23 ops state bg_validation\n");
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(cr_pure_ascii(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_validation_card_disabled(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("validation card: a disabled walk stays quiet and honest") {
        ASSERT(validation_card_try(VALIDATION_DISABLED_DOC, 80, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "History validation: disabled (-nobgvalidation)\n"
                           "  checked   0 signatures, 0 shielded proofs\n"
                           "next: z23 status\n");
        ASSERT(strstr(out, "warning") == NULL);
        ASSERT(strstr(out, "height") == NULL);
        ASSERT(strstr(out, "percent_x10") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));

        ASSERT(validation_card_try(VALIDATION_DISABLED_DOC, 40, false, out,
                                   sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "History validation: disabled\n"
                           "(-nobgvalidation)\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_validation_card_refusals(void)
{
    int failures = 0;
    char out[512];
    TEST("validation card declines machines, other shapes, short buffers") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        struct json_value root;
        ASSERT(json_read(&root, VALIDATION_RUNNING_DOC,
                        strlen(VALIDATION_RUNNING_DOC)));
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_validation_status(&root, &machine, out,
                                                 sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_validation_status(NULL, &e, out,
                                                sizeof(out)) == 0);
        ASSERT(zcl_cli_render_validation_status(&root, &e, NULL,
                                                sizeof(out)) == 0);
        ASSERT(zcl_cli_render_validation_status(&root, &e, out, 0) == 0);
        ASSERT(zcl_cli_render_validation_status(&root, &e, out, 16) == 0);
        ASSERT(out[0] == '\0' && strlen(out) < sizeof(out));
        json_free(&root);

        static const char *const wrong[] = {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.sync_status.v1\",\"data\":{\"state\":"
            "\"complete\"}}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.validation_status.v1\",\"data\":[]}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.validation_status.v1\"}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
            "{\"state\":\"complete\"}}",
        };
        for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
            ASSERT(json_read(&root, wrong[i], strlen(wrong[i])));
            memset(out, 'Q', sizeof(out));
            ASSERT(zcl_cli_render_validation_status(&root, &e, out,
                                                     sizeof(out)) == 0);
            ASSERT(out[0] == 'Q');
            json_free(&root);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_validation_card_dispatch(void)
{
    int failures = 0;
    char out[2048];
    char direct[2048];
    size_t n;
    TEST("validation card renders through zcl_cli_render_doc, human only") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        n = zcl_cli_render_doc(VALIDATION_SKIPPED_DOC,
                               strlen(VALIDATION_SKIPPED_DOC),
                               "core.sync.validation", &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out) && out[0] != '{');
        size_t m;
        ASSERT(validation_card_try(VALIDATION_SKIPPED_DOC, 80, false, direct,
                                   sizeof(direct), &m));
        ASSERT(m == n);
        ASSERT_STR_EQ(out, direct);
        ASSERT(strstr(out, "walk complete (scripts incomplete)") != NULL);
        ASSERT(strstr(out, "1983257") != NULL);
        ASSERT(strstr(out, "\"data_schema\"") == NULL);
        ASSERT(strstr(out, "percent_x10") == NULL);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(VALIDATION_SKIPPED_DOC,
                                  strlen(VALIDATION_SKIPPED_DOC),
                                  "core.sync.validation", &machine, out,
                                  sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

#undef VALIDATION_DOC

/* ── zcl.chain_tip.v1 human card (cli_render_status.c) ────────────── */

/* Envelope around one zcl.chain_tip.v1 data object. */
#define TIP_DOC(data) \
    "{\"schema\":\"zcl.result.v1\",\"command\":\"core.chain.tip\"," \
    "\"ok\":true,\"data_schema\":\"zcl.chain_tip.v1\",\"data\":{" data "}}"

/* The live reply a healthy node gives: every machine fact the RPC
 * carries (raw unix time, decimal bits, chain-work hex, the _page
 * descriptor) is present so the test proves none of it reaches the
 * human card. */
static const char TIP_HEALTHY_DOC[] = TIP_DOC(
    "\"height\":3347104,"
    "\"hash\":\"000000009e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b"
    "6c7d8e9f0a1b2c3d4e5f6a7b\","
    "\"time\":1796769546,\"age_seconds\":90,"
    "\"work\":\"0000000000000000000000000000000000000000000000000e6a2f9a1b\","
    "\"bits\":504131527,\"difficulty\":164.67,"
    "\"_page\":{\"view\":\"normal\",\"total_fields\":7,\"included\":7,"
    "\"truncated\":false}");

/* Render doc through the chain tip card into out; false when the card
 * refuses (machine output, wrong shape, or a short buffer). */
static bool tip_card_try(const char *doc, int width, bool ansi,
                         char *out, size_t cap, size_t *len)
{
    struct zcl_cli_render_env e = cr_env(width, ansi);
    struct json_value root;
    *len = 0;
    if (json_read(&root, doc, strlen(doc))) {
        *len = zcl_cli_render_chain_tip(&root, &e, out, cap);
        json_free(&root);
    }
    return *len > 0;
}

static int test_chain_tip_card_healthy(void)
{
    int failures = 0;
    char out[2048];
    size_t n;
    TEST("chain tip card: healthy tip is one headline and clean rows") {
        ASSERT(tip_card_try(TIP_HEALTHY_DOC, 80, false, out, sizeof(out), &n));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, "Chain tip: block 3347104 (1m ago)\n"
                           "  hash      000000009e1f2a3b4c5d6e7f"
                           "8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d"
                           "4e5f6a7b\n"
                           "  difficulty 164.67\n"
                           "next: z23 status\n");
        /* every machine fact in the document stays off the card */
        ASSERT(strstr(out, "time") == NULL);
        ASSERT(strstr(out, "1796769546") == NULL);
        ASSERT(strstr(out, "bits") == NULL);
        ASSERT(strstr(out, "504131527") == NULL);
        ASSERT(strstr(out, "work") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        ASSERT(strstr(out, "total_fields") == NULL);
        ASSERT(strstr(out, "truncated") == NULL);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 80));
        ASSERT(!cr_has_esc(out));

        /* 40 columns: the same card, the full hash wrapped 40/24 */
        ASSERT(tip_card_try(TIP_HEALTHY_DOC, 40, false, out, sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(cr_pure_ascii(out));
        ASSERT(cr_ascii_lines_within(out, 40));
        ASSERT(strstr(out, "Chain tip: block 3347104 (1m ago)\n") != NULL);
        ASSERT(strstr(out, "  hash     \n") != NULL);
        ASSERT(strstr(out, "000000009e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b\n")
               != NULL);
        ASSERT(strstr(out, "6c7d8e9f0a1b2c3d4e5f6a7b\n") != NULL);
        ASSERT(strstr(out, "000000009e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b"
                           "6c7d8e9f0a1b2c3d4e5f6a7b") == NULL);
        ASSERT(strstr(out, "  difficulty 164.67\n") != NULL);
        ASSERT(strstr(out, "next: z23 status\n") != NULL);

        /* bold headline on an ANSI terminal; the fact rows stay plain */
        ASSERT(tip_card_try(TIP_HEALTHY_DOC, 80, true, out, sizeof(out), &n));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mChain tip: block 3347104 (1m ago)\033[0m\n")
               != NULL);
        cr_strip_ansi(out);
        ASSERT(strstr(out, "  difficulty 164.67\n") != NULL);
        ASSERT(strstr(out, "next: z23 status\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_chain_tip_card_ages(void)
{
    int failures = 0;
    TEST("chain tip card: age renders <1s, 45s, 2h, 3d, or nothing") {
        static const struct { const char *doc, *headline; } cases[] = {
            {TIP_DOC("\"height\":10,\"hash\":\"00\",\"age_seconds\":0"),
             "Chain tip: block 10 (<1s ago)\n"},
            {TIP_DOC("\"height\":10,\"hash\":\"00\",\"age_seconds\":45"),
             "Chain tip: block 10 (45s ago)\n"},
            {TIP_DOC("\"height\":10,\"hash\":\"00\",\"age_seconds\":7200"),
             "Chain tip: block 10 (2h ago)\n"},
            {TIP_DOC("\"height\":10,\"hash\":\"00\",\"age_seconds\":259200"),
             "Chain tip: block 10 (3d ago)\n"},
            {TIP_DOC("\"height\":10,\"hash\":\"00\""),
             "Chain tip: block 10\n"},
            {TIP_DOC("\"height\":10,\"hash\":\"00\",\"age_seconds\":-5"),
             "Chain tip: block 10\n"},
            {TIP_DOC("\"height\":10,\"hash\":\"00\",\"age_seconds\":null"),
             "Chain tip: block 10\n"},
        };
        char out[512];
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t n;
            ASSERT(tip_card_try(cases[i].doc, 80, false, out, sizeof(out), &n));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT(strstr(out, cases[i].headline) != NULL);
            ASSERT(cr_pure_ascii(out));
            ASSERT(cr_ascii_lines_within(out, 80));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_chain_tip_card_difficulty(void)
{
    int failures = 0;
    TEST("chain tip card: difficulty prints real or whole, or nothing") {
        static const struct { const char *doc, *row; } cases[] = {
            {TIP_DOC("\"height\":1,\"hash\":\"00\",\"difficulty\":164.67"),
             "  difficulty 164.67\n"},
            {TIP_DOC("\"height\":1,\"hash\":\"00\",\"difficulty\":7"),
             "  difficulty 7\n"},
            {TIP_DOC("\"height\":1,\"hash\":\"00\",\"difficulty\":0"),
             NULL},
            {TIP_DOC("\"height\":1,\"hash\":\"00\",\"difficulty\":-2.5"),
             NULL},
            {TIP_DOC("\"height\":1,\"hash\":\"00\""),
             NULL},
        };
        char out[512];
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t n;
            ASSERT(tip_card_try(cases[i].doc, 80, false, out, sizeof(out), &n));
            ASSERT(n > 0 && n == strlen(out));
            if (cases[i].row)
                ASSERT(strstr(out, cases[i].row) != NULL);
            else
                ASSERT(strstr(out, "difficulty") == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_chain_tip_card_refusals(void)
{
    int failures = 0;
    char out[512];
    TEST("chain tip card declines machines, other shapes, short buffers") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        struct json_value root;
        ASSERT(json_read(&root, TIP_HEALTHY_DOC, strlen(TIP_HEALTHY_DOC)));
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_chain_tip(&root, &machine, out, sizeof(out))
               == 0);
        ASSERT(out[0] == 'Q');
        ASSERT(zcl_cli_render_chain_tip(NULL, &e, out, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_chain_tip(&root, &e, NULL, sizeof(out)) == 0);
        ASSERT(zcl_cli_render_chain_tip(&root, &e, out, 0) == 0);
        ASSERT(zcl_cli_render_chain_tip(&root, &e, out, 16) == 0);
        ASSERT(out[0] == '\0' && strlen(out) < sizeof(out));
        json_free(&root);

        static const char *const wrong[] = {
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.chain_supply.v1\",\"data\":{\"height\":1}}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.chain_tip.v1\",\"data\":[]}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
            "\"data_schema\":\"zcl.chain_tip.v1\"}",
            "{\"schema\":\"zcl.result.v1\",\"ok\":true,\"data\":"
            "{\"height\":1}}",
        };
        for (size_t i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
            ASSERT(json_read(&root, wrong[i], strlen(wrong[i])));
            memset(out, 'Q', sizeof(out));
            ASSERT(zcl_cli_render_chain_tip(&root, &e, out, sizeof(out))
                   == 0);
            ASSERT(out[0] == 'Q');
            json_free(&root);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_chain_tip_card_dispatch(void)
{
    int failures = 0;
    char out[2048];
    char direct[2048];
    size_t n;
    TEST("chain tip card renders through zcl_cli_render_doc, human only") {
        struct zcl_cli_render_env e = cr_env(80, false);
        struct zcl_cli_render_env machine = cr_env(80, false);
        machine.human = false;
        n = zcl_cli_render_doc(TIP_HEALTHY_DOC, strlen(TIP_HEALTHY_DOC),
                               "core.chain.tip", &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out) && out[0] != '{');
        size_t m;
        ASSERT(tip_card_try(TIP_HEALTHY_DOC, 80, false, direct,
                            sizeof(direct), &m));
        ASSERT(m == n);
        ASSERT_STR_EQ(out, direct);
        ASSERT(strstr(out, "Chain tip: block 3347104 (1m ago)\n") != NULL);
        ASSERT(strstr(out, "\"data_schema\"") == NULL);
        ASSERT(strstr(out, "_page") == NULL);
        memset(out, 'Q', sizeof(out));
        ASSERT(zcl_cli_render_doc(TIP_HEALTHY_DOC, strlen(TIP_HEALTHY_DOC),
                                  "core.chain.tip", &machine, out,
                                  sizeof(out)) == 0);
        ASSERT(out[0] == 'Q');
        PASS();
    } _test_next:;
    return failures;
}

#undef TIP_DOC

int test_cli_render(void)
{
    int failures = cli_render_bounds_cases();
    failures += test_wallet_setup_cards();
    failures += test_supply_card_verified();
    failures += test_supply_card_dispatch();
    failures += test_supply_card_wrap();
    failures += test_supply_card_unmonitored();
    failures += test_supply_card_audit();
    failures += test_supply_card_audit_partial();
    failures += test_supply_card_audit_range();
    failures += test_supply_card_mode_and_missing_note();
    failures += test_supply_card_refusals();
    failures += test_blockers_card_none();
    failures += test_blockers_card_optional();
    failures += test_blockers_card_mixed();
    failures += test_blockers_card_ages();
    failures += test_blockers_card_more();
    failures += test_blockers_card_refusals();
    failures += test_blockers_card_dispatch();
    failures += test_sync_status_card_at_tip();
    failures += test_sync_status_card_syncing();
    failures += test_sync_status_card_degraded();
    failures += test_sync_status_card_unsafe_override();
    failures += test_sync_status_card_refusals();
    failures += test_sync_status_card_dispatch();
    failures += test_status_card_web_row();
    failures += test_status_card_web_fail_closed();
    failures += test_status_card_web_no_node();
    failures += test_validation_card_complete();
    failures += test_validation_card_scripts_incomplete();
    failures += test_validation_card_running();
    failures += test_validation_card_disabled();
    failures += test_validation_card_refusals();
    failures += test_validation_card_dispatch();
    failures += test_chain_tip_card_healthy();
    failures += test_chain_tip_card_ages();
    failures += test_chain_tip_card_difficulty();
    failures += test_chain_tip_card_refusals();
    failures += test_chain_tip_card_dispatch();
    failures += cli_render_wiki_cases();
    failures += test_contrib_human();
    failures += test_contrib_submission_cards();
    failures += test_contrib_github_cards();
    { extern int test_cli_render_contrib_ux_cases(void);
      failures += test_cli_render_contrib_ux_cases(); }
    failures += test_bundle_handoff();
    failures += test_bundle_handoff_fallback();
    failures += test_pcn_vitals_render();
    failures += test_pcn_vitals_spare_header();
    failures += test_pcn_vitals_roster_hint();
    failures += test_pcn_vitals_gpu_summary();
    failures += test_pcn_gpu_unavailable();
    failures += test_pcn_machines_empty();
    failures += test_pcn_machines_fleet();
    failures += test_pcn_machines_alias();
    failures += test_pcn_link_render();
    failures += test_pcn_route_render();
    failures += test_pcn_place_render();
    failures += test_pcn_place_gpu_render();
    failures += test_pcn_vitals_read_gpu();
    failures += test_pcn_vitals_read_cpu();
    failures += test_pcn_doctor_ok();
    failures += test_pcn_doctor_warn();
    failures += test_pcn_doctor_legacy();
    failures += test_pcn_doctor_delegate_wrap();
    failures += test_pcn_read_doctor_refuse();
    failures += test_next_input_cleanup(
        "next action: absent input initializes storage before cleanup", NULL);
    failures += test_next_input_cleanup(
        "next action: empty input initializes storage before cleanup", "");
    failures += test_env_resolution();
    failures += test_menu_render();
    failures += test_menu_row_cap();
    failures += test_menu_width_and_ansi();
    failures += test_error_render();
    failures += test_error_profile_command_complete();
    failures += test_error_explicit_action(
        "explicit error recovery survives an empty next array", "[]");
    failures += test_error_explicit_action(
        "explicit error recovery survives a generic next command",
        "[{\"command\":\"discover.describe\",\"input\":{"
        "\"path\":\"code.owner\"},\"reason\":\"inspect the contract\"}]");
    failures += test_error_unknown_command_uses_envelope_query();
    failures += test_error_ansi_and_unknown_schema_fallback();
    failures += test_result_dispatch_precedence();
    failures += test_fleet_landing_screen();
    failures += test_universal_fallback_render();
    failures += test_enrol_cards_render();
    failures += test_dispatch_fallback_boundaries();
    failures += test_data_tree_render();
    failures += test_guide_tree_render();
    failures += test_code_guide_brief();
    failures += test_code_guide_brief_facts();
    failures += test_app_hint_shell_words();
    failures += test_app_hint_program_path();
    failures += test_brief_render();
    failures += test_brief_spaced_value();
    failures += test_start_hint();
    failures += test_lab_run_render();
    failures += test_app_menu_render();
    failures += test_app_onboarding_render();
    failures += test_app_share_receive_render();
    failures += test_zcode_bundle_render();

    const char *stale = NULL;
    if (!cr_bin_fresh(&stale)) {
        printf("cli_render: %s missing/stale (newer source: %s) — SKIP "
               "e2e half (run `make` to rebuild)\n", CR_BIN,
               stale ? stale : "(unknown)");
    } else {
        char home[PATH_MAX];
        if (test_mkdtemp(home, sizeof(home), "cli_render_home")) {
            failures += test_e2e_pipe_byte_identity(home);
            failures += test_e2e_fleet_machines_card(home);
            failures += test_e2e_forced_human(home);
            failures += test_e2e_welcome(home);
            failures += test_e2e_start(home);
#if defined(__linux__)
            failures += test_e2e_lab_demo(home);
#endif
            failures += test_e2e_width_and_row_cap(home);
            test_cleanup_tmpdir(home);
        } else {
            fprintf(stderr, "cli_render: cannot create home fixture\n");
            failures++;
        }
    }

    printf("=== cli_render: %d failures ===\n", failures);
    return failures;
}
