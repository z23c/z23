/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate — the lint umbrella's three files must agree by NAME
 * (Makefile LINT_GATES/LINT_FAST_GATES, the LINT_ROW table in gate_commands.def
 * that `z23-lint run` compiles, and the docs/DEFENSIVE_CODING.md LINT-GATES doc block), plus the
 * lintc family-file line ceiling. Ported from
 * tools/lint/lintc/gate_lint_gate_wiring.c, which is now a 3-line exec shim
 * onto this binary. Selftest: gate_lint_gate_wiring_selftest.c.
 *
 * Sources of truth this gate never re-parses by hand: the Makefile's
 * backslash-continued LINT_GATES/LINT_FAST_GATES blocks (read directly,
 * same shape the check-doc-accuracy gate (gate_doc_accuracy.c) and
 * tools/dev/agent_baseline.c already assume), and gate_commands.def's own
 * LINT_ROW lines (read with lint_cmdrow_parse, the parser the driver's
 * table shares; this gate never re-implements the table).
 *
 * Checks (all fail-closed, all run and all reported before returning):
 *   A. every LINT_GATES/LINT_FAST_GATES member has a gate_command() entry or
 *      a native command (z23-lint --gate-command, see gates.def).
 *   B. every gate_command() entry belongs to one of those two lists.
 *   C. every listed gate has a real `check-<name>:` Makefile target.
 *   D. every table entry's script path (each whitespace-split, non-'$',
 *      *.sh token) exists under the scanned root.
 *   E. no tools/lint/lintc/gate_*.c file exceeds LINT_FAMILY_CEILING,
 *      read out of lintc.h's own #define (never the compiled-in value —
 *      a fixture root can carry a different lintc.h than this binary's).
 *   F. every LINT_GATES/LINT_FAST_GATES member is named inside the
 *      <!-- LINT-GATES-BEGIN/END --> block of docs/DEFENSIVE_CODING.md.
 *   G. every check-* token in that doc block belongs to LINT_GATES or
 *      LINT_FAST_GATES (no doc-only phantom gate).
 *   H. no gate_commands.def row name appears twice (the first row
 *      wins; a repeat is a dead shadowing row). The set read for A/B
 *      dedups by design, so H walks every row.
 *   I. every LINT_ROW_FILES per-file marker row names a gate the lists run,
 *      appears once, and names only source paths that exist under the
 *      scanned root (the run driver narrows exactly these gates; a bad
 *      marker is a broken fast path, not a broken proof).
 *
 * Adding a lint gate is a THREE-file operation: Makefile LINT_GATES,
 * gate_commands.def, and the DEFENSIVE_CODING.md doc block. F/G
 * catch the third file the same way A/B catch the second — by NAME, not
 * just by count, so a doc block that swaps one gate for another (same
 * count, wrong names) still fails. The doc-block extraction mirrors the
 * block scan in gate_doc_accuracy.c (not literally
 * shared — that gate lives in its own file — but same markers, same
 * shape: everything between LINT-GATES-BEGIN and LINT-GATES-END, check-*
 * tokens only).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <dirent.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "lintc.h"
#include "gate_lint_gate_wiring_priv.h"

enum { LGW_BUF = 1 << 20, LGW_LINE = 8192 };

/* ── gate-name token scan: "check-[a-z0-9-]+" wherever it occurs ────────── */
static int lgw_scan_tokens(const char *line, struct sr_set *out)
{
    const char *p = line;
    while ((p = strstr(p, "check-")) != NULL) {
        const char *start = p, *q = p + 6;
        while (*q && (islower((unsigned char)*q) || isdigit((unsigned char)*q)
                     || *q == '-'))
            q++;
        size_t len = (size_t)(q - start);
        char buf[SR_NAME];
        if (len >= sizeof buf)
            return die("z23-lint: gate-name token too long\n", "");
        memcpy(buf, start, len);
        buf[len] = '\0';
        int rc = sr_add(out, buf);
        if (rc)
            return rc;
        p = q;
    }
    return 0;
}

/* ── extract_gate_list: the "VAR := \" backslash-continued block idiom ── */
static int lgw_is_var_start(const char *line, const char *var)
{
    size_t vlen = strlen(var);
    if (strncmp(line, var, vlen) != 0)
        return 0;
    const char *p = line + vlen;
    while (*p == ' ' || *p == '\t')
        p++;
    return p[0] == ':' && p[1] == '=';
}
static int lgw_line_continues(const char *line)
{
    size_t n = strlen(line);
    while (n && isspace((unsigned char)line[n - 1]))
        n--;
    return n > 0 && line[n - 1] == '\\';
}
static int lgw_extract_var(const char *makefile, const char *var, struct sr_set *out)
{
    FILE *f = fopen(makefile, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", makefile);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int collecting = 0, rc = 0;
    while (rc == 0 && (n = getline(&line, &cap, f)) >= 0) {
        if (n > 0 && line[n - 1] == '\n')
            line[--n] = '\0';
        if (!collecting) {
            if (!lgw_is_var_start(line, var))
                continue;
            collecting = 1;
        }
        rc = lgw_scan_tokens(line, out);
        if (rc == 0 && !lgw_line_continues(line))
            break;
    }
    return fin(f, line, makefile, rc);
}

/* ── doc block: <!-- LINT-GATES-BEGIN --> ... <!-- LINT-GATES-END --> ──── */
static int lgw_extract_doc_block(const char *doc, struct sr_set *out)
{
    FILE *f = fopen(doc, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", doc);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int inb = 0, rc = 0;
    while (rc == 0 && (n = getline(&line, &cap, f)) >= 0) {
        if (n > 0 && line[n - 1] == '\n')
            line[--n] = '\0';
        if (strstr(line, "<!-- LINT-GATES-BEGIN -->")) {
            inb = 1;
            continue;
        }
        if (strstr(line, "<!-- LINT-GATES-END -->")) {
            inb = 0;
            continue;
        }
        if (inb)
            rc = lgw_scan_tokens(line, out);
    }
    return fin(f, line, doc, rc);
}

/* ── the driver's command table: LINT_ROW lines of gate_commands.def ───── */
/* Row kinds, matching lint_cmdrow_parse's return codes. */
enum { LGW_KIND_CMD = 0, LGW_KIND_FILES = 3 };

/* Calls VISIT(ctx, name, text) for each row of kind WANT in file order;
 * stops at the visitor's first non-zero. 0 ok, 2 on a missing file, a
 * malformed row or an over-long line — any other row shape is refused,
 * never skipped. */
typedef int (*lgw_row_fn)(void *ctx, const char *name, const char *text);
static int lgw_each_kind(const char *driver, int want, lgw_row_fn visit,
                         void *ctx)
{
    static char line[LGW_LINE], name[SR_NAME], cmd[LGW_LINE];
    FILE *f = fopen(driver, "r");
    int rc = 0;
    if (!f)
        return die("z23-lint: cannot open %s\n", driver);
    while (rc == 0 && fgets(line, sizeof line, f)) {
        if (!strchr(line, '\n') && !feof(f)) {
            rc = die("z23-lint: over-long gate table line in %s\n", driver);
            break;
        }
        int pr = lint_cmdrow_parse(line, name, sizeof name, cmd, sizeof cmd);
        if (pr == 2)
            rc = die("z23-lint: malformed or over-long gate table row in %s\n", driver);
        else if (pr == want)
            rc = visit(ctx, name, cmd);
    }
    if (ferror(f) && rc == 0) rc = die("z23-lint: cannot read %s\n", driver);
    fclose(f);
    return rc;
}

static int lgw_row_add(void *ctx, const char *name, const char *cmd)
{
    (void)cmd;
    return sr_add(ctx, name);
}

static int lgw_driver_list(const char *driver, struct sr_set *out)
{
    return lgw_each_kind(driver, LGW_KIND_CMD, lgw_row_add, out);
}

struct lgw_find {
    const char *gate;
    char *out;
    size_t cap;
    int found;
};

static int lgw_row_find(void *ctx, const char *name, const char *cmd)
{
    struct lgw_find *q = ctx;
    if (q->found || strcmp(name, q->gate) != 0)
        return 0;
    q->found = 1;
    return ovf(snprintf(q->out, q->cap, "%s", cmd), q->cap) ? 2 : 0;
}

/* The first row's command for GATE; empty when there is no row. */
static int lgw_print_command(const char *driver, const char *gate, char *out, size_t cap)
{
    struct lgw_find q = { gate, out, cap, 0 };
    out[0] = '\0';
    return lgw_each_kind(driver, LGW_KIND_CMD, lgw_row_find, &q);
}

/* ── set arithmetic + report accumulation ───────────────────────────────── */
static int lgw_append(char *out, size_t cap, size_t *used, const char *s)
{
    size_t n = strlen(s);
    if (*used + n >= cap)
        return die("z23-lint: report buffer overflow\n", "");
    memcpy(out + *used, s, n + 1);
    *used += n;
    return 0;
}
int lgw_appendf_pub(char *out, size_t cap, size_t *used, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(out + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (ovf(k, cap - *used))
        return 2;
    *used += (size_t)k;
    return 0;
}

/* A gate z23-lint owns (gates.def LINT_CMD_PLAIN/PAIR) has its command
 * natively; the driver falls back to z23-lint for it, so no table line is
 * needed. Anything else with no table line has no command at all. */
static int lgw_has_command(const struct sr_set *table, const char *gate)
{
    char cmd[512];
    return sr_has(table, gate) || lint_gate_command(gate, cmd, sizeof cmd) == 0;
}

static int lgw_check_a(const struct sr_set *listed, const struct sr_set *table,
                       char *out, size_t cap, size_t *used, int *fail)
{
    int any = 0;
    for (int i = 0; i < listed->count; i++)
        if (!lgw_has_command(table, listed->n[i]))
            any = 1;
    if (!any)
        return 0;
    *fail = 1;
    if (lgw_append(out, cap, used,
                   "FAIL: gate(s) in LINT_GATES/LINT_FAST_GATES with NO gate_command() entry:\n"))
        return 2;
    for (int i = 0; i < listed->count; i++) {
        if (lgw_has_command(table, listed->n[i]))
            continue;
        if (lgw_appendf_pub(out, cap, used, "    %s\n", listed->n[i]))
            return 2;
    }
    return lgw_append(out, cap, used,
                      "\n  Adding a lint gate is a THREE-FILE operation. You did the Makefile part.\n"
                      "  Add the driver part as a LINT_ROW in tools/lint/lintc/gate_commands.def, one\n"
                      "  line per gate, reproducing the Make recipe EXACTLY (script path, args, any\n"
                      "  ZCL_LINT_MODE prefix). A recipe with two steps is joined with &&:\n\n"
                      "        LINT_ROW(\"<gate>\", \"./tools/lint/<script>.sh --selftest && ./tools/lint/<script>.sh\")\n\n"
                      "  Without it 'make lint' exits 2 for everyone and reports NO gate results.\n"
                      "  (The doc part — docs/DEFENSIVE_CODING.md's LINT-GATES block — is checked\n"
                      "  separately below.)\n");
}

static int lgw_check_b(const struct sr_set *listed, const struct sr_set *table,
                       char *out, size_t cap, size_t *used, int *fail)
{
    int any = 0;
    for (int i = 0; i < table->count; i++)
        if (!sr_has(listed, table->n[i]))
            any = 1;
    if (!any)
        return 0;
    *fail = 1;
    if (lgw_append(out, cap, used,
                   "FAIL: gate_command() entries that NO gate list names (dead wiring):\n"))
        return 2;
    for (int i = 0; i < table->count; i++) {
        if (sr_has(listed, table->n[i]))
            continue;
        if (lgw_appendf_pub(out, cap, used, "    %s\n", table->n[i]))
            return 2;
    }
    return lgw_append(out, cap, used,
                      "\n  Nothing runs these. Either add them to LINT_GATES (or LINT_FAST_GATES)\n"
                      "  in Makefile, or delete the table entry. A gate that never runs is a\n"
                      "  gate that is not protecting anything.\n");
}

static int lgw_check_f(const struct sr_set *listed, const struct sr_set *doc,
                       const char *doc_path, char *out, size_t cap, size_t *used, int *fail)
{
    int any = 0;
    for (int i = 0; i < listed->count; i++)
        if (!sr_has(doc, listed->n[i]))
            any = 1;
    if (!any)
        return 0;
    *fail = 1;
    if (lgw_appendf_pub(out, cap, used,
                    "FAIL: gate(s) in LINT_GATES/LINT_FAST_GATES missing from %s:\n",
                    doc_path))
        return 2;
    for (int i = 0; i < listed->count; i++) {
        if (sr_has(doc, listed->n[i]))
            continue;
        if (lgw_appendf_pub(out, cap, used, "    %s\n", listed->n[i]))
            return 2;
    }
    return lgw_appendf_pub(out, cap, used,
                      "\n  Adding a lint gate is a THREE-file operation. You wired the Makefile\n"
                      "  and gate_commands.def; add the gate name to the <!-- LINT-GATES-BEGIN/END -->\n"
                      "  block in %s too.\n", doc_path);
}
static int lgw_check_g(const struct sr_set *listed, const struct sr_set *doc,
                       const char *doc_path, char *out, size_t cap, size_t *used, int *fail)
{
    int any = 0;
    for (int i = 0; i < doc->count; i++)
        if (!sr_has(listed, doc->n[i]))
            any = 1;
    if (!any)
        return 0;
    *fail = 1;
    if (lgw_appendf_pub(out, cap, used,
                    "FAIL: gate(s) documented in %s but NOT in Makefile LINT_GATES/LINT_FAST_GATES:\n",
                    doc_path))
        return 2;
    for (int i = 0; i < doc->count; i++) {
        if (sr_has(listed, doc->n[i]))
            continue;
        if (lgw_appendf_pub(out, cap, used, "    %s\n", doc->n[i]))
            return 2;
    }
    return lgw_appendf_pub(out, cap, used,
                      "\n  %s documents a gate the Makefile does not list. Either add it to\n"
                      "  LINT_GATES (or LINT_FAST_GATES), or remove it from the doc block.\n",
                      doc_path);
}

static int lgw_makefile_has_target(const char *makefile, const char *gate)
{
    FILE *f = fopen(makefile, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", makefile);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    size_t glen = strlen(gate);
    int found = 0;
    while ((n = getline(&line, &cap, f)) >= 0) {
        if ((size_t)n > glen && strncmp(line, gate, glen) == 0 && line[glen] == ':') {
            found = 1;
            break;
        }
    }
    int rc = fin(f, line, makefile, 0);
    return rc ? rc : found;
}

static int lgw_check_c(const char *makefile, const struct sr_set *listed,
                       char *out, size_t cap, size_t *used, int *fail)
{
    int any = 0;
    for (int i = 0; i < listed->count; i++) {
        int r = lgw_makefile_has_target(makefile, listed->n[i]);
        if (r < 0)
            return r;
        if (!r)
            any = 1;
    }
    if (!any)
        return 0;
    *fail = 1;
    if (lgw_appendf_pub(out, cap, used,
                    "FAIL: listed gate(s) with no 'check-...:' target in %s:\n", makefile))
        return 2;
    for (int i = 0; i < listed->count; i++) {
        int r = lgw_makefile_has_target(makefile, listed->n[i]);
        if (r < 0)
            return r;
        if (!r && lgw_appendf_pub(out, cap, used, "    %s\n", listed->n[i]))
            return 2;
    }
    return lgw_append(out, cap, used,
                      "\n  ZCL_LINT_SERIAL=1 runs the gate list as Make prerequisites. A listed\n"
                      "  name with no rule makes that fallback fail with 'No rule to make target'\n"
                      "  while the parallel path stays green — check a typo in the list first.\n");
}

/* Whitespace-split like unquoted `for tok in $cmd`; every non-'$' token
 * ending in ".sh" must exist under root. */
static int lgw_check_one_command(const char *root, const char *gate, const char *cmd,
                                 char *out, size_t cap, size_t *used, int *fail)
{
    char buf[8192];
    if (ovf(snprintf(buf, sizeof buf, "%s", cmd), sizeof buf))
        return 2;
    char *save = NULL;
    for (char *tok = strtok_r(buf, " \t\n", &save); tok; tok = strtok_r(NULL, " \t\n", &save)) {
        if (strchr(tok, '$'))
            continue;
        size_t tl = strlen(tok);
        if (tl < 3 || strcmp(tok + tl - 3, ".sh") != 0)
            continue;
        const char *rel = (tok[0] == '.' && tok[1] == '/') ? tok + 2 : tok;
        char path[8192];
        if (ovf(snprintf(path, sizeof path, "%s/%s", root, rel), sizeof path))
            return 2;
        struct stat st;
        if (stat(path, &st) == 0)
            continue;
        *fail = 1;
        if (lgw_appendf_pub(out, cap, used, "    %s -> %s\n", gate, rel))
            return 2;
    }
    return 0;
}
static int lgw_check_d(const char *root, const char *driver, const struct sr_set *table,
                       char *out, size_t cap, size_t *used, int *fail)
{
    static char body[LGW_BUF];
    size_t bused = 0;
    for (int i = 0; i < table->count; i++) {
        char cmd[LGW_BUF];
        if (lgw_print_command(driver, table->n[i], cmd, sizeof cmd))
            return 2;
        if (cmd[0] == '\0')
            continue;
        int local_fail = 0;
        if (lgw_check_one_command(root, table->n[i], cmd, body, sizeof body, &bused,
                                  &local_fail))
            return 2;
    }
    if (bused == 0)
        return 0;
    *fail = 1;
    if (lgw_append(out, cap, used,
                   "FAIL: gate_command() entries naming a script that does not exist:\n"))
        return 2;
    if (lgw_appendf_pub(out, cap, used, "%s", body))
        return 2;
    return lgw_append(out, cap, used,
                      "\n  The case table is a string table — nothing type-checks these paths.\n"
                      "  Fix the path, or add the script.\n");
}

/* ── E: lintc family-file line ceiling ───────────────────────────────────── */
static int lgw_count_lines(const char *path, long *out)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", path);
    long n = 0;
    int c;
    while ((c = fgetc(f)) != EOF)
        if (c == '\n')
            n++;
    int bad = ferror(f);
    fclose(f);
    if (bad)
        return die("z23-lint: read error on %s\n", path);
    *out = n;
    return 0;
}
static int lgw_read_ceiling(const char *lintc_h, long *out)
{
    FILE *f = fopen(lintc_h, "r");
    if (!f)
        return -1;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    long found = -1;
    while (found < 0 && (n = getline(&line, &cap, f)) >= 0) {
        (void)n;
        const char *p = line;
        if (strncmp(p, "#define", 7) != 0)
            continue;
        p += 7;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "LINT_FAMILY_CEILING", 19) != 0)
            continue;
        p += 19;
        while (*p == ' ' || *p == '\t')
            p++;
        if (isdigit((unsigned char)*p))
            found = atol(p);
    }
    int bad = ferror(f);
    free(line);
    fclose(f);
    if (bad)
        return die("z23-lint: read error on %s\n", lintc_h);
    *out = found;
    return found < 0 ? -2 : 0;
}
/* Appends "    <path> has <lines> lines (ceiling <ceiling>)\n" to `over`
 * for every tools/lint/lintc/gate_*.c file over `ceiling`. */
static int lgw_scan_family_files(const char *lintc_dir, long ceiling, char *over,
                                 size_t cap, size_t *used)
{
    DIR *d = opendir(lintc_dir);
    if (!d)
        return die("z23-lint: cannot open %s\n", lintc_dir);
    struct dirent *de;
    int rc = 0;
    while (rc == 0 && (de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        size_t nl = strlen(nm);
        if (strncmp(nm, "gate_", 5) != 0 || nl < 3 || strcmp(nm + nl - 2, ".c") != 0)
            continue;
        char path[4096];
        if (ovf(snprintf(path, sizeof path, "%s/%s", lintc_dir, nm), sizeof path)) {
            rc = 2;
            break;
        }
        long lines = 0;
        rc = lgw_count_lines(path, &lines);
        if (rc)
            break;
        if (lines > ceiling)
            rc = lgw_appendf_pub(over, cap, used, "    %s has %ld lines (ceiling %ld)\n",
                                 path, lines, ceiling);
    }
    closedir(d);
    return rc;
}

static int lgw_check_e(const char *root, char *out, size_t cap, size_t *used, int *fail)
{
    char lintc_dir[4096], lintc_h[4160];
    if (ovf(snprintf(lintc_dir, sizeof lintc_dir, "%s/tools/lint/lintc", root),
            sizeof lintc_dir))
        return 2;
    struct stat st;
    if (stat(lintc_dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;
    if (ovf(snprintf(lintc_h, sizeof lintc_h, "%s/lintc.h", lintc_dir), sizeof lintc_h))
        return 2;
    long ceiling = 0;
    int rc = lgw_read_ceiling(lintc_h, &ceiling);
    if (rc == -2) {
        *fail = 1;
        return lgw_appendf_pub(out, cap, used,
                           "FAIL: %s does not define LINT_FAMILY_CEILING.\n"
                           "      The family-file line budget exists exactly once, in that header;\n"
                           "      a tree where it cannot be read is a tree whose budget cannot be\n"
                           "      verified. Restore the definition.\n", lintc_h);
    }
    if (rc)
        return rc;
    static char over[LGW_BUF];
    size_t oused = 0;
    rc = lgw_scan_family_files(lintc_dir, ceiling, over, sizeof over, &oused);
    if (rc)
        return rc;
    if (oused == 0)
        return 0;
    *fail = 1;
    if (lgw_appendf_pub(out, cap, used,
                    "FAIL: lint-runtime family file(s) over the %ld-line ceiling:\n", ceiling))
        return 2;
    if (lgw_appendf_pub(out, cap, used, "%s", over))
        return 2;
    return lgw_append(out, cap, used,
                      "\n  'z23-lint --families' prints every family's headroom. Split the\n"
                      "  family or move the new gate to a family with room — the ceiling\n"
                      "  is what keeps each family file reviewable in one sitting.\n");
}

/* ── check H: no gate_commands.def row name may appear twice ──────────────
 * The first row for a name wins, so a duplicated name is a DEAD row
 * shadowing the live one — the 2026-09-29 drift that silently dropped
 * --selftest from check-no-new-repair-rung in driver runs (the Make recipe
 * kept it). The set read for A/B dedups by design, so this check walks every
 * row and fails on any repeated name, naming it. */
static int lgw_cmp_label(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

struct lgw_labels {
    char (*names)[SR_NAME];
    int n;
};

static int lgw_row_label(void *ctx, const char *name, const char *cmd)
{
    struct lgw_labels *l = ctx;
    (void)cmd;
    if (l->n >= SR_ALLOW || strlen(name) >= SR_NAME)
        return die("z23-lint: gate label overflow\n", "");
    memcpy(l->names[l->n], name, strlen(name) + 1);
    l->n++;
    return 0;
}

static int lgw_check_dup(const char *driver, char *out, size_t cap,
                         size_t *used, int *fail)
{
    static char labels[SR_ALLOW][SR_NAME];
    struct lgw_labels l = { labels, 0 };
    int rc = lgw_each_kind(driver, LGW_KIND_CMD, lgw_row_label, &l);
    if (rc)
        return rc;
    int n = l.n;
    if (n == 0) {
        *fail = 1;
        return lgw_appendf_pub(out, cap, used,
                           "FAIL: '%s' holds no LINT_ROW lines.\n"
                           "      The duplicate-label check cannot prove the command table is\n"
                           "      shadow-free; restore the table.\n", driver);
    }
    qsort(labels, (size_t)n, SR_NAME, lgw_cmp_label);
    for (int i = 1; i < n; i++) {
        if (strcmp(labels[i - 1], labels[i]) != 0)
            continue;
        *fail = 1;
        if (lgw_appendf_pub(out, cap, used,
                        "FAIL: gate_commands.def row name '%s' appears twice — the first row\n"
                        "      wins, so the other is dead shadowing. Delete the stale row.\n",
                        labels[i]))
            return 2;
        while (i + 1 < n && strcmp(labels[i], labels[i + 1]) == 0)
            i++;
    }
    return 0;
}

/* ── check I: the LINT_ROW_FILES per-file marker rows ────────────────────
 * A marker row licenses the run driver to narrow a gate to a changed-path
 * set, so it must name a gate the lists actually run, appear exactly once,
 * and name source paths that exist under the scanned root. Anything else is
 * dead or broken wiring behind a faster-looking lane pass. */
struct lgw_files_ctx {
    const char *root;
    const struct sr_set *listed;
    char *out;
    size_t cap;
    size_t *used;
    int *fail;
};

static int lgw_files_token(const struct lgw_files_ctx *c, const char *gate,
                           const char *tok)
{
    char path[LGW_LINE];
    struct stat st;
    if (tok[0] == '$')
        return 0;
    if (tok[0] == '.' && tok[1] == '/')
        tok += 2;
    if (ovf(snprintf(path, sizeof path, "%s/%s", c->root, tok), sizeof path))
        return die("z23-lint: marker source path too long\n", "");
    if (stat(path, &st) == 0)
        return 0;
    *(c->fail) = 1;
    return lgw_appendf_pub(c->out, c->cap, c->used,
                    "FAIL: LINT_ROW_FILES marker for '%s' names source '%s' that does not\n"
                    "      exist under the scanned root. The narrow pass diffs the gate's own\n"
                    "      sources; a path that is not there can never match. Fix the marker.\n",
                    gate, tok) ? 2 : 0;
}

static int lgw_files_row_visit(void *ctx, const char *name, const char *files)
{
    struct lgw_files_ctx *c = ctx;
    if (!sr_has(c->listed, name)) {
        *(c->fail) = 1;
        return lgw_appendf_pub(c->out, c->cap, c->used,
                        "FAIL: LINT_ROW_FILES marker names gate '%s', which no\n"
                        "      LINT_GATES/LINT_FAST_GATES list runs. A per-file marker for a gate\n"
                        "      that never runs is dead wiring; remove the marker row.\n",
                        name) ? 2 : 0;
    }
    if (files[0] == '\0') {
        *(c->fail) = 1;
        return lgw_appendf_pub(c->out, c->cap, c->used,
                        "FAIL: LINT_ROW_FILES marker for '%s' names no sources. The narrow\n"
                        "      pass cannot prove the gate's own code matches the base; remove\n"
                        "      the marker or name what it reads.\n",
                        name) ? 2 : 0;
    }
    const char *p = files;
    while (*p) {
        const char *q = p;
        char tok[LGW_LINE];
        while (*q && *q != ' ')
            q++;
        if ((size_t)(q - p) >= sizeof tok)
            return die("z23-lint: marker source token too long\n", "");
        if (q > p) {
            memcpy(tok, p, (size_t)(q - p));
            tok[q - p] = '\0';
            if (lgw_files_token(c, name, tok))
                return 2;
        }
        p = *q ? q + 1 : q;
    }
    return 0;
}

static int lgw_check_files(const char *root, const char *driver,
                           const struct sr_set *listed, char *out, size_t cap,
                           size_t *used, int *fail)
{
    static char labels[SR_ALLOW][SR_NAME];
    struct lgw_labels l = { labels, 0 };
    struct lgw_files_ctx c = { root, listed, out, cap, used, fail };
    int rc = lgw_each_kind(driver, LGW_KIND_FILES, lgw_row_label, &l);
    if (rc == 0 && l.n > 1) {
        qsort(labels, (size_t)l.n, SR_NAME, lgw_cmp_label);
        for (int i = 1; rc == 0 && i < l.n; i++) {
            if (strcmp(labels[i - 1], labels[i]) != 0)
                continue;
            *fail = 1;
            rc = lgw_appendf_pub(out, cap, used,
                            "FAIL: LINT_ROW_FILES marker '%s' appears twice — the first row\n"
                            "      wins, so the other is dead shadowing. Delete the stale marker.\n",
                            labels[i]) ? 2 : 0;
            while (i + 1 < l.n && strcmp(labels[i], labels[i + 1]) == 0)
                i++;
        }
    }
    if (rc == 0)
        rc = lgw_each_kind(driver, LGW_KIND_FILES, lgw_files_row_visit, &c);
    return rc;
}

/* ── orchestration ───────────────────────────────────────────────────────── */
/* Existence of the three source files, plus 1 if any is missing (message
 * already printed to `out`). */
static int lgw_paths_exist(const char *makefile, const char *driver, const char *doc,
                           FILE *out)
{
    struct stat st;
    if (stat(makefile, &st) != 0) {
        fprintf(out, "FAIL: no Makefile at %s\n", makefile);
        fputs("      Run this check from the repository root; if the file is missing,\n"
              "      restore it from your checkout before retrying.\n", out);
        return 1;
    }
    if (stat(driver, &st) != 0) {
        fprintf(out, "FAIL: no gate_commands.def at %s\n", driver);
        fputs("      Check that tools/lint/lintc/gate_commands.def is present and\n"
              "      accessible in the repository you are checking, then retry.\n", out);
        return 1;
    }
    if (stat(doc, &st) != 0) {
        fprintf(out, "FAIL: no %s\n", doc);
        fputs("      Restore docs/DEFENSIVE_CODING.md in the repository you are\n"
              "      checking so the documented gate list can be verified.\n", out);
        return 1;
    }
    return 0;
}

/* Loads `doc` (the check-* tokens inside the DEFENSIVE_CODING.md
 * LINT-GATES block). Returns 0 ok, 1 rejected (message already printed),
 * 2 die()'d. */
static int lgw_load_doc_set(const char *doc, FILE *out, struct sr_set *docset)
{
    docset->count = 0;
    int rc = lgw_extract_doc_block(doc, docset);
    if (rc)
        return rc;
    if (docset->count == 0) {
        fprintf(out, "FAIL: missing or empty <!-- LINT-GATES-BEGIN/END --> block in %s\n",
               doc);
        fputs("      Add the canonical gate list so this gate can verify three-way\n"
             "      parity between the Makefile, gate_commands.def, and the doc.\n", out);
        return 1;
    }
    return 0;
}

/* Builds `listed` (LINT_GATES ∪ LINT_FAST_GATES) and `table` (the driver's
 * --list). Returns 0 ok, 1 rejected (message already printed), 2 die()'d. */
static int lgw_load_sets(const char *makefile, const char *driver, FILE *out,
                         struct sr_set *listed, struct sr_set *table)
{
    struct sr_set umbrella = { .count = 0 }, fastg = { .count = 0 };
    int rc = lgw_extract_var(makefile, "LINT_GATES", &umbrella);
    if (rc == 0)
        rc = lgw_extract_var(makefile, "LINT_FAST_GATES", &fastg);
    if (rc)
        return rc;
    if (umbrella.count == 0) {
        fprintf(out, "FAIL: LINT_GATES is empty or unparseable in %s\n", makefile);
        fputs("      This gate cannot verify wiring it cannot read. Fix the list shape\n"
             "      (a 'LINT_GATES := \\' block of backslash-continued check-* names).\n",
             out);
        return 1;
    }
    listed->count = 0;
    for (int i = 0; i < umbrella.count && rc == 0; i++)
        rc = sr_add(listed, umbrella.n[i]);
    for (int i = 0; i < fastg.count && rc == 0; i++)
        rc = sr_add(listed, fastg.n[i]);
    if (rc)
        return rc;
    table->count = 0;
    rc = lgw_driver_list(driver, table);
    if (rc)
        return rc;
    if (table->count == 0) {
        fprintf(out, "FAIL: '%s' holds no LINT_ROW gate names.\n", driver);
        fputs("      Either the table file is truncated or its rows no longer match\n"
             "      the LINT_ROW(\"name\", \"command\") shape. Worse than a missing entry.\n",
             out);
        return 1;
    }
    return 0;
}

static int lgw_run_checks(const char *root, const char *makefile, const char *driver,
                          const char *doc, const struct sr_set *listed,
                          const struct sr_set *table, const struct sr_set *docset,
                          char *faults, size_t cap, size_t *used, int *fail)
{
    if (lgw_check_a(listed, table, faults, cap, used, fail)) return 2;
    if (lgw_check_b(listed, table, faults, cap, used, fail)) return 2;
    if (lgw_check_c(makefile, listed, faults, cap, used, fail)) return 2;
    if (lgw_check_d(root, driver, table, faults, cap, used, fail)) return 2;
    if (lgw_check_e(root, faults, cap, used, fail)) return 2;
    if (lgw_check_f(listed, docset, doc, faults, cap, used, fail)) return 2;
    if (lgw_check_g(listed, docset, doc, faults, cap, used, fail)) return 2;
    if (lgw_check_dup(driver, faults, cap, used, fail)) return 2;
    return lgw_check_files(root, driver, listed, faults, cap, used, fail);
}

int lgw_check_root(const char *root, FILE *out)
{
    char makefile[4096], driver[4096], doc[4096];
    if (ovf(snprintf(makefile, sizeof makefile, "%s/Makefile", root), sizeof makefile)
        || ovf(snprintf(driver, sizeof driver, "%s/tools/lint/lintc/gate_commands.def", root),
              sizeof driver)
        || ovf(snprintf(doc, sizeof doc, "%s/docs/DEFENSIVE_CODING.md", root), sizeof doc))
        return 2;
    int rc = lgw_paths_exist(makefile, driver, doc, out);
    if (rc)
        return rc;

    struct sr_set listed, table, docset;
    rc = lgw_load_sets(makefile, driver, out, &listed, &table);
    if (rc == 0)
        rc = lgw_load_doc_set(doc, out, &docset);
    if (rc)
        return rc;

    static char faults[LGW_BUF];
    size_t used = 0;
    int fail = 0;
    rc = lgw_run_checks(root, makefile, driver, doc, &listed, &table, &docset, faults,
                        sizeof faults, &used, &fail);
    if (rc)
        return rc;

    if (used > 0)
        fputs(faults, out);
    if (fail)
        return 1;
    fprintf(out,
           "OK: lint gate wiring is complete \xe2\x80\x94 %d listed gate(s), %d table entry(ies), "
           "%d documented, exact parity.\n",
           listed.count, table.count, docset.count);
    return 0;
}

static int lgw_resolve_root(char *out, size_t cap)
{
    const char *ov = env_or("ZCL_GATE_WIRING_ROOT", "");
    if (ov[0])
        return ovf(snprintf(out, cap, "%s", ov), cap);
    return cic_repo_root(out, cap);
}

int check_lint_gate_wiring_run(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    char root[4096];
    if (lgw_resolve_root(root, sizeof root))
        return 2;
    return lgw_check_root(root, stdout);
}
