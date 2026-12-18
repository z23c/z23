/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate family — check-fleet-vitals of the C23 lint runtime, the
 * replacement for tools/lint/check_fleet_vitals.sh. Holds the fleet vitals
 * catalog (engine/composition/fleet_vitals.def, the ONE declaration of what
 * a fleet metric is) closed, complete and identical to the table
 * docs/agent/FLEET_LEDGER.md renders: every FLEET_VITAL row carries four strings
 * and an integer cadence, every id is unique and named, every unit and why
 * is non-empty, every agg is gauge or sum, and the doc table lists exactly
 * the catalog's ids in the catalog's own order. A hollow catalog (below the
 * floor) refuses with exit 2: a catalog that stopped parsing must never
 * read as clean. A metric id is IDENTITY — rows already signed carry its
 * position, so a silent edit re-points stored history at a different
 * metric.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_text.h"
#include "lintc_read_regular.h"
#if defined(_WIN32)
#include "base/safe_alloc.h"
#include "lintc_denied_fixture.h"
#include "lintc_sig.h"
#include "platform/path_compat.h"
#include "platform/positioned_file.h"
#include "platform/process_lifecycle.h"
#endif

/* Every static name carries the fv_ prefix: the code index links test
 * closures by symbol name. */

enum {
    FV_ROWS = 4096, FV_FIELD = 512, FV_LINEBUF = 16384,
    FV_IDS = 8192, FV_IDBUF = 512, FV_PATH = 8192
};

static const char k_fv_def_default[] = "engine/composition/fleet_vitals.def";
static const char k_fv_doc_default[] = "docs/agent/FLEET_LEDGER.md";
static const char k_fv_gate[] = "check_fleet_vitals";

/* One parsed row. The five scan fields were joined TSV and re-split in the
 * script, so a quoted string containing a tab shifted the same columns both
 * times; fv_row keeps the post-split view. */
struct fv_row {
    char id[FV_FIELD], unit[FV_FIELD], agg[FV_FIELD];
    char cadence[FV_FIELD], why[FV_FIELD];
    bool malformed;
};

struct fv_ids { char v[FV_IDS][FV_IDBUF]; int n; };

/* Output sinks; the self-test silences both for its stub runs, exactly as
 * the script's >/dev/null 2>&1 did. */
static FILE *g_fv_out = NULL, *g_fv_err = NULL;

static void fv_out_line(const char *fmt, ...)
{
    va_list ap;
    if (!g_fv_out)
        return;
    va_start(ap, fmt);
    vfprintf(g_fv_out, fmt, ap);
    va_end(ap);
    fputc('\n', g_fv_out);
}

static void fv_err_line(const char *fmt, ...)
{
    va_list ap;
    if (!g_fv_err)
        return;
    va_start(ap, fmt);
    vfprintf(g_fv_err, fmt, ap);
    va_end(ap);
    fputc('\n', g_fv_err);
}

/* The script's awk string regex "([^"\\]|\\.)*": an escaped pair never ends
 * the literal. Returns 0 and fills out[0..*n), -1 on field overflow. */
static int fv_extract_strings(const char *buf, char out[][FV_FIELD],
                              int maxn, int *n)
{
    *n = 0;
    for (const char *p = buf; *p; ) {
        const char *start, *q;
        size_t len;
        if (*p != '"') { p++; continue; }
        start = p + 1;
        q = start;
        while (*q) {
            if (*q == '\\' && q[1]) { q += 2; continue; }
            if (*q == '"') break;
            q++;
        }
        if (*q != '"') { p++; continue; }
        len = (size_t)(q - start);
        if (*n >= maxn || len >= FV_FIELD) return -1;
        memcpy(out[*n], start, len);
        out[*n][len] = '\0';
        (*n)++;
        p = q + 1;
    }
    return 0;
}

/* Cadence: the first digit run in the row text with every quoted literal
 * removed — the script's gsub-then-match, not "the fourth argument". */
static void fv_find_cadence(const char *buf, char *out, size_t cap)
{
    size_t n = 0;
    out[0] = '\0';
    for (const char *p = buf; *p; ) {
        if (*p == '"') {
            p++;
            while (*p) {
                if (*p == '\\' && p[1]) { p += 2; continue; }
                if (*p == '"') { p++; break; }
                p++;
            }
            continue;
        }
        if (*p >= '0' && *p <= '9') {
            while (*p >= '0' && *p <= '9' && n + 1 < cap)
                out[n++] = *p++;
            out[n] = '\0';
            return;
        }
        p++;
    }
}

static bool fv_row_starts(const char *line)
{
    return strncmp(line, "FLEET_VITAL(", 12) == 0;
}

/* Copy one tab-delimited field of p into dst and return p past the
 * delimiter run; the last field takes the remainder without its trailing
 * tabs. A field longer than dst is cut to fit. */
static const char *fv_field_take(const char *p, int last, char *dst)
{
    const char *start = p, *end;
    if (last) {
        end = p + strlen(p);
        while (end > start && end[-1] == '\t') end--;
    } else {
        while (*p && *p != '\t') p++;
        end = p;
        while (*p == '\t') p++;
    }
    size_t len = (size_t)(end - start);
    if (len >= FV_FIELD) len = FV_FIELD - 1;
    memcpy(dst, start, len);
    dst[len] = '\0';
    return p;
}

/* Join the four strings and the cadence TSV, then split the way the
 * script's `IFS=$'\t' read` did: tab is an IFS-whitespace character, so
 * leading and trailing tab runs are stripped and every RUN of tabs is ONE
 * delimiter — an empty string field therefore shifts every later field,
 * exactly as the script's read shifted them. The fifth field takes the
 * verbatim remainder. Returns 0, or 2 when the join does not fit. */
static int fv_row_fields(char parts[][FV_FIELD], const char *cadence,
                         struct fv_row *r)
{
    static char joined[FV_LINEBUF + 6 * FV_FIELD];
    char *f[5] = { r->id, r->unit, r->agg, r->cadence, r->why };
    const char *p;
    size_t used = 0;
    joined[0] = '\0';
    for (int i = 0; i < 4; i++) {
        const char *s = (i == 3) ? cadence : parts[i];
        if (lct_appendf(joined, sizeof joined, &used, "%s\t", s))
            return 2;
    }
    if (lct_appendf(joined, sizeof joined, &used, "%s", parts[3]))
        return 2;
    p = joined;
    while (*p == '\t') p++;
    for (int i = 0; i < 5; i++)
        p = fv_field_take(p, i == 4, f[i]);
    return 0;
}

/* Close one collected row: extract, cadence, TSV-split — or MALFORMED. */
static void fv_close_row(const char *buf, struct fv_row *r)
{
    char parts[8][FV_FIELD];
    char cadence[FV_FIELD];
    int np = 0;
    r->malformed = false;
    if (fv_extract_strings(buf, parts, 8, &np) != 0)
        r->malformed = true;
    fv_find_cadence(buf, cadence, sizeof cadence);
    if (np != 4 || cadence[0] == '\0')
        r->malformed = true;
    else if (fv_row_fields(parts, cadence, r))
        r->malformed = true;
    if (r->malformed)
        r->id[0] = r->unit[0] = r->agg[0] = r->cadence[0]
            = r->why[0] = '\0';
}

static int fv_line(char *line, ssize_t n)
{
#if defined(_WIN32)
    /* Binary mode must not hide a suffix after Ctrl-Z or a NUL. */
    if (memchr(line, '\0', (size_t)n)) return -1;
    if (n >= 2 && line[n - 2] == '\r' && line[n - 1] == '\n')
        line[n - 2] = '\0';
#endif
    if (n > 0 && line[n - 1] == '\n') line[n - 1] = '\0';
    return 0;
}

/* Parse the catalog. Returns 0 ok, >0 die rc, -1 missing, -2 unreadable.
 * A row still open at EOF is dropped silently, and a new FLEET_VITAL(
 * restarts the buffer — both exactly as the awk collected. */
static int fv_parse(const char *path, struct fv_row *rows, int cap, int *rn)
{
    FILE *f = lintc_read_regular(path);
    static char buf[FV_LINEBUF];
    char *line = NULL;
    size_t lcap = 0;
    ssize_t n;
    int collecting = 0, rc = 0;
    size_t buflen = 0;
    *rn = 0;
    if (!f) return errno == EACCES ? -2 : -1;
    while (rc == 0 && (n = getline(&line, &lcap, f)) >= 0) {
        size_t ll;
        if (fv_line(line, n)) {
            rc = die("z23-lint: embedded NUL in %s\n", path);
            break;
        }
        if (fv_row_starts(line)) {
            collecting = 1;
            buflen = 0;
            buf[0] = '\0';
        }
        if (!collecting) continue;
        ll = strlen(line);
        if (buflen + ll >= sizeof buf) {
            rc = die("z23-lint: fleet-vitals row text too long\n", "");
            break;
        }
        memcpy(buf + buflen, line, ll);
        buflen += ll;
        buf[buflen] = '\0';
        if (!lct_ends_with_paren(line)) continue;
        collecting = 0;
        if (*rn >= cap) {
            rc = die("z23-lint: fleet-vitals row overflow\n", "");
            break;
        }
        fv_close_row(buf, &rows[(*rn)++]);
    }
    return fin(f, line, path, rc);
}

static int fv_append_fault(char *out, size_t cap, size_t *used,
                           const char *fmt, const char *a, const char *b)
{
    int k = snprintf(out + *used, cap - *used, fmt, a, b ? b : "");
    if (k < 0 || (size_t)k >= cap - *used)
        return die("z23-lint: fleet-vitals fault buffer overflow\n", "");
    *used += (size_t)k;
    return 0;
}

/* One row's checks, in the script's order: duplicate, unit, agg, cadence,
 * why. A duplicate still checks the rest of the row. */
static int fv_scan_row(const struct fv_row *rows, int i,
                       char *out, size_t cap, size_t *used)
{
    const struct fv_row *r = &rows[i];
    for (int k = 0; k < i; k++)
        if (rows[k].id[0] && strcmp(rows[k].id, r->id) == 0) {
            if (fv_append_fault(out, cap, used,
                    "  %s: a second row for an id that already has one\n",
                    r->id, NULL))
                return 2;
            break;
        }
    if (r->unit[0] == '\0' && fv_append_fault(out, cap, used,
            "  %s: empty unit \xE2\x80\x94 an integer with no unit is not "
            "a measurement\n", r->id, NULL))
        return 2;
    if (strcmp(r->agg, "gauge") != 0 && strcmp(r->agg, "sum") != 0
        && fv_append_fault(out, cap, used,
            "  %s: agg '%s' is neither gauge nor sum\n", r->id, r->agg))
        return 2;
    if (!lct_is_digits(r->cadence) && fv_append_fault(out, cap, used,
            "  %s: cadence '%s' is not a non-negative integer\n",
            r->id, r->cadence))
        return 2;
    if (r->why[0] == '\0' && fv_append_fault(out, cap, used,
            "  %s: empty why \xE2\x80\x94 nobody can say what the number "
            "is for\n", r->id, NULL))
        return 2;
    return 0;
}

static int fv_scan(const struct fv_row *rows, int n, char *out, size_t cap)
{
    size_t used = 0;
    out[0] = '\0';
    for (int i = 0; i < n; i++) {
        int k;
        if (rows[i].malformed) {
            k = snprintf(out + used, cap - used,
                "  a FLEET_VITAL row does not carry four strings and a "
                "cadence\n");
            if (ovf(k, cap - used)) return 2;
            used += (size_t)k;
            continue;
        }
        if (rows[i].id[0] == '\0') continue;
        if (fv_scan_row(rows, i, out, cap, &used)) return 2;
    }
    return 0;
}

/* The id span [a-z]+\.[a-z0-9_]+ starting at p: on match *e points just
 * past the span and true is returned. */
static bool fv_id_span(const char *p, const char **e)
{
    int letters = 0, tail = 0;
    while (*p >= 'a' && *p <= 'z') { p++; letters++; }
    if (letters == 0 || *p++ != '.') return false;
    while ((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9')
        || *p == '_') { p++; tail++; }
    if (tail == 0) return false;
    *e = p;
    return true;
}

/* The doc table row shape, minus extraction: '|' spaces '`' id '`' spaces
 * '|', with the id [a-z]+\.[a-z0-9_]+ — exactly the awk regex. On match
 * the id span is left in *b..*e. */
static bool fv_doc_shape(const char *line, const char **b, const char **e)
{
    const char *p = line;
    if (*p++ != '|') return false;
    while (*p == ' ' || *p == '\t') p++;
    if (*p++ != '`') return false;
    *b = p;
    if (!fv_id_span(p, e)) return false;
    p = *e;
    if (*p++ != '`') return false;
    while (*p == ' ' || *p == '\t') p++;
    return *p == '|';
}

/* One doc row: shape check then copy the id span. */
static bool fv_doc_id(const char *line, char *id, size_t cap)
{
    const char *b = NULL, *e = NULL;
    size_t len;
    if (!fv_doc_shape(line, &b, &e)) return false;
    len = (size_t)(e - b);
    if (len + 1 > cap) return false;
    memcpy(id, b, len);
    id[len] = '\0';
    return true;
}

static int fv_doc_ids(const char *path, struct fv_ids *ids)
{
    FILE *f = lintc_read_regular(path);
    char *line = NULL;
    size_t lcap = 0;
    ssize_t n;
    int rc = 0;
    ids->n = 0;
    if (!f) return errno == EACCES ? -2 : -1;
    while ((n = getline(&line, &lcap, f)) >= 0) {
        if (fv_line(line, n)) {
            rc = die("z23-lint: embedded NUL in %s\n", path);
            break;
        }
        if (ids->n >= FV_IDS) {
            rc = die("z23-lint: fleet-vitals doc table too large\n", "");
            break;
        }
        if (fv_doc_id(line, ids->v[ids->n], FV_IDBUF))
            ids->n++;
    }
    return fin(f, line, path, rc);
}

/* ── the drift report: the real diff, capped at 40 lines like head -40 ───
 *
 * The script's report WAS `diff <(def_ids) <(rendered) | head -40`. GNU
 * diff's exact hunk addresses are part of the output this gate promised,
 * so the port runs diff(1) itself on two temp id lists (capture_cmd on
 * POSIX, an explicit trusted DIFF on Windows), and prints the first 40
 * lines. An empty list still writes one empty line — the artifact of the
 * script's printf '%s\n' "$var" over an empty string — because the awk
 * comparison saw exactly that. */

static int fv_write_ids(const char *path, char const *const *ids, int n)
{
#if defined(_WIN32)
    FILE *f = lint_fixture_output(path, false);
#else
    FILE *f = fopen(path, "w");
#endif
    if (!f)
        return -1;
    if (n == 0) {
        fputc('\n', f);
    } else {
        for (int i = 0; i < n; i++)
            fprintf(f, "%s\n", ids[i]);
    }
    int bad = ferror(f);
    return fclose(f) == 0 && !bad ? 0 : -1;
}

/* Prints at most 40 lines of a captured diff; returns 0 on success. The
 * capture strips a trailing newline, so a final line without one gets it
 * back — head -40 always emitted complete lines. */
static int fv_print_capped(const char *text)
{
    int lines = 0;
    const char *p = text;
    if (!g_fv_out)
        return 0;
    while (*p && lines < 40) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) + 1 : strlen(p);
        fwrite(p, 1, len, g_fv_out);
        if (!nl)
            fputc('\n', g_fv_out);
        lines++;
        if (!nl)
            break;
        p = nl + 1;
    }
#if defined(_WIN32)
    if (ferror(g_fv_out) || fflush(g_fv_out))
        return die("z23-lint: fleet-vitals cannot write report\n", "");
#endif
    return 0;
}

#if defined(_WIN32)
/* The operator supplies the absolute path to GNU diff. */
static bool fv_diff_pin(char image[FV_PATH], struct platform_directory_path_pin *pin)
{
    wchar_t wide[FV_PATH];
    DWORD n = GetEnvironmentVariableW(L"DIFF", wide, FV_PATH);
    if (!n || n >= FV_PATH || !platform_windows_copy_utf8(wide, image, FV_PATH)
        || !platform_path_drive_absolute(image) || !lint_path_spelling_ok(image)
        || strpbrk(image + 2, ":\"\r\n")
        || !platform_directory_path_pin_observe_file(image, pin))
        return false;
    return true;
}

/* The lists already differ. GNU diff must report status 1. */
static bool fv_diff_complete(const struct platform_process_capture_result *r,
                             const struct platform_process_evidence *e,
                             const char *buf, size_t cap)
{
    return r->exit_code == 1 && r->job.valid && !r->timed_out && !r->output_truncated
        && e->stdout_complete && e->stderr_complete && !e->stderr_observed
        && e->stdout_observed && e->stdout_observed < cap
        && buf[e->stdout_observed - 1] == '\n' && !memchr(buf, '\0', (size_t)e->stdout_observed);
}

static bool fv_diff_executable(const char *image, FILE *lock, FILE *a, FILE *b)
{
    struct platform_positioned_file exe;
    platform_positioned_file_init(&exe);
    bool ok = lock && a && b && platform_positioned_file_open(&exe, image)
              && platform_positioned_file_is_executable(&exe);
    platform_positioned_file_close(&exe);
    return ok;
}

/* Run the pinned image in the private directory, with no shell or PATH resolution. */
static int fv_diff_run(const char *dir, const char *pa, const char *pb)
{
    char image[FV_PATH];
    struct platform_directory_path_pin pin = {0};
    if (!fv_diff_pin(image, &pin))
        return die("z23-lint: set DIFF to an absolute trusted GNU diff executable\n", "");
    FILE *lock = lintc_read_regular(image);
    FILE *a = lintc_read_regular(pa), *b = lintc_read_regular(pb);
    bool ok = fv_diff_executable(image, lock, a, b);
    const char *const args[] = { image, "--", "def-ids", "doc-ids", NULL };
    const char *const env[] = { "LANG=C", "LC_ALL=C", "MSYS=noglob", NULL };
    struct platform_process_options opt = {
        .image = image, .argv = args, .cwd = dir, .env = env
    };
    struct platform_process_capture_result r = {0};
    struct platform_process_evidence e = {0};
    /* One line per id plus hunk addresses and separators. Always drain
     * the full report before emitting its first 40 lines. */
    enum { cap = (FV_ROWS + FV_IDS) * (FV_IDBUF + 64) + 1 };
    char *buf = ok ? zcl_malloc(cap, "fleet-vitals-diff") : NULL;
    ok = buf && platform_process_capture_evidence(&opt, buf, cap, 30000, &r, &e);
    if (a && fclose(a)) ok = false;
    if (b && fclose(b)) ok = false;
    if (lock && fclose(lock)) ok = false;
    platform_directory_path_pin_close(&pin);
    int rc;
    if (!ok || !fv_diff_complete(&r, &e, buf, cap)) {
        rc = die("z23-lint: fleet-vitals GNU diff report failed or incomplete\n", "");
    } else {
        buf[e.stdout_observed] = '\0';
        rc = fv_print_capped(buf);
    }
    free(buf);
    return rc;
}

static int fv_diff_lists(char const *const *a, int na,
                         char const *const *b, int nb)
{
    lint_fixture_dir owned;
    char dir[4096], pa[FV_PATH], pb[FV_PATH];
    if (lint_fixture_private_root(&owned, "test-tmp", "fv-diff-", dir, sizeof dir))
        return 2;
    int rc;
    if (ovf(snprintf(pa, sizeof pa, "%s/def-ids", dir), sizeof pa)
        || ovf(snprintf(pb, sizeof pb, "%s/doc-ids", dir), sizeof pb)
        || fv_write_ids(pa, a, na) || fv_write_ids(pb, b, nb))
        rc = die("z23-lint: fleet-vitals diff fixture failed\n", "");
    else
        rc = fv_diff_run(dir, pa, pb);
    return lint_fixture_cleanup(&owned, dir) ? 2 : rc;
}
#else
static int fv_diff_lists(char const *const *a, int na,
                         char const *const *b, int nb)
{
    static char buf[262144];
    char pa[4096], pb[4096];
    char cmd[8192];
    int fd_a, fd_b, code, rc;
    const char *tmp = env_or("TMPDIR", "/tmp");
    snprintf(pa, sizeof pa, "%s/fv-def-ids-XXXXXX", tmp);
    snprintf(pb, sizeof pb, "%s/fv-doc-ids-XXXXXX", tmp);
    fd_a = mkstemp(pa);
    if (fd_a < 0)
        return die("z23-lint: fleet-vitals diff fixture failed\n", "");
    fd_b = mkstemp(pb);
    if (fd_b < 0) {
        close(fd_a);
        unlink(pa);
        return die("z23-lint: fleet-vitals diff fixture failed\n", "");
    }
    rc = 0;
    if (fv_write_ids(pa, a, na) != 0 || fv_write_ids(pb, b, nb) != 0
        || ovf(snprintf(cmd, sizeof cmd, "diff '%s' '%s'", pa, pb),
               sizeof cmd))
        rc = die("z23-lint: fleet-vitals diff fixture failed\n", "");
    if (!rc && capture_cmd(cmd, buf, sizeof buf, &code) != 0)
        rc = 2;
    if (!rc)
        fv_print_capped(buf);
    close(fd_a);
    close(fd_b);
    unlink(pa);
    unlink(pb);
    return rc;
}
#endif

/* ── the scan ──────────────────────────────────────────────────────────── */

static const char *fv_def_rel(void)
{ return env_or("ZCL_FLEET_VITALS_DEF", k_fv_def_default); }
static const char *fv_doc_rel(void)
{ return env_or("ZCL_FLEET_VITALS_DOC", k_fv_doc_default); }
static int fv_floor(void)
{
    return lct_env_int("ZCL_FLEET_VITALS_FLOOR", 30);
}

/* The doc table must list exactly the catalog's ids in catalog order. An
 * empty side compares as one empty line — the artifact of the script's
 * printf '%s\n' over an empty string, which the diff saw too. */
static int fv_compare_doc(const struct fv_ids *doc, char def_ids[][FV_IDBUF],
                          int n, const char *def_rel, const char *doc_rel)
{
    static const char *a[FV_ROWS];
    static const char *b[FV_IDS];
    static const char *empty = "";
    int na = n, nb = doc->n;
    bool same = doc->n == n;
    for (int i = 0; same && i < n; i++)
        if (strcmp(def_ids[i], doc->v[i]) != 0) same = false;
    if (same) return 0;
    fv_out_line("[%s] FAIL \xE2\x80\x94 %s's vitals table is not %s, "
                "in order:", k_fv_gate, doc_rel, def_rel);
    for (int i = 0; i < n; i++) a[i] = def_ids[i];
    for (int i = 0; i < doc->n; i++) b[i] = doc->v[i];
    if (na == 0) a[na++] = empty;
    if (nb == 0) b[nb++] = empty;
    if (fv_diff_lists(a, na, b, nb)) return 2;
    fv_out_line("        Regenerate the table from the catalog; never "
                "edit one alone.");
    return 1;
}

static bool fv_input_exists(const char *path)
{
#if defined(_WIN32)
    enum lint_path_kind kind;
    return !lint_path_classify(path, &kind) && kind == LINT_PATH_REGULAR;
#else
    return access(path, F_OK) == 0;
#endif
}

/* Both inputs must exist: a hollow scan must never read as clean. */
static int fv_paths_ok(const char *def_path, const char *doc_path)
{
    if (!fv_input_exists(def_path)) {
        fv_err_line("[%s] FATAL \xE2\x80\x94 %s is missing; refusing to "
                    "report a clean scan", k_fv_gate, def_path);
        return 2;
    }
    if (!fv_input_exists(doc_path)) {
        fv_err_line("[%s] FATAL \xE2\x80\x94 %s is missing; the rendered "
                    "table cannot be checked", k_fv_gate, doc_path);
        return 2;
    }
    return 0;
}

/* Load the doc table and compare it to the catalog ids, or FATAL. */
static int fv_doc_stage(const char *doc_path, char id_store[][FV_IDBUF],
                        int n, const char *def_rel, const char *doc_rel)
{
    LINT_LOCAL(doc, struct fv_ids);
    int rc = fv_doc_ids(doc_path, doc);
    if (rc > 0) return rc;
    if (rc < 0) {
        fv_err_line("[%s] FATAL \xE2\x80\x94 %s is missing; the rendered "
                    "table cannot be checked", k_fv_gate, doc_path);
        return 2;
    }
    return fv_compare_doc(doc, id_store, n, def_rel, doc_rel);
}

static int fv_check(const char *root, const char *def_rel,
                    const char *doc_rel, int floor)
{
    LINT_ARRAY(rows, struct fv_row, FV_ROWS);
    static char def_path[FV_PATH], doc_path[FV_PATH];
    static char faults[FV_LINEBUF * 4];
    LINT_ARRAY(id_store, char, FV_ROWS, [FV_IDBUF]);
    int n = 0, rc;
    if (ovf(snprintf(def_path, sizeof def_path, "%s/%s", root, def_rel),
            sizeof def_path)
        || ovf(snprintf(doc_path, sizeof doc_path, "%s/%s", root, doc_rel),
               sizeof doc_path))
        return die("z23-lint: fleet-vitals path too long\n", "");
    rc = fv_paths_ok(def_path, doc_path);
    if (rc) return rc;
    rc = fv_parse(def_path, rows, FV_ROWS, &n);
    if (rc > 0) return rc;
    if (rc < 0) {
        fv_err_line("[%s] FATAL \xE2\x80\x94 %s is missing; refusing to "
                    "report a clean scan", k_fv_gate, def_path);
        return 2;
    }
    if (n < floor) {
        fv_err_line("[%s] FATAL \xE2\x80\x94 %d vitals rows is below the "
                    "floor of %d", k_fv_gate, n, floor);
        fv_err_line("        A catalog that stopped parsing must never read "
                    "as clean.");
        return 2;
    }
    rc = fv_scan(rows, n, faults, sizeof faults);
    if (rc) return rc;
    if (faults[0]) {
        fv_out_line("[%s] FAIL \xE2\x80\x94 the vitals catalog has false "
                    "rows:", k_fv_gate);
        if (g_fv_out)
            fputs(faults, g_fv_out);
        return 1;
    }
    for (int i = 0; i < n; i++) {
        size_t len = strlen(rows[i].id);
        if (len >= FV_IDBUF) len = FV_IDBUF - 1;
        memcpy(id_store[i], rows[i].id, len);
        id_store[i][len] = '\0';
    }
    rc = fv_doc_stage(doc_path, id_store, n, def_rel, doc_rel);
    if (rc) return rc;
    fv_out_line("[%s] OK \xE2\x80\x94 %d vitals; every id unique, every "
                "unit and why named, every agg in the enum, and %s renders "
                "exactly this list", k_fv_gate, n, doc_rel);
    return 0;
}

/* ── self-test ─────────────────────────────────────────────────────────── */

static char g_fv_tmp[4096];
#if defined(_WIN32)
static lint_fixture_dir g_fv_owned;

static int fv_pending(void)
{
    return lsc_pending();
}

static int fv_cleanup_and_raise(void)
{
    lsc_block();
    int rc = g_fv_tmp[0] ? lint_fixture_cleanup(&g_fv_owned, g_fv_tmp) : 0;
    g_fv_tmp[0] = '\0';
    lsc_unblock();
    int sig = lsc_pending();
    if (sig) {
        lsc_finish(sig);
        _exit(128 + sig);
    }
    lsc_reset_in_child();
    return rc;
}
#else
static volatile sig_atomic_t g_fv_signal;

static int fv_pending(void)
{
    return (int)g_fv_signal;
}

static void fv_on_signal(int sig)
{
    g_fv_signal = sig;
}

/* Cleanup with the recorded signal delivered afterwards: the handler only
 * records, removal runs with signals blocked, then the disposition is
 * restored and the signal re-raised, as the EXIT trap's cleanup did. */
static int fv_cleanup_and_raise(void)
{
    int sig = (int)g_fv_signal;
    sigset_t all, old;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &old);
    if (g_fv_tmp[0]) {
        rap_rm_rf(g_fv_tmp);
        g_fv_tmp[0] = '\0';
    }
    if (sig) {
        signal(sig, SIG_DFL);
        sigprocmask(SIG_SETMASK, &old, NULL);
        raise(sig);
        _exit(128 + sig);
    }
    sigprocmask(SIG_SETMASK, &old, NULL);
    return 0;
}
#endif

static int fv_write(const char *rel, const char *text)
{
    char path[4096];
    if (ovf(snprintf(path, sizeof path, "%s/%s", g_fv_tmp, rel), sizeof path))
        return -1;
#if defined(_WIN32)
    return lint_fixture_write(path, text);
#else
    FILE *f;
    f = fopen(path, "w");
    if (!f) return -1;
    fputs(text, f);
    return fclose(f) == 0 ? 0 : -1;
#endif
}

/* The stub run: the script re-invoked itself with env overrides; the gate
 * runs its own check with the same parameters and both streams silenced. */
static int fv_stub(const char *def_rel, const char *doc_rel, int floor)
{
    FILE *saved_out = g_fv_out, *saved_err = g_fv_err;
    int rc;
    g_fv_out = NULL;
    g_fv_err = NULL;
    rc = fv_check(g_fv_tmp, def_rel, doc_rel, floor);
    g_fv_out = saved_out;
    g_fv_err = saved_err;
    return rc;
}

/* The script's mkdir -p: build each parent as well. */
static int fv_mkdirs(void)
{
    static const char *const k_dirs[] = {
        "engine", "engine/composition", "docs", "docs/agent",
    };
    char sub[4096];
    for (size_t i = 0; i < sizeof k_dirs / sizeof k_dirs[0]; i++) {
        if (snprintf(sub, sizeof sub, "%s/%s", g_fv_tmp, k_dirs[i])
            >= (int)sizeof sub)
            return -1;
#if defined(_WIN32)
        if (!platform_private_directory_create(sub))
#else
        if (mkdir(sub, 0755) != 0 && errno != EEXIST)
#endif
            return -1;
    }
    return 0;
}

static int fv_selftest_setup(void)
{
#if defined(_WIN32)
    if (lsc_install()) return -1;
    int rc = lint_fixture_private_root(&g_fv_owned, "test-tmp", "fv-",
                                       g_fv_tmp, sizeof g_fv_tmp);
    if (rc) g_fv_tmp[0] = '\0';
    lsc_unblock();
    if (rc || fv_mkdirs()) {
        fv_cleanup_and_raise();
        return -1;
    }
    return 0;
#else
    struct sigaction sa;
    sigset_t block, old;
    char template[4096];
    const char *tmp;
    char *dir;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fv_on_signal;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGINT);
    sigaddset(&sa.sa_mask, SIGTERM);
    sa.sa_flags = 0;              /* no SA_RESTART, no SA_RESETHAND */
    if (sigaction(SIGINT, &sa, NULL) != 0
        || sigaction(SIGTERM, &sa, NULL) != 0)
        return -1;
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigprocmask(SIG_BLOCK, &block, &old);
    tmp = env_or("TMPDIR", "/tmp");
    if (snprintf(template, sizeof template, "%s/zcl-fleet-vitals.XXXXXX",
                 tmp) >= (int)sizeof template) {
        sigprocmask(SIG_SETMASK, &old, NULL);
        return -1;
    }
    dir = mkdtemp(template);
    if (!dir) {
        sigprocmask(SIG_SETMASK, &old, NULL);
        return -1;
    }
    snprintf(g_fv_tmp, sizeof g_fv_tmp, "%s", dir);
    sigprocmask(SIG_SETMASK, &old, NULL);
    return fv_mkdirs();
#endif
}

/* ── selftest: the bounded append and the widest row join ────────────── */

/* 0 when lct_appendf never moves *used past what fit, else nonzero. */
static int fv_append_cases(void)
{
    char buf[8];
    size_t used = 0;
    int bad = 0;
    buf[0] = '\0';
    bad |= lct_appendf(buf, sizeof buf, &used, "ab") != 0;
    bad |= used != 2;
    bad |= lct_appendf(buf, sizeof buf, &used, "%d", 34567) != 0;
    bad |= used != 7;
    bad |= strcmp(buf, "ab34567") != 0;
    bad |= lct_appendf(buf, sizeof buf, &used, "x") != 2;
    bad |= used != 7;
    bad |= strcmp(buf, "ab34567") != 0;
    /* Cut text leaves its prefix and the NUL inside the buffer, and the next
     * call starts at the same *used: cap - *used never underflows. */
    bad |= lct_appendf(buf, sizeof buf, &used, "yz") != 2;
    bad |= lct_appendf(buf, sizeof buf, &used, "z") != 2;
    bad |= used != 7;
    bad |= strcmp(buf, "ab34567") != 0;
    /* A count at or past the cap is refused without touching the buffer. */
    used = sizeof buf + 1;
    bad |= lct_appendf(buf, sizeof buf, &used, "q") != 2;
    bad |= used != sizeof buf + 1;
    used = sizeof buf;
    bad |= lct_appendf(buf, sizeof buf, &used, "q") != 2;
    bad |= buf[7] != '\0';
    used = 0;
    bad |= lct_appendf(buf, 0, &used, "q") != 2;
    bad |= used != 0;
    return bad;
}

/* 0 when f holds FV_FIELD-1 copies of c (nothing, for c == 0). */
static int fv_field_is(const char *f, char c)
{
    if (!c)
        return f[0] != '\0';
    for (size_t i = 0; i < FV_FIELD - 1; i++)
        if (f[i] != c)
            return 1;
    return f[FV_FIELD - 1] != '\0';
}

/* 0 when the widest row joins whole and an empty field still shifts every
 * later one, else nonzero. */
static int fv_join_cases(void)
{
    char parts[8][FV_FIELD], cadence[FV_FIELD];
    struct fv_row r;
    int bad = 0;
    memset(parts, 'a', sizeof parts);
    memset(cadence, 'c', sizeof cadence);
    cadence[FV_FIELD - 1] = '\0';
    for (int i = 0; i < 8; i++)
        parts[i][FV_FIELD - 1] = '\0';
    memset(parts[1], 'b', FV_FIELD - 1);
    memset(parts[3], 'd', FV_FIELD - 1);
    bad |= fv_row_fields(parts, cadence, &r) != 0;
    bad |= fv_field_is(r.id, 'a') | fv_field_is(r.unit, 'b') |
           fv_field_is(r.agg, 'a') | fv_field_is(r.cadence, 'c') |
           fv_field_is(r.why, 'd');
    /* An empty unit shifts every later field one slot early: agg, cadence
     * and why each take the next string, and why ends empty. */
    parts[1][0] = '\0';
    bad |= fv_row_fields(parts, cadence, &r) != 0;
    bad |= fv_field_is(r.id, 'a') | fv_field_is(r.unit, 'a') |
           fv_field_is(r.agg, 'c') | fv_field_is(r.cadence, 'd') |
           fv_field_is(r.why, 0);
    return bad;
}

static int fv_hardening_selftest(void)
{
    int bad = fv_append_cases() | fv_join_cases();
    if (bad)
        fv_err_line("%s: SELFTEST FAILED \xE2\x80\x94 a full buffer advanced "
                    "its count, or the widest row did not split\n", k_fv_gate);
    else
        fv_out_line("  selftest ok: a full buffer refuses the append without "
                    "moving its count; the widest row joins and splits\n");
    return bad;
}

/* Require the violation itself. A failed diff report is not evidence. */
static int fv_case_reject(const char *def, const char *doc,
                          const char *ok, const char *fail)
{
    if (fv_write("engine/composition/fleet_vitals.def", def)
        || fv_write("docs/agent/FLEET_LEDGER.md", doc))
        return die("z23-lint: failed to write fleet-vitals case: %s\n", ok);
    int rc = fv_stub("engine/composition/fleet_vitals.def",
                     "docs/agent/FLEET_LEDGER.md", 1);
    if (rc == 1) {
        fv_out_line("  selftest ok: %s", ok);
        return 0;
    }
    if (rc)
        fv_err_line("%s: SELFTEST FAILED: %s returned %d instead of 1", k_fv_gate, ok, rc);
    else
        fv_err_line("%s: SELFTEST FAILED \xE2\x80\x94 %s", k_fv_gate, fail);
    return 1;
}

/* The sound catalog must pass: 0, or 1 after a failure line. */
static int fv_sound_case(const char *def, const char *doc)
{
    if (fv_write("engine/composition/fleet_vitals.def", def) == 0
        && fv_write("docs/agent/FLEET_LEDGER.md", doc) == 0
        && fv_stub("engine/composition/fleet_vitals.def",
                   "docs/agent/FLEET_LEDGER.md", 1) == 0) {
        fv_out_line("  selftest ok: a complete row with a matching doc "
                    "table");
        return 0;
    }
    fv_err_line("%s: SELFTEST FAILED \xE2\x80\x94 a sound catalog did "
                "not pass", k_fv_gate);
    return 1;
}

int check_fleet_vitals_selftest(void)
{
    /* The lint dispatcher can reach this entry point directly; the sinks
     * must never stay NULL here. */
    if (!g_fv_out) g_fv_out = stdout;
    if (!g_fv_err) g_fv_err = stderr;
    {
    static const char good_def[] =
        "FLEET_VITAL(\"box.load1\", \"load\", \"gauge\", 300, "
        "\"room for a lane\")\n";
    static const char good_doc[] =
        "| id | unit | agg |\n| --- | --- | --- |\n"
        "| `box.load1` | count | sum |\n";
    static const char dup_def[] =
        "FLEET_VITAL(\"box.load1\", \"load\", \"gauge\", 300, \"a\")\n"
        "FLEET_VITAL(\"box.load1\", \"load\", \"sum\", 5, \"b\")\n";
    static const char dup_doc[] =
        "| id | unit | agg |\n| --- | --- | --- |\n"
        "| `box.load1` | count | sum |\n"
        "| `box.load1` | count | sum |\n";
    static const char unit_def[] =
        "FLEET_VITAL(\"box.load1\", \"\", \"gauge\", 300, \"a\")\n";
    static const char agg_def[] =
        "FLEET_VITAL(\"box.load1\", \"load\", \"average\", 300, \"a\")\n";
    static const char drift_doc[] =
        "| id | unit | agg |\n| --- | --- | --- |\n"
        "| `box.cores` | count | sum |\n";
    int fails = 0, rc;
    if (fv_selftest_setup() != 0) {
        fv_err_line("%s: SELFTEST FAILED \xE2\x80\x94 cannot create the "
                    "fixture tree", k_fv_gate);
        return 1;
    }
    if (fv_pending()) { fv_cleanup_and_raise(); return 1; }
    fails += fv_hardening_selftest();

    fails += fv_sound_case(good_def, good_doc);
    if (fv_pending()) { fv_cleanup_and_raise(); return 1; }
    fails += fv_case_reject(dup_def, dup_doc, "a duplicate id",
                            "a duplicate id passed");
    if (fv_pending()) { fv_cleanup_and_raise(); return 1; }
    fails += fv_case_reject(unit_def, good_doc, "an empty unit",
                            "an empty unit passed");
    if (fv_pending()) { fv_cleanup_and_raise(); return 1; }
    fails += fv_case_reject(agg_def, good_doc, "an agg outside the enum",
                            "an agg outside the enum passed");
    if (fv_pending()) { fv_cleanup_and_raise(); return 1; }
    fails += fv_case_reject(good_def, drift_doc,
                            "a doc table that names a different id",
                            "a drifted doc table passed");
    rc = fv_stub("missing.def", "docs/agent/FLEET_LEDGER.md", 1);
    if (rc == 2)
        fv_out_line("  selftest ok: a missing .def exits 2");
    else {
        fv_err_line("%s: SELFTEST FAILED \xE2\x80\x94 a missing .def did "
                    "not exit 2 (rc=%d)", k_fv_gate, rc);
        fails++;
    }
    if (fv_cleanup_and_raise()) return 1;
    if (fails) return 1;
    fv_out_line("[%s] SELFTEST PASS (duplicate id, empty unit, unknown agg "
                "and a drifted doc table all fail; a sound catalog passes; "
                "a missing .def exits 2)", k_fv_gate);
    return 0;
    }
}

#if defined(_WIN32)
/* A lossy CRT conversion must not select a different catalog or render. */
static bool fv_path_exact(const wchar_t *name, const char *value)
{
    wchar_t wide[FV_PATH];
    char path[FV_PATH];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(name, wide, FV_PATH);
    if (!n)
        return (!value || !*value) &&
               (GetLastError() == ERROR_ENVVAR_NOT_FOUND || GetLastError() == ERROR_SUCCESS);
    return value && n < FV_PATH && platform_windows_copy_utf8(wide, path, sizeof path)
           && !strcmp(path, value);
}
#endif

int check_fleet_vitals_run(int argc, char **argv)
{
    static char root[FV_PATH];
    const char *ov = getenv("ZCL_FLEET_VITALS_ROOT");
    g_fv_out = stdout;
    g_fv_err = stderr;
    if (argc >= 1 && strcmp(argv[0], "--selftest") == 0)
        return check_fleet_vitals_selftest();
#if defined(_WIN32)
    if (!fv_path_exact(L"ZCL_FLEET_VITALS_ROOT", ov)
        || !fv_path_exact(L"ZCL_FLEET_VITALS_DEF", getenv("ZCL_FLEET_VITALS_DEF"))
        || !fv_path_exact(L"ZCL_FLEET_VITALS_DOC", getenv("ZCL_FLEET_VITALS_DOC")))
        return die("z23-lint: ambiguous fleet-vitals path override\n", "");
#endif
    if (ov && ov[0]) {
        if (ovf(snprintf(root, sizeof root, "%s", ov), sizeof root))
            return die("z23-lint: fleet-vitals root too long\n", "");
    } else if (cic_repo_root(root, sizeof root))
        return die("z23-lint: cannot find the repo root\n", "");
    return fv_check(root, fv_def_rel(), fv_doc_rel(), fv_floor());
}
