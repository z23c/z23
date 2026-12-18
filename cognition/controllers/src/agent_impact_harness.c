/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: routes test-harness and lint-gate files to their owning test
 * group by test_<group>.c naming, the Windows-acceptance SOURCES table, and
 * string-literal name references, for zcl_native_code_route_for_path().
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "controllers/agent_impact_harness.h"

#include "test_group_catalog.h"
#include "base/safe_alloc.h"
#include "sha3/sha3.h"
#include "util/compare.h"
#include "util/file_io.h"
#include "util/path_util.h"

#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

enum {
    AIH_LINE_MAX = 4096,
    AIH_TABLE_MAX = 1u << 20, /* windows_acceptance.mk is ~30 KiB */
    AIH_REFERRER_MAX = ZCL_IMPACT_REFERRER_MAX,
    AIH_NEEDLE_MIN = 4,
};

static const char AIH_HARNESS_DIR[] = "tests/harness/src/";
static const char AIH_WINDOWS_ACCEPTANCE_TABLE[] =
    "platform/modules/platform/tests/windows_acceptance.mk";
static const char *const AIH_REFERRER_DIRS[] = {
    ZCL_IMPACT_HARNESS_DIR, ZCL_IMPACT_LINT_DIR,
};

enum { AIH_SNAPSHOT_ROWS = 4096, AIH_SNAPSHOT_BYTES = 128u << 20 };
struct aih_snapshot_row { char path[512]; char *text; size_t len; };
struct agent_impact_snapshot {
    struct aih_snapshot_row *rows;
    size_t count, bytes, byte_limit;
    char *table;
    unsigned char digest[32];
};

void agent_impact_snapshot_free(struct agent_impact_snapshot *s)
{
    if (!s) return;
    for (size_t i = 0; i < s->count; i++) free(s->rows[i].text);
    free(s->rows);
    free(s->table);
    free(s);
}

static void aih_hash_frame(struct sha3_256_ctx *ctx, const char *bytes, size_t len)
{
    char size[32];
    int n = snprintf(size, sizeof(size), "%zu:", len);
    sha3_256_write(ctx, (const unsigned char *)size, (size_t)n);
    sha3_256_write(ctx, (const unsigned char *)bytes, len);
}

static bool aih_snapshot_budget(struct agent_impact_snapshot *s, size_t len)
{
    if (len > s->byte_limit - s->bytes) {
        fprintf(stderr, "Test selection: saved file contents would exceed the %zu-byte limit; checking files directly instead. No action needed.\n",
                s->byte_limit);
        return false;
    }
    s->bytes += len;
    return true;
}

static bool aih_snapshot_row(struct agent_impact_snapshot *s, const char *dir,
                              const char *name)
{
    size_t n = strlen(name);
    if (n < 3 || strcmp(name + n - 2, ".c") != 0) return true;
    if (s->count == AIH_SNAPSHOT_ROWS) return false;
    struct aih_snapshot_row *row = &s->rows[s->count++];
    int written = snprintf(row->path, sizeof(row->path), "%s/%s", dir, name);
    if (written < 0 || (size_t)written >= sizeof(row->path)) return false;
    if (!zcl_read_whole_file_text(row->path, AIH_REFERRER_MAX, &row->text,
                                  &row->len, "agent_impact_snapshot"))
        return false; // raw-return-ok:read-helper-logs-context-and-path-before-live-fallback
    if (!aih_snapshot_budget(s, row->len)) return false;
    return true;
}

static int aih_snapshot_row_cmp(const void *a, const void *b)
{
    const struct aih_snapshot_row *x = a, *y = b;
    return strcmp(x->path, y->path);
}

static bool aih_snapshot_dir(struct agent_impact_snapshot *s, const char *dir,
                              struct sha3_256_ctx *ctx)
{
    DIR *dh = opendir(dir);
    if (!dh) return false;
    bool ok = true;
    size_t first = s->count;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dh)) != NULL) {
        if (!aih_snapshot_row(s, dir, entry->d_name)) { ok = false; break; }
        errno = 0;
    }
    if (errno) ok = false;
    if (closedir(dh) != 0) ok = false;
    if (ok && s->count - first > 1)
        qsort(s->rows + first, s->count - first, sizeof(*s->rows), aih_snapshot_row_cmp);
    if (ok) for (size_t i = first; i < s->count; ++i) {
        aih_hash_frame(ctx, s->rows[i].path, strlen(s->rows[i].path));
        aih_hash_frame(ctx, s->rows[i].text, s->rows[i].len);
    }
    return ok;
}

static struct agent_impact_snapshot *aih_snapshot_create(size_t byte_limit)
{
    struct agent_impact_snapshot *s = zcl_calloc(1, sizeof(*s), "agent_impact_snapshot");
    if (!s) return NULL;
    s->byte_limit = byte_limit;
    s->rows = zcl_calloc(AIH_SNAPSHOT_ROWS, sizeof(*s->rows), "agent_impact_snapshot");
    char *cwd = getcwd(NULL, 0);
    size_t len = 0;
    bool ok = s->rows && cwd && zcl_read_whole_file_text(AIH_WINDOWS_ACCEPTANCE_TABLE,
        AIH_TABLE_MAX, &s->table, &len, "agent_impact_snapshot");
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    if (ok) ok = aih_snapshot_budget(s, len);
    if (ok) {
        aih_hash_frame(&ctx, cwd, strlen(cwd));
        aih_hash_frame(&ctx, s->table, len);
        for (size_t d = 0; d < sizeof(AIH_REFERRER_DIRS)/sizeof(AIH_REFERRER_DIRS[0]); d++)
            if (!aih_snapshot_dir(s, AIH_REFERRER_DIRS[d], &ctx)) { ok = false; break; }
    }
    free(cwd);
    if (!ok) { agent_impact_snapshot_free(s); return NULL; }
    sha3_256_finalize(&ctx, s->digest);
    return s;
}

struct agent_impact_snapshot *agent_impact_snapshot_create(void)
{
    return aih_snapshot_create(AIH_SNAPSHOT_BYTES);
}
#ifdef ZCL_TESTING
struct agent_impact_snapshot *agent_impact_snapshot_create_with_limit(size_t byte_limit)
{
    return aih_snapshot_create(byte_limit);
}
#endif

const unsigned char *agent_impact_snapshot_digest(const struct agent_impact_snapshot *s)
{
    return s ? s->digest : NULL;
}

bool agent_impact_harness_test_group_name(
    const char *path, char out[static ZCL_AGENT_IMPACT_GROUP_MAX])
{
    if (!path || strncmp(path, AIH_HARNESS_DIR, sizeof(AIH_HARNESS_DIR) - 1) != 0)
        return false;
    const char *base = path + (sizeof(AIH_HARNESS_DIR) - 1);
    if (!base[0] || strchr(base, '/'))
        return false; /* must live directly in the harness src dir */

    size_t blen = strlen(base);
    static const char ext[] = ".c";
    size_t elen = sizeof(ext) - 1;
    if (blen <= elen || strcmp(base + blen - elen, ext) != 0)
        return false;

    char stem[ZCL_TEST_GROUP_FULL_MAX];
    size_t stem_len = blen - elen;
    if (stem_len >= sizeof(stem))
        return false;
    memcpy(stem, base, stem_len);
    stem[stem_len] = '\0';

    if (strncmp(stem, "test_", 5) != 0 && strncmp(stem, "spec_", 5) != 0)
        return false;
    if (!zcl_test_group_catalog_contains(stem))
        return false; // raw-return-ok:not-in-catalog-means-not-a-group

    (void)snprintf(out, ZCL_AGENT_IMPACT_GROUP_MAX, "%s", stem + 5);
    return true;
}

/* True when trimming trailing CR/space/tab off `line` leaves a final '\\' —
 * the Makefile continuation marker. */
static bool aih_line_continues(const char *line)
{
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t'))
        n--;
    return n > 0 && line[n - 1] == '\\';
}

/* Splits an already-unbackslashed logical row on whitespace and reports
 * whether any token equals `rel_path` (an exact `:=`-stripped match, never a
 * substring — a token that happens to contain the path is not the path). */
static bool aih_row_has_token(char *row, const char *rel_path)
{
    char *save = NULL;
    for (char *tok = strtok_r(row, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        const char *assign = strstr(tok, ":=");
        const char *candidate = assign ? assign + 2 : tok;
        if (candidate[0] && strcmp(candidate, rel_path) == 0)
            return true;
    }
    return false;
}

/* One already-terminated logical line of the table: updates *in_sources for
 * the NEXT line and reports whether THIS line (when inside a _SOURCES
 * assignment) names `rel_path`. Split out of the char-by-char scan below
 * purely to keep that scan's own branching under the complexity cap. */
static bool aih_scan_line(const char *line, bool *in_sources,
                          const char *rel_path)
{
    if (!*in_sources && strstr(line, "_SOURCES") && strstr(line, ":="))
        *in_sources = true;
    bool hit = false;
    if (*in_sources) {
        char row[AIH_LINE_MAX];
        (void)snprintf(row, sizeof(row), "%s", line);
        for (char *q = row; *q; q++)
            if (*q == '\\') *q = ' ';
        hit = aih_row_has_token(row, rel_path);
    }
    if (!aih_line_continues(line))
        *in_sources = false;
    return hit;
}

bool agent_impact_windows_acceptance_table_lists(const char *table_text,
                                                 const char *rel_path)
{
    if (!table_text || !rel_path || !rel_path[0])
        return false;

    bool in_sources = false;
    char line[AIH_LINE_MAX];
    size_t n = 0;
    for (const char *p = table_text;; p++) {
        char c = *p;
        bool eof = c == '\0';
        if (c != '\n' && !eof) {
            if (n < sizeof(line) - 1)
                line[n++] = c;
            continue;
        }
        line[n] = '\0';
        if (aih_scan_line(line, &in_sources, rel_path))
            return true;
        n = 0;
        if (eof) break;
    }
    return false;
}

static bool aih_path_in_windows_acceptance_table(const char *root, const char *rel_path)
{
    char *text = NULL;
    size_t len = 0;
    char full[4096];
    if (!zcl_path_join(full, sizeof(full), root, AIH_WINDOWS_ACCEPTANCE_TABLE) ||
        !zcl_read_whole_file_text(full, AIH_TABLE_MAX,
                                  &text, &len, "agent_impact_harness"))
        return false;
    bool hit = agent_impact_windows_acceptance_table_lists(text, rel_path);
    free(text);
    (void)len;
    return hit;
}

static bool aih_harness_routes(const char *root, const char *path,
    struct agent_impact_acc *acc, const struct agent_impact_snapshot *snapshot)
{
    if (!path || !acc)
        return false;
    if (strncmp(path, AIH_HARNESS_DIR, sizeof(AIH_HARNESS_DIR) - 1) != 0)
        return false;

    char group[ZCL_AGENT_IMPACT_GROUP_MAX];
    if (agent_impact_harness_test_group_name(path, group)) {
        agent_impact_add_group(acc, group);
        acc->shared_rule_hits++;
        return true;
    }
    if (snapshot ? agent_impact_windows_acceptance_table_lists(snapshot->table, path)
                 : aih_path_in_windows_acceptance_table(root, path)) {
        agent_impact_add_group(acc, "make_lint_gates");
        acc->shared_rule_hits++;
        return true;
    }
    return false;
}

bool agent_impact_harness_routes_snapshot(const char *path, struct agent_impact_acc *acc,
    const struct agent_impact_snapshot *snapshot)
{
    return aih_harness_routes(".", path, acc, snapshot);
}

bool agent_impact_harness_routes_at(const char *root, const char *path, struct agent_impact_acc *acc)
{
    return aih_harness_routes(root, path, acc, NULL);
}

bool agent_impact_apply_harness_routes(const char *path, struct agent_impact_acc *acc)
{
    return agent_impact_harness_routes_snapshot(path, acc, NULL);
}

static bool aih_span_has_needle(const char *s, size_t slen, const char *needle,
                                size_t needle_len)
{
    if (needle_len == 0 || needle_len > slen)
        return false;
    size_t starts = slen - needle_len + 1;
    const char *p = s;
    while (starts) {
        const char *hit = memchr(p, (unsigned char)needle[0], starts);
        if (!hit)
            return false;
        if (memcmp(hit, needle, needle_len) == 0)
            return true;
        starts -= (size_t)(hit - p) + 1;
        p = hit + 1;
    }
    return false;
}

/* True when `c` cannot extend an identifier or a filename/extension token —
 * i.e. it is safe to treat as the edge of a WHOLE-TOKEN match (a quote,
 * space, slash, punctuation, or the start/end of the literal all count). */
static bool aih_is_token_boundary(char c)
{
    return !(isalnum((unsigned char)c) || c == '_' || c == '.' || c == '-');
}

/* Same scan as aih_span_has_needle, but a hit only counts when it is
 * bounded on both sides by aih_is_token_boundary() (or the start/end of
 * the literal): "main.c" matches inside "tools/soak/main.c" (left = '/',
 * right = end) but not inside "main.cpp" (right = 'p', an identifier char)
 * or "domain_main.c" (left = '_'). This is what keeps a common short
 * basename from fanning out into every unrelated identifier that happens
 * to contain it as a substring. */
static bool aih_span_has_bounded_needle(const char *s, size_t slen,
                                        const char *needle, size_t needle_len)
{
    if (needle_len == 0 || needle_len > slen)
        return false;
    size_t starts = slen - needle_len + 1;
    const char *p = s;
    while (starts) {
        const char *hit = memchr(p, (unsigned char)needle[0], starts);
        if (!hit)
            return false;
        starts -= (size_t)(hit - p) + 1;
        p = hit + 1;
        size_t i = (size_t)(hit - s);
        if (memcmp(hit, needle, needle_len) != 0)
            continue;
        bool left_ok = i == 0 || aih_is_token_boundary(s[i - 1]);
        bool right_ok = i + needle_len == slen ||
                        aih_is_token_boundary(s[i + needle_len]);
        if (left_ok && right_ok)
            return true;
    }
    return false;
}

enum aih_match { AIH_MATCH_SUBSTRING, AIH_MATCH_BOUNDED, AIH_MATCH_EXACT };

static bool aih_span_matches(enum aih_match mode, const char *s, size_t slen,
                             const char *needle, size_t needle_len)
{
    if (mode == AIH_MATCH_EXACT)
        return slen == needle_len && memcmp(s, needle, slen) == 0;
    return mode == AIH_MATCH_BOUNDED
        ? aih_span_has_bounded_needle(s, slen, needle, needle_len)
        : aih_span_has_needle(s, slen, needle, needle_len);
}

/* Walks every string literal in `text` (honoring backslash escapes) and
 * reports whether any one of them matches `needle`: as a substring, as a
 * whole token, or (EXACT) as the entire literal. */
static bool aih_scan_literal_spans(const char *text, const char *needle,
                                   enum aih_match mode)
{
    if (!text || !needle || !needle[0])
        return false;
    size_t needle_len = strlen(needle);
    bool in_str = false;
    const char *lit_start = NULL;
    for (const char *p = text;; p++) {
        char c = *p;
        if (c == '\0')
            return in_str && aih_span_matches(mode, lit_start,
                       (size_t)(p - lit_start), needle, needle_len);
        if (!in_str) {
            if (c == '"') { in_str = true; lit_start = p + 1; }
            continue;
        }
        if (c == '\\' && p[1]) { p++; continue; }
        if (c == '"') {
            if (aih_span_matches(mode, lit_start, (size_t)(p - lit_start),
                                 needle, needle_len))
                return true;
            in_str = false;
        }
    }
}

static bool aih_scan_literals(const char *text, const char *needle,
                              enum aih_match mode)
{
    /* Literal matching uses contiguous raw bytes; absence anywhere in the
     * input rules out a hit without repeatedly parsing quotes and escapes. */
    if (!text || !needle || !needle[0] || !strstr(text, needle))
        return false;
    return aih_scan_literal_spans(text, needle, mode);
}

bool agent_impact_string_literal_contains(const char *text, const char *needle)
{
    return aih_scan_literals(text, needle, AIH_MATCH_SUBSTRING);
}

/* Same as agent_impact_string_literal_contains(), but the match must land
 * on a whole token (see aih_is_token_boundary) — used for the single-word
 * basename form of a name reference, where an unbounded substring scan is
 * unsafe (a common short word like "main" is a substring of many unrelated
 * identifiers). */
bool agent_impact_string_literal_contains_whole_token(const char *text, const char *needle)
{
    return aih_scan_literals(text, needle, AIH_MATCH_BOUNDED);
}

/* `path`'s basename with the .c extension stripped; false when it does not
 * end in .c or the stem is shorter than the noise floor. */
static bool aih_basename_stem(const char *path, char out[static ZCL_AGENT_IMPACT_GROUP_MAX])
{
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    size_t blen = strlen(base);
    static const char ext[] = ".c";
    size_t elen = sizeof(ext) - 1;
    if (blen <= elen || strcmp(base + blen - elen, ext) != 0)
        return false;
    size_t stem_len = blen - elen;
    if (stem_len < AIH_NEEDLE_MIN || stem_len >= ZCL_AGENT_IMPACT_GROUP_MAX)
        return false;
    memcpy(out, base, stem_len);
    out[stem_len] = '\0';
    return true;
}

/* `stem` with every '-' rewritten to '_'; false when nothing changed (no
 * point searching the same needle twice). */
static bool aih_underscore_variant(const char *stem, char out[static ZCL_AGENT_IMPACT_GROUP_MAX])
{
    bool changed = false;
    size_t i = 0;
    for (; stem[i]; i++) {
        out[i] = stem[i] == '-' ? '_' : stem[i];
        if (out[i] != stem[i]) changed = true;
    }
    out[i] = '\0';
    return changed;
}

/* A compound stem (has an internal '-' or '_', e.g. "zcl-rpc", "engine_unit")
 * is a distinctive project token: it is vanishingly unlikely to occur as an
 * accidental substring of an unrelated identifier or English word, so it can
 * still be matched with a plain unbounded substring scan (this is the
 * matching this file has always done, unchanged). A single-word stem
 * (e.g. "main", "test", "download") carries no such guarantee — "main" is a
 * substring of "domain", the C keyword appears bare in unrelated test
 * fixtures, and so on — so it is only matched in its extension-qualified,
 * whole-token form (see aih_scan_dir_for_reference). */
static bool aih_stem_is_compound(const char *stem)
{
    return strchr(stem, '-') != NULL || strchr(stem, '_') != NULL;
}

/* The referencing file's own group(s): rules 1/2 above, plus the shared rule
 * table it would earn on its own merits. Never rule 3 — a referencer never
 * chains into a second referencer's referencers. */
static void aih_own_groups(const char *root, const char *referrer_path, struct agent_impact_acc *dst)
{
    if (!agent_impact_harness_routes_at(root, referrer_path, dst))
        (void)agent_impact_apply_shared_rules(referrer_path, dst);
}

static void aih_merge_referrer_hit(const char *root, const char *referrer_path,
                                   struct agent_impact_acc *acc, bool *matched)
{
    struct agent_impact_acc found = {0};
    aih_own_groups(root, referrer_path, &found);
    agent_impact_merge_groups(acc, &found);
    if (found.groups_len > 0) {
        acc->shared_rule_hits++;
        *matched = true;
    }
}

/* True for a path with an extension other than .c/.h: a fixture, table or
 * document that a test reads by name rather than #includes. A root-level
 * file (no directory) is too ambiguous a name to scan for. */
static bool aih_path_is_data_file(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (!slash)
        return false; // raw-return-ok:not-a-data-reference
    const char *base = slash + 1;
    const char *dot = strrchr(base, '.');
    if (!dot || dot == base || !dot[1])
        return false; // raw-return-ok:not-a-data-reference
    return strcmp(dot, ".c") != 0 && strcmp(dot, ".h") != 0;
}

/* A test reads a data file through its full repo-relative path in one
 * literal, or through a directory macro joined to the file name
 * (DIR "/weights.tsv"). So: the full path as a whole token, or the basename
 * as a whole token PLUS the parent directory in any literal of the same file
 * (a distinctive basename with '_' and 12+ bytes may stand alone). A bare
 * basename without its directory is no evidence, e.g. a temp "%s/weights.tsv". */
static bool aih_data_referrer_hits(const char *text, const char *path)
{
    if (agent_impact_string_literal_contains_whole_token(text, path))
        return true;
    const char *slash = strrchr(path, '/');
    if (!slash)
        return false; // raw-return-ok:not-a-data-reference
    const char *base = slash + 1;
    if (!agent_impact_string_literal_contains_whole_token(text, base))
        return false; // raw-return-ok:not-a-data-reference
    if (strchr(base, '_') && strlen(base) >= 12)
        return true;
    char dir[512];
    size_t dlen = (size_t)(slash - path);
    if (dlen >= sizeof(dir))
        return false; // raw-return-ok:not-a-data-reference
    memcpy(dir, path, dlen);
    dir[dlen] = '\0';
    return aih_scan_literals(text, dir, AIH_MATCH_EXACT);
}

static bool aih_referrer_hits(const char *text, const char *path,
                              const char *stem, const char *alt,
                              bool has_alt, bool compound)
{
    if (!stem)
        return aih_data_referrer_hits(text, path);
    if (compound) {
        /* Distinctive compound token (has '-' or '_'): the plain unbounded
         * substring scan this file has always used — a hit anywhere inside
         * a longer identifier (e.g. "zcl_rpc" inside "binary_missing_zcl_rpc")
         * still counts as a deliberate name reference. */
        return agent_impact_string_literal_contains(text, stem) ||
               (has_alt && agent_impact_string_literal_contains(text, alt));
    }
    (void)alt;
    (void)has_alt;
    /* Single-word stem (e.g. "main"): a bare or even extension-qualified
     * basename ("main.c") is still ambiguous — this repo has several
     * unrelated main.c files (tools/soak/main.c, tools/lint/lintc/main.c,
     * a fixture's app/main.c), and a literal that names one of them says
     * nothing about the others. Require the query's full repo-relative
     * path as a whole-token match instead: this is what "tools/soak/main.c"
     * satisfies (bounded by the start/end of the literal or a non-identifier
     * char) while "domain_main_thing" and an unrelated "app/main.c" do not. */
    return agent_impact_string_literal_contains_whole_token(text, path);
}

/* Byte order, not locale order: the scan result must not depend on the
 * process locale or on the filesystem's directory order. */
struct aih_names { char **items; size_t count, capacity; };

static void aih_names_free(struct aih_names *names)
{
    for (size_t i = 0; i < names->count; i++) free(names->items[i]);
    free(names->items);
}

static bool aih_names_add(struct aih_names *names, const char *name)
{
    if (names->count == names->capacity) {
        if (names->capacity > SIZE_MAX / 2 / sizeof(*names->items)) return false;
        size_t cap = names->capacity ? names->capacity * 2 : 32;
        char **items = zcl_realloc(names->items, cap * sizeof(*items), "agent_impact_names");
        if (!items) return false;
        names->items = items;
        names->capacity = cap;
    }
    char *copy = zcl_strdup(name, "agent_impact_name");
    if (!copy) return false;
    names->items[names->count++] = copy;
    return true;
}

static bool aih_names_read(const char *dir, struct aih_names *names)
{
    DIR *dh = opendir(dir);
    if (!dh) return false;
    bool ok = true;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dh)) != NULL) {
        if (agent_impact_referrer_name(entry->d_name) && !aih_names_add(names, entry->d_name)) {
            ok = false;
            break;
        }
        errno = 0;
    }
    if (errno) ok = false;
    (void)closedir(dh);
    if (ok && names->count > 1)
        qsort(names->items, names->count, sizeof(*names->items), zcl_cmp_cstr);
    return ok;
}

/* Visits the directory's .c files in sorted name order. `code tests` caps the
 * groups it prints, so a readdir() (filesystem) order made WHICH groups
 * survived the cap differ between a lived-in tree and a clean checkout. */
static void aih_scan_dir_for_reference(const char *root, const char *dir, const char *path,
                                       const char *stem, const char *alt,
                                       bool has_alt, bool compound,
                                       struct agent_impact_acc *acc,
                                       bool *matched)
{
    struct aih_names names = {0};
    char full_dir[4096];
    if (!zcl_path_join(full_dir, sizeof(full_dir), root, dir)) {
        acc->referrer_read_failed = true;
        return;
    }
    if (!aih_names_read(full_dir, &names)) {
        aih_names_free(&names);
        return;
    }
    for (size_t i = 0; i < names.count; i++) {
        const char *name = names.items[i];
        char relp[512];
        (void)snprintf(relp, sizeof(relp), "%s/%s", dir, name);
        if (strcmp(relp, path) == 0)
            continue;

        char *text = NULL;
        size_t len = 0;
        bool limit_exceeded = false;
        char full[4096];
        if (!zcl_path_join(full, sizeof(full), root, relp) ||
            !zcl_read_whole_file_text_unbuffered_checked(full, AIH_REFERRER_MAX, &text, &len,
                                      "agent_impact_name_reference", &limit_exceeded)) {
            if (!limit_exceeded) acc->referrer_read_failed = true;
            continue;
        }
        bool hit = aih_referrer_hits(text, path, stem, alt, has_alt, compound);
        free(text);
        (void)len;
        if (hit)
            aih_merge_referrer_hit(root, relp, acc, matched);
    }
    aih_names_free(&names);
}

/* Scanning every tests/harness/src/ and tools/lint/lintc/ file's content is
 * only cheap enough to run unconditionally for the class of path it can
 * actually hit: a tools/-rooted translation unit builds a named binary
 * (zcl-rpc, z23-package-sign, …), and THAT name — not an #include
 * edge — is what a lint-gate assertion or an acceptance harness names in a
 * string literal. A core/engine/platform/contexts source is reached through
 * compiled-source edges the shared rule table already walks, never through
 * a quoted binary name, so scanning for it here would only spend the ~1,300
 * file reads for a query that can never match — bounding this to `tools/`
 * keeps the common `code tests` call at its prior no-scan cost. */
static bool aih_path_can_be_name_referenced(const char *path)
{
    static const char prefix[] = "tools/";
    return strncmp(path, prefix, sizeof(prefix) - 1) == 0;
}

struct aih_batch_query {
    const char *path;
    struct agent_impact_acc *acc;
    char stem[ZCL_AGENT_IMPACT_GROUP_MAX], alt[ZCL_AGENT_IMPACT_GROUP_MAX];
    const char *stem_arg;
    bool eligible, has_alt, compound;
};

static void aih_batch_init(struct aih_batch_query *q, const char *path,
                           struct agent_impact_acc *acc)
{
    q->path = path;
    q->acc = acc;
    /* A data file is matched by its path anywhere in the tree; a .c
     * source keeps the tools/-only binary-name scan. */
    if (aih_path_is_data_file(path)) {
        q->eligible = true;
    } else if (aih_path_can_be_name_referenced(path) &&
               aih_basename_stem(path, q->stem)) {
        q->stem_arg = q->stem;
        q->has_alt = aih_underscore_variant(q->stem, q->alt);
        q->compound = aih_stem_is_compound(q->stem);
        q->eligible = true;
    }
}

/* Mark one four-byte word at each aligned offset. For a literal to occur,
 * one of its four alignments must have every full word in this set.
 * Collisions only send more queries to the ordinary literal matcher. */
enum { AIH_WORD_BITS = 16, AIH_WORD_MIN_QUERIES = 16 };
struct aih_words { uint64_t seen[(1u << AIH_WORD_BITS) / 64]; };

static size_t aih_word_slot(const char *p)
{
    uint32_t word;
    memcpy(&word, p, sizeof(word));
    return (uint32_t)(word * UINT32_C(2654435761)) >> (32 - AIH_WORD_BITS);
}

static void aih_collect_words(struct aih_words *set, const char *text, size_t len)
{
    memset(set, 0, sizeof(*set));
    for (size_t i = 0; i + 4 <= len; i += 4) {
        size_t s = aih_word_slot(text + i);
        set->seen[s / 64] |= UINT64_C(1) << (s % 64);
    }
}

static bool aih_may_contain(const struct aih_words *set, const char *needle)
{
    size_t len = strlen(needle);
    for (size_t phase = 0; phase < 4; phase++) {
        size_t i = phase;
        while (i + 4 <= len) {
            size_t s = aih_word_slot(needle + i);
            if (!(set->seen[s / 64] & (UINT64_C(1) << (s % 64))))
                break;
            i += 4;
        }
        if (i + 4 > len)
            return true;
    }
    return false;
}

static bool aih_may_refer(const struct aih_words *set, const struct aih_batch_query *q)
{
    if (!q->stem_arg) {
        /* Every accepted data reference includes the basename. */
        const char *slash = strrchr(q->path, '/');
        return aih_may_contain(set, slash ? slash + 1 : q->path);
    }
    if (!q->compound)
        return aih_may_contain(set, q->path);
    return aih_may_contain(set, q->stem) ||
           (q->has_alt && aih_may_contain(set, q->alt));
}

static bool aih_batch_directory(const char *root, const char *dir,
                                struct aih_batch_query *q, size_t count,
                                bool filter)
{
    struct aih_names names = {0};
    char full_dir[4096];
    if (!zcl_path_join(full_dir, sizeof(full_dir), root, dir) || !aih_names_read(full_dir, &names)) {
        aih_names_free(&names);
        return false;
    }
    for (size_t i = 0; i < names.count; i++) {
        char relp[512];
        (void)snprintf(relp, sizeof(relp), "%s/%s", dir, names.items[i]);
        char *text = NULL;
        size_t len = 0;
        char full[4096];
        if (!zcl_path_join(full, sizeof(full), root, relp) ||
            !zcl_read_whole_file_text_unbuffered(full, AIH_REFERRER_MAX, &text, &len,
                                      "agent_impact_name_reference")) {
            aih_names_free(&names);
            return false;
        }
        struct aih_words words;
        if (filter)
            aih_collect_words(&words, text, len);
        bool found_ready = false;
        struct agent_impact_acc found = {0};
        for (size_t j = 0; j < count; j++) {
            if (!q[j].eligible || strcmp(relp, q[j].path) == 0 ||
                (filter && !aih_may_refer(&words, &q[j])) ||
                !aih_referrer_hits(text, q[j].path, q[j].stem_arg, q[j].alt,
                                   q[j].has_alt, q[j].compound))
                continue;
            if (!found_ready) {
                aih_own_groups(root, relp, &found);
                found_ready = true;
            }
            agent_impact_merge_groups(q[j].acc, &found);
            if (found.groups_len)
                q[j].acc->shared_rule_hits++;
        }
        free(text);
    }
    aih_names_free(&names);
    return true;
}

bool agent_impact_name_routes_many_at(const char *root, const char *const *paths,
                                   struct agent_impact_acc *accs, size_t count)
{
    struct aih_batch_query *q = zcl_calloc(count, sizeof(*q), "agent_impact_batch");
    if (!q)
        return false;
    size_t eligible = 0;
    for (size_t i = 0; i < count; i++) {
        aih_batch_init(&q[i], paths[i], &accs[i]);
        eligible += q[i].eligible;
    }
    bool ok = true;
    if (eligible)
        for (size_t d = 0; d < sizeof(AIH_REFERRER_DIRS) / sizeof(AIH_REFERRER_DIRS[0]); d++)
            if (!aih_batch_directory(root, AIH_REFERRER_DIRS[d], q, count,
                                     eligible >= AIH_WORD_MIN_QUERIES)) {
                ok = false;
                break;
            }
    free(q);
    return ok;
}

bool agent_impact_name_routes_many(const char *const *paths,
                                   struct agent_impact_acc *accs, size_t count)
{
    return agent_impact_name_routes_many_at(".", paths, accs, count);
}

static bool aih_name_routes(const char *root, const char *path,
    struct agent_impact_acc *acc, const struct agent_impact_snapshot *snapshot)
{
    if (!path || !acc)
        return false;
    struct aih_batch_query q = {0};
    aih_batch_init(&q, path, acc);
    if (!q.eligible)
        return false; // raw-return-ok:not-eligible-for-name-reference

    bool matched = false;
    if (snapshot) {
        for (size_t i = 0; i < snapshot->count; i++) {
            const struct aih_snapshot_row *row = &snapshot->rows[i];
            if (strcmp(row->path, path) == 0 ||
                !aih_referrer_hits(row->text, path, q.stem_arg, q.alt, q.has_alt, q.compound)) continue;
            struct agent_impact_acc found = {0};
            if (!agent_impact_harness_routes_snapshot(row->path, &found, snapshot))
                (void)agent_impact_apply_shared_rules(row->path, &found);
            agent_impact_merge_groups(acc, &found);
            if (found.groups_len) { acc->shared_rule_hits++; matched = true; }
        }
        return matched;
    }
    for (size_t d = 0; d < sizeof(AIH_REFERRER_DIRS) / sizeof(AIH_REFERRER_DIRS[0]); d++)
        aih_scan_dir_for_reference(root, AIH_REFERRER_DIRS[d], path, q.stem_arg, q.alt,
                                   q.has_alt, q.compound, acc, &matched);
    return matched;
}

bool agent_impact_name_routes_snapshot(const char *path, struct agent_impact_acc *acc,
    const struct agent_impact_snapshot *snapshot)
{
    return aih_name_routes(".", path, acc, snapshot);
}

bool agent_impact_name_routes_at(const char *root, const char *path, struct agent_impact_acc *acc)
{
    return aih_name_routes(root, path, acc, NULL);
}

bool agent_impact_apply_name_reference_routes(const char *path, struct agent_impact_acc *acc)
{
    return agent_impact_name_routes_snapshot(path, acc, NULL);
}
