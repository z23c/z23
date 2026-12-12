/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Prove an incrementally patched code index answers exactly what a cold rebuild answers.
 *
 * The index patches only the changed leaves named by the source Merkle
 * snapshot, cloning the previous generation. Each case runs the same edit
 * against two fixtures, one incremental and one rebuilt cold, and requires the
 * same sealed generation roots and query answers. Cases: one file, three
 * files, a whole directory, a file added to the inventory (falls back to a
 * rebuild), and a corrupted Merkle snapshot (discarded). */

#include "test/test_core.h"

#include "codeindex/codeindex.h"
#include "codeindex/codeindex_build.h"
#include "codeindex/codeindex_merkle.h"
#include "../../../cognition/modules/codeindex/src/codeindex_priv.h"
#include "base/safe_alloc.h"

#include <sqlite3.h>

#include "platform/directory_compat.h"
#include "platform/temp_directory.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <utime.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

#define CIN_CHECK(name, expression)                                    \
    do {                                                               \
        bool cin_ok_ = (expression);                                   \
        printf("codeindex_incremental: %s %s\n",                       \
               cin_ok_ ? "OK  " : "FAIL", (name));                     \
        if (!cin_ok_) failures++;                                      \
    } while (0)

/* Two directories so "change a whole directory" is a real subtree and not the
 * whole fixture. Every unit defines one leaf and one caller of it, so the call
 * graph has edges to get wrong. */
static const char *const cin_units[] = {
    "lib/net/src/alpha.c",
    "lib/net/src/beta.c",
    "lib/net/src/gamma.c",
    "lib/wallet/src/delta.c",
    "lib/wallet/src/epsilon.c",
};
#define CIN_UNIT_COUNT (sizeof(cin_units) / sizeof(cin_units[0]))

static bool cin_write_file(const char *root, const char *relpath,
                           const char *body)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", root, relpath);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    for (char *at = path + 1; *at; at++) {
        if (*at != '/') continue;
        *at = '\0';
        bool made = platform_directory_ensure(path, 0700);
        *at = '/';
        if (!made) return false;
    }
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    size_t length = strlen(body);
    bool ok = fwrite(body, 1, length, file) == length;
    if (fclose(file) != 0) ok = false;
    return ok;
}

/* `revision` is woven into the body so a bumped revision is a real content
 * change: a new symbol name, a new call edge, and different text. */
static bool cin_write_unit(const char *root, size_t index, int revision)
{
    char body[1024];
    char stem[64];
    const char *slash = strrchr(cin_units[index], '/');
    (void)snprintf(stem, sizeof(stem), "%s", slash ? slash + 1 : cin_units[index]);
    char *dot = strrchr(stem, '.');
    if (dot) *dot = '\0';
    int n = snprintf(body, sizeof(body),
                     "/* Purpose: incremental code index fixture unit %s r%d. */\n"
                     "int %s_leaf_r%d(int x)\n"
                     "{\n"
                     "    return x + %d;\n"
                     "}\n"
                     "int %s_caller(int x)\n"
                     "{\n"
                     "    return %s_leaf_r%d(x) + %d;\n"
                     "}\n",
                     stem, revision, stem, revision, revision + 1, stem, stem,
                     revision, revision);
    if (n <= 0 || (size_t)n >= sizeof(body)) return false;
    return cin_write_file(root, cin_units[index], body);
}

static bool cin_seed(const char *root)
{
    for (size_t i = 0; i < CIN_UNIT_COUNT; i++)
        if (!cin_write_unit(root, i, 1)) return false;
    return true;
}

static bool cin_derived_path(const char *root, const char *leaf,
                             char out[PATH_MAX])
{
    int n = snprintf(out, PATH_MAX, "%s/.codeindex/%s", root, leaf);
    return n > 0 && n < PATH_MAX;
}

static bool cin_exists(const char *root, const char *leaf)
{
    char path[PATH_MAX];
    struct stat st;
    return cin_derived_path(root, leaf, path) && stat(path, &st) == 0;
}

static bool cin_remove(const char *root, const char *leaf)
{
    char path[PATH_MAX];
    if (!cin_derived_path(root, leaf, path)) return false;
    return remove(path) == 0 || !cin_exists(root, leaf);
}

#if !defined(_WIN32)
static bool cin_legacy_spare(const char *root)
{
    char source[PATH_MAX], spare[PATH_MAX];
    if (!cin_derived_path(root, "index.kv", source) ||
        !cin_derived_path(root, "index.kv.spare", spare)) return false;
    int in = open(source, O_RDONLY), out = open(spare, O_WRONLY | O_CREAT | O_EXCL, 0600);
    bool ok = in >= 0 && out >= 0 && ci_copy_image_fd(in, out);
    if (in >= 0) close(in);
    if (out >= 0) close(out);
    return ok;
}
#endif

/* Drop the whole derived directory so the next open has nothing to reuse and
 * must take the deterministic cold path. This is the reference answer. */
static bool cin_force_cold(const char *root)
{
    static const char *const leaves[] = {
        "index.kv", "index.kv.spare", "source_tree.merkle", "rebuild.lock",
    };
    for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++)
        if (!cin_remove(root, leaves[i])) return false;
    return true;
}

/* Overwrite the snapshot with bytes that are the right length and the wrong
 * content. A snapshot that is merely absent is an easy case; one that is
 * present, plausible and WRONG is the case that must not be trusted. */
static bool cin_corrupt_snapshot(const char *root)
{
    char path[PATH_MAX];
    if (!cin_derived_path(root, "source_tree.merkle", path)) return false;
    FILE *file = fopen(path, "r+b");
    if (!file) return false;
    bool ok = fseek(file, 0, SEEK_SET) == 0;
    for (int i = 0; ok && i < 4096; i++)
        ok = fputc(0x5a, file) != EOF;
    if (fclose(file) != 0) ok = false;
    return ok;
}

/* Everything a consumer reads out of one generation, reduced to a string so
 * two generations can be compared as a whole instead of field by field. */
struct cin_answer {
    uint8_t source_root[32];
    uint8_t projection_root[32];
    int     file_count;
    char    text[4096];
};

static bool cin_append(struct cin_answer *answer, size_t *pos,
                       const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(answer->text + *pos, sizeof(answer->text) - *pos, fmt, ap);
    va_end(ap);
    if (n <= 0 || (size_t)n >= sizeof(answer->text) - *pos) return false;
    *pos += (size_t)n;
    return true;
}

/* One `file` row for a unit; fails when the index does not know the unit. */
static bool cin_capture_file_row(struct codeindex *index, const char *unit,
                                 struct cin_answer *answer, size_t *pos)
{
    struct ci_file file;
    bool found = false;
    memset(&file, 0, sizeof(file));
    return codeindex_file(index, unit, &file, &found) && found &&
           cin_append(answer, pos, "file %s|%s;", file.path, file.group);
}

static bool cin_capture_symbol_rows(struct codeindex *index, const char *unit,
                                    struct cin_answer *answer, size_t *pos)
{
    struct ci_symbol symbols[16];
    int n = codeindex_symbols_in_file(index, unit, symbols, 16);
    bool ok = n >= 0 && cin_append(answer, pos, "syms %d:", n);
    for (int s = 0; ok && s < n; s++)
        ok = cin_append(answer, pos, "%s@%d,", symbols[s].name,
                        symbols[s].def_line);
    return ok;
}

/* The `_caller` function of a unit and the callees the index reports for it. */
static bool cin_capture_call_rows(struct codeindex *index, const char *unit,
                                  struct cin_answer *answer, size_t *pos)
{
    struct ci_ref refs[16];
    char caller[128];
    const char *slash = strrchr(unit, '/');
    (void)snprintf(caller, sizeof(caller), "%s", slash ? slash + 1 : "");
    char *dot = strrchr(caller, '.');
    if (dot) *dot = '\0';
    (void)strncat(caller, "_caller", sizeof(caller) - strlen(caller) - 1);
    int edges = codeindex_callees(index, caller, refs, 16);
    bool ok = edges >= 0 && cin_append(answer, pos, "|calls %d:", edges);
    for (int e = 0; ok && e < edges; e++)
        ok = cin_append(answer, pos, "%s,", refs[e].callee);
    return ok && cin_append(answer, pos, "\n");
}

static bool cin_capture_unit(struct codeindex *index, const char *unit,
                             struct cin_answer *answer, size_t *pos)
{
    bool ok = cin_capture_file_row(index, unit, answer, pos);
    ok = ok && cin_capture_symbol_rows(index, unit, answer, pos);
    return ok && cin_capture_call_rows(index, unit, answer, pos);
}

/* Read one generation's sealed roots and file count into `answer`. */
static bool cin_capture_generation(struct codeindex *index,
                                   struct cin_answer *answer)
{
    bool ok = codeindex_source_root_sha3(index, answer->source_root) &&
              codeindex_retrieval_projection_root_sha3(index,
                                                       answer->projection_root);
    answer->file_count = ok ? codeindex_file_count(index) : -1;
    return ok;
}

static bool cin_capture(const char *root, struct cin_answer *answer)
{
    memset(answer, 0, sizeof(*answer));
    struct codeindex *index = codeindex_open(root);
    if (!index) return false;
    bool ok = cin_capture_generation(index, answer);
    size_t pos = 0;
    for (size_t i = 0; ok && i < CIN_UNIT_COUNT; i++)
        ok = cin_capture_unit(index, cin_units[i], answer, &pos);
    codeindex_close(index);
    return ok;
}

/* Apply one edit to both fixtures, keep `live` incremental and rebuild
 * `reference` from nothing, then require the two to be indistinguishable. */
static bool cin_agrees(const char *live, const char *reference,
                       int *out_file_count)
{
    struct cin_answer incremental, cold;
    if (!cin_force_cold(reference)) return false;
    if (!cin_capture(live, &incremental) || !cin_capture(reference, &cold))
        return false;
    if (out_file_count) *out_file_count = incremental.file_count;
    return memcmp(incremental.source_root, cold.source_root, 32) == 0 &&
           memcmp(incremental.projection_root, cold.projection_root, 32) == 0 &&
           incremental.file_count == cold.file_count &&
           incremental.file_count > 0 &&
           strcmp(incremental.text, cold.text) == 0;
}

static bool cin_edit_both(const char *live, const char *reference,
                          size_t index, int revision)
{
    return cin_write_unit(live, index, revision) &&
           cin_write_unit(reference, index, revision);
}

static bool cin_include_is(const char *root, const char *expected)
{
    struct codeindex *index = codeindex_open(root);
    if (!index) return false;
    char includes[2][256];
    int count = codeindex_includes_of_file(index, cin_units[0], includes, 2);
    bool ok = count == 1 && strcmp(includes[0], expected) == 0;
    codeindex_close(index);
    return ok;
}

static bool cin_depfile_seed(const char *live, const char *reference)
{
    static const char depfile[] =
        "build/fixture.o: lib/net/src/alpha.c lib/net/src/beta.c\n";
    return cin_write_file(live, "build/fixture.d", depfile) &&
           cin_write_file(reference, "build/fixture.d", depfile) &&
           cin_agrees(live, reference, NULL);
}

static bool cin_depfile_rewrite_same(const char *live, const char *reference)
{
    /* A compiler can rewrite a depfile without changing any prerequisite.
     * Its stat seal moves, but exact bytes keep the cloned include rows valid. */
    static const char depfile[] =
        "build/fixture.o: lib/net/src/alpha.c lib/net/src/beta.c\n";
    return cin_write_file(live, "build/fixture.d", depfile) &&
           cin_write_file(reference, "build/fixture.d", depfile) &&
           cin_edit_both(live, reference, 0, 7) &&
           cin_agrees(live, reference, NULL) &&
           cin_include_is(live, "lib/net/src/beta.c") &&
           cin_include_is(reference, "lib/net/src/beta.c") &&
           !cin_exists(live, "index.kv.spare");
}

static bool cin_depfile_rewrite_changed(const char *live,
                                        const char *reference)
{
    static const char changed_depfile[] =
        "build/fixture.o: lib/net/src/alpha.c lib/net/src/gamma.c\n";
    return cin_write_file(live, "build/fixture.d", changed_depfile) &&
           cin_write_file(reference, "build/fixture.d", changed_depfile) &&
           cin_edit_both(live, reference, 0, 8) &&
           cin_agrees(live, reference, NULL) &&
           cin_include_is(live, "lib/net/src/gamma.c") &&
           !cin_exists(live, "index.kv.spare");
}

static bool cin_count_includes(const char *root, int *present, int *missing)
{
    struct codeindex *index = codeindex_open(root);
    char includes[8][256];
    int count;
    *present = 0;
    *missing = 0;
    if (!index) return false;
    count = codeindex_includes_of_file(index, cin_units[0], includes, 8);
    if (count < 0) {
        codeindex_close(index);
        return false;
    }
    int path_bytes = 0;
    for (int i = 0; i < count; i++) {
        path_bytes += (int)strlen(includes[i]);
        if (strcmp(includes[i], "lib/net/src/beta.c") == 0) (*present)++;
        if (strcmp(includes[i],
                   "lib/base/include/base/format_attribute.h") == 0)
            (*missing)++;
    }
    printf("missing_prereq_edges=%d present_prereq_edges=%d include_rows=%d include_path_bytes=%d\n",
           *missing, *present, count, path_bytes);
    codeindex_close(index);
    return true;
}

/* A depfile can name a header the checkout no longer contains; the scan keeps
 * the edge so a deleted header still impacts the unit that read it. */
static bool cin_depfile_keeps_missing(const char *live, const char *reference)
{
    static const char depfile[] =
        "build/fixture.o: lib/net/src/alpha.c lib/net/src/beta.c "
        "lib/base/include/base/format_attribute.h\n";
    int live_present = -1, live_missing = -1;
    int ref_present = -1, ref_missing = -1;
    if (!cin_write_file(live, "build/fixture.d", depfile) ||
        !cin_write_file(reference, "build/fixture.d", depfile) ||
        !cin_force_cold(live) || !cin_force_cold(reference))
        return false;
    if (!cin_count_includes(live, &live_present, &live_missing) ||
        !cin_count_includes(reference, &ref_present, &ref_missing))
        return false;
    return live_missing == 1 && ref_missing == 1 &&
           live_present == 1 && ref_present == 1;
}

/* The unit that read `dep` is a forward include of the unit and a reverse
 * include of `dep`, whether or not `dep` is still in the checkout. A vanished
 * prerequisite keeps its edge and refuses a complete answer. */
static bool cin_impact_edge(const char *root, const char *dep,
                            enum codeindex_include_dim want)
{
    struct codeindex *index = codeindex_open(root);
    if (!index) return false;
    char rows[8][256];
    bool forward = false, reverse = false;
    int count = codeindex_includes_of_file(index, cin_units[0], rows, 8);
    for (int i = 0; i < count; i++)
        forward = forward || strcmp(rows[i], dep) == 0;
    enum codeindex_include_dim dim = CODEINDEX_INCLUDE_DIM_UNAVAILABLE;
    count = codeindex_reverse_includes(index, dep, rows, 8, &dim);
    for (int i = 0; i < count; i++)
        reverse = reverse || strcmp(rows[i], cin_units[0]) == 0;
    codeindex_close(index);
    printf("impact_edge dep=%s forward=%d reverse=%d dim=%s\n", dep, forward,
           reverse, codeindex_include_dim_label(dim));
    return forward && reverse && dim == want;
}

static bool cin_vanished_edge(const char *root, const char *dep)
{
    return cin_impact_edge(root, dep, CODEINDEX_INCLUDE_DIM_TRUNCATED);
}

/* A depfile naming `dep` for alpha.c, written to `depfile`. */
static bool cin_write_depfile(const char *root, const char *depfile,
                              const char *dep)
{
    char body[512];
    int n = snprintf(body, sizeof(body),
                     "build/fixture.o: lib/net/src/alpha.c %s\n", dep);
    return n > 0 && (size_t)n < sizeof(body) &&
           cin_write_file(root, depfile, body);
}

static bool cin_unlink(const char *root, const char *rel)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", root, rel);
    return n > 0 && (size_t)n < sizeof(path) && remove(path) == 0;
}

/* Header existed at compile time, then was deleted. The deletion must
 * still impact alpha.c, on the incremental open and on a cold rebuild. */
static bool cin_deleted_header(const char *root)
{
    static const char dep[] = "lib/net/include/net/deleted_wire.h";
    return cin_write_file(root, dep, "#define DELETED_WIRE 1\n") &&
           cin_write_depfile(root, "build/deleted.d", dep) &&
           cin_force_cold(root) &&
           cin_impact_edge(root, dep, CODEINDEX_INCLUDE_DIM_COMPLETE) &&
           cin_unlink(root, dep) && cin_vanished_edge(root, dep) &&
           cin_force_cold(root) && cin_vanished_edge(root, dep);
}

/* Header renamed after the compile: the depfile still names the old path, so
 * the rename impacts alpha.c through it until the next compile. */
static bool cin_renamed_header(const char *root)
{
    static const char old_dep[] = "lib/net/include/net/old_frame.h";
    static const char new_dep[] = "lib/net/include/net/new_frame.h";
    char from[PATH_MAX], to[PATH_MAX];
    int fn = snprintf(from, sizeof(from), "%s/%s", root, old_dep);
    int tn = snprintf(to, sizeof(to), "%s/%s", root, new_dep);
    return fn > 0 && (size_t)fn < sizeof(from) && tn > 0 &&
           (size_t)tn < sizeof(to) &&
           cin_write_file(root, old_dep, "#define FRAME 1\n") &&
           cin_write_depfile(root, "build/renamed.d", old_dep) &&
           rename(from, to) == 0 && cin_force_cold(root) &&
           cin_vanished_edge(root, old_dep);
}

/* A generated header the depfile names but this checkout has not generated. */
static bool cin_missing_generated(const char *root)
{
    static const char dep[] =
        "contexts/wallet/views/include/views/wallet_templates_gen.h";
    return cin_write_depfile(root, "build/generated.d", dep) &&
           cin_force_cold(root) && cin_vanished_edge(root, dep);
}

/* The live epoch of an epoch-managed object root names a vanished path. The
 * pointer selects the live graph; it never licenses dropping its edges. */
static bool cin_stale_epoch(const char *root)
{
    static const char epoch[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    static const char dep[] = "lib/base/include/base/retired_layout.h";
    char depfile[PATH_MAX], pointer[128];
    int dn = snprintf(depfile, sizeof(depfile), "build/obj/epochs/%s/unit.d",
                      epoch);
    int pn = snprintf(pointer, sizeof(pointer), "%s\n", epoch);
    return dn > 0 && (size_t)dn < sizeof(depfile) && pn > 0 &&
           (size_t)pn < sizeof(pointer) &&
           cin_write_depfile(root, depfile, dep) &&
           cin_write_file(root, "build/obj/.current-epoch", pointer) &&
           cin_force_cold(root) && cin_vanished_edge(root, dep);
}

/* Every vanished prerequisite stays an impact edge. Runs on its own fixture so
 * the extra depfiles never reach the live/reference comparison. */
static int cin_vanished_cases(const char *workspace)
{
    int failures = 0;
    char root[PATH_MAX];
    int n = snprintf(root, sizeof(root), "%s/vanished", workspace);
    bool ready = n > 0 && (size_t)n < sizeof(root) && cin_seed(root);
    CIN_CHECK("a vanished-prerequisite fixture is ready", ready);
    if (!ready) return failures;
    CIN_CHECK("a deleted header still impacts the unit that read it",
              cin_deleted_header(root));
    CIN_CHECK("a renamed header's old path still impacts the unit",
              cin_renamed_header(root));
    CIN_CHECK("a missing generated prerequisite still impacts the unit",
              cin_missing_generated(root));
    CIN_CHECK("the live epoch keeps an edge to a vanished path",
              cin_stale_epoch(root));
    return failures;
}

static bool cin_file_has(const char *path, const char *needle)
{
    FILE *file = fopen(path, "r");
    char buf[256];
    bool found = false;
    if (!file)
        return false;
    while (fgets(buf, sizeof buf, file) != nullptr) {
        if (strstr(buf, needle) != nullptr)
            found = true;
    }
    fclose(file);
    return found;
}

static bool cin_prefix_eq(const char *left, const char *right, size_t n)
{
    FILE *a = fopen(left, "r");
    FILE *b = fopen(right, "r");
    char abuf[80];
    char bbuf[80];
    bool same = false;
    if (!a || !b) {
        if (a) fclose(a);
        if (b) fclose(b);
        return false;
    }
    if (fgets(abuf, sizeof abuf, a) != nullptr &&
        fgets(bbuf, sizeof bbuf, b) != nullptr &&
        strlen(abuf) >= n && strlen(bbuf) >= n)
        same = memcmp(abuf, bbuf, n) == 0;
    fclose(a);
    fclose(b);
    return same;
}

/* Paths cin_identity_reread stages under one workspace directory, grouped so
 * the path construction can be built and checked as a single step. */
typedef struct {
    char payload_path[PATH_MAX];
    char paths_path[PATH_MAX];
    char out1[PATH_MAX];
    char out2[PATH_MAX];
    char err1[PATH_MAX];
    char err2[PATH_MAX];
} cin_identity_paths;

static bool cin_identity_locate_binary(char *bin, size_t bin_capacity)
{
    FILE *boot = popen("tools/dev/source-identity-batch-bootstrap.sh", "r");
    bool ready = boot != nullptr;
    if (ready && fgets(bin, bin_capacity, boot) == nullptr)
        ready = false;
    if (boot && pclose(boot) != 0)
        ready = false;
    size_t bin_len = strlen(bin);
    if (bin_len > 0 && bin[bin_len - 1] == '\n')
        bin[--bin_len] = '\0';
    return ready && bin_len > 0;
}

static bool cin_identity_path(char *out, size_t out_capacity,
                              const char *workspace, const char *leaf)
{
    int n = snprintf(out, out_capacity, "%s/%s", workspace, leaf);
    return n > 0 && (size_t)n < out_capacity;
}

static bool cin_identity_build_paths(const char *workspace,
                                     cin_identity_paths *p)
{
    bool ready = cin_identity_path(p->payload_path, sizeof p->payload_path,
                                   workspace, "payload.c");
    ready = ready && cin_identity_path(p->paths_path, sizeof p->paths_path,
                                       workspace, "paths");
    ready = ready && cin_identity_path(p->out1, sizeof p->out1, workspace,
                                       "out1");
    ready = ready && cin_identity_path(p->out2, sizeof p->out2, workspace,
                                       "out2");
    ready = ready && cin_identity_path(p->err1, sizeof p->err1, workspace,
                                       "err1");
    ready = ready && cin_identity_path(p->err2, sizeof p->err2, workspace,
                                       "err2");
    return ready;
}

static bool cin_identity_write_payload(const cin_identity_paths *p,
                                       const char *payload)
{
    FILE *body = fopen(p->payload_path, "w");
    FILE *paths = fopen(p->paths_path, "wb");
    bool ready = body != nullptr && paths != nullptr;
    if (body) {
        fputs(payload, body);
        fclose(body);
    }
    if (paths) {
        fputs("payload.c", paths);
        fputc('\0', paths);
        fclose(paths);
    }
    return ready;
}

static int cin_identity_run_hash(const char *workspace, const char *bin,
                                 const char *paths_path, const char *out,
                                 const char *err)
{
    char cmd[4 * PATH_MAX];
    int n = snprintf(cmd, sizeof cmd,
                     "cd '%s' && '%s' hash --cache '%s/digest-cache' "
                     "--report-bytes < '%s' > '%s' 2> '%s'",
                     workspace, bin, workspace, paths_path, out, err);
    return (n > 0 && (size_t)n < sizeof cmd) ? system(cmd) : 1;
}

static void cin_identity_report(const char *err1, const char *err2,
                                bool ready, const char *paid)
{
    printf("identity_first %s\n", ready && cin_file_has(err1, paid) ? paid : "unread");
    printf("identity_second ");
    if (ready && cin_file_has(err2, "content_bytes_read=")) {
        FILE *err = fopen(err2, "r");
        char line[128];
        if (err) {
            while (fgets(line, sizeof line, err) != nullptr)
                fputs(line, stdout);
            fclose(err);
        }
    } else {
        printf("missing\n");
    }
}

/* The second hash of an unchanged payload must not read those bytes again.
 * The three compile-scope refusals stay in cin_scope_refusals. */
static int cin_identity_reread(void)
{
    int failures = 0;
    char temporary[PLATFORM_TEMP_PATH_MAX] = {0};
    char workspace[PLATFORM_TEMP_PATH_MAX] = {0};
    char bin[PATH_MAX] = {0};
    bool ready = platform_temp_directory_create(
        "z23-identity-bytes-", temporary, sizeof temporary);
    ready = ready && platform_directory_canonical_real(
        temporary, workspace, sizeof workspace);
    ready = ready && cin_identity_locate_binary(bin, sizeof bin);
    static const char payload[] = "static int payload;\n";
    cin_identity_paths p;
    ready = ready && cin_identity_build_paths(workspace, &p);
    if (ready)
        ready = cin_identity_write_payload(&p, payload);
    int first = 1;
    int second = 1;
    if (ready) {
        first = cin_identity_run_hash(workspace, bin, p.paths_path, p.out1,
                                      p.err1);
        second = cin_identity_run_hash(workspace, bin, p.paths_path, p.out2,
                                       p.err2);
    }
    char paid[64];
    snprintf(paid, sizeof paid, "content_bytes_read=%zu", strlen(payload));
    cin_identity_report(p.err1, p.err2, ready, paid);
    CIN_CHECK("unchanged payload is not read again",
              ready && first == 0 && second == 0 &&
              cin_file_has(p.err1, paid) &&
              cin_file_has(p.err2, "content_bytes_read=0") &&
              cin_prefix_eq(p.out1, p.out2, 64));
    return failures;
}

static int cin_scope_refusals(void)
{
    int failures = 0;
    char buf[1024];
    size_t used = 0;
    FILE *pipe = popen("tools/agent_fast_ci.sh compile-scope-selftest", "r");
    if (!pipe) return 1;
    buf[0] = '\0';
    while (used + 1 < sizeof(buf)) {
        size_t got = fread(buf + used, 1, sizeof(buf) - used - 1, pipe);
        if (got == 0) break;
        used += got;
    }
    buf[used] = '\0';
    printf("%s\n", buf);
    CIN_CHECK("scope proof still refuses conflict, incomplete closure, and missing receipt",
              pclose(pipe) == 0 &&
              strstr(buf, "proof_observation_conflict") != NULL &&
              strstr(buf, "closure_incomplete") != NULL &&
              strstr(buf, "missing_receipt") != NULL);
    return failures;
}

static bool cin_source_line_result(struct codeindex *index, const char *reason)
{
    char rows[2][256], cause[CODEINDEX_INCLUDE_UNSAFE_CAUSE_MAX];
    char expected[CODEINDEX_INCLUDE_UNSAFE_CAUSE_MAX];
    enum codeindex_include_dim dim = CODEINDEX_INCLUDE_DIM_UNAVAILABLE;
    int count = codeindex_reverse_includes(index, "contexts/demo/b.h", rows,
                                           2, &dim);
    bool unsafe = codeindex_include_unsafe_cause(index, cause, sizeof(cause));
    if (reason && snprintf(expected, sizeof expected,
                           "%s build/fixture.d -> contexts/demo/a.c", reason) >=
                      (int)sizeof expected)
        return false;
    return reason ? count >= 0 && dim != CODEINDEX_INCLUDE_DIM_COMPLETE &&
                       unsafe && strcmp(cause, expected) == 0
                     : count == 1 && dim == CODEINDEX_INCLUDE_DIM_COMPLETE &&
                       strcmp(rows[0], "contexts/demo/a.c") == 0 && !unsafe &&
                       cause[0] == '\0';
}

static bool cin_source_line_case(const char *root, const char *body, size_t len,
                                 const char *reason)
{
    char source[PATH_MAX], depfile[PATH_MAX];
    int sn = snprintf(source, sizeof(source), "%s/contexts/demo/a.c", root);
    int dn = snprintf(depfile, sizeof(depfile), "%s/build/fixture.d", root);
    if (sn <= 0 || (size_t)sn >= sizeof(source) || dn <= 0 ||
        (size_t)dn >= sizeof(depfile)) return false;
    FILE *file = fopen(source, "wb");
    if (!file) return false;
    bool ok = fwrite(body, 1, len, file) == len;
    if (fclose(file) != 0) ok = false;
    if (!ok || !cin_write_file(root, "build/fixture.d",
                               "a.o: contexts/demo/a.c\n")) return false;
    struct stat st;
    if (stat(depfile, &st) != 0) return false;
    struct utimbuf times = {.actime = st.st_mtime, .modtime = st.st_mtime};
    if (utime(source, &times) != 0 || !cin_force_cold(root)) return false;
    struct codeindex *index = codeindex_open(root);
    if (!index) return false;
    ok = cin_source_line_result(index, reason);
    codeindex_close(index);
    return ok;
}

static int cin_source_line_boundaries(const char *root)
{
    int failures = 0;
    char body[8193];
    static const char include[] = "#include \"b.h\"";
    memset(body, ' ', sizeof body);
    memcpy(body + 4092, include, sizeof include - 1);
    CIN_CHECK("include split across input blocks retains its edge",
              cin_source_line_case(root, body, 4092 + sizeof include - 1, NULL));
    memset(body, ' ', sizeof body);
    memcpy(body, include, sizeof include - 1);
    body[8190] = '\n';
    CIN_CHECK("maximum bounded line ending in newline retains its edge",
              cin_source_line_case(root, body, 8191, NULL));
    body[8190] = ' ';
    CIN_CHECK("full bounded final line without newline refuses narrowing",
              cin_source_line_case(root, body, 8191, "text_line_truncated"));
    CIN_CHECK("overlong line refuses narrowing",
              cin_source_line_case(root, body, 8192, "text_line_truncated"));
    for (size_t pos = 4095; pos <= 4097; pos++) {
        body[pos] = '\0';
        CIN_CHECK("NUL around input block boundary refuses narrowing",
                  cin_source_line_case(root, body, 4100, "text_line_nul"));
        body[pos] = ' ';
    }
    return failures;
}

static int cin_source_line_cases(const char *workspace)
{
    int failures = 0;
    char root[PATH_MAX];
    int n = snprintf(root, sizeof(root), "%s/source-lines", workspace);
    bool ready = n > 0 && (size_t)n < sizeof(root) &&
                 cin_write_file(root, "contexts/demo/a.c", "") &&
                 cin_write_file(root, "contexts/demo/b.h", "/* header */\n");
    CIN_CHECK("source-line fixture is ready", ready);
    if (!ready) return failures;
    static const char leading[] = "\0#include \"b.h\"";
    static const char prefix[] = "/* prefix */\0#include \"b.h\"";
    static const char nonfinal[] = "\0#include \"b.h\"\n/* final */";
    static const char valid[] = "#include \"b.h\"";
    CIN_CHECK("final source line with leading NUL refuses narrowing",
              cin_source_line_case(root, leading, sizeof(leading) - 1, "text_line_nul"));
    CIN_CHECK("final source line with prefix before NUL refuses narrowing",
              cin_source_line_case(root, prefix, sizeof(prefix) - 1, "text_line_nul"));
    CIN_CHECK("nonfinal source line with NUL refuses narrowing",
              cin_source_line_case(root, nonfinal, sizeof(nonfinal) - 1, "text_line_nul"));
    CIN_CHECK("final include without newline retains its complete edge",
              cin_source_line_case(root, valid, sizeof(valid) - 1, NULL));
    failures += cin_source_line_boundaries(root);
    return failures;
}

static int cin_depfile_cases(const char *live, const char *reference)
{
    int failures = 0;
    CIN_CHECK("depfile keeps a prerequisite the checkout no longer contains",
              cin_depfile_keeps_missing(live, reference));
    CIN_CHECK("depfile fixtures match a cold rebuild",
              cin_depfile_seed(live, reference));
    CIN_CHECK("identical depfile rewrite preserves incremental include rows",
              cin_depfile_rewrite_same(live, reference));
    CIN_CHECK("changed depfile bytes reconcile includes incrementally",
              cin_depfile_rewrite_changed(live, reference));
    return failures;
}

static int cin_legacy_cases(const char *live, const char *reference)
{
    int failures = 0;
#if !defined(_WIN32)
    char legacy_path[PATH_MAX];
    struct stat legacy_stat;
    bool legacy = cin_legacy_spare(live) &&
                  cin_derived_path(live, "index.kv.spare", legacy_path) &&
                  stat(legacy_path, &legacy_stat) == 0;
    bool retired = legacy && cin_edit_both(live, reference, 0, 8) &&
                   cin_agrees(live, reference, NULL) && !cin_exists(live, "index.kv.spare");
    if (legacy && retired)
        printf("codeindex_incremental: legacy spare logical bytes before=%lld after=0\n",
               (long long)legacy_stat.st_size);
    CIN_CHECK("a valid legacy spare is discarded on update",
              retired);
#endif
    CIN_CHECK("a corrupt legacy spare is discarded on update",
              cin_write_file(live, ".codeindex/index.kv.spare", "obsolete fixture") &&
              cin_edit_both(live, reference, 0, 9) &&
              cin_agrees(live, reference, NULL) && !cin_exists(live, "index.kv.spare"));
    return failures;
}

/* One file, three files, a whole directory and a reverted file. Each edit is
 * applied to both fixtures and compared to the cold answer. */
static int cin_edit_cases(const char *live, const char *reference)
{
    int failures = 0;
    struct cin_answer observed;
    codeindex_test_source_scans_reset();
    bool edited = cin_edit_both(live, reference, 0, 2) && cin_capture(live, &observed);
    uint64_t scans = codeindex_test_source_scans();
    CIN_CHECK("one changed file matches a cold rebuild",
              edited && cin_agrees(live, reference, NULL));
    CIN_CHECK("a one-file update took the incremental branch",
              edited && scans == 1);
    CIN_CHECK("an incremental update retains no spare",
              !cin_exists(live, "index.kv.spare"));
    failures += cin_legacy_cases(live, reference);

    /* Three files at once, spanning both directories. */
    CIN_CHECK("three changed files match a cold rebuild",
              cin_edit_both(live, reference, 1, 3) &&
              cin_edit_both(live, reference, 2, 3) &&
              cin_edit_both(live, reference, 3, 3) &&
              cin_agrees(live, reference, NULL));

    /* A whole directory. Every unit under lib/net/src moves at once, which is
     * where a stale per-file row or a stale scan shard would show up. */
    CIN_CHECK("a whole changed directory matches a cold rebuild",
              cin_edit_both(live, reference, 0, 4) &&
              cin_edit_both(live, reference, 1, 4) &&
              cin_edit_both(live, reference, 2, 4) &&
              cin_agrees(live, reference, NULL));

    /* The reverse edit. Restoring a file's exact previous bytes is the case
     * that a cache keyed on "something moved" gets wrong most easily. */
    CIN_CHECK("reverting a file to its earlier bytes matches a cold rebuild",
              cin_edit_both(live, reference, 0, 2) &&
              cin_agrees(live, reference, NULL));
    return failures;
}

/* A new file is an inventory change: the builder declines the incremental
 * branch and rebuilds, and the answer is the cold one. */
static int cin_inventory_cases(const char *live, const char *reference,
                               int baseline_files)
{
    int failures = 0;
    bool added = cin_write_file(
        live, "lib/net/src/zeta.c",
        "/* Purpose: incremental fixture inventory growth. */\n"
        "int zeta_leaf(int x) { return x + 9; }\n") &&
        cin_write_file(
        reference, "lib/net/src/zeta.c",
        "/* Purpose: incremental fixture inventory growth. */\n"
        "int zeta_leaf(int x) { return x + 9; }\n");
    int grown_files = 0;
    CIN_CHECK("a new file matches a cold rebuild",
              added && cin_agrees(live, reference, &grown_files));
    CIN_CHECK("a new file is admitted into the indexed inventory",
              grown_files == baseline_files + 1);
    return failures;
}

/* A corrupted snapshot is never trusted: it costs one cold pass and the
 * incremental branch is declined. */
static int cin_snapshot_cases(const char *live, const char *reference)
{
    int failures = 0;
    bool corrupted = cin_corrupt_snapshot(live);
    struct cin_answer observed;
    codeindex_test_source_scans_reset();
    bool recovered = corrupted && cin_edit_both(live, reference, 4, 5) &&
                     cin_capture(live, &observed);
    uint64_t scans = codeindex_test_source_scans();
    CIN_CHECK("a corrupted Merkle snapshot still yields the cold answer",
              recovered && cin_agrees(live, reference, NULL));
    CIN_CHECK("a corrupted Merkle snapshot forces the full rebuild branch",
              recovered && scans >= CIN_UNIT_COUNT);

    /* And the recovery is complete: the very next edit is incremental again. */
    codeindex_test_source_scans_reset();
    bool next = cin_edit_both(live, reference, 4, 6) && cin_capture(live, &observed);
    scans = codeindex_test_source_scans();
    CIN_CHECK("indexing is incremental again after the discarded snapshot",
              next && scans == 1 &&
              cin_agrees(live, reference, NULL) &&
              !cin_exists(live, "index.kv.spare"));
    return failures;
}

/* Create a fresh temp directory and canonicalise it into `workspace`. */
static bool cin_create_workspace(char temporary[PLATFORM_TEMP_PATH_MAX],
                                 char workspace[PLATFORM_TEMP_PATH_MAX])
{
    bool ready = platform_temp_directory_create(
        "z23-codeindex-incremental-", temporary, PLATFORM_TEMP_PATH_MAX);
    return ready && platform_directory_canonical_real(
        temporary, workspace, PLATFORM_TEMP_PATH_MAX);
}

/* Build the live and reference fixture paths and seed both trees. */
static bool cin_seed_fixture_pair(const char *workspace, char live[PATH_MAX],
                                  char reference[PATH_MAX])
{
    int live_n = snprintf(live, PATH_MAX, "%s/live", workspace);
    int reference_n = snprintf(reference, PATH_MAX, "%s/reference", workspace);
    return live_n > 0 && (size_t)live_n < PATH_MAX &&
           reference_n > 0 && (size_t)reference_n < PATH_MAX &&
           cin_seed(live) && cin_seed(reference);
}

struct cin_scan_counts { int symbols, refs; };
static const char cin_fault_source[] =
    "int target(void) { return 1; }\nint caller(void) { return target(); }\n";
static const char cin_old_source[] =
    "int old_callee(void) { return 1; }\nint old_symbol(void) { return old_callee(); }\n";
static void cin_fault_symbol(const struct ci_symbol *symbol, void *user)
{
    (void)symbol;
    ((struct cin_scan_counts *)user)->symbols++;
}
static void cin_fault_ref(const char *callee, const char *file, int line,
                          const char *enclosing, void *user)
{
    (void)callee; (void)file; (void)line; (void)enclosing;
    ((struct cin_scan_counts *)user)->refs++;
}

static bool cin_fault_scan(const char *root, const char *label)
{
    struct cin_scan_counts counts = {0};
    zcl_alloc_fault_fail_nth(label, 1);
    bool ok = ci_scan_file(root, "lib/net/src/fault.c", cin_fault_symbol,
                           cin_fault_ref, &counts, NULL, NULL, NULL);
    bool consumed = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    printf("codeindex_incremental: scan fault %s consumed=%d returned=%d symbols=%d refs=%d\n",
           label, consumed, ok, counts.symbols, counts.refs);
    return consumed && !ok;
}

static bool cin_fault_seed(const char *root, struct ci_store **store)
{
    uint8_t source_root[32], dep_root[32];
    *store = NULL;
    return cin_write_file(root, "lib/net/src/fault.c", cin_old_source) &&
        ci_build_store_memory(root, 0, store, source_root, dep_root) &&
        cin_write_file(root, "lib/net/src/fault.c", cin_fault_source);
}

static bool cin_fault_old_rows(sqlite3 *db)
{
    static const char *sql =
        "SELECT (SELECT count(*) FROM files WHERE path='lib/net/src/fault.c' "
        "AND content_sha3=?1)=1"
        " AND (SELECT count(*) FROM symbols WHERE name='old_symbol' AND def_path='lib/net/src/fault.c')=1"
        " AND (SELECT count(*) FROM symbols WHERE name='old_callee' AND def_path='lib/net/src/fault.c')=1"
        " AND (SELECT count(*) FROM symbols WHERE def_path='lib/net/src/fault.c')=2"
        " AND (SELECT count(*) FROM refs WHERE callee_name='old_callee' AND ref_file='lib/net/src/fault.c')=1"
        " AND (SELECT count(*) FROM refs WHERE ref_file='lib/net/src/fault.c')=1";
    uint8_t digest[32];
    ci_scan_hash_contents(cin_old_source, sizeof cin_old_source - 1, digest);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return false;
    bool ok = sqlite3_bind_blob(stmt, 1, digest, sizeof digest, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1; // raw-sql-ok:codeindex-derived
    return sqlite3_finalize(stmt) == SQLITE_OK && ok;
}

#if !defined(_WIN32)
static int cin_deny_temp_table(void *ctx, int action, const char *a,
                               const char *b, const char *db, const char *source)
{
    (void)ctx; (void)a; (void)b; (void)db; (void)source;
    return action == SQLITE_CREATE_TEMP_TABLE ? SQLITE_DENY : SQLITE_OK;
}

static bool cin_reconcile_diagnostic(const char *root, struct ci_store *store,
                                     const uint8_t expected[32], bool deny,
                                     const struct ci_dep_stat_inventory *inventory,
                                     const char *marker, const char *detail)
{
    sqlite3 *db = ci_store_db(store);
    FILE *capture = tmpfile();
    int saved = capture ? dup(STDERR_FILENO) : -1;
    if (saved < 0) { if (capture) fclose(capture); return false; }
    fflush(stderr);
    if (dup2(fileno(capture), STDERR_FILENO) < 0) {
        close(saved); fclose(capture); return false;
    }
    bool installed = !deny || sqlite3_set_authorizer(db, cin_deny_temp_table, NULL) == SQLITE_OK;
    bool refused = installed && !(inventory
        ? ci_reconcile_includes_with_expected(root, store, expected, inventory)
        : ci_reconcile_includes(root, store, expected));
    bool reset = !deny || sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK;
    fflush(stderr);
    bool restored = dup2(saved, STDERR_FILENO) >= 0;
    close(saved);
    rewind(capture);
    char text[4096];
    size_t n = fread(text, 1, sizeof text - 1, capture);
    bool read_ok = !ferror(capture);
    text[n] = '\0';
    bool closed = fclose(capture) == 0;
    return refused && reset && restored && read_ok && closed && strstr(text, marker) && strstr(text, detail);
}

#if !defined(_WIN32)
static bool cin_depfile_drift(const char *root, struct ci_store *store)
{
    const char *path = "build/diagnostic.d";
    const char *marker = "includes_reconcile stage=depfile_metadata_mismatch";
    const char *source = "lib/net/src/fault.c";
    struct ci_dep_stat_inventory initial = {0}, with_dep = {0};
    uint8_t initial_stat[32], with_dep_stat[32];
    bool captured = cin_write_file(root, "build/.keep", "") &&
        ci_deps_stat_root_capture(root, initial_stat, &initial) &&
        initial.valid && cin_write_depfile(root, path, source);
    bool added = captured && cin_reconcile_diagnostic(root, store, initial_stat,
        false, &initial, marker,
        "added=1 removed=0 changed=0 first_diff=build/diagnostic.d kind=added");
    captured = captured && ci_deps_stat_root_capture(root, with_dep_stat, &with_dep) &&
        with_dep.valid;
    bool changed = captured && cin_write_file(root, path, "fault.o: lib/net/src/fault.c\n") &&
        cin_reconcile_diagnostic(root, store, with_dep_stat, false, &with_dep,
            marker, "added=0 removed=0 changed=1 first_diff=build/diagnostic.d kind=changed");
    bool removed = captured && cin_unlink(root, path) &&
        cin_reconcile_diagnostic(root, store, with_dep_stat, false, &with_dep,
            marker, "added=0 removed=1 changed=0 first_diff=build/diagnostic.d kind=removed");
    ci_dep_stat_inventory_free(&initial);
    ci_dep_stat_inventory_free(&with_dep);
    printf("codeindex_incremental: depfile drift added=%d removed=%d changed=%d\n",
           added, removed, changed);
    return added && removed && changed;
}
#endif

static bool cin_fault_call(const char *root, struct ci_store *store,
                           const struct ci_merkle_leaf *leaf,
                           const uint8_t dep_stat[32], const uint8_t digest[32],
                           bool *called)
{
    FILE *capture = tmpfile();
    int saved = capture ? dup(STDERR_FILENO) : -1;
    if (saved < 0) { if (capture) fclose(capture); return false; }
    fflush(stderr);
    if (dup2(fileno(capture), STDERR_FILENO) < 0) {
        close(saved); fclose(capture); return false;
    }
    *called = ci_build_store_incremental(root, store, leaf, 1, dep_stat, digest);
    fflush(stderr);
    bool restored = dup2(saved, STDERR_FILENO) >= 0;
    close(saved);
    rewind(capture);
    char text[4096]; size_t n = fread(text, 1, sizeof text - 1, capture);
    bool read_ok = !ferror(capture);
    text[n] = '\0';
    bool closed = fclose(capture) == 0;
    return restored && read_ok && closed &&
           strstr(text, "incremental stage=scan path=lib/net/src/fault.c") != NULL;
}
#endif

static bool cin_fault_incremental(const char *root, const char *label)
{
    struct ci_store *store = NULL;
    bool ready = cin_fault_seed(root, &store);
    if (!store) return false;
    uint8_t dep_stat[32];
    bool seeded = ready && cin_fault_old_rows(ci_store_db(store)) &&
                  ci_deps_stat_root_sha3(root, dep_stat);
    struct ci_merkle_leaf leaf = {0};
    (void)snprintf(leaf.path, sizeof leaf.path, "lib/net/src/fault.c");
    uint8_t digest[32] = {0};
    zcl_alloc_fault_fail_nth(label, 1);
    bool ok = false;
#if !defined(_WIN32)
    bool diagnostic = seeded && cin_fault_call(root, store, &leaf, dep_stat, digest, &ok);
#else
    bool diagnostic = true;
    ok = seeded && ci_build_store_incremental(root, store, &leaf, 1, dep_stat, digest);
#endif
    bool consumed = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    bool preserved = cin_fault_old_rows(ci_store_db(store));
    printf("codeindex_incremental: incremental fault %s ready=%d seeded=%d consumed=%d returned=%d old_rows=%d\n",
           label, ready, seeded, consumed, ok, preserved);
    ci_store_close(store);
    return ready && seeded && consumed && !ok && preserved && diagnostic;
}

static bool cin_fault_new_rows(sqlite3 *db)
{
    static const char *sql =
        "SELECT (SELECT count(*) FROM files WHERE path='lib/net/src/fault.c' AND content_sha3=?1)=1"
        " AND (SELECT count(*) FROM symbols WHERE name='target' AND def_path='lib/net/src/fault.c')=1"
        " AND (SELECT count(*) FROM symbols WHERE name='caller' AND def_path='lib/net/src/fault.c')=1"
        " AND (SELECT count(*) FROM refs WHERE callee_name='target' AND ref_file='lib/net/src/fault.c')>0"
        " AND (SELECT count(*) FROM symbols WHERE name='old_symbol')=0"
        " AND (SELECT count(*) FROM refs WHERE callee_name='old_callee')=0";
    uint8_t digest[32];
    ci_scan_hash_contents(cin_fault_source, sizeof(cin_fault_source) - 1, digest);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return false;
    bool ok = sqlite3_bind_blob(stmt, 1, digest, sizeof digest, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1; // raw-sql-ok:codeindex-derived
    return sqlite3_finalize(stmt) == SQLITE_OK && ok;
}

static bool cin_incremental_control(const char *root)
{
    struct ci_store *store = NULL;
    bool ready = cin_fault_seed(root, &store);
    if (!store) return false;
    uint8_t dep_stat[32] = {0};
    bool seeded = ready && cin_fault_old_rows(ci_store_db(store)) &&
                  ci_deps_stat_root_sha3(root, dep_stat);
#if !defined(_WIN32)
    uint8_t changed_stat[32];
    memcpy(changed_stat, dep_stat, sizeof changed_stat);
    changed_stat[0] ^= 1;
    bool drift = seeded && cin_reconcile_diagnostic(root, store, changed_stat, false, NULL,
        "includes_reconcile stage=depfile_metadata_mismatch", "observed=");
    bool denied = seeded && cin_reconcile_diagnostic(root, store, dep_stat, true, NULL,
        "includes_reconcile stage=sql_setup sqlite=23", "sqlite=23");
    printf("codeindex_incremental: reconcile diagnostic metadata=%d sqlite_auth=%d\n",
           drift, denied);
    seeded = seeded && drift && denied;
#endif
    struct ci_merkle_leaf leaf = {0};
    (void)snprintf(leaf.path, sizeof leaf.path, "lib/net/src/fault.c");
    uint8_t digest[32] = {0};
    bool refused = seeded &&
        !ci_build_store_incremental(root, store, &leaf, 1, digest, digest) &&
        cin_fault_old_rows(ci_store_db(store));
    bool ok = refused && ci_build_store_incremental(root, store, &leaf, 1, dep_stat, digest);
    bool new_rows = cin_fault_new_rows(ci_store_db(store));
    printf("codeindex_incremental: incremental control ready=%d seeded=%d stale_refused=%d returned=%d new_rows=%d\n",
           ready, seeded, refused, ok, new_rows);
#if !defined(_WIN32)
    ok = ok && cin_depfile_drift(root, store);
#endif
    ci_store_close(store);
    return ok && new_rows;
}

static int cin_scan_allocation_cases(const char *workspace)
{
    int failures = 0;
    char root[PATH_MAX];
    int n = snprintf(root, sizeof root, "%s/scan-faults", workspace);
    bool ready = n > 0 && (size_t)n < sizeof root &&
        cin_write_file(root, "lib/net/src/fault.c", cin_fault_source) &&
        cin_write_file(root, "lib/net/src/empty.c", "");
    CIN_CHECK("scanner allocation fixture is ready", ready);
    if (!ready) return failures;
    struct cin_scan_counts normal = {0};
    bool normal_ok = ci_scan_file(root, "lib/net/src/fault.c", cin_fault_symbol,
                                  cin_fault_ref, &normal, NULL, NULL, NULL);
    CIN_CHECK("normal scanner emits a symbol and reference", normal_ok && normal.symbols > 0 && normal.refs > 0);
    CIN_CHECK("empty source scan succeeds", ci_scan_file(root, "lib/net/src/empty.c", cin_fault_symbol,
                                                          cin_fault_ref, &normal, NULL, NULL, NULL));
    CIN_CHECK("unfaulted incremental fixture succeeds", cin_incremental_control(root));
    const char *const labels[] = {"ci_clean", "ci_line_starts", "ci_line_guard", "ci_pp_line"};
    for (size_t i = 0; i < sizeof labels / sizeof labels[0]; i++) {
        CIN_CHECK("scanner setup allocation failure refuses", cin_fault_scan(root, labels[i]));
        CIN_CHECK("incremental allocation failure preserves old rows", cin_fault_incremental(root, labels[i]));
    }
    zcl_alloc_fault_clear();
    return failures;
}

struct cin_scan_trace { char text[320]; size_t used; };

static void cin_trace_event(struct cin_scan_trace *trace, char kind, const char *name,
                            int line, int end, const char *owner)
{
    size_t room = sizeof(trace->text) - trace->used;
    if (!room) return;
    char *dst = trace->text + trace->used;
    int n = owner ? snprintf(dst, room, "%s>%s@%d;", owner, name, line)
                  : snprintf(dst, room, "%c:%s@%d-%d;", kind, name, line, end);
    trace->used += n >= 0 && (size_t)n < room ? (size_t)n : room;
}

static void cin_trace_symbol(const struct ci_symbol *s, void *user)
{
    cin_trace_event(user, s->kind, s->name, s->def_line, s->end_line, NULL);
}

static void cin_trace_ref(const char *name, const char *path, int line,
                          const char *owner, void *user)
{
    (void)path;
    cin_trace_event(user, 'R', name, line, 0, owner);
}

/* The scanner also serves unfinished edits. An unmatched '(' inside second
 * keeps the following block nested until ')' and the final body ends at EOF. */
static bool cin_scan_callback_order(void)
{
    static const char src[] =
        "int first(void) {\n"
        "  outer /* comment */ (inner());\n"
        "  const char *s = \"fake( } \\\n"
        "    ghost()\";\n"
        "  /* ignored() }\n"
        "     ignored(); */ shown\t ();\n"
        "#define SKIP() fake() \\\n"
        "  hidden() } {\n"
        "  across\n"
        "  (); if (ok()) { nested(); }\n"
        "}\n"
        "static int second(void) {\n"
        "  123suffix(); broken(\n"
        "}\n"
        "int swallowed(void) { late(); }\n"
        ");\n"
        "int tail(void) {\n"
        "  final();";
    static const char expected[] =
        "M:SKIP@7-8;T:first@1-11;t:second@12-14;T:tail@17-18;"
        "first>outer@2;first>inner@2;first>shown@6;first>ok@10;first>nested@10;"
        "second>suffix@13;second>broken@13;second>late@15;tail>final@18;";
    struct cin_scan_trace trace = {0};
    bool ok = ci_scan_text(src, sizeof src - 1, "edits.c", false, "net",
                           cin_trace_symbol, cin_trace_ref, &trace, NULL);
    bool match = ok && trace.used == sizeof expected - 1 && !strcmp(trace.text, expected);
    if (!match) fprintf(stderr, "scanner callback trace: %s\n", trace.text);
    return match;
}

/* Generated source only: the limit is exercised through the real scanner. */
static char *cin_saturation_source(unsigned kind, int count)
{
    size_t cap = (size_t)count * 32 + 64, used = 0;
    char *src = malloc(cap);
    if (!src) return NULL;
    if (kind == 2) used = (size_t)snprintf(src, cap, "int wrapper(void) {\n");
    for (int i = 0; i < count; ++i) {
        const char *fmt = kind == 0 ? "int symbol_%d;\n" :
                          kind == 1 ? "#define MACRO_%d 1\n" : "callee_%d();\n";
        int n = snprintf(src + used, cap - used, fmt, i);
        if (n < 0 || (size_t)n >= cap - used) { free(src); return NULL; }
        used += (size_t)n;
    }
    if (kind == 2) snprintf(src + used, cap - used, "return 0;\n}\n");
    return src;
}

static bool cin_saturation_scan(unsigned kind, int count, bool expected)
{
    char *src = cin_saturation_source(kind, count);
    if (!src) return false;
    struct cin_scan_counts observed = {0};
    bool ok = ci_scan_text(src, strlen(src), "lib/net/src/saturation.c", false,
                           "net", cin_fault_symbol, cin_fault_ref, &observed, NULL);
    free(src);
    int rows = kind == 2 ? observed.refs : observed.symbols;
    bool matched = ok == expected && rows == 20000;
    if (!matched) fprintf(stderr, "scanner saturation kind=%u input=%d returned=%d symbols=%d refs=%d\n",
                          kind, count, ok, observed.symbols, observed.refs);
    return matched;
}

static bool cin_saturation_rollback(const char *root)
{
    struct ci_store *store = NULL;
    if (!cin_fault_seed(root, &store)) { if (store) ci_store_close(store); return false; }
    char *src = cin_saturation_source(0, 20001);
    bool ready = src && cin_write_file(root, "lib/net/src/fault.c", src);
    free(src);
    uint8_t dep_stat[32], digest[32] = {0};
    struct ci_merkle_leaf leaf = {0};
    snprintf(leaf.path, sizeof leaf.path, "lib/net/src/fault.c");
    ready = ready && cin_fault_old_rows(ci_store_db(store)) && ci_deps_stat_root_sha3(root, dep_stat);
    bool refused = ready && !ci_build_store_incremental(root, store, &leaf, 1, dep_stat, digest);
    bool old_rows = cin_fault_old_rows(ci_store_db(store));
    ci_store_close(store);
    if (!refused || !old_rows) fprintf(stderr, "scanner saturation rollback ready=%d refused=%d old_rows=%d\n", ready, refused, old_rows);
    return refused && old_rows;
}

static int cin_saturation_cases(const char *workspace)
{
    int failures = 0;
    char root[PATH_MAX];
    int n = snprintf(root, sizeof root, "%s/scan-saturation", workspace);
    bool ready = n > 0 && (size_t)n < sizeof root;
    for (unsigned kind = 0; kind < 3; ++kind) {
        CIN_CHECK("scanner exact emission limit succeeds", cin_saturation_scan(kind, 20000, true));
        CIN_CHECK("scanner over emission limit refuses", cin_saturation_scan(kind, 20001, false));
    }
    CIN_CHECK("scanner overflow rolls back prior generation", ready && cin_saturation_rollback(root));
    return failures;
}

static bool cin_meta_digest_matches(struct ci_store *left,
                                    struct ci_store *right, const char *key)
{
    uint8_t a[32], b[32];
    size_t len;
    bool found;
    return ci_store_meta_get(left, key, a, sizeof(a), &len, &found) &&
           found && len == sizeof(a) &&
           ci_store_meta_get(right, key, b, sizeof(b), &len, &found) &&
           found && len == sizeof(b) && memcmp(a, b, sizeof(a)) == 0;
}

static bool cin_merkle_root_matches(const char *root, const struct ci_merkle *merkle)
{
    uint8_t expected[32], exact[32], source_stat[32];
    return ci_merkle_source_root_sha3(merkle, expected) &&
           ci_source_roots_sha3(root, exact, source_stat) &&
           memcmp(expected, exact, sizeof(exact)) == 0;
}

static int cin_merkle_cold_build(const char *workspace)
{
    int failures = 0;
    char root[PATH_MAX];
    int n = snprintf(root, sizeof(root), "%s/merkle-cold", workspace);
    bool ready = n > 0 && (size_t)n < sizeof(root) && cin_seed(root) &&
        cin_write_file(root, "build/fixture.d",
                       "build/fixture.o: lib/net/src/alpha.c lib/net/src/beta.c\n");
    struct ci_merkle_cost cost = {0};
    struct ci_merkle *merkle = ready ? ci_merkle_refresh(root, &cost) : NULL;
    uint8_t source_stat[32], dep_stat[32];
    CIN_CHECK("Merkle leaves produce the exact standalone source root",
              cin_merkle_root_matches(root, merkle));

    struct ci_store *plain = NULL, *fast = NULL;
    codeindex_test_reset_exact_bytes_read();
    bool built = merkle &&
        ci_build_store_memory(root, 0, &plain, source_stat, dep_stat);
    uint64_t plain_bytes = codeindex_test_exact_bytes_read();
    codeindex_test_reset_exact_bytes_read();
    built = built && ci_build_store_memory_with_merkle(
        root, 0, merkle, &fast, source_stat, dep_stat);
    CIN_CHECK("cold paths account for the same source and dependency bytes",
              built && plain_bytes > 0 &&
              codeindex_test_exact_bytes_read() == plain_bytes);
    static const char *const keys[] = {
        "source_root_sha3", "source_stat_root_sha3", "dep_root_sha3",
        "dep_stat_root_sha3", CI_RETRIEVAL_PROJECTION_META,
    };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        CIN_CHECK(keys[i], built && cin_meta_digest_matches(plain, fast, keys[i]));
    ci_store_close(plain);
    ci_store_close(fast);

    fast = NULL;
    CIN_CHECK("Merkle-backed cold build refuses a changed source",
              built && cin_write_unit(root, 0, 2) &&
              !ci_build_store_memory_with_merkle(root, 0, merkle, &fast,
                                                  source_stat, dep_stat) &&
              !fast);
    ci_store_close(fast);
    ci_merkle_free(merkle);
    return failures;
}

int test_codeindex_incremental(void)
{
    int failures = 0;
    char temporary[PLATFORM_TEMP_PATH_MAX] = {0};
    char workspace[PLATFORM_TEMP_PATH_MAX] = {0};
    char live[PATH_MAX], reference[PATH_MAX];
    bool ready = cin_create_workspace(temporary, workspace);
    ready = ready && cin_seed_fixture_pair(workspace, live, reference);
    CIN_CHECK("two identical fixtures are ready", ready);
    if (!ready) return failures;

    int baseline_files = 0;
    CIN_CHECK("cold builds of identical trees are identical",
              cin_agrees(live, reference, &baseline_files));

    failures += cin_scope_refusals();
    failures += cin_merkle_cold_build(workspace);
    failures += cin_identity_reread();
    failures += cin_depfile_cases(live, reference);
    failures += cin_vanished_cases(workspace);
    failures += cin_source_line_cases(workspace);
    failures += cin_scan_allocation_cases(workspace);
    CIN_CHECK("scanner preserves definition spans and call order", cin_scan_callback_order());
    failures += cin_saturation_cases(workspace);
    failures += cin_edit_cases(live, reference);
    failures += cin_inventory_cases(live, reference, baseline_files);
    failures += cin_snapshot_cases(live, reference);

    return failures;
}
