/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: the READ half of codeindex_store — every query that steps derived
 * rows back out of <root>/.codeindex/index.kv.
 *
 * Split out of codeindex_store.c along the file-size ceiling seam at the
 * boundary that file already declared with its `── reads ──` banner.
 * codeindex_store.c keeps the WRITE half (row hash, pragmas + schema,
 * open/close, transaction control, every `ci_store_put_*`); this file holds
 * meta_get, the symbol/ref/file/group lookups, and the include-edge count.
 * Both halves are the same single-writer derived store described in
 * codeindex_store.c's header, so raw sqlite3_step here carries the same
 * `// raw-sql-ok:codeindex-derived` marker, and every symbol read still runs
 * through ci_store_fill_symbol()'s verify-on-read row checksum. The private
 * handle and cached-read cleanup contract are in codeindex_store_internal.h. */

#include "codeindex_store_internal.h"

#include "util/log_macros.h"

#include <sqlite3.h>

#include <pthread.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* ── reads ──────────────────────────────────────────────────────────── */

/* Copy one stepped meta row out to the caller: flag it found, report the
 * value's full byte length, and copy min(length, cap) bytes into buf when
 * there is a buffer with room and the column holds data. */
static void ci_store_meta_copy_row(sqlite3_stmt *stmt, void *buf,
                                   size_t cap, size_t *outlen, bool *found)
{
    if (found) *found = true;
    int n = sqlite3_column_bytes(stmt, 0);
    const void *b = sqlite3_column_blob(stmt, 0);
    if (outlen) *outlen = (size_t)n;
    if (buf && cap > 0 && b) {
        size_t copy = (size_t)n < cap ? (size_t)n : cap;
        if (copy > 0) memcpy(buf, b, copy);
    }
}

bool ci_store_meta_get(struct ci_store *s, const char *k, void *buf,
                       size_t cap, size_t *outlen, bool *found)
{
    if (found) *found = false;
    if (outlen) *outlen = 0;
    if (!s || !k || !k[0])
        LOG_FAIL("codeindex", "Cannot read index metadata: provide an open index and a nonempty key.");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT v FROM meta WHERE k=?",
                           -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_FAIL("codeindex", "Cannot prepare the index metadata lookup. Check that the index database is readable.");
    }
    sqlite3_bind_text(stmt, 1, k, -1, SQLITE_TRANSIENT);
    bool ok = true;
    int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
    if (rc == SQLITE_ROW) {
        ci_store_meta_copy_row(stmt, buf, cap, outlen, found);
    } else if (rc != SQLITE_DONE) {
        ok = false;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    if (!ok) LOG_FAIL("codeindex", "Cannot read index metadata. Check the index database for read errors and retry.");
    return true;
}

/* Fill a ci_symbol from a stepped row and verify its integrity checksum.
 * Returns false (row rejected) if the recomputed hash mismatches the stored
 * row_sha3 — verify-on-read. */
bool ci_store_fill_symbol(sqlite3_stmt *stmt, struct ci_symbol *out)
{
    memset(out, 0, sizeof(*out));
    const unsigned char *t;
    t = sqlite3_column_text(stmt, 0);  ci_cpy(out->name, sizeof(out->name), (const char *)t);
    t = sqlite3_column_text(stmt, 1);  out->kind = (t && t[0]) ? (char)t[0] : 'D';
    t = sqlite3_column_text(stmt, 2);  ci_cpy(out->def_path, sizeof(out->def_path), (const char *)t);
    out->def_line = sqlite3_column_int(stmt, 3);
    t = sqlite3_column_text(stmt, 4);  ci_cpy(out->decl_path, sizeof(out->decl_path), (const char *)t);
    out->decl_line = sqlite3_column_int(stmt, 5);
    t = sqlite3_column_text(stmt, 6);  ci_cpy(out->signature, sizeof(out->signature), (const char *)t);
    t = sqlite3_column_text(stmt, 7);  ci_cpy(out->doc, sizeof(out->doc), (const char *)t);
    t = sqlite3_column_text(stmt, 8);  ci_cpy(out->guard, sizeof(out->guard), (const char *)t);
    t = sqlite3_column_text(stmt, 9);  ci_cpy(out->group, sizeof(out->group), (const char *)t);
    out->partial = sqlite3_column_int(stmt, 10) != 0;
    out->end_line = sqlite3_column_int(stmt, 11);

    const void *rb = sqlite3_column_blob(stmt, 12);
    int rn = sqlite3_column_bytes(stmt, 12);
    uint8_t want[32];
    ci_symbol_row_hash(out, want);
    if (!rb || rn != 32 || memcmp(rb, want, 32) != 0)
        return false;  /* corrupted row */
    return true;
}

/* LIKE folds ASCII case, while the name index uses BINARY. Both first-byte
 * ranges are needed, and LIKE still decides the match (including % and _). */
static bool ci_find_bind_ranges(sqlite3_stmt *stmt, char upper)
{
    char lower = (char)(upper + ('a' - 'A'));
    const char bounds[] = {upper, (char)(upper + 1), lower, (char)(lower + 1)};
    for (int i = 0; i < 4; i++)
        if (sqlite3_bind_text(stmt, 4 + i, bounds + i, 1, SQLITE_TRANSIENT) != SQLITE_OK)
            return false;
    return true;
}

static int ci_find_ranked(sqlite3 *db, const char *q, const char *pfx,
                          const char *pattern, char upper, struct ci_symbol *out, int cap)
{
#define CI_FIND_SELECT "SELECT " CI_SYM_COLS " FROM symbols WHERE name LIKE ?3 "
#define CI_FIND_ORDER " ORDER BY CASE WHEN name=?1 THEN 0 WHEN name LIKE ?2 THEN 1 ELSE 2 END," \
                      " name, (def_path=''), def_path, def_line"
    const char *sql = upper
        ? CI_FIND_SELECT "AND ((name>=?4 AND name<?5) OR (name>=?6 AND name<?7))"
          CI_FIND_ORDER " LIMIT ?8"
        : CI_FIND_SELECT CI_FIND_ORDER;
#undef CI_FIND_SELECT
#undef CI_FIND_ORDER
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 1, q, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 2, pfx, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 3, pattern, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        (upper && (!ci_find_bind_ranges(stmt, upper) ||
                   sqlite3_bind_int(stmt, 8, cap) != SQLITE_OK))) {
        sqlite3_finalize(stmt);
        LOG_ERR("codeindex", "prepare or bind find_symbols");
    }
    int n = 0, rc = SQLITE_DONE;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        if (ci_store_fill_symbol(stmt, &out[n]))
            n++;  /* skip corrupted rows */
    }
    if (sqlite3_finalize(stmt) != SQLITE_OK || (n < cap && rc != SQLITE_DONE))
        LOG_ERR("codeindex", "read find_symbols");
    return n;
}

int ci_store_find_symbols(struct ci_store *s, const char *q,
                          struct ci_symbol *out, int cap)
{
    if (!s || !q || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to find_symbols");
    char like[300], pfx[300];
    int len = snprintf(like, sizeof(like), "%%%s%%", q);
    snprintf(pfx, sizeof(pfx), "%s%%", q);
    char upper = q[0];
    if (upper >= 'a' && upper <= 'z') upper = (char)(upper - ('a' - 'A'));
    /* Exact and prefix hits outrank every substring. Keep the prefix sort
     * bounded, then use the unlimited scan if corruption or too few matches
     * leave a short page. A wildcard lead or clipped pattern goes straight
     * to the original scan. */
    pthread_mutex_lock(&s->lock);
    int n = 0;
    if (upper >= 'A' && upper <= 'Z' && len > 0 && (size_t)len < sizeof(like))
        n = ci_find_ranked(s->db, q, pfx, pfx, upper, out, cap);
    if (n >= 0 && n < cap)
        n = ci_find_ranked(s->db, q, pfx, like, 0, out, cap);
    pthread_mutex_unlock(&s->lock);
    return n;
}

int ci_store_find_symbols_exact(struct ci_store *s, const char *name,
                                struct ci_symbol *out, int cap)
{
    if (!s || !name || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to find_symbols_exact");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT " CI_SYM_COLS " FROM symbols WHERE name=?"
        " ORDER BY (def_path='') ASC, def_path ASC, def_line ASC",
        -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare find_symbols_exact");
    }
    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    int n = 0;
    while (n < cap && sqlite3_step(stmt) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        if (ci_store_fill_symbol(stmt, &out[n])) n++;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    return n;
}

/* Bounded closure edges; unlike public caller queries, repeated call sites in
 * the same file and enclosing function contribute only one edge. */
static bool ci_edge_column(sqlite3_stmt *stmt, int col, char *out, size_t cap)
{
    const unsigned char *s = sqlite3_column_text(stmt, col);
    int n = sqlite3_column_bytes(stmt, col);
    if (!s || n < 0 || (size_t)n >= cap || strlen((const char *)s) != (size_t)n)
        return false;
    memcpy(out, s, (size_t)n + 1);
    return true;
}

static bool ci_edge_read_row(sqlite3_stmt *stmt, struct ci_ref *out)
{
    memset(out, 0, sizeof(*out));
    if (sqlite3_column_int(stmt, 3) != 0 ||
        !ci_edge_column(stmt, 0, out->ref_file, sizeof(out->ref_file)) ||
        !ci_edge_column(stmt, 1, out->enclosing, sizeof(out->enclosing)) ||
        !out->ref_file[0])
        return false;
    out->ref_line = sqlite3_column_int(stmt, 2);
    return true;
}

#define CI_EDGE_SELECT \
    "SELECT coalesce(ref_file,''), coalesce(enclosing,''), min(ref_line), max(typeof(ref_file) NOT IN ('text','null') OR typeof(enclosing) NOT IN ('text','null')) " \
    "FROM refs WHERE callee_name=?1 "
#define CI_EDGE_GROUP \
    "GROUP BY coalesce(ref_file,''), coalesce(enclosing,'') " \
    "ORDER BY coalesce(ref_file,''), min(ref_line), coalesce(enclosing,'')"
/* The refs a macro or declaration of the .c file ?2 can bind, when that
 * file's includer set is complete: refs in ?2 itself, in any file that is not
 * a .c translation unit (a header or fragment may be compiled inside ?2's
 * TU), in a .c with no recorded depfile, and in a .c whose depfile lists ?2.
 * This is exactly the per-row filter of the closure's ci_macro_ref_binds();
 * asking it in SQL keeps the irrelevant rows out of the bounded batch, so a
 * file-local `#define printf(...)` no longer saturates on every printf call
 * in the tree. */
#define CI_EDGE_SCOPED \
    "AND (coalesce(ref_file,'')=?2" \
    " OR NOT (length(coalesce(ref_file,''))>2 AND substr(coalesce(ref_file,''),-2)='.c')" \
    " OR NOT EXISTS (SELECT 1 FROM includes i JOIN files f ON f.id=i.file_id WHERE f.path=refs.ref_file)" \
    " OR EXISTS (SELECT 1 FROM includes i JOIN files f ON f.id=i.file_id" \
    " WHERE f.path=refs.ref_file AND i.dep_path=?2)) "

static int ci_store_edges_run(struct ci_store *s, const char *callee,
                              const char *scope, struct ci_ref *out, int cap)
{
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt **slot = scope ? &s->scoped_edges_stmt : &s->caller_edges_stmt;
    const char *sql = scope ? CI_EDGE_SELECT CI_EDGE_SCOPED CI_EDGE_GROUP
                            : CI_EDGE_SELECT CI_EDGE_GROUP;
    int rc = *slot ? SQLITE_OK : sqlite3_prepare_v2(s->db, sql, -1, slot, NULL);
    sqlite3_stmt *stmt = *slot;
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(stmt, 1, callee, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK && scope)
        rc = sqlite3_bind_text(stmt, 2, scope, -1, SQLITE_TRANSIENT);
    int n = 0;
    while (rc == SQLITE_OK && n < cap) {
        int step = sqlite3_step(stmt); // raw-sql-ok:codeindex-derived // raw-sql-ok:codeindex-derived
        if (step == SQLITE_DONE) break;
        if (step != SQLITE_ROW) { rc = step; break; }
        if (!ci_edge_read_row(stmt, &out[n])) {
            rc = SQLITE_ERROR;
            break;
        }
        n++;
    }
    if (stmt && ci_store_read_finish(slot, rc == SQLITE_OK) != SQLITE_OK)
        rc = SQLITE_ERROR;
    pthread_mutex_unlock(&s->lock);
    if (rc != SQLITE_OK) LOG_ERR("codeindex", "caller edge query failed");
    return n;
}

int ci_store_caller_edges(struct ci_store *s, const char *callee,
                          struct ci_ref *out, int cap)
{
    if (!s || !callee || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to caller_edges");
    return ci_store_edges_run(s, callee, NULL, out, cap);
}

int ci_store_scoped_caller_edges(struct ci_store *s, const char *callee,
                                 const char *scope_path,
                                 struct ci_ref *out, int cap)
{
    if (!s || !callee || !scope_path || !scope_path[0] || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to scoped_caller_edges");
    return ci_store_edges_run(s, callee, scope_path, out, cap);
}

enum ci_ref_query { CI_REF_CALLEE, CI_REF_ENCLOSING, CI_REF_CALLEE_FILE, CI_REF_ENCLOSING_FILE };

static sqlite3_stmt **ci_ref_slot(struct ci_store *s, enum ci_ref_query kind)
{
    switch (kind) {
    case CI_REF_CALLEE: return &s->refs_by_callee_stmt;
    case CI_REF_ENCLOSING: return &s->refs_by_enclosing_stmt;
    case CI_REF_CALLEE_FILE: return &s->refs_by_callee_file_stmt;
    case CI_REF_ENCLOSING_FILE: return &s->refs_by_enclosing_file_stmt;
    }
    return NULL;
}

static bool ci_ref_prepare(struct ci_store *s, sqlite3_stmt **slot, enum ci_ref_query kind)
{
    static const char *const sql[] = {
        "SELECT callee_name,ref_file,ref_line,enclosing FROM refs WHERE callee_name=? ORDER BY ref_file ASC, ref_line ASC",
        "SELECT callee_name,ref_file,ref_line,enclosing FROM refs WHERE enclosing=? ORDER BY ref_file ASC, ref_line ASC",
        "SELECT callee_name,ref_file,ref_line,enclosing FROM refs WHERE callee_name=? AND ref_file=? ORDER BY ref_file ASC,ref_line ASC",
        "SELECT callee_name,ref_file,ref_line,enclosing FROM refs WHERE enclosing=? AND ref_file=? ORDER BY ref_file ASC,ref_line ASC"
    };
    return *slot || sqlite3_prepare_v2(s->db, sql[kind], -1, slot, NULL) == SQLITE_OK;
}

static void ci_ref_read_row(sqlite3_stmt *stmt, struct ci_ref *out)
{
    memset(out, 0, sizeof(*out));
    ci_cpy(out->callee, sizeof(out->callee), (const char *)sqlite3_column_text(stmt, 0));
    ci_cpy(out->ref_file, sizeof(out->ref_file), (const char *)sqlite3_column_text(stmt, 1));
    out->ref_line = sqlite3_column_int(stmt, 2);
    ci_cpy(out->enclosing, sizeof(out->enclosing), (const char *)sqlite3_column_text(stmt, 3));
}

static bool ci_ref_bind(sqlite3_stmt *stmt, const char *name, const char *file, bool scoped)
{
    if (sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) return false;
    return !scoped || sqlite3_bind_text(stmt, 2, file, -1, SQLITE_TRANSIENT) == SQLITE_OK;
}

static int ci_ref_read(struct ci_store *s, enum ci_ref_query kind, const char *name,
                       const char *file, struct ci_ref *out, int cap)
{
    bool scoped = kind == CI_REF_CALLEE_FILE || kind == CI_REF_ENCLOSING_FILE;
    if (!s || !name || (scoped && !file) || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to refs query");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt **slot = ci_ref_slot(s, kind);
    if (!ci_ref_prepare(s, slot, kind)) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare refs query");
    }
    sqlite3_stmt *stmt = *slot;
    if (!ci_ref_bind(stmt, name, file, scoped)) {
        (void)ci_store_read_finish(slot, false);
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "bind refs query");
    }
    int n = 0, rc = SQLITE_DONE;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        ci_ref_read_row(stmt, &out[n++]);
    }
    bool complete = n == cap || rc == SQLITE_DONE;
    int finish_rc = ci_store_read_finish(slot, complete);
    pthread_mutex_unlock(&s->lock);
    if (!complete || finish_rc != SQLITE_OK)
        LOG_ERR("codeindex", "read refs query failed rc=%d finish=%d", rc, finish_rc);
    return n;
}

int ci_store_refs_by_callee(struct ci_store *s, const char *name, struct ci_ref *out, int cap)
{ return ci_ref_read(s, CI_REF_CALLEE, name, NULL, out, cap); }

int ci_store_refs_by_enclosing(struct ci_store *s, const char *name, struct ci_ref *out, int cap)
{ return ci_ref_read(s, CI_REF_ENCLOSING, name, NULL, out, cap); }

int ci_store_refs_by_callee_file(struct ci_store *s, const char *name, const char *file,
                                 struct ci_ref *out, int cap)
{ return ci_ref_read(s, CI_REF_CALLEE_FILE, name, file, out, cap); }

int ci_store_refs_by_enclosing_file(struct ci_store *s, const char *name, const char *file,
                                    struct ci_ref *out, int cap)
{ return ci_ref_read(s, CI_REF_ENCLOSING_FILE, name, file, out, cap); }

bool ci_store_file_by_path(struct ci_store *s, const char *path,
                           struct ci_file *out, bool *found)
{
    if (found) *found = false;
    if (!s || !path || !out)
        LOG_FAIL("codeindex", "null arg to file_by_path");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT path,\"group\",purpose,line_count FROM files WHERE path=?",
        -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_FAIL("codeindex", "prepare file_by_path");
    }
    sqlite3_bind_text(stmt, 1, path, -1, SQLITE_TRANSIENT);
    bool ok = true;
    int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
    if (rc == SQLITE_ROW) {
        memset(out, 0, sizeof(*out));
        ci_cpy(out->path, sizeof(out->path), (const char *)sqlite3_column_text(stmt, 0));
        ci_cpy(out->group, sizeof(out->group), (const char *)sqlite3_column_text(stmt, 1));
        ci_cpy(out->purpose, sizeof(out->purpose), (const char *)sqlite3_column_text(stmt, 2));
        out->line_count = sqlite3_column_int(stmt, 3);
        if (found) *found = true;
    } else if (rc != SQLITE_DONE) {
        ok = false;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    if (!ok) LOG_FAIL("codeindex", "step file_by_path");
    return true;
}

int ci_store_list_groups(struct ci_store *s, struct ci_group *out, int cap)
{
    if (!s || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to list_groups");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT path,kind,parent,purpose FROM groups ORDER BY path ASC",
        -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare list_groups");
    }
    int n = 0;
    int rc;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        memset(&out[n], 0, sizeof(out[n]));
        ci_cpy(out[n].path, sizeof(out[n].path), (const char *)sqlite3_column_text(stmt, 0));
        ci_cpy(out[n].kind, sizeof(out[n].kind), (const char *)sqlite3_column_text(stmt, 1));
        ci_cpy(out[n].parent, sizeof(out[n].parent), (const char *)sqlite3_column_text(stmt, 2));
        ci_cpy(out[n].purpose, sizeof(out[n].purpose), (const char *)sqlite3_column_text(stmt, 3));
        n++;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    return n;
}

int ci_store_files_in_group(struct ci_store *s, const char *group,
                            struct ci_file *out, int cap)
{
    if (!s || !group || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to files_in_group");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT path,\"group\",purpose,line_count FROM files WHERE \"group\"=?"
        " ORDER BY path ASC",
        -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare files_in_group");
    }
    sqlite3_bind_text(stmt, 1, group, -1, SQLITE_TRANSIENT);
    int n = 0;
    int rc;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        memset(&out[n], 0, sizeof(out[n]));
        ci_cpy(out[n].path, sizeof(out[n].path), (const char *)sqlite3_column_text(stmt, 0));
        ci_cpy(out[n].group, sizeof(out[n].group), (const char *)sqlite3_column_text(stmt, 1));
        ci_cpy(out[n].purpose, sizeof(out[n].purpose), (const char *)sqlite3_column_text(stmt, 2));
        out[n].line_count = sqlite3_column_int(stmt, 3);
        n++;
    }
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    return n;
}

int ci_store_file_count(struct ci_store *s)
{
    if (!s) LOG_ERR("codeindex", "bad arg to file_count");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db, "SELECT COUNT(*) FROM files", -1, &stmt,
                           NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare file_count");
    }
    int n = -1;
    int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
    bool ok = rc == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER;
    if (ok) {
        sqlite3_int64 count = sqlite3_column_int64(stmt, 0);
        ok = count >= 0 && count <= INT_MAX;
        if (ok) n = (int)count;
    }
    if (ok) ok = sqlite3_step(stmt) == SQLITE_DONE;  // raw-sql-ok:codeindex-derived
    if (sqlite3_finalize(stmt) != SQLITE_OK) ok = false;
    pthread_mutex_unlock(&s->lock);
    if (!ok) LOG_ERR("codeindex", "step file_count");
    return n;
}

static bool ci_file_page_row(sqlite3_stmt *stmt, struct ci_file *out)
{
    memset(out, 0, sizeof(*out));
    if (sqlite3_column_type(stmt, 0) != SQLITE_TEXT ||
        sqlite3_column_type(stmt, 1) != SQLITE_TEXT ||
        sqlite3_column_type(stmt, 2) != SQLITE_TEXT ||
        sqlite3_column_type(stmt, 3) != SQLITE_INTEGER ||
        !ci_edge_column(stmt, 0, out->path, sizeof(out->path)) ||
        !ci_edge_column(stmt, 1, out->group, sizeof(out->group)) ||
        !ci_edge_column(stmt, 2, out->purpose, sizeof(out->purpose)) ||
        !out->path[0]) return false;
    sqlite3_int64 lines = sqlite3_column_int64(stmt, 3);
    if (lines < 0 || lines > INT_MAX) return false;
    out->line_count = (int)lines;
    return true;
}

static int ci_file_page_rows(sqlite3_stmt *stmt, struct ci_file *out, int cap)
{
    int n = 0;
    for (;;) {
        int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
        if (rc == SQLITE_DONE) return n;
        if (rc != SQLITE_ROW || n >= cap || !ci_file_page_row(stmt, &out[n]))
            return -1;
        n++;
    }
}

int ci_store_files_page(struct ci_store *s, int offset,
                        struct ci_file *out, int cap)
{
    if (!s || offset < 0 || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to files_page");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT path,\"group\",purpose,line_count FROM files ORDER BY path ASC "
        "LIMIT ?1 OFFSET ?2",
        -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare files_page");
    }
    int n = -1;
    if (sqlite3_bind_int(stmt, 1, cap) == SQLITE_OK &&  // raw-sql-ok:codeindex-derived
        sqlite3_bind_int(stmt, 2, offset) == SQLITE_OK)  // raw-sql-ok:codeindex-derived
        n = ci_file_page_rows(stmt, out, cap);
    if (sqlite3_finalize(stmt) != SQLITE_OK) n = -1;
    pthread_mutex_unlock(&s->lock);
    if (n < 0) LOG_ERR("codeindex", "read files_page failed");
    return n;
}

int ci_store_count_files_in_group(struct ci_store *s, const char *group,
                                  bool recursive)
{
    if (!s || !group)
        LOG_ERR("codeindex", "bad arg to count_files_in_group");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    /* Direct: only files stamped with EXACTLY this group. Recursive: also
     * every descendant group ("core/modules/net" under "lib") via the "<group>/%"
     * prefix, so a parent aggregates its children's file totals. */
    const char *sql = recursive
        ? "SELECT COUNT(*) FROM files WHERE \"group\"=? OR \"group\" LIKE ?||'/%'"
        : "SELECT COUNT(*) FROM files WHERE \"group\"=?";
    if (sqlite3_prepare_v2(s->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare count_files_in_group");
    }
    sqlite3_bind_text(stmt, 1, group, -1, SQLITE_TRANSIENT);
    if (recursive)
        sqlite3_bind_text(stmt, 2, group, -1, SQLITE_TRANSIENT);
    int n = 0;
    bool ok = true;
    int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
    if (rc == SQLITE_ROW)
        n = sqlite3_column_int(stmt, 0);
    else if (rc != SQLITE_DONE)
        ok = false;
    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    if (!ok) LOG_ERR("codeindex", "step count_files_in_group");
    return n;
}

bool ci_store_source_file_counts(struct ci_store *s,
                                 struct ci_source_file_counts *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!s || !out)
        LOG_FAIL("codeindex", "bad arg to source_file_counts");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT "
        "SUM(CASE WHEN path LIKE '%.c' OR path LIKE '%.h' THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN (path LIKE '%.c' OR path LIKE '%.h') AND "
        "path LIKE '%/fixtures/%' THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN path LIKE '%.def' THEN 1 ELSE 0 END) FROM files";
    bool ok = sqlite3_prepare_v2(s->db, sql, -1, &stmt, NULL) == SQLITE_OK;
    if (ok) {
        int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
        ok = rc == SQLITE_ROW;
        if (ok) {
            out->c23_files = sqlite3_column_int(stmt, 0);
            out->fixture_c23_files = sqlite3_column_int(stmt, 1);
            out->governed_c23_files =
                out->c23_files - out->fixture_c23_files;
            out->registry_nodes = sqlite3_column_int(stmt, 2);
            ok = out->fixture_c23_files >= 0 &&
                 out->governed_c23_files >= 0;
        }
    }
    if (stmt) sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    if (!ok) LOG_FAIL("codeindex", "read source file-kind counts");
    return true;
}

static bool ci_store_file_symbols_collect(sqlite3_stmt *stmt, struct ci_symbol *out,
                                          int cap, bool full, int *n, int *matched)
{
    struct ci_symbol scratch;
    while (full || *n < cap) {
        int step = sqlite3_step(stmt); // raw-sql-ok:codeindex-derived
        if (step == SQLITE_DONE) return true;
        if (step != SQLITE_ROW) return false;
        struct ci_symbol *row = *n < cap ? &out[*n] : &scratch;
        if (!ci_store_fill_symbol(stmt, row)) continue;
        if (*matched == INT_MAX) return false;
        (*matched)++;
        if (*n < cap) (*n)++;
    }
    return true;
}

int ci_store_symbols_in_file_total(struct ci_store *s, const char *path,
                                   struct ci_symbol *out, int cap, int *total)
{
    if (total) *total = -1;
    if (!s || !path || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to symbols_in_file");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt *stmt = NULL;
    /* A .c file owns its definitions; a header owns declarations. */
    if (sqlite3_prepare_v2(s->db,
        "SELECT " CI_SYM_COLS " FROM symbols"
        " WHERE def_path=?1 OR decl_path=?1"
        " ORDER BY (def_path=?1) DESC, def_line ASC, decl_line ASC, name ASC",
        -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare symbols_in_file");
    }
    int n = 0, matched = 0;
    bool ok = sqlite3_bind_text(stmt, 1, path, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
              ci_store_file_symbols_collect(stmt, out, cap, total != NULL, &n, &matched);
    int finalized = sqlite3_finalize(stmt);
    pthread_mutex_unlock(&s->lock);
    if (!ok || finalized != SQLITE_OK)
        LOG_ERR("codeindex", "read symbols_in_file");
    if (total) *total = matched;
    return n;
}

int ci_store_symbols_in_file(struct ci_store *s, const char *path,
                             struct ci_symbol *out, int cap)
{
    return ci_store_symbols_in_file_total(s, path, out, cap, NULL);
}

/* The store lock owns the prepared statement, including binding and reset.
 * Every call ends its read and clears bindings before unlocking. */
static bool ci_store_include_page_prepare(struct ci_store *s)
{
    if (s->include_page_stmt) return true;
    /* A bare LIMIT parameter makes SQLite recompile after each binding.
     * Adding zero preserves our positive int cap without that plan dependency. */
    return sqlite3_prepare_v2(s->db,
        "SELECT i.dep_path FROM includes i JOIN files f ON f.id=i.file_id"
        " WHERE f.path=? ORDER BY i.dep_path ASC LIMIT (? + 0) OFFSET ?",
        -1, &s->include_page_stmt, NULL) == SQLITE_OK;
}

int ci_store_read_finish(sqlite3_stmt **slot, bool complete)
{
    int reset_rc = sqlite3_reset(*slot);
    int clear_rc = sqlite3_clear_bindings(*slot);
    int rc = reset_rc != SQLITE_OK ? reset_rc : clear_rc;
    if (!complete || rc != SQLITE_OK) {
        (void)sqlite3_finalize(*slot);
        *slot = NULL;
    }
    return rc;
}

static bool ci_store_defs_by_name_prepare(struct ci_store *s)
{
    if (s->defs_by_name_stmt) return true;
    return sqlite3_prepare_v2(s->db,
        "SELECT " CI_SYM_COLS " FROM symbols WHERE name=?"
        " ORDER BY def_path ASC, def_line ASC",
        -1, &s->defs_by_name_stmt, NULL) == SQLITE_OK;
}

/* Every symbol row named `name`, any kind, in a stable order. -1 on a query
 * error or any row failing its checksum: fewer rows than exist are never
 * returned silently. A result of `cap` rows may be clipped; the caller treats
 * it as truncated. The store lock owns the cached statement for the whole read. */
int ci_store_defs_by_name(struct ci_store *s, const char *name,
                          struct ci_symbol *out, int cap)
{
    if (!s || !name || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to defs_by_name");
    pthread_mutex_lock(&s->lock);
    if (!ci_store_defs_by_name_prepare(s)) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare defs_by_name");
    }
    sqlite3_stmt *stmt = s->defs_by_name_stmt;
    const int bind_rc = sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    if (bind_rc != SQLITE_OK) {
        (void)ci_store_read_finish(&s->defs_by_name_stmt, false);
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "bind defs_by_name failed rc=%d", bind_rc);
    }
    int n = 0;
    bool ok = true;
    while (ok && n < cap) {
        int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
        if (rc == SQLITE_DONE)
            break;
        ok = rc == SQLITE_ROW && ci_store_fill_symbol(stmt, &out[n]);
        if (ok)
            n++;
    }
    const int finish_rc = ci_store_read_finish(&s->defs_by_name_stmt, ok);
    pthread_mutex_unlock(&s->lock);
    if (!ok || finish_rc != SQLITE_OK)
        LOG_ERR("codeindex", "read defs_by_name failed for %s finish=%d", name, finish_rc);
    return n;
}

int ci_store_includes_of_file_page(struct ci_store *s, const char *path,
                                   int offset, char (*out)[256], int cap)
{
    if (!s || !path || !out || offset < 0 || cap <= 0)
        LOG_ERR("codeindex", "bad arg to includes_of_file_page");
    pthread_mutex_lock(&s->lock);
    if (!ci_store_include_page_prepare(s)) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare includes_of_file_page");
    }
    sqlite3_stmt *stmt = s->include_page_stmt;
    if (sqlite3_bind_text(stmt, 1, path, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int(stmt, 2, cap) != SQLITE_OK ||
        sqlite3_bind_int(stmt, 3, offset) != SQLITE_OK) {
        (void)ci_store_read_finish(&s->include_page_stmt, false);
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "bind includes_of_file_page");
    }
    int n = 0;
    int rc = SQLITE_DONE;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        ci_cpy(out[n], 256, (const char *)sqlite3_column_text(stmt, 0));
        n++;
    }
    const bool complete = n == cap || rc == SQLITE_DONE;
    const int finish_rc = ci_store_read_finish(&s->include_page_stmt, complete);
    pthread_mutex_unlock(&s->lock);
    if (!complete || finish_rc != SQLITE_OK)
        LOG_ERR("codeindex", "read includes_of_file_page failed rc=%d finish=%d",
                rc, finish_rc);
    return n;
}

static bool ci_dependents_prepare(struct ci_store *s)
{
    return s->dependents_stmt || sqlite3_prepare_v2(s->db,
        "SELECT DISTINCT f.path FROM includes i JOIN files f ON f.id=i.file_id"
        " WHERE i.dep_path=? ORDER BY f.path ASC", -1, &s->dependents_stmt, NULL) == SQLITE_OK;
}

int ci_store_dependents_of_file(struct ci_store *s, const char *dep_path,
                                char (*out)[256], int cap)
{
    if (!s || !dep_path || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to dependents_of_file");
    pthread_mutex_lock(&s->lock);
    /* The reverse of the include-page query. Each row of `includes` is a
     * (translation unit -> prerequisite) pair the COMPILER recorded, and a
     * depfile's prerequisite list is already transitively flattened, so one
     * equality probe answers the whole reverse question: every TU whose bytes
     * the compiler read `dep_path` for, however many headers deep. */
    if (!ci_dependents_prepare(s)) {
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "prepare dependents_of_file");
    }
    sqlite3_stmt *stmt = s->dependents_stmt;
    if (sqlite3_bind_text(stmt, 1, dep_path, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        (void)ci_store_read_finish(&s->dependents_stmt, false);
        pthread_mutex_unlock(&s->lock);
        LOG_ERR("codeindex", "bind dependents_of_file");
    }
    int n = 0;
    int rc = SQLITE_DONE;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        ci_cpy(out[n], 256, (const char *)sqlite3_column_text(stmt, 0));
        n++;
    }
    bool complete = n == cap || rc == SQLITE_DONE;
    int finish_rc = ci_store_read_finish(&s->dependents_stmt, complete);
    pthread_mutex_unlock(&s->lock);
    if (!complete || finish_rc != SQLITE_OK)
        LOG_ERR("codeindex", "read dependents_of_file failed rc=%d finish=%d", rc, finish_rc);
    return n;
}

/* The reverse walk needs a presence bit for every scoped symbol. Counting
 * the entire includes table there makes each expansion graph-sized. Keep
 * both queries live against the current transaction, including rollbacks. */
static int64_t ci_include_total(struct ci_store *s, bool presence)
{
    if (!s) LOG_ERR("codeindex", "null store to include count");
    pthread_mutex_lock(&s->lock);
    sqlite3_stmt **slot = presence ? &s->include_exists_stmt : &s->include_edge_count_stmt;
    const char *sql = presence ? "SELECT EXISTS(SELECT 1 FROM includes)"
                               : "SELECT COUNT(*) FROM includes";
    int64_t count = -1;
    if ((*slot || sqlite3_prepare_v2(s->db, sql, -1, slot, NULL) == SQLITE_OK) &&
        sqlite3_step(*slot) == SQLITE_ROW)  // raw-sql-ok:codeindex-derived
        count = sqlite3_column_int64(*slot, 0);
    int rc = *slot ? ci_store_read_finish(slot, count >= 0) : SQLITE_ERROR;
    pthread_mutex_unlock(&s->lock);
    if (count < 0 || rc != SQLITE_OK)
        LOG_ERR("codeindex", "read include count");
    return count;
}

int64_t ci_store_include_edge_count(struct ci_store *s)
{
    return ci_include_total(s, false);
}

int ci_store_has_includes(struct ci_store *s)
{
    return (int)ci_include_total(s, true);
}

/* Exact row totals for the derived tables a caller can be shown: what the
 * index actually HOLDS, as opposed to what the checkout contains. The two
 * differ (a file the scanner admitted but could not parse contributes a file
 * row and no symbols), and a metrics answer that conflated them would report
 * coverage it does not have. One prepared count per table under the same
 * lock, so the five numbers describe one consistent generation. */
bool ci_store_row_counts(struct ci_store *s, struct ci_row_counts *out)
{
    if (!out) LOG_FAIL("codeindex", "null out to row_counts");
    memset(out, 0, sizeof(*out));
    if (!s) LOG_FAIL("codeindex", "null store to row_counts");
    static const char *const sql[] = {
        "SELECT COUNT(*) FROM files",
        "SELECT COUNT(*) FROM symbols",
        "SELECT COUNT(*) FROM includes",
        "SELECT COUNT(*) FROM refs",
        "SELECT COUNT(*) FROM \"groups\"",
    };
    int64_t *slot[] = {&out->files, &out->symbols, &out->includes,
                       &out->refs, &out->groups};
    pthread_mutex_lock(&s->lock);
    for (size_t i = 0; i < sizeof(sql) / sizeof(*sql); i++) {
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(s->db, sql[i], -1, &stmt, NULL) != SQLITE_OK) {
            pthread_mutex_unlock(&s->lock);
            memset(out, 0, sizeof(*out));
            LOG_FAIL("codeindex", "prepare row count %zu", i);
        }
        int64_t count = -1;
        if (sqlite3_step(stmt) == SQLITE_ROW)  // raw-sql-ok:codeindex-derived
            count = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
        if (count < 0) {
            pthread_mutex_unlock(&s->lock);
            memset(out, 0, sizeof(*out));
            LOG_FAIL("codeindex", "read row count %zu", i);
        }
        *slot[i] = count;
    }
    pthread_mutex_unlock(&s->lock);
    return true;
}
