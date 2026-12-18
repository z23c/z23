/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: explained full-text queries over the rebuildable code index. */

#include "codeindex_priv.h"

#include "base/safe_alloc.h"
#include "retrieval/retrieval.h"
#include "util/log_macros.h"

#include <sqlite3.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CI_STORY_MAX_ROWS 65536u
#define CI_STORY_DOCUMENT_MAX ((size_t)16u * 1024u * 1024u)
#define CI_STORY_CORPUS_MAX ((size_t)256u * 1024u * 1024u)

struct story_builder {
    char *text;
    size_t len;
    size_t cap;
    size_t total;
    size_t files;
    char path[256];
};

static bool story_reserve(struct story_builder *b, size_t add)
{
    if (add > CI_STORY_DOCUMENT_MAX - b->len)
        LOG_FAIL("codeindex", "story document exceeds its 16 MiB bound");
    size_t need = b->len + add + 1u;
    if (need <= b->cap) return true;
    size_t next = b->cap ? b->cap : 4096u;
    while (next < need && next < CI_STORY_DOCUMENT_MAX) {
        if (next > CI_STORY_DOCUMENT_MAX / 2u) {
            next = CI_STORY_DOCUMENT_MAX;
            break;
        }
        next *= 2u;
    }
    if (next < need)
        LOG_FAIL("codeindex", "story document buffer overflow");
    char *grown = zcl_realloc(b->text, next, "codeindex story document");
    if (!grown) return false;
    b->text = grown;
    b->cap = next;
    return true;
}

static bool story_append(struct story_builder *b, const char *field)
{
    if (!field) field = "";
    size_t len = strlen(field);
    if (!story_reserve(b, len + 1u)) return false;
    memcpy(b->text + b->len, field, len);
    b->len += len;
    b->text[b->len++] = '\n';
    b->text[b->len] = '\0';
    return true;
}

static bool story_finish(struct codeindex *ci, struct story_builder *b)
{
    if (!b->path[0]) return true;
    if (b->files >= CI_STORY_MAX_ROWS)
        LOG_FAIL("codeindex", "story file corpus exceeds bound");
    if (b->len > CI_STORY_CORPUS_MAX - b->total)
        LOG_FAIL("codeindex", "story corpus exceeds its 256 MiB bound");
    if (zcl_retrieval_add(ci->story, b->path, b->text) == 0)
        return false;
    b->files++;
    b->total += b->len;
    b->path[0] = '\0';
    return true;
}

static bool story_start(struct story_builder *b, const char *path,
                        const char *group, const char *purpose)
{
    if (!path || !path[0]) return false;
    int n = snprintf(b->path, sizeof(b->path), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(b->path)) return false;
    b->len = 0;
    return story_append(b, path) && story_append(b, group) &&
           story_append(b, purpose);
}

static bool story_row(struct codeindex *ci, struct story_builder *b,
                      sqlite3_stmt *stmt)
{
    const char *path = (const char *)sqlite3_column_text(stmt, 0);
    if (b->path[0] && (!path || strcmp(b->path, path) != 0) &&
        !story_finish(ci, b))
        return false;
    if (!b->path[0] &&
        !story_start(b, path,
                     (const char *)sqlite3_column_text(stmt, 1),
                     (const char *)sqlite3_column_text(stmt, 2)))
        return false;
    const char *name = (const char *)sqlite3_column_text(stmt, 3);
    if (!name) return true;
    return story_append(b, name) &&
           story_append(b, (const char *)sqlite3_column_text(stmt, 4)) &&
           story_append(b, (const char *)sqlite3_column_text(stmt, 5)) &&
           story_append(b, (const char *)sqlite3_column_text(stmt, 6));
}

static bool story_index_store(struct codeindex *ci, size_t *file_count)
{
    static const char sql[] =
        "SELECT f.path,f.\"group\",f.purpose,"
        "s.name,s.signature,s.doc,s.guard FROM files f LEFT JOIN symbols s "
        "ON s.def_path=f.path OR s.decl_path=f.path ORDER BY f.path ASC,"
        "(s.def_path=f.path) DESC,s.def_line ASC,s.decl_line ASC,s.name ASC,s.id ASC";
    struct story_builder b = {0};
    sqlite3_stmt *stmt = NULL;
    ci_store_lock(ci->store);
    bool ok = sqlite3_prepare_v2(ci_store_db(ci->store), sql, -1, &stmt, NULL) == SQLITE_OK;
    int rc = SQLITE_ERROR;
    while (ok && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        ok = story_row(ci, &b, stmt);
    }
    ok = ok && rc == SQLITE_DONE && story_finish(ci, &b);
    if (sqlite3_finalize(stmt) != SQLITE_OK) ok = false;
    ci_store_unlock(ci->store);
    free(b.text);
    if (!ok) LOG_FAIL("codeindex", "build joined story corpus");
    *file_count = b.files;
    return true;
}

static bool search_text_prepare(struct ci_store *s, sqlite3_stmt **stmt)
{
    static const char sql[] =
        "SELECT " CI_SYM_COLS ","
        " instr(lower(name),lower(?1))>0 AS in_name,"
        " instr(lower(signature),lower(?1))>0 AS in_signature,"
        " (instr(lower(def_path),lower(?1))>0 OR"
        "  instr(lower(decl_path),lower(?1))>0) AS in_path,"
        " instr(lower(doc),lower(?1))>0 AS in_doc,"
        " CASE WHEN lower(name)=lower(?1) THEN 0"
        "      WHEN instr(lower(name),lower(?1))=1 THEN 1"
        "      WHEN instr(lower(name),lower(?1))>0 THEN 2"
        "      WHEN instr(lower(signature),lower(?1))>0 THEN 3"
        "      WHEN instr(lower(def_path),lower(?1))>0 OR"
        "           instr(lower(decl_path),lower(?1))>0 THEN 4"
        "      ELSE 5 END AS rank"
        " FROM symbols"
        " WHERE instr(lower(name),lower(?1))>0"
        "    OR instr(lower(signature),lower(?1))>0"
        "    OR instr(lower(def_path),lower(?1))>0"
        "    OR instr(lower(decl_path),lower(?1))>0"
        "    OR instr(lower(doc),lower(?1))>0"
        " ORDER BY rank ASC,name ASC,(def_path='') ASC,def_path ASC,def_line ASC";
    sqlite3 *db = ci_store_db(s);
    return db && sqlite3_prepare_v2(db, sql, -1, stmt, NULL) == SQLITE_OK;
}

static bool search_text_fill_hit(sqlite3_stmt *stmt, struct ci_search_hit *hit)
{
    memset(hit, 0, sizeof(*hit));
    if (!ci_store_fill_symbol(stmt, &hit->symbol))
        return false;
    if (sqlite3_column_int(stmt, 13))
        hit->match_mask |= CI_SEARCH_MATCH_NAME;
    if (sqlite3_column_int(stmt, 14))
        hit->match_mask |= CI_SEARCH_MATCH_SIGNATURE;
    if (sqlite3_column_int(stmt, 15))
        hit->match_mask |= CI_SEARCH_MATCH_PATH;
    if (sqlite3_column_int(stmt, 16))
        hit->match_mask |= CI_SEARCH_MATCH_DOC;
    hit->score = 1000 - sqlite3_column_int(stmt, 17) * 100;
    return true;
}

int ci_store_search_text(struct ci_store *s, const char *q,
                         struct ci_search_hit *out, int cap)
{
    if (!s || !q || !q[0] || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to search_text");
    ci_store_lock(s);
    sqlite3_stmt *stmt = NULL;
    if (!search_text_prepare(s, &stmt)) {
        ci_store_unlock(s);
        LOG_ERR("codeindex", "prepare search_text");
    }
    sqlite3_bind_text(stmt, 1, q, -1, SQLITE_TRANSIENT);
    int n = 0;
    int rc = SQLITE_DONE;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        struct ci_search_hit hit;
        if (!search_text_fill_hit(stmt, &hit))
            continue;
        out[n++] = hit;
    }
    bool ok = rc == SQLITE_ROW || rc == SQLITE_DONE;
    sqlite3_finalize(stmt);
    ci_store_unlock(s);
    if (!ok) LOG_ERR("codeindex", "step search_text");
    return n;
}

static void story_reset_outputs(size_t *corpus_files, bool *truncated)
{
    if (corpus_files) *corpus_files = 0;
    if (truncated) *truncated = false;
}

static bool story_copy_hits(struct zcl_retrieval *retrieval,
                            const struct zcl_retrieval_hit *hits,
                            struct ci_story_hit *out, size_t shown)
{
    for (size_t i = 0; i < shown; i++) {
        const char *path = zcl_retrieval_name(retrieval, hits[i].doc);
        int n = path ? snprintf(out[i].path, sizeof(out[i].path),
                                "%s", path) : -1;
        if (n < 0 || (size_t)n >= sizeof(out[i].path))
            return false;
        out[i].score = hits[i].score;
    }
    return true;
}

static int story_rank_hits(struct zcl_retrieval *retrieval, const char *query,
                           struct ci_story_hit *out, int cap, bool *truncated)
{
    int result = -1;
    size_t hit_cap = (size_t)cap + 1u;
    struct zcl_retrieval_hit *hits = zcl_calloc(
        hit_cap, sizeof(*hits), "codeindex story hits");
    size_t count = 0;
    if (hits && zcl_retrieval_query_checked_subwords(
            retrieval, query, hits, hit_cap, &count)) {
        *truncated = count > (size_t)cap;
        size_t shown = *truncated ? (size_t)cap : count;
        if (story_copy_hits(retrieval, hits, out, shown))
            result = (int)shown;
    }
    free(hits);
    return result;
}

static bool story_cache_build(struct codeindex *ci)
{
    struct zcl_retrieval *retrieval = zcl_retrieval_create();
    if (!retrieval) return false;
    ci->story = retrieval;
    ci->story_store = ci->store;
    ci->story_owner = ci;
    size_t files = 0;
    if (!story_index_store(ci, &files) || files == 0) {
        zcl_retrieval_destroy(retrieval);
        ci->story = NULL;
        ci->story_store = NULL;
        ci->story_owner = NULL;
        return false;
    }
    ci->story_files = files;
    return true;
}

static bool story_cache_ready(struct codeindex *ci)
{
    if (ci->story && ci->story_store == ci->store) return true;
    if (ci->story && ci->story_owner == ci)
        zcl_retrieval_destroy(ci->story);
    ci->story = NULL;
    ci->story_store = NULL;
    ci->story_owner = NULL;
    ci->story_files = 0;
    return story_cache_build(ci);
}

void ci_story_cache_close(struct codeindex *ci)
{
    if (!ci) return;
    if (ci->story && ci->story_owner == ci)
        zcl_retrieval_destroy(ci->story);
    ci->story = NULL;
    ci->story_store = NULL;
    ci->story_owner = NULL;
    ci->story_files = 0;
}

int codeindex_search_story(struct codeindex *ci, const char *query,
                           struct ci_story_hit *out, int cap,
                           size_t *corpus_files, bool *truncated)
{
    story_reset_outputs(corpus_files, truncated);
    if (!ci || !query || !query[0] || !out || cap <= 0 || !corpus_files ||
        !truncated || cap == INT_MAX)
        LOG_ERR("codeindex", "bad arg to search_story");
    if (!story_cache_ready(ci))
        LOG_ERR("codeindex", "story file corpus is unavailable or empty");
    *corpus_files = ci->story_files;
    int result = story_rank_hits(ci->story, query, out, cap, truncated);
    if (result < 0) LOG_ERR("codeindex", "story ranking failed");
    return result;
}
