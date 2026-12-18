/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Exact stable-identity reads from the derived code index. */
#include "codeindex_store_internal.h"
#include "util/log_macros.h"
#include <sqlite3.h>
#include <string.h>

#define CI_IDENTITY_SCOPED "SELECT " CI_SYM_COLS \
    " FROM symbols WHERE name=? AND def_path=? ORDER BY def_line ASC"
#define CI_IDENTITY_NAMED "SELECT " CI_SYM_COLS \
    " FROM symbols WHERE name=? ORDER BY (def_path='') ASC, def_line ASC, def_path ASC"

static bool ci_symbol_identity_prepare(struct ci_store *s, sqlite3_stmt **slot, bool scoped)
{
    const char *sql = scoped ? CI_IDENTITY_SCOPED " LIMIT 1" : CI_IDENTITY_NAMED " LIMIT 1";
    return *slot || sqlite3_prepare_v2(s->db, sql, -1, slot, NULL) == SQLITE_OK;
}

static bool ci_symbol_identity_bind(sqlite3_stmt *stmt, const char *name, const char *path, bool scoped)
{
    if (sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) return false;
    return !scoped || sqlite3_bind_text(stmt, 2, path, -1, SQLITE_TRANSIENT) == SQLITE_OK;
}

static bool ci_symbol_identity_matches(const struct ci_symbol *row, const char *id)
{
    char canonical[400];
    return codeindex_symbol_record_id(row, canonical, sizeof(canonical)) >= 0 &&
           strcmp(canonical, id) == 0;
}

/* Only a verified name collision needs a second query. The first statement
 * remains active under the store lock, so both reads see the same snapshot.
 * Keep the original order and stop at any bad checksum. */
static int ci_symbol_identity_siblings(struct ci_store *s, const char *name,
                                       const char *path, const char *id,
                                       struct ci_symbol *out, bool *matched)
{
    *matched = false;
    sqlite3_stmt *stmt = NULL;
    const char *sql = path ? CI_IDENTITY_SCOPED : CI_IDENTITY_NAMED;
    int rc = sqlite3_prepare_v2(s->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return rc;
    if (!ci_symbol_identity_bind(stmt, name, path, path != NULL)) {
        rc = sqlite3_errcode(s->db);
    } else {
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
            if (!ci_store_fill_symbol(stmt, out)) break;
            if (ci_symbol_identity_matches(out, id)) {
                *matched = true;
                break;
            }
        }
    }
    int finish_rc = sqlite3_finalize(stmt);
    return finish_rc == SQLITE_OK ? rc : finish_rc;
}

static int ci_symbol_identity_step(struct ci_store *s, sqlite3_stmt *stmt,
                                   const char *name, const char *path, const char *id,
                                   struct ci_symbol *out, bool *matched)
{
    int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
    *matched = rc == SQLITE_ROW && ci_store_fill_symbol(stmt, out);
    if (*matched && id && !ci_symbol_identity_matches(out, id))
        rc = ci_symbol_identity_siblings(s, name, path, id, out, matched);
    if (id && !*matched) memset(out, 0, sizeof(*out));
    return rc;
}

static bool ci_symbol_identity_read(struct ci_store *s, const char *name, const char *path,
                                    bool scoped, const char *id, struct ci_symbol *out,
                                    bool *found)
{
    if (found) *found = false;
    if (!s || !name || (scoped && !path) || !out)
        LOG_FAIL("codeindex", "null arg to symbol identity read");
    ci_store_lock(s);
    sqlite3_stmt **slot = scoped ? &s->symbol_by_name_path_stmt : &s->symbol_by_name_stmt;
    if (!ci_symbol_identity_prepare(s, slot, scoped)) {
        ci_store_unlock(s);
        LOG_FAIL("codeindex", "prepare symbol identity read");
    }
    sqlite3_stmt *stmt = *slot;
    if (!ci_symbol_identity_bind(stmt, name, path, scoped)) {
        (void)ci_store_read_finish(slot, false);
        ci_store_unlock(s);
        LOG_FAIL("codeindex", "bind symbol identity read");
    }
    bool row_ok = false;
    int rc = ci_symbol_identity_step(s, stmt, name, path, id, out, &row_ok);
    bool complete = rc == SQLITE_ROW || rc == SQLITE_DONE;
    int finish_rc = ci_store_read_finish(slot, complete);
    ci_store_unlock(s);
    if (!complete || finish_rc != SQLITE_OK)
        LOG_FAIL("codeindex", "read symbol identity failed rc=%d finish=%d", rc, finish_rc);
    if (found) *found = row_ok;
    return true;
}

bool ci_store_symbol_by_name(struct ci_store *s, const char *name,
                             struct ci_symbol *out, bool *found)
{ return ci_symbol_identity_read(s, name, NULL, false, NULL, out, found); }

bool ci_store_symbol_by_name_path(struct ci_store *s, const char *name, const char *def_path,
                                  struct ci_symbol *out, bool *found)
{ return ci_symbol_identity_read(s, name, def_path, true, NULL, out, found); }

bool codeindex_symbol_by_id(struct codeindex *ci, const char *id,
                            struct ci_symbol *out, bool *found)
{
    if (found) *found = false;
    if (!ci || !ci->store || !id || !out)
        LOG_FAIL("codeindex", "null arg to codeindex_symbol_by_id");

    /* Split at the last colon so a static definition path can contain one.
     * Malformed or overlong IDs remain misses. */
    const char *split = strrchr(id, ':');
    if (!split || !split[1]) return true;
    static const char prefix[] = "fn:static:";
    if (strncmp(id, prefix, sizeof(prefix) - 1) != 0)
        return ci_symbol_identity_read(ci->store, split + 1, NULL, false,
                                       id, out, found);
    const char *start = id + sizeof(prefix) - 1;
    char path[sizeof(out->def_path)];
    if (split <= start || (size_t)(split - start) >= sizeof(path))
        return true;
    size_t n = (size_t)(split - start);
    memcpy(path, start, n);
    path[n] = '\0';
    return ci_symbol_identity_read(ci->store, split + 1, path, true,
                                   id, out, found);
}
