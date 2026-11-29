/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: rank in-tree CAPABILITIES for a concept query, and derive the
 * exists/partial/absent verdict from the same evidence the caller renders.
 *
 * Contract, rationale, and the honest limits are in
 * include/codeindex/codeindex_capability.h. This file is the mechanism:
 * stemming, the two candidate scans, anchor aggregation, the usage count, and
 * the verdict thresholds.
 *
 * Cost shape. Both candidate scans push their matching into SQLite's
 * case-insensitive LIKE operator so the symbol rows and file rows are
 * filtered in C without being marshalled out. This avoids recomputing
 * lower(column) for every query stem while retaining ASCII case folding; only
 * rows that matched a stem cross into this file. The expensive per-candidate
 * step is the usage count, so it runs for the top CI_CAP_RANK_POOL anchors
 * only, AFTER the cheap score has ordered them — then the pool is re-ranked
 * with the usage number in hand, because "how many files actually call this"
 * is the fact the caller came for.
 *
 * On Windows that LIKE plan is a full scan of every symbol row, and a
 * four-stem query on this tree costs more than the fast command budget
 * before the usage count even runs. The symbol scan therefore prefers a
 * packed image of the same ordered rows, sealed to source_merkle_root_sha3
 * and rebuilt from the store when that root changes. The store stays the
 * authority; the pack is only a read accelerator.
 */

#include "codeindex_priv.h"
#include "codeindex/codeindex_capability.h"
#include "codeindex_capability_alias.h"

#include "base/serialize_le.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <sqlite3.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Anchors held while ranking. Beyond this the scan stops admitting NEW
 * anchors and sets q->truncated; it never silently drops evidence for an
 * anchor already admitted. */
#define CI_CAP_ANCHOR_CAP 4096
/* Anchors that pay for a usage count and are then re-ranked by it.
 *
 * This is the number that decides whether the RIGHT answer is even eligible to
 * win. The cheap score saturates: a broad query like "validation" leaves
 * dozens of anchors tied at the symbol-name ceiling, and at a pool of 8 the
 * tie was broken alphabetically — which put three block-validation stages on
 * the podium and left the ActiveRecord validation macros, used by twice as
 * many files, outside the pool entirely. The usage count is what actually
 * separates them, so the pool has to be wide enough for it to do its job. */
#define CI_CAP_RANK_POOL  24
/* Cap on directory peers credited, and the size of the directory hash. */
#define CI_CAP_DIR_PEERS_CAP 4
#define CI_CAP_DIR_SLOTS 8192u

/* Score weights. Named so the ranking is readable rather than a pile of
 * integers: a matched symbol NAME is the strongest single signal, a matched
 * file purpose is next, and doc-comment matches are supporting evidence that
 * must not let one enormous well-documented file outrank a small exact one. */
enum {
    CI_W_SYM_NAME      = 25,   /* per symbol whose name matched */
    CI_W_SYM_NAME_CAP  = 600,
    CI_W_SYM_DOC       = 4,    /* per symbol whose doc/signature matched */
    CI_W_SYM_DOC_CAP   = 60,
    CI_W_FILE_PURPOSE  = 60,   /* per distinct stem found in the purpose */
    CI_W_FILE_PATH     = 50,   /* per distinct stem found in the path */
    CI_W_FILE_GROUP    = 15,   /* per distinct stem found in the group id */
    /* A header is an API; a .c is an implementation. The caller is deciding
     * what to REUSE, and what you reuse is the thing you can include. */
    CI_W_HEADER        = 100,
    /* The file stem itself carries a term ("testcache" holds "test" and
     * "cache"): the author named the file for it. */
    CI_W_FILE_STEM     = 90,
    /* Path or purpose locating several terms: quadratic in the count, so two
     * terms located is worth far more than one. */
    CI_W_WHERE_SQ      = 40,
    /* A path/purpose locating EVERY term outranks any symbol-name pile-up:
     * the largest score without it stays well under this. */
    CI_W_WHOLE_COVER   = 4000,
    CI_W_DIR_PEER      = 10,   /* per other matched anchor in the directory */
};

/* Verdict thresholds. One place, read by both the per-candidate confidence
 * and the overall verdict, so the two cannot drift apart. */
enum {
    CI_CONF_HIGH_MIN_USERS = 3,
    CI_CONF_MED_MIN_USERS  = 1,
};

static_assert(CI_CAPABILITY_TERM_CAP <= 6, "symbol mask set requires at most six terms");

struct cap_anchor {
    char     path[256];
    char     group[64];
    uint64_t symbol_masks;  /* sets of base terms on individual symbols */
    uint32_t name_mask;      /* stems found in some symbol NAME here */
    uint32_t doc_mask;       /* stems found in some symbol doc/signature */
    uint32_t purpose_mask;   /* stems found in the file purpose */
    uint32_t path_mask;      /* stems found in the repo path */
    uint32_t group_mask;     /* stems found in the group id */
    uint32_t stem_mask;      /* stems found in the file basename stem */
    int      dir_peers;      /* other matched anchors in the same directory */
    int      name_hits;
    int      doc_hits;
    int      syms_listed;
    char     last_name[128];   /* dedupe of adjacent equal names */
    char     syms[CI_CAPABILITY_SYMBOL_CAP][128];
};

/* Open-addressed path → anchor index. Without it the lookup is a linear walk
 * of every admitted anchor for every matched row, which on a broad query is
 * millions of strcmp() and is the difference between this leaf being reflexive
 * and being something nobody calls twice. Power of two, load factor 1/2. */
#define CI_CAP_SLOTS (CI_CAP_ANCHOR_CAP * 2)

/* The query terms plus their aliases. Stem i stands for base term grp[i]; the
 * first `base` entries are the base terms themselves. */
struct cap_stemset {
    int           term_count;      /* all stems, aliases included */
    int           base;            /* the query's own terms */
    char          stems[CI_CAP_STEM_CAP][CI_CAPABILITY_TERM_MAX];
    unsigned char grp[CI_CAP_STEM_CAP];
};

struct cap_scan {
    struct cap_stemset ss;
    struct cap_anchor *a;
    int                n;
    int                cap;
    bool               truncated;
    int               *slot;      /* CI_CAP_SLOTS entries; -1 == empty */
};

static uint32_t cap_hash(const char *s)
{
    uint32_t h = 2166136261u;               /* FNV-1a */
    for (; *s; s++) { h ^= (unsigned char)*s; h *= 16777619u; }
    return h;
}

/* ── stemming ─────────────────────────────────────────────────────────── */

static const char *const cap_stopwords[] = {
    "a", "an", "the", "of", "for", "to", "in", "on", "and", "or", "do",
    "does", "is", "are", "it", "that", "this", "any", "we", "have", "has",
    "already", "something", "anything", "with", "my", "our", "some", "be",
    "where", "how", "what", "which", "when", "why", "who", "can", "could",
    "should", "would", "there", "their", "from", "into", "out", "about",
    "than", "then", "these", "those", "all", "not", "but", "its", "you",
    "your", "they", "them", "was", "were", "been", "will", "tell", "whether",
    "one", "per", "given", "keep", "kept", "get", "also", "may", "up",
    NULL,
};

static bool cap_is_stopword(const char *w)
{
    for (size_t i = 0; cap_stopwords[i]; i++)
        if (strcmp(w, cap_stopwords[i]) == 0) return true;
    return false;
}

/* Suffix table, longest first. Each entry strips `drop` bytes; a strip that
 * would leave fewer than three characters is refused, because a two-letter
 * stem matches most of the tree and is worse than no reduction at all.
 *
 * "ation" strips five rather than three deliberately: "validation" → "valid"
 * reaches `validates_*` and `validate_*` alike, where "validat" would reach
 * only the first, and "serialization" → "serializ" reaches `serialize` where
 * "serializat" reaches nothing. */
static const struct { const char *suf; size_t drop; } cap_suffixes[] = {
    { "ations", 6 }, { "ation", 5 },
    { "ments",  5 }, { "ment",  4 },
    { "ions",   4 }, { "ion",   3 },
    { "ings",   4 }, { "ing",   3 },
    { "ness",   4 },
    { "ies",    3 },
    { "ers",    3 }, { "ors",   3 },
    { "er",     2 },
    { "ed",     2 }, { "es",    2 }, { "s", 1 },
    { NULL,     0 },
};

void ci_capability_stem(char *word)
{
    if (!word) return;
    size_t n = strlen(word);
    bool stripped = false;
    for (size_t i = 0; cap_suffixes[i].suf; i++) {
        size_t sl = strlen(cap_suffixes[i].suf);
        if (n <= sl) continue;
        if (strcmp(word + n - sl, cap_suffixes[i].suf) != 0) continue;
        size_t left = n - cap_suffixes[i].drop;
        if (left < 3) continue;      /* refuse: too short to discriminate */
        word[left] = '\0';
        n = left;
        stripped = true;
        break;
    }
    /* "logging" → "logg" → "log": a strip commonly exposes the consonant
     * English doubled before the suffix. Collapse it so the stem matches the
     * base word it came from.
     *
     * ONLY after a strip. A word that kept its own ending keeps its own
     * spelling — collapsing unconditionally would turn "full" into "ful" and
     * "buzz" into "buz", changing words the query never suffixed. */
    if (stripped && n > 3 && word[n - 1] == word[n - 2] &&
        !strchr("aeiou", word[n - 1]))
        word[n - 1] = '\0';
}

/* Split `text` into at most CI_CAPABILITY_TERM_CAP stems. Returns the count. */
static int cap_terms(const char *text, struct ci_capability_query *q)
{
    q->term_count = 0;
    q->terms_dropped = 0;
    const char *p = text;
    while (*p) {
        while (*p && !isalnum((unsigned char)*p)) p++;
        if (!*p) break;
        char word[CI_CAPABILITY_TERM_MAX];
        size_t k = 0;
        while (*p && (isalnum((unsigned char)*p) || *p == '_')) {
            if (k + 1 < sizeof(word))
                word[k++] = (char)tolower((unsigned char)*p);
            p++;
        }
        word[k] = '\0';
        if (k < 3 || cap_is_stopword(word)) continue;
        ci_capability_stem(word);
        /* A stem already present adds nothing and would double-count its
         * weight, so drop the duplicate rather than the query. */
        bool dup = false;
        for (int i = 0; i < q->term_count; i++)
            if (strcmp(q->stems[i], word) == 0) dup = true;
        if (dup) continue;
        if (q->term_count >= CI_CAPABILITY_TERM_CAP) { q->terms_dropped++; continue; }
        snprintf(q->stems[q->term_count], CI_CAPABILITY_TERM_MAX, "%s", word);
        q->term_count++;
    }
    return q->term_count;
}

/* ── anchor table ─────────────────────────────────────────────────────── */

static struct cap_anchor *cap_anchor_for(struct cap_scan *s, const char *path)
{
    if (!path || !path[0]) return NULL;
    uint32_t h = cap_hash(path) & (CI_CAP_SLOTS - 1u);
    for (uint32_t probe = 0; probe < CI_CAP_SLOTS; probe++) {
        uint32_t k = (h + probe) & (CI_CAP_SLOTS - 1u);
        int idx = s->slot[k];
        if (idx < 0) {
            if (s->n >= s->cap) { s->truncated = true; return NULL; }
            idx = s->n++;
            s->slot[k] = idx;
            memset(&s->a[idx], 0, sizeof(s->a[idx]));
            ci_cpy(s->a[idx].path, sizeof(s->a[idx].path), path);
            return &s->a[idx];
        }
        if (strcmp(s->a[idx].path, path) == 0) return &s->a[idx];
    }
    s->truncated = true;
    return NULL;
}

/* The file that OWNS an API: the declaring header when there is one, else the
 * defining translation unit. A caller looking for "what already does X" wants
 * the header it would include, not the .c it would never touch. */
static const char *cap_anchor_path(const char *def_path, const char *decl_path)
{
    size_t n = decl_path ? strlen(decl_path) : 0;
    if (n >= 2 && decl_path[n - 2] == '.' && decl_path[n - 1] == 'h')
        return decl_path;
    if (def_path && def_path[0]) return def_path;
    return decl_path && decl_path[0] ? decl_path : NULL;
}

/* An include guard is a macro, so the index records it as a symbol — but
 * `ZCL_CONSENSUS_VALIDATION_H` is not part of anything's API, and listing it
 * beside `validates_blob_size` both wastes a slot in a short list and inflates
 * the symbol count a reader is being invited to check by hand.
 *
 * The test is shape, not lookup: a macro whose name is entirely uppercase,
 * digits and underscores and ends in "_H". That is the guard convention this
 * tree uses everywhere. It can in principle exclude a real all-caps macro
 * named `*_H`; nothing in this tree is, and quietly dropping one from a
 * capability list is a far smaller error than teaching every reader to skip
 * the first line of every result. */
static bool cap_is_include_guard(const char *name, char kind)
{
    if (kind != 'M' || !name) return false;
    size_t n = strlen(name);
    if (n < 3 || name[n - 1] != 'H' || name[n - 2] != '_') return false;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    }
    return true;
}

static bool cap_contains(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return false;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == (unsigned char)needle[i])
            i++;
        if (i == nl) return true;
    }
    return false;
}

/* Build "(<col> LIKE ?k ESCAPE '\\' OR ...)" over `cols` for every stem.
 * The wildcard patterns are BOUND, never spliced, so this is a shape, not a
 * value. SQLite LIKE folds ASCII case without allocating a lower-case copy of
 * every candidate column for every term. */
static bool cap_where(char *sql, size_t cap, const char *const *cols,
                      int ncols, int nterms)
{
    size_t used = 0;
    int written = 0;
    for (int t = 0; t < nterms; t++) {
        for (int c = 0; c < ncols; c++) {
            int n = snprintf(sql + used, cap - used,
                             "%s%s LIKE ?%d ESCAPE '\\'",
                             written ? " OR " : "", cols[c], t + 1);
            if (n < 0 || (size_t)n >= cap - used) return false;
            used += (size_t)n;
            written++;
        }
    }
    return written > 0;
}

static void cap_bind_patterns(sqlite3_stmt *stmt,
                              const struct cap_stemset *q)
{
    for (int t = 0; t < q->term_count; t++) {
        char pattern[2 * CI_CAPABILITY_TERM_MAX + 3];
        size_t at = 0;
        pattern[at++] = '%';
        for (size_t i = 0; q->stems[t][i]; i++) {
            char c = q->stems[t][i];
            if (c == '%' || c == '_' || c == '\\') pattern[at++] = '\\';
            pattern[at++] = c;
        }
        pattern[at++] = '%';
        pattern[at] = '\0';
        sqlite3_bind_text(stmt, t + 1, pattern, -1, SQLITE_TRANSIENT);
    }
}

/* ── candidate scans ──────────────────────────────────────────────────── */

/* Which query terms the name (name mask) or, failing that, the doc and
 * signature (doc mask) contain. */
static void cap_term_masks(const struct cap_stemset *q,
                           const char *name, const char *doc, const char *sig,
                           uint32_t *nm, uint32_t *dm)
{
    for (int t = 0; t < q->term_count; t++) {
        if (cap_contains(name, q->stems[t])) *nm |= 1u << t;
        else if (cap_contains(doc, q->stems[t]) ||
                 cap_contains(sig, q->stems[t])) *dm |= 1u << t;
    }
}

/* A name hit on an anchor. An adjacent repeat of the last name is one hit. */
static void cap_record_name_hit(struct cap_anchor *a, const char *name,
                                uint32_t nm)
{
    a->name_mask |= nm;
    if (a->last_name[0] && strcmp(a->last_name, name) == 0) return;
    ci_cpy(a->last_name, sizeof(a->last_name), name);
    a->name_hits++;
    if (a->syms_listed < CI_CAPABILITY_SYMBOL_CAP)
        ci_cpy(a->syms[a->syms_listed++], sizeof(a->syms[0]), name);
}

/* One ordered symbol row. `name` / `anchor` absence and include guards are
 * not evidence. Adjacent equal names for one anchor count once because the
 * caller walks ORDER BY name, def_path: a declaration and a definition of
 * the same symbol sit next to each other. `symbol_count` is a count of the
 * API, not of index rows. */
static void cap_symbol_row(struct cap_scan *s, struct ci_capability_query *q,
                           const char *name, const char *defp,
                           const char *declp, const char *grp,
                           const char *doc, const char *sig,
                           const char *kindtext)
{
    char kind = kindtext && kindtext[0] ? kindtext[0] : '\0';
    const char *anchor = cap_anchor_path(defp, declp);
    if (!name || !anchor) return;
    if (cap_is_include_guard(name, kind)) return;
    q->symbol_rows++;
    struct cap_anchor *a = cap_anchor_for(s, anchor);
    if (!a) return;
    if (!a->group[0] && grp) ci_cpy(a->group, sizeof(a->group), grp);

    uint32_t nm = 0, dm = 0;
    cap_term_masks(&s->ss, name, doc, sig, &nm, &dm);
    uint32_t base_mask = 0;
    for (int i = 0; i < s->ss.term_count; ++i)
        if ((nm | dm) & (1u << i)) base_mask |= 1u << s->ss.grp[i];
    a->symbol_masks |= UINT64_C(1) << base_mask;
    if (nm) {
        cap_record_name_hit(a, name, nm);
    } else if (dm) {
        a->doc_mask |= dm;
        a->doc_hits++;
    }
}

#if defined(_WIN32)
/* Packed symbol image. Little-endian. Not a second authority: the bytes are
 * the store's symbol rows in ORDER BY name, def_path, and the header carries
 * the store's source_merkle_root_sha3. A different root rebuilds the image
 * from the store. SQLite LIKE stays the fallback when the image is absent
 * or the root is not sealed yet.
 *
 *   0  char[8]  "ZCLCAP01"
 *   8  uint8[32] source_merkle_root_sha3
 *  40  u32       row count
 *  44  u32       payload byte length
 *  48  payload
 * Each of the seven fields is u16 length, then that many bytes and a NUL.
 * Length 0xFFFF is NULL and stores no bytes. */
enum {
    CAP_PACK_FIELDS = 7,
    CAP_PACK_HEADER = 48,
    CAP_PACK_NULL = 0xFFFF,
    CAP_PACK_MAX = 64 * 1024 * 1024
};
static const char cap_pack_leaf[] = "capability_scan.v1";
static const char cap_pack_magic[] = "ZCLCAP01";

static unsigned char cap_fold_lut[256];
static bool cap_fold_ready;

static void cap_fold_init(void)
{
    if (cap_fold_ready) return;
    for (int i = 0; i < 256; i++)
        cap_fold_lut[i] = (unsigned char)i;
    for (int c = 'A'; c <= 'Z'; c++)
        cap_fold_lut[c] = (unsigned char)(c - 'A' + 'a');
    cap_fold_ready = true;
}

static void cap_put_u16(unsigned char *p, unsigned v)
{
    zcl_write_u16_le(p, (uint16_t)v);
}

static void cap_put_u32(unsigned char *p, uint32_t v)
{
    zcl_write_u32_le(p, v);
}

static uint32_t cap_get_u32(const unsigned char *p)
{
    return zcl_read_u32_le(p);
}

/* ASCII case-fold substring. Same fold as SQLite's default LIKE, which is
 * what the SQL scan uses as the prefilter. Classification still goes through
 * cap_contains so a row's name-versus-doc mask does not move. */
static bool cap_ascii_has(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return false;
    size_t nl = strlen(needle);
    unsigned char n0 = (unsigned char)needle[0];
    for (const unsigned char *p = (const unsigned char *)hay; *p; p++) {
        if (cap_fold_lut[*p] != n0) continue;
        size_t i = 1;
        for (; i < nl; i++) {
            if (!p[i] || cap_fold_lut[p[i]] != (unsigned char)needle[i])
                break;
        }
        if (i == nl) return true;
    }
    return false;
}

static bool cap_row_prefilter(const char *name, const char *doc,
                              const char *sig,
                              const struct cap_stemset *q)
{
    const char *fields[3] = { name, doc, sig };
    for (int t = 0; t < q->term_count; t++) {
        for (int f = 0; f < 3; f++) {
            if (cap_ascii_has(fields[f], q->stems[t])) return true;
        }
    }
    return false;
}

static bool cap_pack_next(const unsigned char **cursor,
                          const unsigned char *end,
                          const char *out[CAP_PACK_FIELDS])
{
    const unsigned char *p = *cursor;
    for (int i = 0; i < CAP_PACK_FIELDS; i++) {
        if ((size_t)(end - p) < 2) return false;
        unsigned len = zcl_read_u16_le(p);
        p += 2;
        if (len == CAP_PACK_NULL) {
            out[i] = NULL;
            continue;
        }
        if ((size_t)(end - p) < (size_t)len + 1) return false;
        if (p[len] != 0) return false;
        out[i] = (const char *)p;
        p += len + 1;
    }
    *cursor = p;
    return true;
}

/* True when the image is exactly `count` well-formed rows sealed to
 * `merkle`. Does not touch scan state. */
static bool cap_pack_open(const unsigned char *image, size_t length,
                          const uint8_t merkle[32],
                          const unsigned char **payload,
                          const unsigned char **end, uint32_t *count)
{
    if (!image || length < CAP_PACK_HEADER || length > CAP_PACK_MAX)
        return false;
    if (memcmp(image, cap_pack_magic, 8) != 0) return false;
    if (memcmp(image + 8, merkle, 32) != 0) return false;
    uint32_t n = cap_get_u32(image + 40);
    uint32_t plen = cap_get_u32(image + 44);
    if ((size_t)CAP_PACK_HEADER + (size_t)plen != length) return false;
    const unsigned char *p = image + CAP_PACK_HEADER;
    const unsigned char *pend = p + plen;
    for (uint32_t i = 0; i < n; i++) {
        const char *fields[CAP_PACK_FIELDS];
        if (!cap_pack_next(&p, pend, fields)) return false;
    }
    if (p != pend) return false;
    *payload = image + CAP_PACK_HEADER;
    *end = pend;
    *count = n;
    return true;
}

static bool cap_pack_reserve(unsigned char **buf, size_t *cap, size_t need)
{
    if (need <= *cap) return true;
    if (need > CAP_PACK_MAX) return false;
    size_t next = *cap ? *cap : (size_t)1024 * 1024;
    while (next < need) {
        if (next > CAP_PACK_MAX / 2) return false;
        next *= 2;
    }
    unsigned char *grown = zcl_realloc(*buf, next, "ci capability pack");
    if (!grown) return false;
    *buf = grown;
    *cap = next;
    return true;
}

static bool cap_pack_add_field(unsigned char **buf, size_t *cap, size_t *used,
                               const char *text)
{
    if (!text) {
        if (!cap_pack_reserve(buf, cap, *used + 2)) return false;
        cap_put_u16(*buf + *used, CAP_PACK_NULL);
        *used += 2;
        return true;
    }
    size_t n = strlen(text);
    if (n >= CAP_PACK_NULL) return false;
    if (!cap_pack_reserve(buf, cap, *used + 2 + n + 1)) return false;
    cap_put_u16(*buf + *used, (unsigned)n);
    *used += 2;
    if (n) memcpy(*buf + *used, text, n);
    *used += n;
    (*buf)[(*used)++] = 0;
    return true;
}

static bool cap_pack_build(struct ci_store *st, const uint8_t merkle[32],
                           unsigned char **image_out, size_t *length_out)
{
    *image_out = NULL;
    *length_out = 0;
    sqlite3 *db = ci_store_db(st);
    sqlite3_stmt *stmt = NULL;
    static const char sql[] =
        "SELECT name,def_path,decl_path,\"group\",doc,signature,kind"
        " FROM symbols ORDER BY name ASC,def_path ASC";
    if (!db || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;
    size_t cap = 1024 * 1024;
    unsigned char *buf = zcl_malloc(cap, "ci capability pack");
    if (!buf) {
        sqlite3_finalize(stmt);
        return false;
    }
    size_t used = CAP_PACK_HEADER;
    uint32_t count = 0;
    bool ok = true;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        const char *cols[CAP_PACK_FIELDS];
        cols[0] = (const char *)sqlite3_column_text(stmt, 0);
        cols[1] = (const char *)sqlite3_column_text(stmt, 1);
        cols[2] = (const char *)sqlite3_column_text(stmt, 2);
        cols[3] = (const char *)sqlite3_column_text(stmt, 3);
        cols[4] = (const char *)sqlite3_column_text(stmt, 4);
        cols[5] = (const char *)sqlite3_column_text(stmt, 5);
        cols[6] = (const char *)sqlite3_column_text(stmt, 6);
        for (int i = 0; ok && i < CAP_PACK_FIELDS; i++)
            ok = cap_pack_add_field(&buf, &cap, &used, cols[i]);
        if (!ok) break;
        count++;
    }
    ok = ok && rc == SQLITE_DONE;
    sqlite3_finalize(stmt);
    if (!ok) {
        free(buf);
        return false;
    }
    memcpy(buf, cap_pack_magic, 8);
    memcpy(buf + 8, merkle, 32);
    cap_put_u32(buf + 40, count);
    cap_put_u32(buf + 44, (uint32_t)(used - CAP_PACK_HEADER));
    *image_out = buf;
    *length_out = used;
    return true;
}

static bool cap_pack_apply(struct cap_scan *s, struct ci_capability_query *q,
                           const unsigned char *payload,
                           const unsigned char *end, uint32_t count)
{
    const unsigned char *p = payload;
    for (uint32_t i = 0; i < count; i++) {
        const char *f[CAP_PACK_FIELDS];
        if (!cap_pack_next(&p, end, f)) return false;
        /* name, def, decl, group, doc, signature, kind */
        if (!cap_row_prefilter(f[0], f[4], f[5], &s->ss)) continue;
        cap_symbol_row(s, q, f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
    }
    return p == end;
}

/* A packed image and its opened payload view. `image` is owned. */
struct cap_pack_view {
    unsigned char *image;
    size_t length;
    const unsigned char *payload;
    const unsigned char *end;
    uint32_t count;
};

/* Opens the loaded image when it is present and current. Otherwise rebuilds
 * it from the store and saves it. False leaves no image behind. */
static bool cap_pack_open_or_rebuild(struct ci_store *st, const char *root,
                                     const uint8_t merkle[32], bool found,
                                     struct cap_pack_view *v)
{
    if (found && v->image &&
        cap_pack_open(v->image, v->length, merkle, &v->payload, &v->end,
                      &v->count))
        return true;
    free(v->image);
    v->image = NULL;
    if (!cap_pack_build(st, merkle, &v->image, &v->length) ||
        !cap_pack_open(v->image, v->length, merkle, &v->payload, &v->end,
                       &v->count)) {
        free(v->image);
        v->image = NULL;
        return false;
    }
    (void)ci_merkle_snapshot_image_save_windows(root, cap_pack_leaf, v->image,
                                                v->length);
    return true;
}

/* 1: scan consumed the pack. 0: caller should use SQL. -1: the checked
 * image could not be walked a second time, so scan state may be partial
 * and SQL must not run over it. */
static int cap_pack_try(struct ci_store *st, struct cap_scan *s,
                        struct ci_capability_query *q, const char *root)
{
    if (!st || !s || !q || !root || !root[0]) return 0;
    cap_fold_init();
    uint8_t merkle[32];
    size_t merkle_len = 0;
    bool merkle_found = false;
    if (!ci_store_meta_get(st, "source_merkle_root_sha3", merkle,
                           sizeof(merkle), &merkle_len, &merkle_found) ||
        !merkle_found || merkle_len != sizeof(merkle))
        return 0;

    struct cap_pack_view view = {0};
    bool found = false;
    if (!ci_merkle_snapshot_image_load_windows(
            root, cap_pack_leaf, CAP_PACK_MAX, &view.image, &view.length,
            &found))
        return 0;
    if (!cap_pack_open_or_rebuild(st, root, merkle, found, &view))
        return 0;
    bool applied = cap_pack_apply(s, q, view.payload, view.end, view.count);
    free(view.image);
    return applied ? 1 : -1;
}
#endif

static bool cap_scan_symbols(struct ci_store *st, struct cap_scan *s,
                             struct ci_capability_query *q, const char *root)
{
#if defined(_WIN32)
    int packed = cap_pack_try(st, s, q, root);
    if (packed < 0)
        LOG_FAIL("codeindex", "capability symbol pack diverged from its image");
    if (packed > 0) return true;
#else
    (void)root;
#endif
    static const char *const cols[] = { "name", "doc", "signature" };
    char where[4096];
    if (!cap_where(where, sizeof(where), cols, 3, s->ss.term_count))
        LOG_FAIL("codeindex", "capability symbol predicate overflow");
    char sql[4400];
    /* Both index generations order by name and path. The newer index adds
     * def_line before the rowid tie-break. Keep the original order on both. */
    if (snprintf(sql, sizeof(sql),
                 "SELECT name,def_path,decl_path,\"group\",doc,signature,kind"
                 " FROM symbols NOT INDEXED WHERE %s"
                 " ORDER BY name ASC,def_path ASC,"
                 " CASE WHEN EXISTS (SELECT 1 FROM sqlite_schema"
                 " WHERE type='index' AND name='idx_symbols_name_ordered')"
                 " THEN def_line END,id",
                 where) >= (int)sizeof(sql))
        LOG_FAIL("codeindex", "capability symbol sql overflow");

    sqlite3 *db = ci_store_db(st);
    sqlite3_stmt *stmt = NULL;
    if (!db || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        LOG_FAIL("codeindex", "prepare capability symbol scan");
    cap_bind_patterns(stmt, &s->ss);

    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        cap_symbol_row(s, q,
                       (const char *)sqlite3_column_text(stmt, 0),
                       (const char *)sqlite3_column_text(stmt, 1),
                       (const char *)sqlite3_column_text(stmt, 2),
                       (const char *)sqlite3_column_text(stmt, 3),
                       (const char *)sqlite3_column_text(stmt, 4),
                       (const char *)sqlite3_column_text(stmt, 5),
                       (const char *)sqlite3_column_text(stmt, 6));
    }
    bool ok = rc == SQLITE_DONE;
    sqlite3_finalize(stmt);
    if (!ok) LOG_FAIL("codeindex", "step capability symbol scan");
    return true;
}

/* Which stems the file's purpose, path, group and basename contain. */
static void cap_file_masks(const struct cap_scan *s, struct cap_anchor *a,
                           const char *path, const char *grp,
                           const char *purpose)
{
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    for (int t = 0; t < s->ss.term_count; t++) {
        if (cap_contains(purpose, s->ss.stems[t])) a->purpose_mask |= 1u << t;
        if (cap_contains(path, s->ss.stems[t]))    a->path_mask |= 1u << t;
        if (cap_contains(grp, s->ss.stems[t]))     a->group_mask |= 1u << t;
        if (cap_contains(base, s->ss.stems[t]))    a->stem_mask |= 1u << t;
    }
}

static bool cap_scan_files(struct ci_store *st, struct cap_scan *s,
                           struct ci_capability_query *q)
{
    static const char *const cols[] = { "path", "purpose", "\"group\"" };
    char where[4096];
    if (!cap_where(where, sizeof(where), cols, 3, s->ss.term_count))
        LOG_FAIL("codeindex", "capability file predicate overflow");
    char sql[4400];
    if (snprintf(sql, sizeof(sql),
                 "SELECT path,\"group\",purpose FROM files WHERE %s"
                 " ORDER BY path ASC", where) >= (int)sizeof(sql))
        LOG_FAIL("codeindex", "capability file sql overflow");

    sqlite3 *db = ci_store_db(st);
    sqlite3_stmt *stmt = NULL;
    if (!db || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        LOG_FAIL("codeindex", "prepare capability file scan");
    cap_bind_patterns(stmt, &s->ss);

    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        const char *path = (const char *)sqlite3_column_text(stmt, 0);
        const char *grp = (const char *)sqlite3_column_text(stmt, 1);
        const char *purpose = (const char *)sqlite3_column_text(stmt, 2);
        if (!path) continue;
        q->file_rows++;
        struct cap_anchor *a = cap_anchor_for(s, path);
        if (!a) continue;
        if (!a->group[0] && grp) ci_cpy(a->group, sizeof(a->group), grp);
        cap_file_masks(s, a, path, grp, purpose);
    }
    bool ok = rc == SQLITE_DONE;
    sqlite3_finalize(stmt);
    if (!ok) LOG_FAIL("codeindex", "step capability file scan");
    return true;
}

/* ── usage: the number the caller actually came for ───────────────────── */

/* Distinct files with a recorded call site of this anchor's symbols, and the
 * lowest-sorting one. `name_matched` selects the two bases documented on
 * ci_capability.count_basis: the stem-matched symbols of the anchor, or all of
 * them when nothing matched by name.
 *
 * The anchor is excluded from its own count. A header that declares a symbol
 * and a .c that defines it are different files, so a definition site is not
 * counted as a use of the header — only real callers are. */
static bool cap_usage(struct ci_store *st, const struct cap_stemset *q,
                      const char *anchor, bool name_matched,
                      int *out_files, char *example, size_t example_cap)
{
    *out_files = 0;
    if (example && example_cap) example[0] = '\0';

    char names[1500] = "";
    if (name_matched) {
        static const char *const cols[] = { "name" };
        char w[1400];
        if (!cap_where(w, sizeof(w), cols, 1, q->term_count))
            LOG_FAIL("codeindex", "capability usage predicate overflow");
        if (snprintf(names, sizeof(names), " AND (%s)", w) >= (int)sizeof(names))
            LOG_FAIL("codeindex", "capability usage predicate overflow");
    }
    char sql[2400];
    /* ?%d is the anchor: bound after the stems so the stem indices stay
     * 1..term_count in every statement this file builds. */
    int anchor_idx = q->term_count + 1;
    if (snprintf(sql, sizeof(sql),
                 "SELECT COUNT(DISTINCT ref_file),MIN(ref_file) FROM refs"
                 " WHERE ref_file<>?%d AND callee_name IN"
                 " (SELECT name FROM symbols"
                 "   WHERE (def_path=?%d OR decl_path=?%d)%s)",
                 anchor_idx, anchor_idx, anchor_idx, names)
        >= (int)sizeof(sql))
        LOG_FAIL("codeindex", "capability usage sql overflow");

    sqlite3 *db = ci_store_db(st);
    sqlite3_stmt *stmt = NULL;
    if (!db || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        LOG_FAIL("codeindex", "prepare capability usage");
    cap_bind_patterns(stmt, q);
    sqlite3_bind_text(stmt, anchor_idx, anchor, -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);  // raw-sql-ok:codeindex-derived
    if (rc == SQLITE_ROW) {
        *out_files = sqlite3_column_int(stmt, 0);
        const char *first = (const char *)sqlite3_column_text(stmt, 1);
        if (example && example_cap && first) ci_cpy(example, example_cap, first);
    }
    bool ok = rc == SQLITE_ROW || rc == SQLITE_DONE;
    sqlite3_finalize(stmt);
    if (!ok) LOG_FAIL("codeindex", "step capability usage");
    return true;
}

/* ── ranking + rendering ──────────────────────────────────────────────── */

static int cap_popcount(uint32_t v)
{
    int n = 0;
    while (v) { n += (int)(v & 1u); v >>= 1; }
    return n;
}

static bool cap_is_header(const char *path)
{
    size_t n = path ? strlen(path) : 0;
    return n >= 2 && path[n - 2] == '.' && path[n - 1] == 'h';
}

static bool cap_is_c_file(const char *path)
{
    size_t n = path ? strlen(path) : 0;
    return n >= 2 && path[n - 2] == '.' && path[n - 1] == 'c';
}

/* Basename minus one extension equals `stem`. "subsidy.c" matches "subsidy";
 * "test_amount_subsidy_edge.c" does not. */
static bool cap_basename_eq(const char *path, const char *stem)
{
    const char *slash;
    const char *base;
    size_t n;
    if (!path || !stem || !stem[0]) return false;
    slash = strrchr(path, '/');
    base = slash ? slash + 1 : path;
    n = strlen(stem);
    if (strncmp(base, stem, n) != 0) return false;
    return base[n] == '.' || base[n] == '\0';
}

/* Base-term groups covered by a mask over the stem set. An alias hit covers
 * the term it stands for. */
static uint32_t cap_groups(const struct cap_stemset *ss, uint32_t mask)
{
    uint32_t r = 0;
    for (int i = 0; i < ss->term_count; i++)
        if (mask & (1u << i)) r |= 1u << ss->grp[i];
    return r;
}

/* Every term located in the file's path or purpose: the file is ABOUT the
 * question, not merely holding symbols that echo it. */
static bool cap_whole_cover(const struct cap_scan *s,
                            const struct cap_anchor *a)
{
    uint32_t full = (1u << s->ss.base) - 1u;
    return s->ss.base >= 2 &&
           (cap_groups(&s->ss, a->path_mask | a->purpose_mask) & full) == full;
}

static int cap_score(const struct cap_scan *s, const struct cap_anchor *a)
{
    const struct cap_stemset *ss = &s->ss;
    int name = a->name_hits * CI_W_SYM_NAME;
    if (name > CI_W_SYM_NAME_CAP) name = CI_W_SYM_NAME_CAP;
    int doc = a->doc_hits * CI_W_SYM_DOC;
    if (doc > CI_W_SYM_DOC_CAP) doc = CI_W_SYM_DOC_CAP;
    int where = cap_popcount(cap_groups(ss, a->path_mask | a->purpose_mask));
    int peers = a->dir_peers > CI_CAP_DIR_PEERS_CAP ? CI_CAP_DIR_PEERS_CAP
                                                    : a->dir_peers;
    int sc = name + doc +
           cap_popcount(cap_groups(ss, a->purpose_mask)) * CI_W_FILE_PURPOSE +
           cap_popcount(cap_groups(ss, a->path_mask)) * CI_W_FILE_PATH +
           cap_popcount(cap_groups(ss, a->group_mask)) * CI_W_FILE_GROUP +
           cap_popcount(cap_groups(ss, a->stem_mask)) * CI_W_FILE_STEM +
           (ss->base >= 2 ? where * where * CI_W_WHERE_SQ : 0) +
           peers * CI_W_DIR_PEER +
           (cap_is_header(a->path) ? CI_W_HEADER : 0);
    if (cap_whole_cover(s, a)) sc += CI_W_WHOLE_COVER;
    return sc;
}

static int cap_coherent_terms(const struct cap_scan *s, const struct cap_anchor *a)
{
    uint32_t context = cap_groups(&s->ss, a->path_mask | a->purpose_mask);
    int best = cap_popcount(context);
    for (unsigned i = 0; i < (1u << s->ss.base); ++i) {
        if (a->symbol_masks & (UINT64_C(1) << i)) {
            int n = cap_popcount(context | i);
            if (n > best) best = n;
        }
    }
    return best;
}

/* Check a referenced symbol using the same ownership and eligibility rules as the scan. */
static bool cap_coherent_row(sqlite3_stmt *stmt, const struct cap_scan *s,
                             const struct cap_anchor *a, uint32_t context)
{
    const char *name = (const char *)sqlite3_column_text(stmt, 1);
    const char *defp = (const char *)sqlite3_column_text(stmt, 2);
    const char *declp = (const char *)sqlite3_column_text(stmt, 3);
    const char *kind = (const char *)sqlite3_column_text(stmt, 4);
    const char *doc = (const char *)sqlite3_column_text(stmt, 5);
    const char *sig = (const char *)sqlite3_column_text(stmt, 6);
    const char *anchor = cap_anchor_path(defp, declp);
    if (!name || !anchor || strcmp(anchor, a->path) != 0 ||
        cap_is_include_guard(name, kind && kind[0] ? kind[0] : '\0')) return false;
    uint32_t nm = 0, dm = 0;
    cap_term_masks(&s->ss, name, doc, sig, &nm, &dm);
    uint32_t full = (1u << s->ss.base) - 1u;
    return (nm | dm) && (cap_groups(&s->ss, nm | dm) | context) == full;
}

/* Count distinct caller files of coherent symbols, using recorded names. */
static bool cap_coherent_usage(struct ci_store *st, const struct cap_scan *s,
                               const struct cap_anchor *a, int *out)
{
    static const char sql[] =
        "SELECT refs.ref_file,symbols.name,symbols.def_path,symbols.decl_path,"
        "symbols.kind,symbols.doc,symbols.signature FROM refs JOIN symbols "
        "ON refs.callee_name=symbols.name WHERE refs.ref_file<>?1 AND "
        "(symbols.def_path=?1 OR symbols.decl_path=?1) ORDER BY refs.ref_file";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(ci_store_db(st), sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_bind_text(stmt, 1, a->path, -1, SQLITE_TRANSIENT) == SQLITE_OK;
    uint32_t context = cap_groups(&s->ss, a->path_mask | a->purpose_mask);
    char last[4096] = "";
    int count = 0, rc = SQLITE_ERROR;
    while (ok && (rc = sqlite3_step(stmt)) == SQLITE_ROW) { // raw-sql-ok:codeindex-derived
        const char *path = (const char *)sqlite3_column_text(stmt, 0);
        if (!path || strlen(path) >= sizeof(last)) { ok = false; break; }
        if (strcmp(last, path) && cap_coherent_row(stmt, s, a, context)) {
            memcpy(last, path, strlen(path) + 1);
            count++;
        }
    }
    ok = ok && rc == SQLITE_DONE;
    if (sqlite3_finalize(stmt) != SQLITE_OK) ok = false;
    if (ok) *out = count;
    return ok;
}

static int cap_terms_matched(const struct cap_scan *s,
                             const struct cap_anchor *a)
{
    return cap_popcount(cap_groups(&s->ss,
                        a->name_mask | a->doc_mask | a->purpose_mask |
                        a->path_mask | a->group_mask));
}

/* Directory credit: how many OTHER anchors in this anchor's directory matched
 * the question. A module whose files all light up is a better answer than a
 * lone file that happens to echo a word. Keyed by a directory hash; a rare
 * collision only shares a little credit, it never drops a candidate. */
static uint32_t cap_dir_key(const char *path)
{
    const char *slash = strrchr(path, '/');
    size_t n = slash ? (size_t)(slash - path) : 0;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= (unsigned char)path[i]; h *= 16777619u; }
    return h & (CI_CAP_DIR_SLOTS - 1u);
}

static void cap_dir_credit(struct cap_scan *s)
{
    uint16_t counts[CI_CAP_DIR_SLOTS] = { 0 };
    for (int i = 0; i < s->n; i++)
        if (cap_terms_matched(s, &s->a[i]) > 0) {
            uint16_t *c = &counts[cap_dir_key(s->a[i].path)];
            if (*c < UINT16_MAX) (*c)++;
        }
    for (int i = 0; i < s->n; i++) {
        int c = counts[cap_dir_key(s->a[i].path)];
        s->a[i].dir_peers = c > 0 ? c - 1 : 0;
    }
}

/* File stem: basename minus its extension. */
static void cap_stem_of_path(const char *path, char *out, size_t cap)
{
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    size_t i = 0;
    while (base[i] && base[i] != '.' && i + 1 < cap) { out[i] = base[i]; i++; }
    out[i] = '\0';
}

/* The longest common prefix of the listed symbol names, "" when shorter than
 * three characters. `validates_presence_of` + `validates_range` + … yields
 * "validates_", which is what makes the rendered label a fact about the code
 * rather than a phrase this file invented. */
static void cap_common_prefix(const struct ci_capability *c, char *out,
                              size_t cap)
{
    out[0] = '\0';
    if (c->symbols_listed < 2) return;
    size_t n = strlen(c->symbols[0]);
    for (int i = 1; i < c->symbols_listed; i++) {
        size_t k = 0;
        while (k < n && c->symbols[i][k] &&
               c->symbols[i][k] == c->symbols[0][k]) k++;
        n = k;
    }
    if (n < 3 || n >= cap) return;
    memcpy(out, c->symbols[0], n);
    out[n] = '\0';
}

static void cap_label(struct ci_capability *c)
{
    char stem[128];
    cap_stem_of_path(c->header, stem, sizeof(stem));
    char prefix[128];
    cap_common_prefix(c, prefix, sizeof(prefix));
    if (prefix[0] && c->symbol_count > 0)
        snprintf(c->what, sizeof(c->what), "%s: %s* (%d symbol%s)", stem,
                 prefix, c->symbol_count, c->symbol_count == 1 ? "" : "s");
    else if (c->symbol_count > 0)
        snprintf(c->what, sizeof(c->what), "%s (%d matching symbol%s)", stem,
                 c->symbol_count, c->symbol_count == 1 ? "" : "s");
    else
        snprintf(c->what, sizeof(c->what), "%s", stem);
}

static bool cap_args_ok(struct codeindex *ci, const char *text,
                        struct ci_capability *out, int cap,
                        const struct ci_capability_query *q)
{
    if (!ci || !ci->store || !text || !out || cap <= 0 || !q)
        return false;
    return true;
}

static bool cap_scan_alloc(struct cap_scan *s)
{
    s->cap = CI_CAP_ANCHOR_CAP;
    s->a = zcl_calloc((size_t)s->cap, sizeof(*s->a), "ci_cap_anchors");
    s->slot = zcl_malloc(CI_CAP_SLOTS * sizeof(*s->slot), "ci_cap_slots");
    if (!s->a || !s->slot) {
        free(s->a);
        free(s->slot);
        return false;
    }
    for (size_t i = 0; i < CI_CAP_SLOTS; i++) s->slot[i] = -1;
    return true;
}

static bool cap_scan_run(struct codeindex *ci, struct cap_scan *s,
                         struct ci_capability_query *q)
{
    ci_store_lock(ci->store);
    /* Broad symbol matches must not fill the anchor table before a file with
     * whole-query purpose evidence is admitted. */
    bool ok = cap_scan_files(ci->store, s, q) &&
              cap_scan_symbols(ci->store, s, q, ci->root);
    if (ok) cap_dir_credit(s);
    ci_store_unlock(ci->store);
    free(s->slot);
    s->slot = NULL;
    if (!ok) { free(s->a); return false; }
    q->candidates = s->n;
    q->truncated = s->truncated;
    return true;
}

/* insertion sort into the fixed pool, by score then path */
static void cap_pool_insert(const struct cap_scan *s, int *pool_idx,
                            int *pool_n, int i, int sc)
{
    int at = *pool_n;
    while (at > 0) {
        int prev = pool_idx[at - 1];
        int psc = cap_score(s, &s->a[prev]);
        if (psc > sc ||
            (psc == sc && strcmp(s->a[prev].path, s->a[i].path) < 0))
            break;
        if (at < CI_CAP_RANK_POOL) pool_idx[at] = prev;
        at--;
    }
    if (at < CI_CAP_RANK_POOL) {
        pool_idx[at] = i;
        if (*pool_n < CI_CAP_RANK_POOL) (*pool_n)++;
    }
}

static void cap_admit_pass(const struct cap_scan *s, int need,
                           int *pool_idx, int *pool_n)
{
    for (int i = 0; i < s->n; i++) {
        if (cap_terms_matched(s, &s->a[i]) < need) continue;
        int sc = cap_score(s, &s->a[i]);
        if (sc <= 0) continue;
        cap_pool_insert(s, pool_idx, pool_n, i, sc);
    }
}

static bool cap_pool_has(const int *pool_idx, int pool_n, int idx)
{
    for (int i = 0; i < pool_n; i++)
        if (pool_idx[i] == idx) return true;
    return false;
}

/* A stem this common is a word like "block", not the name of the edit. */
#define CI_CAP_RARE_PATH_MAX 32

/* True when stem b is a better "file named for the question" than best.
 * More of the question matched by that filename wins; a tie prefers the
 * stem that occurs in fewer paths. */
static bool cap_named_better(int b, int best, const int *hits, const int *cover)
{
    if (best < 0) return true;
    if (cover[b] != cover[best]) return cover[b] > cover[best];
    return hits[b] < hits[best];
}

/* The query stem whose filename covers the most of the question, when that
 * stem still occurs in few paths. "amount" may name a file and be rare, but
 * subsidy.c covers block, subsidy and height, so "subsidy" wins. NULL when
 * nothing qualifies. */
static const char *cap_rarest_named(const struct cap_scan *s,
                                    const struct ci_capability_query *q)
{
    int hits[CI_CAPABILITY_TERM_CAP];
    int cover[CI_CAPABILITY_TERM_CAP];
    bool named[CI_CAPABILITY_TERM_CAP];
    int nterms = q->term_count;
    int best = -1;
    if (nterms > CI_CAPABILITY_TERM_CAP) nterms = CI_CAPABILITY_TERM_CAP;
    for (int b = 0; b < nterms; b++) {
        hits[b] = 0;
        cover[b] = 0;
        named[b] = false;
    }
    for (int i = 0; i < s->n; i++) {
        uint32_t covered = cap_groups(&s->ss,
                                      s->a[i].path_mask | s->a[i].stem_mask);
        int matched = cap_terms_matched(s, &s->a[i]);
        for (int b = 0; b < nterms; b++) {
            if (covered & (1u << b)) hits[b]++;
            if (!cap_basename_eq(s->a[i].path, q->stems[b])) continue;
            named[b] = true;
            if (matched > cover[b]) cover[b] = matched;
        }
    }
    for (int b = 0; b < nterms; b++) {
        if (!named[b] || hits[b] > CI_CAP_RARE_PATH_MAX) continue;
        if (cap_named_better(b, best, hits, cover)) best = b;
    }
    return best < 0 ? NULL : q->stems[best];
}

/* The fixed score pool dropped this named file. Keep it by replacing the
 * lowest-scoring occupant that is not itself named for `rare`. */
static void cap_pool_keep_named(const struct cap_scan *s, const char *rare,
                                int *pool_idx, int pool_n, int named_i)
{
    int at = -1;
    int low = 0;
    if (pool_n < CI_CAP_RANK_POOL) return;
    for (int i = 0; i < pool_n; i++) {
        int sc;
        if (cap_basename_eq(s->a[pool_idx[i]].path, rare)) continue;
        sc = cap_score(s, &s->a[pool_idx[i]]);
        if (at < 0 || sc < low ||
            (sc == low && strcmp(s->a[pool_idx[i]].path,
                                 s->a[pool_idx[at]].path) > 0)) {
            at = i;
            low = sc;
        }
    }
    if (at >= 0) pool_idx[at] = named_i;
}

/* Term-count admission drops a file that is literally named for the rare
 * stem when the question also carries words that file does not use. Keep
 * those files when they still match at least half the question. */
static void cap_admit_named(const struct cap_scan *s, const char *rare,
                            int floor_need, int *pool_idx, int *pool_n)
{
    if (!rare || !rare[0]) return;
    for (int i = 0; i < s->n; i++) {
        if (!cap_basename_eq(s->a[i].path, rare)) continue;
        if (cap_terms_matched(s, &s->a[i]) < floor_need) continue;
        if (cap_pool_has(pool_idx, *pool_n, i)) continue;
        int sc = cap_score(s, &s->a[i]);
        if (sc <= 0) continue;
        cap_pool_insert(s, pool_idx, pool_n, i, sc);
        if (!cap_pool_has(pool_idx, *pool_n, i))
            cap_pool_keep_named(s, rare, pool_idx, *pool_n, i);
    }
}

static int cap_admit(const struct cap_scan *s, struct ci_capability_query *q,
                     const char *rare, int *pool_idx)
{
    /* Admission. Every term must be matched. Only if that is empty do we
     * relax one term at a time, down to half the question (rounded up), and
     * then only for a multi-term query: a one-term query that matched nothing
     * has nothing to relax to, and relaxing it would return the whole tree.
     * A relaxed answer is flagged and can never reach high confidence. A
     * spoken-language question carries words no file shares, so n-1 alone
     * answers almost none of them. */
    int floor_need = (q->term_count + 1) / 2;
    int need = q->term_count;
    int pool_n = 0;
    for (; pool_n == 0 && need >= floor_need && need >= 1; need--) {
        if (need < q->term_count) q->relaxed = true;
        cap_admit_pass(s, need, pool_idx, &pool_n);
    }
    /* Only a question that already had to drop a term. An all-term hit
     * keeps the order it had. */
    if (q->relaxed)
        cap_admit_named(s, rare, floor_need, pool_idx, &pool_n);
    return pool_n;
}

static bool cap_fill_candidate(struct codeindex *ci, const struct cap_scan *s,
                               const struct cap_anchor *a,
                               struct ci_capability *c)
{
    ci_cpy(c->header, sizeof(c->header), a->path);
    ci_cpy(c->group, sizeof(c->group), a->group);
    c->symbols_listed = a->syms_listed;
    for (int k = 0; k < a->syms_listed; k++)
        ci_cpy(c->symbols[k], sizeof(c->symbols[k]), a->syms[k]);
    c->symbol_count = a->name_hits;
    c->score = cap_score(s, a);
    c->terms_matched = cap_terms_matched(s, a);
    c->file_stem_terms = cap_popcount(cap_groups(&s->ss, a->stem_mask));
    c->coherent_terms_matched = cap_coherent_terms(s, a);

    struct ci_file f;
    bool found = false;
    if (codeindex_file(ci, c->header, &f, &found) && found)
        ci_cpy(c->purpose, sizeof(c->purpose), f.purpose);

    bool by_name = c->symbol_count > 0;
    ci_cpy(c->count_basis, sizeof(c->count_basis),
           by_name ? CI_CAPABILITY_BASIS_MATCHED
                   : CI_CAPABILITY_BASIS_FILE);
    ci_store_lock(ci->store);
    bool uok = cap_usage(ci->store, &s->ss, c->header, by_name,
                         &c->used_by_files, c->example_caller,
                         sizeof(c->example_caller));
    if (uok && c->coherent_terms_matched == s->ss.base)
        uok = cap_coherent_usage(ci->store, s, a, &c->coherent_used_by_files);
    ci_store_unlock(ci->store);
    if (!uok) return false;
    cap_label(c);
    return true;
}

static bool cap_fill_pool(struct codeindex *ci, struct cap_scan *s,
                          const int *pool_idx, int pool_n,
                          struct ci_capability *pool)
{
    for (int i = 0; i < pool_n; i++) {
        if (!cap_fill_candidate(ci, s, &s->a[pool_idx[i]], &pool[i])) {
            free(s->a);
            return false;
        }
    }
    free(s->a);
    return true;
}

/* <0 when `p` is the file named for `rare` and `k` is not. Two such files
 * put the .c (the edit) ahead of the header. 0 when this key does not
 * decide. */
static int cap_named_cmp(const struct ci_capability *p,
                         const struct ci_capability *k, const char *rare)
{
    bool pn = rare && cap_basename_eq(p->header, rare);
    bool kn = rare && cap_basename_eq(k->header, rare);
    if (pn != kn) return pn ? -1 : 1;
    if (!pn) return 0;
    bool pc = cap_is_c_file(p->header), kc = cap_is_c_file(k->header);
    if (pc != kc) return pc ? -1 : 1;
    return 0;
}

/* Ranking order after usage is known: a file named for the rarest stem,
 * then terms answered, then whether the path or purpose covers the whole
 * question, then how load-bearing the file is, then the cheap score, then
 * path for determinism. Returns <0 when `p` goes first. */
static int cap_order(const struct ci_capability *p,
                     const struct ci_capability *k, const char *rare)
{
    int named = cap_named_cmp(p, k, rare);
    if (named) return named;
    if (p->terms_matched != k->terms_matched)
        return p->terms_matched > k->terms_matched ? -1 : 1;
    bool ps = p->score >= CI_W_WHOLE_COVER, ks = k->score >= CI_W_WHOLE_COVER;
    if (ps != ks) return ps ? -1 : 1;
    int pst = p->file_stem_terms >= 2 ? p->file_stem_terms : 0;
    int kst = k->file_stem_terms >= 2 ? k->file_stem_terms : 0;
    if (pst != kst) return pst > kst ? -1 : 1;
    if (p->used_by_files != k->used_by_files)
        return p->used_by_files > k->used_by_files ? -1 : 1;
    if (p->score != k->score) return p->score > k->score ? -1 : 1;
    return strcmp(p->header, k->header);
}

static void cap_rerank(struct ci_capability *pool, int pool_n, const char *rare)
{
    for (int i = 1; i < pool_n; i++) {
        struct ci_capability key = pool[i];
        int j = i - 1;
        while (j >= 0 && cap_order(&pool[j], &key, rare) > 0) {
            pool[j + 1] = pool[j];
            j--;
        }
        pool[j + 1] = key;
    }
}

int codeindex_capabilities(struct codeindex *ci, const char *text,
                           struct ci_capability *out, int cap,
                           struct ci_capability_query *q)
{
    if (!cap_args_ok(ci, text, out, cap, q))
        LOG_ERR("codeindex", "bad arg to codeindex_capabilities");
    memset(q, 0, sizeof(*q));
    if (cap_terms(text, q) == 0)
        return 0;   /* nothing searchable survived stopword/length filtering */

    struct cap_scan s = { 0 };
    s.ss.base = q->term_count;
    s.ss.term_count = ci_cap_alias_expand(q->stems, q->term_count,
                                          s.ss.stems, s.ss.grp);
    if (!cap_scan_alloc(&s))
        LOG_ERR("codeindex", "alloc capability anchors");
    if (!cap_scan_run(ci, &s, q))
        LOG_ERR("codeindex", "capability scan failed");

    const char *rare = cap_rarest_named(&s, q);
    int pool_idx[CI_CAP_RANK_POOL];
    int pool_n = cap_admit(&s, q, rare, pool_idx);
    if (pool_n == 0) { free(s.a); return 0; }

    /* Materialise the pool, then buy the usage count for it. */
    struct ci_capability pool[CI_CAP_RANK_POOL];
    memset(pool, 0, sizeof(pool));
    if (!cap_fill_pool(ci, &s, pool_idx, pool_n, pool))
        LOG_ERR("codeindex", "capability usage failed");

    cap_rerank(pool, pool_n, q->relaxed ? rare : NULL);
    int n = pool_n < cap ? pool_n : cap;
    for (int i = 0; i < n; i++) out[i] = pool[i];
    return n;
}

/* ── verdict: derived from the emitted records, nothing else ──────────── */

const char *codeindex_capability_confidence(const struct ci_capability *c,
                                            const struct ci_capability_query *q)
{
    if (!c || !q) return "low";
    /* A relaxed search answered a question the caller did not ask, so it can
     * never reach "high" however good the numbers look. */
    if (!q->relaxed && c->coherent_terms_matched >= q->term_count &&
        c->symbol_count > 0 && c->used_by_files >= CI_CONF_HIGH_MIN_USERS &&
        c->coherent_used_by_files >= CI_CONF_HIGH_MIN_USERS)
        return "high";
    if (c->terms_matched >= 1 && c->used_by_files >= CI_CONF_MED_MIN_USERS)
        return "medium";
    return "low";
}

enum ci_capability_verdict codeindex_capability_verdict(
    const struct ci_capability *caps, int n,
    const struct ci_capability_query *q)
{
    if (!caps || n <= 0 || !q) return CI_CAPABILITY_NOT_FOUND;
    const char *conf = codeindex_capability_confidence(&caps[0], q);
    if (strcmp(conf, "high") == 0) return CI_CAPABILITY_ALREADY_EXISTS;
    if (strcmp(conf, "medium") == 0) return CI_CAPABILITY_PARTIAL;
    /* Something ranked, but nothing uses it and/or it answered part of the
     * question. Reporting that as an answer is the failure this whole query
     * exists to prevent, so it is NOT FOUND — the candidates still ship, and
     * the caller can look at them and decide. */
    return CI_CAPABILITY_NOT_FOUND;
}

const char *codeindex_capability_verdict_label(enum ci_capability_verdict v)
{
    switch (v) {
    case CI_CAPABILITY_ALREADY_EXISTS: return "ALREADY EXISTS";
    case CI_CAPABILITY_PARTIAL:        return "PARTIAL";
    case CI_CAPABILITY_NOT_FOUND:      break;
    }
    return "NOT FOUND";
}
