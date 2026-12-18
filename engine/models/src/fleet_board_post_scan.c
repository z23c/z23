/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Fleet board store: the whole-table scans that page or enumerate rows rather
 * than find one — the FLEET-scope page the paired pull serves, the bare lines
 * under one fleet agent, and the list of keys this node is storing posts from.
 * See models/fleet_board_post.h. Rows are read through the shared row reader below,
 * so every row handed on here verified again first; the bare
 * lines are the one exception, and their caller reads a row by id to act on it.
 *
 * ar-validate-skip:read-only-scans — this file never writes a row; every
 * write, and its validation, is in fleet_board_post.c. */

#include "models/fleet_board_post.h"
#include "models/fleet_board_post_internal.h"

#include "base/safe_alloc.h"
#include "models/activerecord.h"
#include "models/query_builder.h"
#include "models/model_fields.h"
#include "models/def/fleet_board_post_fields.def"
#include "util/log_macros.h"
#include "util/ar_step_readonly.h"

#include <stdlib.h>
#include <string.h>

/* The stored projection and the row reader are BOTH derived from the one
 * field list, so the query builder's column order and the read indices
 * cannot drift apart. */
#define FB_QB_COLUMN(kind, col, member, extra) \
    ZCL_MF_CAT(QB_C_fleet_board_posts_, col),
static const enum qb_column k_board_cols[] = {
    ZCL_MODEL_EXPAND(FB_QB_COLUMN, FLEET_BOARD_POST_FIELDS)
};
#define BOARD_NCOLS (sizeof(k_board_cols) / sizeof(k_board_cols[0]))

ZCL_MODEL_READ_ROW_FN(board_read_row, struct db_fleet_board_post,
                      FLEET_BOARD_POST_FIELDS)

static bool board_read_pq_signature(sqlite3_stmt *s, struct fleet_board_post *post)
{
    const int col = (int)BOARD_NCOLS;
    if (sqlite3_column_count(s) == col || sqlite3_column_type(s, col) == SQLITE_NULL)
        return true;
    if (sqlite3_column_type(s, col) != SQLITE_BLOB ||
        sqlite3_column_bytes(s, col) != FLEET_BOARD_PQ_SIG_BYTES)
        return false;
    const void *sig = sqlite3_column_blob(s, col);
    if (!sig)
        return false;
    memcpy(post->pq_signature, sig, sizeof(post->pq_signature));
    post->pq_signature_len = sizeof(post->pq_signature);
    return post->scope == FLEET_BOARD_SCOPE_PUBLIC;
}

bool fleet_board_row_read(sqlite3_stmt *s, struct db_fleet_board_post *out)
{
    board_read_row(out, s);
    /* text_len is the exact SIGNED byte count, so it is re-derived from the
     * bytes that came back rather than stored a second time and trusted. */
    out->post.text_len = (uint32_t)strlen(out->post.text);

    /* Stored bytes remain inert until both their canonical id and signature
     * verify again. A corrupted row is logged, zeroed, and refused to every
     * read caller. */
    enum fleet_board_result verified = board_read_pq_signature(s, &out->post)
        ? fleet_board_post_verify(&out->post) : FLEET_BOARD_ERR_SIGNATURE;
    if (verified != FLEET_BOARD_OK) {
        LOG_WARN("fleet.board",
                 "stored post seq=%lld failed read verification: %s",
                 (long long)out->seq, fleet_board_result_string(verified));
        /* The arrival number is this node's own bookkeeping, not post
         * content: kept so a page walk can step past the row. */
        int64_t arrival = out->arrival;
        memset(out, 0, sizeof(*out));
        out->arrival = arrival;
        return false;
    }
    return true;
}

void fleet_board_select_row(struct qb *q, const struct node_db *ndb)
{
    qb_select(q, QB_T_fleet_board_posts);
    qb_select_columns(q, k_board_cols, BOARD_NCOLS);
    if (ndb->board_pq_storage)
        qb_select_column(q, QB_C_fleet_board_posts_pq_signature);
}

enum qb_column fleet_board_stored_bytes_column(const struct node_db *ndb)
{
    return ndb->board_pq_storage ? QB_C_fleet_board_posts_stored_bytes
                                : QB_C_fleet_board_posts_body_bytes;
}

/* Step the prepared page, handing each verified row to `visit`. A row that
 * no longer verifies is logged by fleet_board_row_read and consumed without
 * being handed on — it will never verify later, and it must not wedge every row
 * behind it. Returns the rows visited, or -1 when the read itself failed;
 * `*scanned` ends at the last row consumed. */
static int board_fleet_page_walk(struct node_db *ndb, sqlite3_stmt *s,
                                 struct db_fleet_board_post *row,
                                 db_fleet_board_row_visit visit, void *ctx,
                                 int64_t *scanned)
{
    int visited = 0;
    while (AR_STEP_ROW(s)) {
        if (fleet_board_row_read(s, row)) {
            if (!visit(row, ctx))
                return visited;
            visited++;
        }
        *scanned = row->arrival;
    }
    if (sqlite3_reset(s) == SQLITE_OK)
        return visited;
    LOG_WARN("fleet.board", "Could not load the shared board posts. Try loading them again: %s",
             sqlite3_errmsg(ndb->db));
    return -1;
}

int db_fleet_board_fleet_after(struct node_db *ndb, int64_t now,
                               int64_t after_arrival, unsigned limit,
                               db_fleet_board_row_visit visit, void *ctx,
                               int64_t *scanned_out)
{
    if (!ndb || !ndb->open || !visit || !scanned_out || after_arrival < 0 ||
        limit == 0)
        return -1;
    *scanned_out = after_arrival;
    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_where_int(&q, QB_C_fleet_board_posts_arrival, QB_GT, after_arrival);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ,
                 FLEET_BOARD_SCOPE_FLEET);
    fleet_board_where_discoverable(&q, now);
    qb_order_by(&q, QB_C_fleet_board_posts_arrival, QB_ASC);
    qb_limit(&q, (int64_t)limit);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "fleet page prepare failed: %s", qb_error(&q));
        return -1;
    }
    /* One row at a time on the heap: a wiki-sized row does not belong on
     * whatever thread stack a stream callback happens to run on. */
    struct db_fleet_board_post *row =
        zcl_calloc(1, sizeof(*row), "fleet_board.fleet_page");
    int64_t scanned = after_arrival;
    int visited = row ? board_fleet_page_walk(ndb, s, row, visit, ctx,
                                              &scanned)
                      : -1;
    sqlite3_finalize(s);
    free(row);
    if (visited >= 0)
        *scanned_out = scanned;
    return visited;
}

bool db_fleet_board_fleet_newest_of_agent(struct node_db *ndb, int64_t now,
                                          const char *agent,
                                          struct db_fleet_board_post *out)
{
    if (!ndb || !ndb->open || !agent || !out)
        return false;
    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_where_text(&q, QB_C_fleet_board_posts_agent, QB_EQ, agent);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ,
                 FLEET_BOARD_SCOPE_FLEET);
    fleet_board_where_discoverable(&q, now);
    qb_order_by(&q, QB_C_fleet_board_posts_arrival, QB_DESC);
    qb_limit(&q, 1);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "fleet newest row prepare failed: %s",
                 qb_error(&q));
        return false;
    }
    bool found = AR_STEP_ROW(s) && fleet_board_row_read(s, out);
    sqlite3_finalize(s);
    return found;
}

bool db_fleet_board_fleet_lines(struct node_db *ndb, int64_t now,
                                const char *agent,
                                db_fleet_board_line_visit visit, void *ctx)
{
    if (!ndb || !ndb->open || !agent || !visit)
        return false;
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    qb_select_column(&q, QB_C_fleet_board_posts_id);
    qb_select_column(&q, QB_C_fleet_board_posts_text);
    qb_where_text(&q, QB_C_fleet_board_posts_agent, QB_EQ, agent);
    qb_where_int(&q, QB_C_fleet_board_posts_kind, QB_EQ, FLEET_BOARD_KIND_NOTE);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ,
                 FLEET_BOARD_SCOPE_FLEET);
    fleet_board_where_discoverable(&q, now);
    qb_order_by(&q, QB_C_fleet_board_posts_arrival, QB_DESC);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "fleet lines prepare failed: %s", qb_error(&q));
        return false;
    }
    bool whole = true;
    while (AR_STEP_ROW(s)) {
        const void *id = sqlite3_column_blob(s, 0);
        const unsigned char *text = sqlite3_column_text(s, 1);
        if (!id || sqlite3_column_bytes(s, 0) != 32 || !text) {
            whole = false; /* a row this read cannot tell apart */
            continue;
        }
        if (!visit(id, (const char *)text, (size_t)sqlite3_column_bytes(s, 1),
                   ctx))
            break;
    }
    return sqlite3_finalize(s) == SQLITE_OK && whole;
}

bool db_fleet_board_copy_near(struct node_db *ndb,
                              const struct fleet_board_post *post, int64_t gap,
                              bool *near_out)
{
    if (near_out)
        *near_out = false;
    if (!ndb || !ndb->open || !post || !near_out || gap <= 0)
        return false;
    if (post->created_at > (uint64_t)(INT64_MAX - gap))
        return true; /* no row is dated out there; the time check refuses it */
    const int64_t created = (int64_t)post->created_at;
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    qb_select_count_star(&q);
    qb_where_blob(&q, QB_C_fleet_board_posts_host_pubkey, QB_EQ,
                  post->host_pubkey, 32);
    qb_where_text(&q, QB_C_fleet_board_posts_agent, QB_EQ, post->agent);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ, post->scope);
    qb_where_int(&q, QB_C_fleet_board_posts_kind, QB_EQ, post->kind);
    qb_where_text(&q, QB_C_fleet_board_posts_text, QB_EQ, post->text);
    qb_where_int(&q, QB_C_fleet_board_posts_created_at, QB_GT, created - gap);
    qb_where_int(&q, QB_C_fleet_board_posts_created_at, QB_LT, created + gap);
    int64_t held = 0;
    if (!fleet_board_aggregate_checked(ndb, &q, &held)) {
        LOG_WARN("fleet.board", "copy count failed");
        return false;
    }
    *near_out = held > 0;
    return true;
}

/* ── who this node has been storing posts from ───────────────────────── */

/* Only rows that passed the role gate at ingest count here: fleet and
 * legacy scope. A public post is stored with no role check (anyone may
 * post in a public room), so it never earns a role, not even through
 * grandfathering at boot. Reported by CesareFI (Kimi review), 2026-10-24. */

/* One stored post by `key` that still verifies here. The whole list below
 * is built from a column read, which is fast; this is the signature check
 * that keeps a corrupted or hand-edited row from putting a key on it. */
static bool board_host_verifies(struct node_db *ndb, const uint8_t key[32])
{
    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_where_blob(&q, QB_C_fleet_board_posts_host_pubkey, QB_EQ, key, 32);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_NE,
                 FLEET_BOARD_SCOPE_PUBLIC);
    qb_order_by(&q, QB_C_fleet_board_posts_seq, QB_DESC);
    qb_limit(&q, 1);
    sqlite3_stmt *s = NULL;
    bool ok = false;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board",
                 "host verification query could not be prepared: %s",
                 sqlite3_errmsg(ndb->db));
        return false;
    }
    if (AR_STEP_ROW(s)) {
        struct db_fleet_board_post row;
        memset(&row, 0, sizeof(row));
        ok = fleet_board_row_read(s, &row);
    }
    sqlite3_finalize(s);
    return ok;
}

static bool board_host_seen(const uint8_t (*seen)[32], size_t count,
                            const uint8_t *key)
{
    for (size_t i = 0; i < count; i++)
        if (memcmp(seen[i], key, 32) == 0)
            return true;
    return false;
}

/* Newest first, one column, no signature work. A read that stops early
 * (end of table, or a read error) yields FEWER keys, never more, so the
 * caller's decision stays on the refusing side of any failure. */
static size_t board_collect_hosts(struct node_db *ndb, uint8_t (*out)[32],
                                  size_t max, bool *truncated)
{
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    qb_select_column(&q, QB_C_fleet_board_posts_host_pubkey);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_NE,
                 FLEET_BOARD_SCOPE_PUBLIC);
    qb_order_by(&q, QB_C_fleet_board_posts_seq, QB_DESC);
    sqlite3_stmt *s = NULL;
    size_t count = 0;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "host scan could not be prepared: %s",
                 sqlite3_errmsg(ndb->db));
        return 0;
    }
    while (AR_STEP_ROW(s)) {
        const uint8_t *blob = sqlite3_column_blob(s, 0);
        if (!blob || sqlite3_column_bytes(s, 0) != 32 ||
            board_host_seen(out, count, blob))
            continue;
        /* One distinct key more than fits is the whole point of the
         * flag: the caller must be able to say the list is short. */
        if (count >= max) {
            *truncated = true;
            break;
        }
        memcpy(out[count++], blob, 32);
    }
    sqlite3_finalize(s);
    return count;
}

int db_fleet_board_distinct_hosts(struct node_db *ndb, uint8_t (*out)[32],
                                  size_t max, bool *truncated)
{
    if (truncated)
        *truncated = false;
    if (!ndb || !ndb->open || !out || max == 0)
        return -1;
    if (max > FLEET_BOARD_HOST_LIST_MAX)
        max = FLEET_BOARD_HOST_LIST_MAX;
    bool over = false;
    size_t count = board_collect_hosts(ndb, out, max, &over);
    if (truncated)
        *truncated = over;
    size_t kept = 0;
    for (size_t i = 0; i < count; i++) {
        if (!board_host_verifies(ndb, out[i]))
            continue;
        if (kept != i)
            memcpy(out[kept], out[i], 32);
        kept++;
    }
    return (int)kept;
}

static int board_page_read(sqlite3_stmt *s, struct db_fleet_board_post *out,
                           size_t max, bool *clean, bool *has_more)
{
    int count = 0;
    enum zcl_step step;
    while ((step = ar_step_checked(s, "fleet.board list page", NULL)) == ZCL_STEP_ROW) {
        struct db_fleet_board_post row;
        memset(&row, 0, sizeof(row));
        if (!fleet_board_row_read(s, &row)) *clean = false;
        else if ((size_t)count < max) out[count++] = row;
        else if (has_more) *has_more = true;
    }
    if (step == ZCL_STEP_ERROR) *clean = false;
    return count;
}

int db_fleet_board_list_page(struct node_db *ndb,
                                const struct fleet_board_filter *filter,
                                int64_t now, struct db_fleet_board_post *out,
                                size_t max, bool *complete, bool *has_more)
{
    bool clean = true;
    if (complete)
        *complete = false;
    if (has_more)
        *has_more = false;
    if (!ndb || !ndb->open || !out || max == 0)
        return 0;
    if (max > FLEET_BOARD_LIST_MAX)
        max = FLEET_BOARD_LIST_MAX;
    struct qb q, sub;
    fleet_board_select_row(&q, ndb);
    board_apply_filter(&q, filter, now, &sub);
    if (filter && filter->after_set) {
        qb_order_by(&q, QB_C_fleet_board_posts_arrival, QB_ASC);
    } else {
        qb_order_by(&q, QB_C_fleet_board_posts_created_at, QB_DESC);
        qb_order_by(&q, QB_C_fleet_board_posts_id, QB_DESC);
    }
    qb_limit(&q, (int64_t)max + (has_more ? 1 : 0));
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s))
        return 0;
    int count = board_page_read(s, out, max, &clean, has_more);
    clean = sqlite3_finalize(s) == SQLITE_OK && clean; /* last step's error */
    if (complete)
        *complete = clean;
    return count;
}

int db_fleet_board_list_checked(struct node_db *ndb,
                                const struct fleet_board_filter *filter,
                                int64_t now, struct db_fleet_board_post *out,
                                size_t max, bool *complete)
{
    return db_fleet_board_list_page(ndb, filter, now, out, max, complete, NULL);
}

bool db_fleet_board_head_arrival(struct node_db *ndb, int64_t *head_out)
{
    if (head_out)
        *head_out = 0;
    if (!ndb || !ndb->open || !head_out)
        return false;
    struct qb q;
    qb_select(&q, QB_T_fleet_board_posts);
    qb_select_agg(&q, QB_MAX, QB_C_fleet_board_posts_arrival, true);
    int64_t head = 0;
    if (!fleet_board_aggregate_checked(ndb, &q, &head)) {
        LOG_WARN("fleet.board", "arrival head aggregate failed");
        return false;
    }
    *head_out = head;
    return true;
}

/* Leave out one room. A legacy (scope 0) row reads as the default room, so
 * excluding the default must drop those rows too. */
static void board_apply_exclude_room(struct qb *q, const char *room)
{
    if (!room[0])
        return;
    qb_where_text(q, QB_C_fleet_board_posts_room, QB_NE, room);
    if (strcmp(room, FLEET_BOARD_ROOM_DEFAULT) == 0)
        qb_where_int(q, QB_C_fleet_board_posts_scope, QB_NE,
                     FLEET_BOARD_SCOPE_LEGACY_PUBLIC);
}

void board_apply_filter_more(struct qb *q, const struct fleet_board_filter *filter)
{
    if (filter->ref_set)
        qb_where_blob(q, QB_C_fleet_board_posts_ref, QB_EQ, filter->ref, 32);
    if (filter->exclude_kind)
        qb_where_int(q, QB_C_fleet_board_posts_kind, QB_NE,
                     filter->exclude_kind);
    if (filter->exclude_agent[0])
        qb_where_text(q, QB_C_fleet_board_posts_agent, QB_NE,
                      filter->exclude_agent);
    /* Keyset bounds on the local arrival number: the forward walk and the
     * snapshot ceiling. */
    if (filter->after_set)
        qb_where_int(q, QB_C_fleet_board_posts_arrival, QB_GT,
                     filter->after_arrival);
    if (filter->max_arrival > 0)
        qb_where_int(q, QB_C_fleet_board_posts_arrival, QB_LE,
                     filter->max_arrival);
    board_apply_exclude_room(q, filter->exclude_room);
}

static int fb_hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

/* Parse 8..64 ASCII hex chars into inclusive 32-byte primary-key bounds. */
static bool fb_prefix_bounds(const char *hex, uint8_t lo[32], uint8_t hi[32],
                             size_t *hex_len_out)
{
    if (!hex)
        return false;
    size_t len = strlen(hex);
    if (len < 8 || len > 64)
        return false;
    memset(lo, 0x00, 32);
    memset(hi, 0xFF, 32);
    for (size_t i = 0; i < len; i++) {
        int nib = fb_hex_nibble(hex[i]);
        if (nib < 0)
            return false;
        size_t byte_idx = i / 2;
        if ((i & 1u) == 0) {
            lo[byte_idx] = (uint8_t)(nib << 4);
            hi[byte_idx] = (uint8_t)((nib << 4) | 0x0Fu);
        } else {
            lo[byte_idx] = (uint8_t)((lo[byte_idx] & 0xF0u) | (uint8_t)nib);
            hi[byte_idx] = lo[byte_idx];
        }
    }
    *hex_len_out = len;
    return true;
}

static enum fleet_board_prefix_status fb_prefix_exact(
    struct node_db *ndb, const uint8_t id[32], struct db_fleet_board_post *out,
    uint8_t matches_out[][32], size_t matches_cap, size_t *match_count_out)
{
    enum fleet_board_lookup_status st =
        db_fleet_board_post_lookup_checked(ndb, id, out);
    if (st == FLEET_BOARD_LOOKUP_ERROR)
        return FLEET_BOARD_PREFIX_UNREADABLE;
    if (st == FLEET_BOARD_LOOKUP_ABSENT)
        return FLEET_BOARD_PREFIX_NOT_FOUND;
    if (matches_out && matches_cap > 0)
        memcpy(matches_out[0], out->post.id, 32);
    if (match_count_out)
        *match_count_out = 1;
    return FLEET_BOARD_PREFIX_FOUND;
}

static enum fleet_board_prefix_status fb_prefix_finish(
    bool clean, size_t seen, struct db_fleet_board_post *out,
    size_t *match_count_out)
{
    if (!clean) {
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_PREFIX_UNREADABLE;
    }
    if (seen == 0) {
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_PREFIX_NOT_FOUND;
    }
    if (seen == 1) {
        if (match_count_out)
            *match_count_out = 1;
        return FLEET_BOARD_PREFIX_FOUND;
    }
    memset(out, 0, sizeof(*out));
    return FLEET_BOARD_PREFIX_AMBIGUOUS;
}

static enum fleet_board_prefix_status fb_prefix_scan(
    struct node_db *ndb, const uint8_t lo[32], const uint8_t hi[32],
    struct db_fleet_board_post *out, uint8_t matches_out[][32], size_t cap,
    size_t *match_count_out)
{
    size_t limit = (cap >= 2 ? cap : 2) + 1;
    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_where_blob(&q, QB_C_fleet_board_posts_id, QB_GE, lo, 32);
    qb_where_blob(&q, QB_C_fleet_board_posts_id, QB_LE, hi, 32);
    qb_order_by(&q, QB_C_fleet_board_posts_id, QB_ASC);
    qb_limit(&q, (int64_t)limit);

    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "prefix lookup prepare failed: %s",
                 qb_error(&q));
        return FLEET_BOARD_PREFIX_UNREADABLE;
    }

    size_t seen = 0;
    size_t recorded = 0;
    bool clean = true;
    struct db_fleet_board_post row;
    enum zcl_step step;
    while ((step = ar_step_checked(s, "fleet.board prefix lookup", NULL)) ==
           ZCL_STEP_ROW) {
        if (!fleet_board_row_read(s, &row)) {
            clean = false;
            break;
        }
        if (seen == 0)
            *out = row;
        if (matches_out && recorded < cap) {
            memcpy(matches_out[recorded], row.post.id, 32);
            recorded++;
        }
        seen++;
    }
    if (step == ZCL_STEP_ERROR || sqlite3_finalize(s) != SQLITE_OK)
        clean = false;
    if (match_count_out && clean && seen > 1)
        *match_count_out = recorded;
    return fb_prefix_finish(clean, seen, out, match_count_out);
}

enum fleet_board_prefix_status db_fleet_board_post_find_prefix(
    struct node_db *ndb, const char *prefix_hex,
    struct db_fleet_board_post *out,
    uint8_t matches_out[][32], size_t matches_cap,
    size_t *match_count_out)
{
    if (match_count_out)
        *match_count_out = 0;
    if (!out)
        return FLEET_BOARD_PREFIX_UNREADABLE;
    memset(out, 0, sizeof(*out));

    uint8_t lo[32], hi[32];
    size_t hex_len = 0;
    if (!fb_prefix_bounds(prefix_hex, lo, hi, &hex_len))
        return FLEET_BOARD_PREFIX_INVALID;
    if (!ndb || !ndb->open)
        return FLEET_BOARD_PREFIX_UNREADABLE;
    if (hex_len == 64)
        return fb_prefix_exact(ndb, lo, out, matches_out, matches_cap,
                               match_count_out);

    size_t cap = matches_cap > 16 ? 16 : matches_cap;
    return fb_prefix_scan(ndb, lo, hi, out, matches_out, cap, match_count_out);
}

enum fleet_board_chain_check db_fleet_board_chain_check(
    struct node_db *ndb, int64_t *checked_out)
{
    return db_fleet_board_chain_check_quota(ndb, checked_out, NULL, 0, NULL);
}

/* Mirror board_key_counts and board_where_reclaimable during the existing
 * verification walk. Expired rows still consume both budgets until removed. */
static void board_note_usage(struct fleet_board_note_quota *usage,
                             const struct db_fleet_board_post *row,
                             const uint8_t host[32], int64_t now)
{
    if (row->post.scope != FLEET_BOARD_SCOPE_FLEET ||
        row->post.kind == FLEET_BOARD_KIND_WIKI ||
        memcmp(row->post.host_pubkey, host, 32) != 0)
        return;
    const int64_t window = FLEET_BOARD_PUBLIC_QUOTA_WINDOW_SECONDS;
    if (now < window || row->received_at > now - window)
        usage->window_posts++;
    int64_t eligible = row->received_at > INT64_MAX - window
        ? INT64_MAX : row->received_at + window;
    if (eligible < row->expires_at) eligible = row->expires_at;
    if (!usage->resident_posts || eligible < usage->earliest_reclaim_at)
        usage->earliest_reclaim_at = eligible;
    if (eligible <= now && row->received_at <= INT64_MAX - window)
        usage->reclaimable_posts++;
    usage->resident_posts++;
}

static enum fleet_board_chain_check board_check_link(sqlite3_stmt *s,
    struct db_fleet_board_post *row, uint8_t expect_prev[32])
{
    uint8_t want[32];
    memset(row, 0, sizeof(*row));
    if (!fleet_board_row_read(s, row))
        return FLEET_BOARD_CHAIN_INVALID_ROW;
    fleet_board_chain_step(row->chain_prev, row->post.id, want);
    if (memcmp(row->chain_prev, expect_prev, 32) != 0 ||
        memcmp(want, row->chain_hash, 32) != 0)
        return FLEET_BOARD_CHAIN_LINK_MISMATCH;
    memcpy(expect_prev, row->chain_hash, 32);
    return FLEET_BOARD_CHAIN_OK;
}

static sqlite3_stmt *board_chain_rows(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return NULL;
    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_order_by(&q, QB_C_fleet_board_posts_seq, QB_ASC);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "chain verify could not read the ledger: %s", qb_error(&q));
        return NULL;
    }
    return s;
}

enum fleet_board_chain_check db_fleet_board_chain_check_quota(
    struct node_db *ndb, int64_t *checked_out, const uint8_t host[32],
    int64_t now, struct fleet_board_note_quota *quota)
{
    struct fleet_board_note_quota usage = {0};
    if (quota) *quota = usage;
    if (checked_out)
        *checked_out = 0;
    sqlite3_stmt *s = board_chain_rows(ndb);
    if (!s)
        return FLEET_BOARD_CHAIN_READ_FAILED;
    uint8_t expect_prev[32] = {0};
    enum fleet_board_chain_check result = FLEET_BOARD_CHAIN_OK;
    enum zcl_step step;
    int64_t checked = 0;
    while ((step = ar_step_checked(s, "fleet.board chain verify", NULL)) == ZCL_STEP_ROW) {
        struct db_fleet_board_post row;
        result = board_check_link(s, &row, expect_prev);
        if (result != FLEET_BOARD_CHAIN_OK) break;
        if (quota && host) board_note_usage(&usage, &row, host, now);
        checked++;
    }
    if (step == ZCL_STEP_ERROR)
        result = FLEET_BOARD_CHAIN_READ_FAILED;
    if (sqlite3_finalize(s) != SQLITE_OK && result == FLEET_BOARD_CHAIN_OK) {
        LOG_WARN("fleet.board", "chain verify could not finish reading the ledger");
        result = FLEET_BOARD_CHAIN_READ_FAILED;
    }
    if (checked_out)
        *checked_out = checked;
    if (quota && result == FLEET_BOARD_CHAIN_OK) *quota = usage;
    return result;
}

bool db_fleet_board_chain_verify(struct node_db *ndb, int64_t *checked_out)
{
    return db_fleet_board_chain_check(ndb, checked_out) == FLEET_BOARD_CHAIN_OK;
}

static bool board_read_nonneg_ints(sqlite3_stmt *s, int64_t *tmp, int nvals)
{
    if (sqlite3_column_count(s) != nvals)
        return false;
    for (int i = 0; i < nvals; i++) {
        if (sqlite3_column_type(s, i) != SQLITE_INTEGER)
            return false;
        tmp[i] = sqlite3_column_int64(s, i);
        if (tmp[i] < 0)
            return false;
    }
    return true;
}

bool fleet_board_aggregates_checked_n(struct node_db *ndb, struct qb *q,
                                      int64_t *vals, int nvals)
{
    sqlite3_stmt *s = NULL;
    if (!ndb || !q || !vals || nvals <= 0 || nvals > 4) {
        LOG_WARN("fleet.board", "quota aggregate called with invalid target");
        return false;
    }
    if (!QB_PREPARE(ndb, q, s)) {
        LOG_WARN("fleet.board", "quota aggregate prepare failed: %s",
                 qb_error(q));
        return false;
    }
    int64_t tmp[4] = {0};
    bool ok = ar_step_checked(s, "fleet board quota aggregate", NULL) ==
                  ZCL_STEP_ROW &&
              board_read_nonneg_ints(s, tmp, nvals) &&
              ar_step_checked(s, "fleet board quota aggregate", NULL) ==
                  ZCL_STEP_DONE;
    if (sqlite3_finalize(s) != SQLITE_OK)
        ok = false;
    if (!ok) {
        LOG_WARN("fleet.board", "quota aggregate did not finish cleanly");
        return false;
    }
    for (int i = 0; i < nvals; i++)
        vals[i] = tmp[i];
    return true;
}

static bool board_presence_victim_older(const struct fleet_board_post *cand,
                                        const struct fleet_board_post *incoming)
{
    if (cand->created_at < incoming->created_at)
        return true;
    return cand->created_at == incoming->created_at &&
           memcmp(cand->id, incoming->id, 32) < 0;
}

bool fleet_board_presence_find_victim(struct node_db *ndb,
                                      const struct fleet_board_post *post,
                                      const char *role, int64_t now,
                                      uint8_t victim[32])
{
    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_where_blob(&q, QB_C_fleet_board_posts_host_pubkey, QB_EQ,
                  post->host_pubkey, 32);
    qb_where_int(&q, QB_C_fleet_board_posts_scope, QB_EQ,
                 FLEET_BOARD_SCOPE_FLEET);
    qb_where_int(&q, QB_C_fleet_board_posts_kind, QB_EQ, FLEET_BOARD_KIND_NOTE);
    qb_where_int(&q, QB_C_fleet_board_posts_ttl, QB_LE,
                 FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX);
    qb_where_int(&q, QB_C_fleet_board_posts_received_at, QB_LE,
                 now - (int64_t)FLEET_BOARD_PUBLIC_QUOTA_WINDOW_SECONDS);
    qb_order_by(&q, QB_C_fleet_board_posts_created_at, QB_ASC);
    qb_order_by(&q, QB_C_fleet_board_posts_id, QB_ASC);
    qb_limit(&q, FLEET_BOARD_FLEET_EPHEMERAL_STORED_MAX + 1);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "presence victim scan prepare failed: %s",
                 qb_error(&q));
        return false;
    }
    struct db_fleet_board_post *row =
        zcl_calloc(1, sizeof(*row), "fleet_board.presence_victim");
    bool found = false;
    bool healthy = row != NULL;
    while (healthy && !found) {
        enum zcl_step st = ar_step_checked(s, "fleet.board presence victim", NULL);
        if (st == ZCL_STEP_DONE)
            break;
        if (st != ZCL_STEP_ROW) {
            healthy = false;
            break;
        }
        char cand_role[FLEET_BOARD_AGENT_MAX + 1];
        if (!fleet_board_row_read(s, row))
            continue;
        if (!fleet_board_post_presence_role(&row->post, cand_role) ||
            strcmp(cand_role, role) != 0)
            continue;
        if (!board_presence_victim_older(&row->post, post))
            continue;
        memcpy(victim, row->post.id, 32);
        found = true;
    }
    if (sqlite3_finalize(s) != SQLITE_OK)
        healthy = false;
    free(row);
    return healthy && found;
}
