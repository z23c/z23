/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Fleet board store: the inbox scan and the arrival generation. See
 * models/fleet_board_inbox.h. The candidate predicate runs in SQL, walking the
 * arrival index from the cursor, so a call re-verifies only rows that can
 * concern the reader. Its two subqueries (the reader's own post ids by
 * agent, the fleet mail notes by receipt) have no index of their own and
 * scan the bounded table (FLEET_BOARD_STORE_MAX_POSTS rows).
 *
 * ar-validate-skip:read-only-scans — this file never writes a row; every
 * write, and its validation, is in fleet_board_post.c. */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "models/fleet_board_inbox.h"
#include "models/fleet_board_post_internal.h"

#include "base/safe_alloc.h"
#include "models/activerecord.h"
#include "models/query_builder.h"
#include "platform/time_compat.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static _Atomic uint64_t s_board_arrival_gen;
static zcl_mutex_t s_arrival_mu;
static zcl_cond_t s_arrival_cond;
static zcl_once_t s_arrival_once = ZCL_ONCE_INIT;
#if !defined(_WIN32) && !defined(__APPLE__)
static bool s_arrival_monotonic;
#endif
static unsigned s_arrival_waiters;

static void arrival_sync_init(void)
{
    zcl_mutex_init(&s_arrival_mu);
#if !defined(_WIN32) && !defined(__APPLE__)
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) == 0) {
        s_arrival_monotonic =
            pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
            pthread_cond_init(&s_arrival_cond, &attr) == 0;
        pthread_condattr_destroy(&attr);
    }
    if (!s_arrival_monotonic)
        zcl_cond_init(&s_arrival_cond);
#else
    zcl_cond_init(&s_arrival_cond);
#endif
}

static void arrival_lock(void)
{
    (void)zcl_once_call(&s_arrival_once, arrival_sync_init);
    zcl_mutex_lock(&s_arrival_mu);
}

void fleet_board_arrival_bump(void)
{
    arrival_lock();
    atomic_fetch_add_explicit(&s_board_arrival_gen, 1, memory_order_release);
    if (s_arrival_waiters > 0)
        zcl_cond_broadcast(&s_arrival_cond);
    zcl_mutex_unlock(&s_arrival_mu);
}

void db_fleet_board_arrival_wake(void)
{
    arrival_lock();
    if (s_arrival_waiters > 0)
        zcl_cond_broadcast(&s_arrival_cond);
    zcl_mutex_unlock(&s_arrival_mu);
}

uint64_t db_fleet_board_arrival_generation(void)
{
    return atomic_load_explicit(&s_board_arrival_gen, memory_order_acquire);
}

static void arrival_timedwait_locked(int64_t wait_ms)
{
    const int64_t max_wait_ms = (int64_t)(UINT32_MAX - 1u);
    if (wait_ms > max_wait_ms)
        wait_ms = max_wait_ms;
#if defined(_WIN32)
    (void)SleepConditionVariableCS(&s_arrival_cond, &s_arrival_mu,
                                   (DWORD)wait_ms);
#elif defined(__APPLE__)
    struct timespec rel = {
        .tv_sec = (time_t)(wait_ms / 1000),
        .tv_nsec = (long)((wait_ms % 1000) * 1000000L),
    };
    (void)pthread_cond_timedwait_relative_np(&s_arrival_cond, &s_arrival_mu,
                                             &rel);
#else
    struct timespec dl;
    int rc = s_arrival_monotonic ? platform_time_monotonic_timespec(&dl)
                                 : platform_time_realtime_timespec(&dl);
    if (rc != 0)
        return;
    int64_t add_sec = wait_ms / 1000;
    int64_t add_ns = (wait_ms % 1000) * INT64_C(1000000);
    int64_t total_ns = (int64_t)dl.tv_nsec + add_ns;
    dl.tv_sec += (time_t)add_sec + (time_t)(total_ns / INT64_C(1000000000));
    dl.tv_nsec = (long)(total_ns % INT64_C(1000000000));
    (void)pthread_cond_timedwait(&s_arrival_cond, &s_arrival_mu, &dl);
#endif
}

bool db_fleet_board_arrival_wait_ms(uint64_t seen, int64_t wait_ms)
{
    if (db_fleet_board_arrival_generation() != seen)
        return true;
    if (wait_ms <= 0)
        return false;
    arrival_lock();
    bool moved = atomic_load_explicit(&s_board_arrival_gen,
                                      memory_order_acquire) != seen;
    if (!moved) {
        s_arrival_waiters++;
        arrival_timedwait_locked(wait_ms);
        s_arrival_waiters--;
        moved = atomic_load_explicit(&s_board_arrival_gen,
                                     memory_order_acquire) != seen;
    }
    zcl_mutex_unlock(&s_arrival_mu);
    return moved;
}

/* Normal mode selects reply, mail and literal @label candidates. The visitor
 * classifies verified rows. Thread mode selects replies to one post. */
static void inbox_where(struct qb *q, struct qb *sub, struct qb *mail,
                        const struct fleet_board_inbox_query *iq,
                        char mention[FLEET_BOARD_AGENT_MAX + 2])
{
    if (iq->ref_set) {
        qb_where_blob(q, QB_C_fleet_board_posts_ref, QB_EQ, iq->ref, 32);
        return;
    }
    qb_select(sub, QB_T_fleet_board_posts);
    qb_select_column(sub, QB_C_fleet_board_posts_id);
    qb_where_text(sub, QB_C_fleet_board_posts_agent, QB_EQ, iq->agent);
    qb_select(mail, QB_T_fleet_board_posts);
    qb_select_column(mail, QB_C_fleet_board_posts_id);
    qb_where_text(mail, QB_C_fleet_board_posts_receipt, QB_EQ,
                  FLEET_BOARD_MAIL_RECEIPT);
    qb_where_int(mail, QB_C_fleet_board_posts_scope, QB_EQ,
                 FLEET_BOARD_SCOPE_FLEET);
    qb_where_int(mail, QB_C_fleet_board_posts_kind, QB_EQ, FLEET_BOARD_KIND_NOTE);
    qb_group_begin(q, QB_OR);
    qb_where_in_select(q, QB_C_fleet_board_posts_ref, false, sub);
    qb_where_in_select(q, QB_C_fleet_board_posts_id, false, mail);
    size_t n = strlen(iq->agent);
    if (n <= FLEET_BOARD_AGENT_MAX) {
        mention[0] = '@';
        memcpy(mention + 1, iq->agent, n + 1);
        qb_where_contains(q, QB_C_fleet_board_posts_text, mention);
    }
    qb_group_end(q);
}

static int inbox_walk(struct node_db *ndb, sqlite3_stmt *s,
                      struct db_fleet_board_post *row,
                      db_fleet_board_row_visit visit, void *ctx,
                      int64_t *scanned, unsigned *read)
{
    int visited = 0;
    enum zcl_step step;
    while ((step = ar_step_checked(s, "fleet_board.inbox scan", NULL)) ==
           ZCL_STEP_ROW) {
        (*read)++;
        if (fleet_board_row_read(s, row)) {
            if (!visit(row, ctx))
                return visited;
            visited++;
        }
        *scanned = row->arrival;
    }
    if (step != ZCL_STEP_ERROR)
        return visited;
    LOG_WARN("fleet.board", "Could not read your inbox. Try opening it again: %s", sqlite3_errmsg(ndb->db));
    return -1;
}

static bool inbox_query_ok(const struct node_db *ndb,
                           const struct fleet_board_inbox_query *iq)
{
    return ndb && ndb->open && iq && iq->agent && iq->agent[0] &&
           iq->after >= 0 && iq->limit > 0 && iq->limit <= FLEET_BOARD_LIST_MAX;
}

int db_fleet_board_inbox_scan(struct node_db *ndb, int64_t now,
                              const struct fleet_board_inbox_query *iq,
                              db_fleet_board_row_visit visit, void *ctx,
                              int64_t *scanned_out, unsigned *read_out)
{
    if (read_out)
        *read_out = 0;
    if (!inbox_query_ok(ndb, iq) || !visit || !scanned_out)
        return -1;
    *scanned_out = iq->after;
    struct qb q, sub, mail;
    fleet_board_select_row(&q, ndb);
    qb_where_int(&q, QB_C_fleet_board_posts_arrival, QB_GT, iq->after);
    fleet_board_where_discoverable(&q, now);
    qb_where_text(&q, QB_C_fleet_board_posts_agent, QB_NE, iq->agent);
    /* Text binds are borrowed until QB_PREPARE. */
    char mention[FLEET_BOARD_AGENT_MAX + 2];
    inbox_where(&q, &sub, &mail, iq, mention);
    qb_order_by(&q, QB_C_fleet_board_posts_arrival, QB_ASC);
    qb_limit(&q, (int64_t)iq->limit);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("fleet.board", "inbox scan prepare failed: %s", qb_error(&q));
        return -1;
    }
    struct db_fleet_board_post *row =
        zcl_calloc(1, sizeof(*row), "fleet_board.inbox_scan");
    int64_t scanned = iq->after;
    unsigned read = 0;
    int visited = row ? inbox_walk(ndb, s, row, visit, ctx, &scanned, &read) : -1;
    sqlite3_finalize(s);
    free(row);
    if (visited >= 0)
        *scanned_out = scanned;
    if (visited >= 0 && read_out)
        *read_out = read;
    return visited;
}
