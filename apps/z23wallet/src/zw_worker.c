/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the read worker. It owns the socket, cookie and auth header; the
 * UI enqueues coalesced jobs and drains results after a window wake. The
 * worker never touches UI state and never sleeps on its own schedule. It
 * publishes its phase (locate/connect/send/recv) for the UI's watchdog. */
#include "zw_thread.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "zw.h"

#define RESULT_CAP 64

struct block_request { char query[ZW_BLOCK_HASH]; uint32_t ticket; };

struct zw_worker {
    struct block_request blocks[2];
    zw_thread thread;
    zw_mutex mu;
    zw_cond cv;
    struct gui_window *win;
    struct zw_rpc *rpc;
    struct zw_receive_request receive_request;
    char check_transparent[48];
    uint32_t pending; /* bitmask of queries */
    bool chain_has_sse;
    uint32_t gens[ZW_Q_FAUCET + 1], phrase_ticket;
    struct zw_phrase_job phrase;
    struct zw_faucet_job faucet;
    bool restoring, fauceting;
    uint32_t sample_ticket;
    int64_t sample_height;
    struct zw_result *ring;
    size_t head, count;
    struct zw_cancel *cancel;
    atomic_int port;
    bool stop, busy, started, reset_auth;
};

static void move_result(struct zw_result *dst, struct zw_result *src)
{
    *dst = *src;
    src->tokens = NULL;
    src->bal = NULL;
    src->act = NULL;
    src->receive_roster = NULL;
    src->name_rows = (struct json_value){0};
    src->phrase_uncovered = (struct json_value){0};
}

static void push_result(struct zw_worker *w, struct zw_result *r)
{
    if (w->count == RESULT_CAP) { /* drop the oldest; the model only needs fresh data */
        struct zw_result *old = &w->ring[w->head];
        if (old->kind == ZW_Q_PHRASE) memory_cleanse(old->phrase_text, sizeof(old->phrase_text));
        zw_result_release(old);
        w->head = (w->head + 1) % RESULT_CAP;
        w->count--;
    }
    move_result(&w->ring[(w->head + w->count) % RESULT_CAP], r);
    w->count++;
}

static enum zw_query next_job(struct zw_worker *w)
{
    enum zw_query q = ZW_Q_CHAIN;
    while (!(w->pending & (1u << q))) q++;
    w->pending &= ~(1u << q);
    return q;
}

/* Called with the queue locked. The request owns its endpoint and the worker
 * drops a reveal reply if its dialog closed during the call. */
static void zw_phrase_worker_run(struct zw_worker *w, struct zw_result *res)
{
    struct zw_phrase_job job = w->phrase;
    uint32_t ticket = w->phrase_ticket;
    memory_cleanse(w->phrase.params, sizeof(w->phrase.params));
    w->restoring = job.op == ZW_PHRASE_RESTORE || job.op >= ZW_BACKUP_FILE;
    zw_mutex_unlock(&w->mu);
    zw_phrase_rpc(w->rpc, &job, res);
    memory_cleanse(job.params, sizeof(job.params));
    zw_mutex_lock(&w->mu);
    w->restoring = false;
    if (ticket == w->phrase_ticket) push_result(w, res);
    else zw_result_release(res);
    memory_cleanse(res->phrase_text, sizeof(res->phrase_text));
}

/* Called with the lock released. Only the read worker uses this RPC client. */
static void zw_faucet_worker_query(struct zw_worker *w, enum zw_query q,
                                  const struct zw_receive_request *request, struct zw_result *res)
{
    if (q == ZW_Q_FAUCET) zw_faucet_run(w->rpc, &w->faucet, res);
    else if (q == ZW_Q_CREATE_ADDRESS) zw_create_address_run(w->rpc, request, res);
    else (void)zw_query_run(w->rpc, q, res);
}

static ZW_THREAD_MAIN worker_main(void *arg)
{
    struct zw_worker *w = arg;
    struct zw_result *res = zcl_malloc(sizeof(*res), "zw_result");
    if (!res) {
        zw_log("worker: out of memory");
        return 0;
    }
    zw_mutex_lock(&w->mu);
    for (;;) {
        while (!w->stop && !w->pending) zw_cond_wait(&w->cv, &w->mu, UINT32_MAX);
        if (w->stop) break;
        enum zw_query q = next_job(w);
        w->rpc->chain_has_sse = w->chain_has_sse;
        uint32_t gen = w->gens[q];
        struct block_request block = {0};
        if (q == ZW_Q_NODE_BLOCK || q == ZW_Q_NODE_LOOKUP) block = w->blocks[q == ZW_Q_NODE_BLOCK];
        int64_t sample_height = w->sample_height;
        w->busy = true;
        zw_rpc_progress(w->rpc); /* the job starts the watchdog clock afresh */
        zw_cancel_clear_abort(w->cancel); /* an abort ends one request, never the next */
        if (w->reset_auth) { /* applied here, by the only thread that touches rpc */
            w->rpc->ep.valid = false;
            w->rpc->z23_refused = false;
            w->reset_auth = false;
        }
        struct zw_receive_request request;
        if (q == ZW_Q_CREATE_ADDRESS) request = w->receive_request;
        w->fauceting = q == ZW_Q_FAUCET;
        memset(res, 0, sizeof(*res));
        if (q == ZW_Q_RECEIVE) memcpy(res->checked_transparent, w->check_transparent, sizeof(w->check_transparent));
        memcpy(res->block_query, block.query, sizeof(block.query));
        res->block_ticket = q == ZW_Q_NODE_SAMPLE ? w->sample_ticket : block.ticket;
        res->generation = gen;
        if (q == ZW_Q_NODE_SAMPLE) res->sample_height = sample_height;
        if (q == ZW_Q_PHRASE) zw_phrase_worker_run(w, res);
        else {
            zw_mutex_unlock(&w->mu);
            zw_faucet_worker_query(w, q, &request, res);
            zw_mutex_lock(&w->mu);
            w->fauceting = false;
            push_result(w, res);
        }
        atomic_store(&w->port, (int)w->rpc->ep.port);
        zw_rpc_progress(w->rpc);
        w->busy = false;
        zw_mutex_unlock(&w->mu);
        gui_window_wake(w->win);
        zw_mutex_lock(&w->mu);
    }
    zw_mutex_unlock(&w->mu);
    free(res);
    return 0;
}

struct zw_worker *zw_worker_start(struct gui_window *win, const struct zw_options *o)
{
    struct zw_worker *w = zcl_calloc(1, sizeof(*w), "zw_worker");
    if (!w) return NULL;
    w->ring = zcl_calloc(RESULT_CAP, sizeof(*w->ring), "zw_results");
    w->rpc = zcl_calloc(1, sizeof(*w->rpc), "zw_rpc");
    if (!w->ring || !w->rpc) goto fail;
    w->cancel = zw_cancel_new();
    if (!w->cancel) goto fail;
    w->rpc->opt = o;
    w->rpc->cancel = w->cancel;
    w->win = win;
    if (!zw_mutex_init(&w->mu)) goto fail;
    if (!zw_cond_init(&w->cv)) goto fail_mutex;
    if (!zw_thread_start(&w->thread, worker_main, w)) goto fail_cond;
    w->started = true;
    return w;
fail_cond:
    zw_log("worker: thread start failed");
    zw_cond_destroy(&w->cv);
fail_mutex:
    zw_mutex_destroy(&w->mu);
fail:
    zw_cancel_free(w->cancel);
    free(w->ring);
    free(w->rpc);
    free(w);
    return NULL;
}

static bool enqueue_locked(struct zw_worker *w, enum zw_query q, uint32_t generation)
{
    if (generation != w->gens[ZW_Q_CREATE_ADDRESS]) w->pending &= ~(1u << ZW_Q_CREATE_ADDRESS);
    if (generation != w->gens[ZW_Q_FAUCET]) w->pending &= ~(1u << ZW_Q_FAUCET);
    if (!w->busy && !w->pending) zw_rpc_progress(w->rpc); /* work arrives at an idle worker: its clock starts now */
    bool coalesced = (w->pending & (1u << q)) != 0;
    w->pending |= 1u << q;
    w->gens[q] = generation;
    zw_cond_signal(&w->cv);
    return !coalesced;
}

void zw_worker_phrase(struct zw_worker *w, const struct zw_model *m, enum zw_phrase_op op, const char *params)
{
    zw_mutex_lock(&w->mu);
    w->phrase.op = op;
    w->phrase.port = m->port;
    w->phrase.profile = m->profile;
    zw_copy(w->phrase.datadir, sizeof(w->phrase.datadir), m->datadir);
    if (params) {
        size_t len = strnlen(params, sizeof(w->phrase.params) - 1);
        memcpy(w->phrase.params, params, len);
        w->phrase.params[len] = '\0';
    }
    enqueue_locked(w, ZW_Q_PHRASE, m->generation);
    zw_mutex_unlock(&w->mu);
}

void zw_worker_phrase_close(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    w->pending &= ~(1u << ZW_Q_PHRASE);
    w->phrase_ticket++;
    memory_cleanse(w->phrase.params, sizeof(w->phrase.params));
    for (size_t i = 0; i < w->count; i++) {
        struct zw_result *r = &w->ring[(w->head + i) % RESULT_CAP];
        if (r->kind == ZW_Q_PHRASE) memory_cleanse(r->phrase_text, sizeof(r->phrase_text));
    }
    zw_mutex_unlock(&w->mu);
}

bool zw_worker_faucet(struct zw_worker *w, const struct zw_model *m)
{
    if (!zw_faucet_visible(m)) return false;
    zw_mutex_lock(&w->mu);
    bool ready = !w->fauceting && !(w->pending & (1u << ZW_Q_FAUCET));
    if (ready) {
        w->faucet = (struct zw_faucet_job){
            .port = m->port, .profile = m->profile, .regtest = m->regtest,
            .ironwood = zw_ironwood_release2_chain(m)
        };
        zw_copy(w->faucet.datadir, sizeof(w->faucet.datadir), m->datadir);
        if (m->bal) {
            for (size_t i = 0; i < m->bal->n; i++) {
                const char *addr = m->bal->rows[i].addr;
                if (zw_receive_transparent_valid(addr, true)) {
                    zw_copy(w->faucet.address, sizeof(w->faucet.address), addr);
                    break;
                }
            }
        }
        enqueue_locked(w, ZW_Q_FAUCET, m->generation);
    }
    zw_mutex_unlock(&w->mu);
    return ready;
}

bool zw_worker_enqueue(struct zw_worker *w, enum zw_query q, uint32_t generation)
{
    if ((unsigned)q >= ZW_Q_CREATE_ADDRESS) return false;
    zw_mutex_lock(&w->mu);
    bool queued = enqueue_locked(w, q, generation);
    zw_mutex_unlock(&w->mu);
    return queued;
}

void zw_worker_enqueue_chain(struct zw_worker *w, uint32_t generation, bool has_sse)
{
    zw_mutex_lock(&w->mu);
    w->chain_has_sse = has_sse;
    (void)enqueue_locked(w, ZW_Q_CHAIN, generation);
    zw_mutex_unlock(&w->mu);
}

void zw_worker_enqueue_sample(struct zw_worker *w, uint32_t generation, uint32_t ticket, int64_t height)
{
    zw_mutex_lock(&w->mu);
    w->sample_height = height;
    w->sample_ticket = ticket;
    (void)enqueue_locked(w, ZW_Q_NODE_SAMPLE, generation);
    zw_mutex_unlock(&w->mu);
}

void zw_worker_enqueue_block(struct zw_worker *w, enum zw_query q, uint32_t generation,
                             uint32_t ticket, const char *query)
{
    if ((q != ZW_Q_NODE_BLOCK && q != ZW_Q_NODE_LOOKUP) || strlen(query) >= ZW_BLOCK_HASH) return;
    zw_mutex_lock(&w->mu);
    struct block_request *request = &w->blocks[q == ZW_Q_NODE_BLOCK];
    zw_copy(request->query, sizeof(request->query), query);
    request->ticket = ticket;
    (void)enqueue_locked(w, q, generation);
    zw_mutex_unlock(&w->mu);
}

bool zw_worker_drop_node_reads(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    bool dropped = (w->pending & (1u << ZW_Q_NODE_SAMPLE)) != 0;
    w->pending &= ~((1u << ZW_Q_NODE_SAMPLE) | (1u << ZW_Q_NODE_BLOCK) | (1u << ZW_Q_NODE_LOOKUP));
    zw_mutex_unlock(&w->mu);
    return dropped;
}

bool zw_worker_create_address(struct zw_worker *w, const struct zw_model *m, bool additional)
{
    if (!w || !(additional ? zw_receive_can_add_private(m) : zw_receive_can_create(m))) return false;
    zw_mutex_lock(&w->mu);
    struct zw_receive_request *req = &w->receive_request;
    zw_copy(req->datadir, sizeof(req->datadir), m->datadir);
    zw_copy(req->chain, sizeof(req->chain), m->chain.chain);
    req->port = m->port;
    req->profile = m->profile;
    req->regtest = m->regtest;
    req->testnet = m->testnet;
    req->transparent = m->rcv.transparent;
    zw_copy(req->previous_private, sizeof(req->previous_private), additional ? zw_receive_address(m) : "");
    bool queued = enqueue_locked(w, ZW_Q_CREATE_ADDRESS, m->generation);
    zw_mutex_unlock(&w->mu);
    return queued;
}

void zw_q_receive_poll(struct zw_worker *w, const struct zw_model *m)
{
    if (!w || m->conn != ZW_CONN_ONLINE || zw_receive_chain_index(m) < 0) return;
    zw_mutex_lock(&w->mu);
    zw_copy(w->check_transparent, sizeof(w->check_transparent), m->rcv.transparent ? m->rcv.transparent_address : "");
    enqueue_locked(w, ZW_Q_RECEIVE, m->generation);
    zw_mutex_unlock(&w->mu);
}

size_t zw_worker_drain(struct zw_worker *w, struct zw_result *out, size_t cap)
{
    zw_mutex_lock(&w->mu);
    size_t n = w->count < cap ? w->count : cap;
    for (size_t i = 0; i < n; i++) {
        struct zw_result *r = &w->ring[(w->head + i) % RESULT_CAP];
        move_result(&out[i], r);
        if (r->kind == ZW_Q_PHRASE) memory_cleanse(r->phrase_text, sizeof(r->phrase_text));
    }
    w->head = (w->head + n) % RESULT_CAP;
    w->count -= n;
    zw_mutex_unlock(&w->mu);
    return n;
}

bool zw_worker_busy(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    bool b = w->busy || w->pending || w->count;
    zw_mutex_unlock(&w->mu);
    return b;
}

int zw_worker_phase(struct zw_worker *w) { return atomic_load(&w->rpc->phase); }

uint16_t zw_worker_port(struct zw_worker *w) { return (uint16_t)atomic_load(&w->port); }

void zw_watchdog_line(int phase, uint16_t port, char *buf, size_t cap)
{
    snprintf(buf, cap, "worker: no reply after 6 s (phase=%s, 127.0.0.1:%u)", zw_phase_name(phase),
             (unsigned)port);
}

void zw_worker_reset_auth(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    w->reset_auth = true; /* the next job locates and re-reads the credentials */
    zw_mutex_unlock(&w->mu);
}

/* The watchdog's restart: end the request in flight within one wait slice and
 * have the next job locate afresh. Both are flags the worker applies itself,
 * set under the lock it takes when it picks a job, so the abort hits either
 * the stuck request or nothing. */
void zw_worker_restart(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    w->reset_auth = true;
    if (w->busy) zw_cancel_abort(w->cancel);
    zw_rpc_progress(w->rpc);
    zw_mutex_unlock(&w->mu);
}

bool zw_worker_reset_pending(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    bool r = w->reset_auth;
    zw_mutex_unlock(&w->mu);
    return r;
}

void zw_worker_stop(struct zw_worker *w)
{
    if (!w) return;
    zw_worker_phrase_close(w);
    zw_mutex_lock(&w->mu);
    w->stop = true;
    zw_cond_signal(&w->cv);
    zw_mutex_unlock(&w->mu);
    /* A request in flight is aborted by shutting its socket down, so the join below
     * is bounded by one loopback connect, not by the node. Only after the join may
     * the caller free the window the worker wakes. */
    zw_cancel_fire(w->cancel);
    zw_thread_join(w->thread);
    zw_cond_destroy(&w->cv);
    zw_mutex_destroy(&w->mu);
    zw_activity_cache_free(w->rpc);
    for (size_t i = 0; i < w->count; i++) zw_result_release(&w->ring[(w->head + i) % RESULT_CAP]);
    zw_endpoint_wipe(&w->rpc->ep);
    zw_cancel_free(w->cancel);
    free(w->ring);
    free(w->rpc);
    free(w);
}

/* The watchdog measures from the worker's last progress, not from the enqueue: a
 * job of several node calls, each with its own 5 s deadline, is healthy for as
 * long as every call finishes within the window. */
uint64_t zw_worker_stall_ms(struct zw_worker *w)
{
    zw_mutex_lock(&w->mu);
    bool working = !w->restoring && !w->fauceting && (w->busy || w->pending);
    zw_mutex_unlock(&w->mu);
    if (!working) return 0;
    uint64_t now = zw_monotonic_ms();
    uint64_t last = (uint64_t)atomic_load(&w->rpc->progress_ms);
    return now > last ? now - last : 0;
}

uint32_t zw_watchdog_remaining_ms(uint64_t stall_ms, uint32_t limit_ms)
{
    return stall_ms >= limit_ms ? 0 : limit_ms - (uint32_t)stall_ms;
}

#if defined(_WIN32)
void zw_sleep_ms(int ms)
{
    if (ms > 0) Sleep((DWORD)ms);
}

static BOOL CALLBACK load_packed_font(PINIT_ONCE once, PVOID argument, PVOID *context)
{
    (void)once;
    (void)context;
    void (**load)(void) = argument;
    (*load)();
    return TRUE;
}

/* draw_text.c has one packed-font initializer in the wallet build. */
int zw_packed_font_once(long *unused, void (*load)(void))
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    (void)unused;
    return !InitOnceExecuteOnce(&once, load_packed_font, &load, NULL);
}
#endif
