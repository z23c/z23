/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPU_TEST_GRAPH_BACKEND_H
#define ZGPU_TEST_GRAPH_BACKEND_H

#include "../app/deferred.h"
#include <assert.h>

enum failure { NONE, BEGIN, BARRIER, PASS, END };

struct recorder {
    const struct zgpu_plan *plan;
    enum failure failure;
    unsigned passes, barriers;
    bool ended, committed;
};

static bool begin(void *ctx, const struct zgpu_graph *g, const struct zgpu_plan *plan)
{
    struct recorder *rec = ctx;
    assert(g == &deferred && !rec->plan);
    rec->plan = plan;
    return rec->failure != BEGIN;
}

static bool barrier(void *ctx, const struct zgpu_barrier *b)
{
    struct recorder *rec = ctx;
    assert(b == &rec->plan->barriers[rec->barriers] && b->before_pass == rec->passes);
    ++rec->barriers;
    return rec->failure != BARRIER;
}

static bool execute(void *ctx, unsigned id)
{
    struct recorder *rec = ctx;
    assert(id == rec->plan->order[rec->passes]);
    assert(rec->barriers == rec->plan->barrier_count ||
           rec->plan->barriers[rec->barriers].before_pass > rec->passes);
    ++rec->passes;
    return rec->failure != PASS;
}

static bool end(void *ctx, bool commit)
{
    struct recorder *rec = ctx;
    assert(!rec->ended);
    rec->ended = true;
    rec->committed = commit;
    return rec->failure != END;
}

static void graph_backend(void)
{
    const struct zgpu_graph_backend_ops ops = {begin, barrier, execute, end, NULL};
    struct zgpu_plan p;
    assert(zgpu_graph_compile(&deferred, &p));
    for (enum failure f = NONE; f <= END; ++f) {
        struct recorder rec = {.failure = f};
        assert(zgpu_graph_execute(&deferred, &p, &ops, &rec) == (f == NONE));
        assert(rec.plan == &p && rec.ended == (f != BEGIN));
        assert(rec.committed == (f == NONE || f == END));
        if (rec.committed) assert(rec.passes == p.count && rec.barriers == p.barrier_count);
        if (f == BARRIER) assert(rec.barriers == 1 && rec.passes == 0);
        if (f == PASS) assert(rec.passes == 1);
    }
}

#endif
