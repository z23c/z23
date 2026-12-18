// SPDX-License-Identifier: Apache-2.0
#include "zcellgossip/zcellgossip.h"
#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdio.h>

typedef struct {
    zcg_kind kind;
    unsigned peer;
    zcg_message m;
} event;

// One lazy fanout to every non-mesh member of 256 slots is 250 events.
enum { TRACE_MAX = 256 };
typedef struct { unsigned n; event events[TRACE_MAX]; } trace;
static const zcg_cell home = {0};

static void record(void *context, zcg_kind kind, unsigned peer, zcg_message m)
{
    trace *log = context;
    assert(log->n < TRACE_MAX);
    log->events[log->n++] = (event){kind, peer, m};
}

static void setup(zcg_router *r, trace *log, unsigned peers)
{
    log->n = 0;
    assert(zcg_init(r, false, 100, record, log));
    assert(zcg_set_neighborhood(r, 0, 0, 0, 1));
    assert(log->n == 9);
    for (unsigned p = 0; p < peers; ++p)
        assert(zcg_subscribe(r, home, p, true));
    log->n = 0;
    zcg_maintain_mesh(r);
}

static void movement(void)
{
    zcg_router r;
    trace log;
    setup(&r, &log, 8);
    log.n = 0;
    assert(zcg_set_neighborhood(&r, 1, 0, 0, 1));
    assert(log.n == 6);
    for (unsigned i = 0; i < 6; ++i) {
        event e = log.events[i];
        assert(e.kind == (i < 3 ? ZCG_UNSUBSCRIBE : ZCG_SUBSCRIBE));
        assert(e.peer == ZCG_LOCAL);
        assert(e.m.cell.x == (i < 3 ? -1 : 2));
        assert(e.m.cell.y == (int)(i % 3) - 1);
        assert(e.m.cell.z == 0);
    }
    assert(zcg_degree(&r, home) == 6);
    assert(zcg_set_neighborhood(&r, 1, 0, 0, 1));
    assert(log.n == 6);
    assert(!zcg_set_neighborhood(&r, INT32_MIN, 0, 0, 1));
    assert(!zcg_set_neighborhood(&r, 0, 0, 0, 2));
    assert(log.n == 6 && r.count == 9);
    assert(zcg_set_neighborhood(&r, 2, 0, 0, 1));
    assert(!zcg_publish(&r, (zcg_message){home, 1, 1, 3}));
}

static void volume(void)
{
    zcg_router r;
    trace log = {0};
    assert(zcg_init(&r, true, 0, record, &log));
    assert(!zcg_set_neighborhood(&r, 0, 0, INT32_MAX, 1));
    assert(zcg_set_neighborhood(&r, -1, -1, -1, 1));
    assert(log.n == 27 && r.count == 27);
    assert(zcg_set_neighborhood(&r, -1, -1, 0, 1));
    assert(log.n == 45);
    assert(zcg_set_neighborhood(&r, INT32_MIN, 0, INT32_MAX, 0));
    assert(r.count == 1 && log.n == 73);
}

static void mesh(void)
{
    zcg_router r;
    trace log;
    setup(&r, &log, 64);
    assert(log.n == 6 && zcg_degree(&r, home) == 6);
    assert(!zcg_subscribe(&r, home, ZCG_PEERS, true));
    assert(zcg_set_peer(&r, 63, 50, 0));
    assert(zcg_set_peer(&r, 62, 0, 255));
    for (unsigned p = 0; p < 6; ++p) assert(zcg_set_peer(&r, p, 10, 0));
    assert(zcg_graft(&r, home, 6));
    assert(zcg_graft(&r, home, 7));
    log.n = 0;
    zcg_maintain_mesh(&r);
    assert(!log.n && zcg_degree(&r, home) == ZCG_D_HIGH);
    assert(zcg_graft(&r, home, 8));
    zcg_maintain_mesh(&r);
    assert(zcg_degree(&r, home) == 6 && log.n == 7);
    assert(log.events[0].kind == ZCG_PRUNE && log.events[0].peer == 4);
    assert(log.events[5].kind == ZCG_GRAFT && log.events[5].peer == 62);
    assert(log.events[6].peer == 63);
    assert(zcg_set_peer(&r, 63, -1, 0));
    assert(log.events[7].kind == ZCG_PRUNE && log.events[7].peer == 63);
    assert(!zcg_graft(&r, home, 63));
    assert(zcg_subscribe(&r, home, 0, false));
    zcg_maintain_mesh(&r);
    assert(zcg_degree(&r, home) == ZCG_D_LOW);
    assert(zcg_subscribe(&r, home, 1, false));
    zcg_maintain_mesh(&r);
    assert(zcg_degree(&r, home) == 6);
}

static void propagation(void)
{
    zcg_router r;
    trace log;
    setup(&r, &log, 8);
    log.n = 0;
    zcg_message m = {home, 0, 100, 3};
    assert(zcg_publish(&r, m));
    assert(log.n == 6);
    for (unsigned i = 0; i < 6; ++i) {
        event e = log.events[i];
        assert(e.kind == ZCG_PUSH && e.peer == i && e.m.ttl == 2);
    }
    assert(!zcg_receive(&r, 0, m));
    m.id = 1;
    m.bytes = 101;
    assert(zcg_publish(&r, m));
    assert(log.n == 8);
    assert(log.events[6].kind == ZCG_IHAVE && log.events[6].peer == 6);
    assert(log.events[7].kind == ZCG_IHAVE && log.events[7].peer == 7);
    assert(log.events[7].m.id == 1 && log.events[7].m.ttl == 2);
    assert(!zcg_ihave(&r, 7, m));
    m.id = 2;
    m.bytes = 1;
    assert(!zcg_receive(&r, 8, m));
    assert(zcg_receive(&r, 2, m));
    assert(log.n == 13);
    for (unsigned i = 8; i < 13; ++i) assert(log.events[i].peer != 2);
}

static void fetch(void)
{
    zcg_router r;
    trace log;
    setup(&r, &log, 8);
    log.n = 0;
    zcg_message m = {home, UINT64_MAX, SIZE_MAX, 0};
    assert(!zcg_receive(&r, 7, m));
    assert(!zcg_publish(&r, m));
    assert(!zcg_ihave(&r, 7, m));
    m.ttl = 2;
    assert(zcg_ihave(&r, 7, m));
    assert(!zcg_ihave(&r, 6, m));
    assert(log.n == 1 && log.events[0].kind == ZCG_IWANT);
    assert(log.events[0].peer == 7 && log.events[0].m.id == m.id);
    assert(zcg_cancel(&r, m.id));
    assert(zcg_ihave(&r, 7, m));
    assert(zcg_receive(&r, 7, m));
    assert(!zcg_cancel(&r, m.id));
    assert(log.n == 3 && log.events[2].peer == 6 && log.events[2].m.ttl == 1);
    m.id = 3;
    m.ttl = 1;
    assert(zcg_receive(&r, 7, m));
    assert(!zcg_receive(&r, 6, m));
    assert(log.n == 3);
}

static void rollover(void)
{
    zcg_router r;
    trace log;
    setup(&r, &log, 2);
    assert(zcg_degree(&r, home) == 2);
    for (unsigned i = 0; i < 256; ++i)
        assert(zcg_publish(&r, (zcg_message){home, i, 0, 1}));
    assert(!zcg_publish(&r, (zcg_message){home, 0, 0, 1}));
    assert(zcg_publish(&r, (zcg_message){home, 256, 0, 1}));
    assert(!zcg_publish(&r, (zcg_message){home, 1, 0, 1}));
    assert(zcg_publish(&r, (zcg_message){home, 0, 0, 1}));
}

static void deterministic(void)
{
    trace runs[2];
    for (unsigned i = 0; i < 2; ++i) {
        zcg_router r;
        setup(&r, &runs[i], 64);
        assert(zcg_publish(&r, (zcg_message){home, 5, 200, 3}));
    }
    assert(runs[0].n == 64 && runs[1].n == 64);
    for (unsigned i = 0; i < 64; ++i) {
        event a = runs[0].events[i], b = runs[1].events[i];
        assert(a.kind == b.kind && a.peer == b.peer);
        assert(a.m.id == b.m.id && a.m.ttl == b.m.ttl);
    }
}

static_assert(ZCG_PEERS == 256 && ZCG_WORDS == (ZCG_PEERS + 63u) / 64u);
static_assert(ZCG_LOCAL == ZCG_PEERS);

// 256 slots: one word boundary per case, 0 | 63 | 64 | 128 | 255.
static const unsigned k_edge[] = {0, 63, 64, 128, 255};
static const unsigned k_mesh[] = {0, 1, 63, 64, 128, 255};

static bool listed(unsigned p, const unsigned *list, unsigned n)
{
    for (unsigned i = 0; i < n; ++i)
        if (list[i] == p) return true;
    return false;
}

// Exactly n events of one kind, to rising slots want[0..n).
static void expect(const trace *log, zcg_kind kind, const unsigned *want, unsigned n)
{
    assert(log->n == n);
    for (unsigned i = 0; i < n; ++i)
        assert(log->events[i].kind == kind && log->events[i].peer == want[i]);
}

// Events [i0, i1) carry id and ttl.
static void carried(const trace *log, unsigned i0, unsigned i1, uint64_t id, uint8_t ttl)
{
    for (unsigned i = i0; i < i1; ++i)
        assert(log->events[i].m.id == id && log->events[i].m.ttl == ttl);
}

// Exactly one event of one kind to every slot outside mesh[0..n), in rising
// slot order, each carrying m.
static void expect_outside(const trace *log, zcg_kind kind, const unsigned *mesh,
                           unsigned n, zcg_message m)
{
    unsigned j = 0;
    for (unsigned p = 0; p < ZCG_PEERS; ++p) {
        if (listed(p, mesh, n)) continue;
        event e = log->events[j++];
        assert(j <= log->n && e.kind == kind && e.peer == p);
        assert(e.m.id == m.id && e.m.ttl == m.ttl);
    }
    assert(log->n == j);
}

// Slots at or past ZCG_PEERS, starting at the ZCG_LOCAL sentinel, are refused
// by every peer-indexed entry point: no event, no membership, no seen ID.
static void closed256(zcg_router *r, trace *log)
{
    log->n = 0;
    assert(!zcg_set_peer(r, ZCG_PEERS, 1, 0));
    assert(!zcg_subscribe(r, home, ZCG_PEERS, true));
    assert(!zcg_graft(r, home, ZCG_PEERS));
    assert(!zcg_receive(r, ZCG_PEERS, (zcg_message){home, 900, 1, 3}));
    assert(!zcg_ihave(r, ZCG_PEERS, (zcg_message){home, 901, 1, 3}));
    assert(!zcg_set_peer(r, UINT_MAX, 1, 0));
    assert(!zcg_subscribe(r, home, UINT_MAX, true));
    assert(!log->n);
}

// Distinct groups and descending scores at each word boundary mesh exactly
// those five slots plus the first remaining peer, in rising slot order.
static void scale256_mesh(zcg_router *r, trace *log)
{
    for (unsigned p = 0; p < ZCG_PEERS; ++p) {
        assert(zcg_subscribe(r, home, p, true));
        assert(zcg_set_peer(r, p, 0, 0));
    }
    for (unsigned i = 0; i < 5; ++i)
        assert(zcg_set_peer(r, k_edge[i], 60 - (int)i, (uint8_t)(i + 1u)));
    log->n = 0;
    zcg_maintain_mesh(r);
    expect(log, ZCG_GRAFT, k_mesh, 6);
    assert(zcg_degree(r, home) == ZCG_D_TARGET);
}

static void scale256_gossip(zcg_router *r, trace *log)
{
    static const unsigned rest[] = {0, 1, 63, 128, 255};
    static const unsigned slot[] = {128};
    zcg_message m = {home, 10, 100, 3};
    log->n = 0;
    assert(zcg_publish(r, m));
    expect(log, ZCG_PUSH, k_mesh, 6);
    carried(log, 0, 6, 10, 2);
    assert(!zcg_publish(r, m) && log->n == 6);
    m.id = 11;
    m.bytes = 101;
    log->n = 0;
    assert(zcg_publish(r, m));
    m.ttl = 2;
    expect_outside(log, ZCG_IHAVE, k_mesh, 6, m);
    m.id = 12;
    m.bytes = 1;
    m.ttl = 4;
    log->n = 0;
    assert(zcg_receive(r, 64, m));
    expect(log, ZCG_PUSH, rest, 5);
    carried(log, 0, 5, 12, 3);
    assert(!zcg_receive(r, 128, m) && log->n == 5);
    m.id = 901;
    m.bytes = 101;
    m.ttl = 2;
    log->n = 0;
    assert(zcg_ihave(r, 128, m));
    expect(log, ZCG_IWANT, slot, 1);
}

// A higher score in the last word displaces the weakest mesh slot; a negative
// score at the top slot evicts it and closes each of its entry points.
static void scale256_score(zcg_router *r, trace *log)
{
    static const unsigned top[] = {255};
    static const unsigned kept[] = {0, 63, 64, 128, 200};
    zcg_message m = {home, 20, 1, 3};
    assert(zcg_set_peer(r, 200, 100, 0));
    for (unsigned i = 2; i < 5; ++i) assert(zcg_graft(r, home, i));
    log->n = 0;
    zcg_maintain_mesh(r);
    assert(log->n == 5);
    for (unsigned i = 0; i < 4; ++i)
        assert(log->events[i].kind == ZCG_PRUNE && log->events[i].peer == i + 1);
    assert(log->events[4].kind == ZCG_GRAFT && log->events[4].peer == 200);
    assert(zcg_degree(r, home) == ZCG_D_TARGET);
    log->n = 0;
    assert(zcg_set_peer(r, 255, -1, 5));
    expect(log, ZCG_PRUNE, top, 1);
    assert(!zcg_graft(r, home, 255));
    assert(!zcg_receive(r, 255, m));
    assert(!zcg_ihave(r, 255, (zcg_message){home, 21, 101, 2}));
    assert(log->n == 1);
    log->n = 0;
    assert(zcg_publish(r, m));
    expect(log, ZCG_PUSH, kept, 5);
    assert(zcg_set_peer(r, 255, 56, 5) && zcg_graft(r, home, 255));
    assert(zcg_degree(r, home) == ZCG_D_TARGET);
}

// Leaving at each word boundary drops the slot from the mesh without an event
// and closes its entry points; rejoining meshes all five again.
static void scale256_leave(zcg_router *r, trace *log)
{
    static const unsigned kept[] = {200};
    static const unsigned back[] = {0, 63, 64, 128, 255};
    zcg_message m = {home, 30, 1, 3};
    log->n = 0;
    for (unsigned i = 0; i < 5; ++i) assert(zcg_subscribe(r, home, k_edge[i], false));
    assert(zcg_degree(r, home) == 1 && !log->n);
    log->n = 0;
    for (unsigned i = 0; i < 5; ++i) {
        assert(!zcg_graft(r, home, k_edge[i]));
        assert(!zcg_receive(r, k_edge[i], m));
    }
    assert(zcg_publish(r, m));
    expect(log, ZCG_PUSH, kept, 1);
    carried(log, 0, 1, 30, 2);
    for (unsigned i = 0; i < 5; ++i) assert(zcg_subscribe(r, home, k_edge[i], true));
    log->n = 0;
    zcg_maintain_mesh(r);
    expect(log, ZCG_GRAFT, back, 5);
    assert(zcg_degree(r, home) == ZCG_D_TARGET);
}

static void scale256(void)
{
    zcg_router r;
    trace log = {0};
    assert(zcg_init(&r, false, 100, record, &log));
    assert(zcg_set_neighborhood(&r, 0, 0, 0, 1));
    assert(log.n == 9);
    closed256(&r, &log);
    scale256_mesh(&r, &log);
    scale256_gossip(&r, &log);
    scale256_score(&r, &log);
    scale256_leave(&r, &log);
    // The refused receive stored no seen ID: the same ID still publishes.
    log.n = 0;
    assert(zcg_publish(&r, (zcg_message){home, 900, 1, 3}));
    assert(log.n == ZCG_D_TARGET);
}

int main(void)
{
    movement();
    volume();
    mesh();
    propagation();
    fetch();
    rollover();
    deterministic();
    scale256();
    puts("zcellgossip tests passed");
    return 0;
}
