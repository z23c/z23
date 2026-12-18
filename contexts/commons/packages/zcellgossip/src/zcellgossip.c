// SPDX-License-Identifier: Apache-2.0
#include "zcellgossip/zcellgossip.h"

// A zcg_mask is little-endian across its words: slot p is bit p % 64 of word
// p / 64. Every helper copies by value, so callers write `m = with(m, p)`
// where a single word once took `m |= bit(p)`. Callers bound p below
// ZCG_PEERS before reaching a word index.
static bool has(zcg_mask m, unsigned p)
{
    return (m.word[p / 64u] >> (p % 64u)) & 1u;
}

static zcg_mask with(zcg_mask m, unsigned p)
{
    m.word[p / 64u] |= UINT64_C(1) << (p % 64u);
    return m;
}

static zcg_mask without(zcg_mask m, unsigned p)
{
    m.word[p / 64u] &= ~(UINT64_C(1) << (p % 64u));
    return m;
}

// Slots of a outside b.
static zcg_mask except(zcg_mask a, zcg_mask b)
{
    for (unsigned w = 0; w < ZCG_WORDS; ++w) a.word[w] &= ~b.word[w];
    return a;
}

static unsigned degree(zcg_mask m)
{
    unsigned n = 0;
    for (unsigned w = 0; w < ZCG_WORDS; ++w)
        for (uint64_t bits = m.word[w]; bits; bits &= bits - 1) ++n;
    return n;
}

static bool equal(zcg_cell a, zcg_cell b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static int find(const zcg_topic *topics, unsigned n, zcg_cell cell)
{
    for (unsigned i = 0; i < n; ++i)
        if (equal(topics[i].cell, cell)) return (int)i;
    return -1;
}

static zcg_topic *lookup(zcg_router *r, zcg_cell cell)
{
    if (!r) return NULL;
    int i = find(r->topics, r->count, cell);
    return i < 0 ? NULL : &r->topics[i];
}

unsigned zcg_degree(const zcg_router *r, zcg_cell cell)
{
    if (!r) return 0;
    int i = find(r->topics, r->count, cell);
    return i < 0 ? 0 : degree(r->topics[i].mesh);
}

bool zcg_init(zcg_router *r, bool spatial, size_t threshold, zcg_emit emit, void *context)
{
    if (!r || !emit) return false;
    *r = (zcg_router){.emit = emit, .context = context, .spatial = spatial,
                      .eager_threshold_bytes = threshold};
    return true;
}

static bool edge(int32_t v) { return v == INT32_MIN || v == INT32_MAX; }

static void transition(zcg_router *r, zcg_topic *next, unsigned n)
{
    for (unsigned i = 0; i < r->count; ++i) {
        zcg_cell cell = r->topics[i].cell;
        if (find(next, n, cell) < 0)
            r->emit(r->context, ZCG_UNSUBSCRIBE, ZCG_LOCAL, (zcg_message){.cell = cell});
    }
    for (unsigned i = 0; i < n; ++i) {
        int old = find(r->topics, r->count, next[i].cell);
        if (old >= 0) next[i] = r->topics[old];
        else r->emit(r->context, ZCG_SUBSCRIBE, ZCG_LOCAL,
                     (zcg_message){.cell = next[i].cell});
    }
    r->count = n;
    for (unsigned i = 0; i < n; ++i) r->topics[i] = next[i];
    for (unsigned i = 0; i < ZCG_CACHE; ++i)
        if (r->pending[i].ttl && !lookup(r, r->pending[i].cell)) r->pending[i].ttl = 0;
}

bool zcg_set_neighborhood(zcg_router *r, int32_t x, int32_t y, int32_t z, unsigned radius)
{
    if (!r || !r->emit || radius > 1) return false;
    if (radius && (edge(x) || edge(y) || (r->spatial && edge(z)))) return false;
    int d = (int)radius, h = r->spatial ? d : 0;
    zcg_topic next[ZCG_CELLS] = {0};
    unsigned n = 0;
    for (int k = -h; k <= h; ++k)
        for (int j = -d; j <= d; ++j)
            for (int i = -d; i <= d; ++i)
                next[n++].cell = (zcg_cell){x + i, y + j, z + k};
    transition(r, next, n);
    return true;
}

static void change(zcg_router *r, zcg_topic *t, zcg_mask mesh)
{
    zcg_mask before = t->mesh;
    t->mesh = mesh;
    for (unsigned p = 0; p < ZCG_PEERS; ++p)
        if (has(before, p) != has(mesh, p))
            r->emit(r->context, has(mesh, p) ? ZCG_GRAFT : ZCG_PRUNE,
                    p, (zcg_message){.cell = t->cell});
}

bool zcg_set_peer(zcg_router *r, unsigned p, int score, uint8_t group)
{
    if (!r || p >= ZCG_PEERS) return false;
    r->peers[p] = (zcg_peer){score, group};
    if (score < 0) {
        for (unsigned i = 0; i < r->count; ++i) {
            zcg_topic *t = &r->topics[i];
            change(r, t, without(t->mesh, p));
        }
    }
    return true;
}

bool zcg_subscribe(zcg_router *r, zcg_cell cell, unsigned p, bool joined)
{
    zcg_topic *t = lookup(r, cell);
    if (!t || p >= ZCG_PEERS) return false;
    if (joined) t->members = with(t->members, p);
    else {
        t->members = without(t->members, p);
        t->mesh = without(t->mesh, p);
    }
    return true;
}

static bool eligible(const zcg_router *r, const zcg_topic *t, unsigned p)
{
    return t && p < ZCG_PEERS && has(t->members, p) && r->peers[p].score >= 0;
}

bool zcg_graft(zcg_router *r, zcg_cell cell, unsigned p)
{
    zcg_topic *t = lookup(r, cell);
    if (!eligible(r, t, p)) return false;
    t->mesh = with(t->mesh, p);
    return true;
}

// Prefer an unrepresented group, then higher score, then lower slot.
static unsigned best(const zcg_router *r, const zcg_topic *t, zcg_mask selected,
                     const bool *groups)
{
    unsigned winner = ZCG_LOCAL;
    bool fresh = false;
    for (unsigned p = 0; p < ZCG_PEERS; ++p) {
        if (has(selected, p) || !eligible(r, t, p)) continue;
        bool novel = !groups[r->peers[p].group];
        if (winner == ZCG_LOCAL || novel > fresh ||
            (novel == fresh && r->peers[p].score > r->peers[winner].score)) {
            winner = p;
            fresh = novel;
        }
    }
    return winner;
}

void zcg_maintain_mesh(zcg_router *r)
{
    if (!r) return;
    for (unsigned i = 0; i < r->count; ++i) {
        zcg_topic *t = &r->topics[i];
        unsigned n = degree(t->mesh);
        if (n >= ZCG_D_LOW && n <= ZCG_D_HIGH) continue;
        zcg_mask mesh = {0};
        bool groups[256] = {false};
        for (unsigned j = 0; j < ZCG_D_TARGET; ++j) {
            unsigned p = best(r, t, mesh, groups);
            if (p == ZCG_LOCAL) break;
            groups[r->peers[p].group] = true;
            mesh = with(mesh, p);
        }
        change(r, t, mesh);
    }
}

static bool known(const zcg_router *r, uint64_t id)
{
    for (unsigned i = 0; i < r->used; ++i)
        if (r->seen[i] == id) return true;
    return false;
}

static zcg_message *request(zcg_router *r, uint64_t id)
{
    for (unsigned i = 0; i < ZCG_CACHE; ++i)
        if (r->pending[i].ttl && r->pending[i].id == id) return &r->pending[i];
    return NULL;
}

bool zcg_cancel(zcg_router *r, uint64_t id)
{
    zcg_message *m = r ? request(r, id) : NULL;
    if (!m) return false;
    m->ttl = 0;
    return true;
}

bool zcg_ihave(zcg_router *r, unsigned from, zcg_message m)
{
    zcg_topic *t = lookup(r, m.cell);
    if (!eligible(r, t, from) || !m.ttl || known(r, m.id) || request(r, m.id))
        return false;
    r->pending[r->request] = m;
    r->request = (r->request + 1) % ZCG_CACHE;
    r->emit(r->context, ZCG_IWANT, from, m);
    return true;
}

static bool route(zcg_router *r, zcg_topic *t, unsigned from, zcg_message m)
{
    if (!t || !m.ttl || known(r, m.id)) return false;
    zcg_cancel(r, m.id);
    r->seen[r->next] = m.id;
    r->next = (r->next + 1) % ZCG_CACHE;
    if (r->used < ZCG_CACHE) ++r->used;

    if (--m.ttl == 0) return true;
    bool eager = m.bytes <= r->eager_threshold_bytes;
    zcg_mask targets = eager ? t->mesh : except(t->members, t->mesh);
    for (unsigned p = 0; p < ZCG_PEERS; ++p)
        if (p != from && has(targets, p) && r->peers[p].score >= 0)
            r->emit(r->context, eager ? ZCG_PUSH : ZCG_IHAVE, p, m);
    return true;
}

bool zcg_publish(zcg_router *r, zcg_message m)
{
    return route(r, lookup(r, m.cell), ZCG_LOCAL, m);
}

bool zcg_receive(zcg_router *r, unsigned from, zcg_message m)
{
    zcg_topic *t = lookup(r, m.cell);
    return eligible(r, t, from) && route(r, t, from, m);
}
