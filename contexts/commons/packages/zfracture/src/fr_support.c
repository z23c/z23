// SPDX-License-Identifier: Apache-2.0
#include "zfr_internal.h"

static bool valid_graph(const zfr_mesh *m, const zfr_graph *g) {
    if (g->bonds > ZFR_BONDS || g->count != m->count || g->count > ZFR_CELLS)
        return false;
    for (unsigned i = 0; i < g->count; i++) {
        double mass = m->cell[i].mass;
        if (!isfinite(mass) || mass <= 0 || g->flags[i] > ZFR_ANCHORED)
            return false;
        for (int j = 0; j < 3; j++)
            if (!isfinite(g->velocity[i].x[j]))
                return false;
    }
    return true;
}

static bool valid_bonds(const zfr_graph *g) {
    bool seen[ZFR_CELLS][ZFR_CELLS] = {0};
    for (unsigned i = 0; i < g->bonds; i++) {
        const zfr_bond *b = g->bond + i;
        if (b->a >= g->count || b->b >= g->count || b->a == b->b)
            return false;
        if (!isfinite(b->strength_n) || b->strength_n <= 0 || seen[b->a][b->b])
            return false;
        seen[b->a][b->b] = seen[b->b][b->a] = true;
    }
    return true;
}

static void flood(zfr_graph *g, unsigned *queue, unsigned end, unsigned id) {
    for (unsigned head = 0; head < end; head++) {
        unsigned u = queue[head];
        for (unsigned j = 0; j < g->bonds; j++) {
            const zfr_bond *b = &g->bond[j];
            if (b->broken || (b->a != u && b->b != u))
                continue;
            unsigned v = b->a == u ? b->b : b->a;
            if (g->island[v] != ZFR_CELLS + 1)
                continue;
            g->island[v] = id;
            queue[end++] = v;
        }
    }
}

static void components(zfr_graph *g) {
    unsigned queue[ZFR_CELLS], end = 0;
    for (unsigned i = 0; i < g->count; i++) {
        g->island[i] = ZFR_CELLS + 1;
        if (g->flags[i] & ZFR_ANCHORED) {
            queue[end++] = i;
            g->island[i] = 0;
        }
    }
    flood(g, queue, end, 0);
    for (unsigned i = 0; i < g->count; i++) {
        if (g->island[i] == ZFR_CELLS + 1) {
            queue[0] = i;
            g->island[i] = i + 1;
            flood(g, queue, 1, i + 1);
        }
        g->detached[i] = g->island[i] != 0;
    }
}

static bool accelerate(const zfr_mesh *m, const zfr_graph *old, zfr_graph *g, unsigned hit,
                       const double *impulse) {
    bool moves[ZFR_CELLS] = {0};
    double mass = 0;
    for (unsigned i = 0; i < g->count; i++) {
        moves[i] = g->detached[i] && (!old->detached[i] || g->island[i] == g->island[hit]);
        if (moves[i])
            mass += m->cell[i].mass;
        else if (!g->detached[i])
            g->velocity[i] = (zfr_vec){0};
    }
    if (!isfinite(mass))
        return false;
    for (unsigned i = 0; i < g->count; i++) {
        if (!moves[i])
            continue;
        for (int k = 0; k < 3; k++) {
            g->velocity[i].x[k] += impulse[k] / mass;
            if (!isfinite(g->velocity[i].x[k]))
                return false;
        }
    }
    return true;
}

static bool separate(const zfr_mesh *m, const zfr_graph *g, const double *p) {
    return !zfr_overlap(m, sizeof(*m), g, sizeof(*g)) &&
           !zfr_overlap(m, sizeof(*m), p, 3 * sizeof(double)) &&
           !zfr_overlap(g, sizeof(*g), p, 3 * sizeof(double));
}

static void break_bonds(zfr_graph *g, unsigned hit, double force) {
    for (unsigned i = 0; i < g->bonds; i++) {
        zfr_bond *b = g->bond + i;
        if ((b->a == hit || b->b == hit) && force > b->strength_n)
            b->broken = true;
    }
}

bool zfr_impact(const zfr_mesh *m, zfr_graph *g, unsigned hit, const double impulse[3],
                double seconds) {
    if (!m || !g || !impulse || !separate(m, g, impulse))
        return false;
    if (!valid_graph(m, g) || !valid_bonds(g) || hit >= g->count || !isfinite(seconds) ||
        seconds <= 0)
        return false;
    double force = hypot(hypot(impulse[0] / seconds, impulse[1] / seconds), impulse[2] / seconds);
    if (!isfinite(force))
        return false;
    zfr_graph before = *g;
    components(&before);
    zfr_graph next = before;
    break_bonds(&next, hit, force);
    components(&next);
    if (!accelerate(m, &before, &next, hit, impulse))
        return false;
    *g = next;
    return true;
}
