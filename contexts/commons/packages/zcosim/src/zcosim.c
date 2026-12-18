/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcosim/zcosim.h"

#include <math.h>
#include <string.h>

enum {
    ZCS_WAVE_GUARD = 1000000,
    ZCS_CKPT_MAGIC = 0x5a43534d,
    ZCS_CKPT_VERSION = 1,
    ZCS_STEP_OK = 0,
    ZCS_STEP_BISECT = 1,
    ZCS_STEP_FAIL = 2
};

struct zcs_ckpt_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t sim_bytes;
    uint32_t blob_bytes;
};

static bool size_add(size_t *acc, size_t n)
{
    if (n > SIZE_MAX - *acc)
        return false;
    *acc += n;
    return true;
}

static double scalar_out(const zcs_node *n)
{
    if (n->out == NULL || n->out_n == 0)
        return 0.0;
    return n->out[0];
}

static bool desc_ok(const zcs_node_desc *d)
{
    if (d == NULL || d->step == NULL)
        return false;
    if (!isfinite(d->dt_s) || !(d->dt_s > 0.0))
        return false;
    if (d->state_n > ZCS_STATE_CAP || d->out_n > ZCS_OUT_CAP)
        return false;
    if (d->state_n > 0 && d->state == NULL)
        return false;
    if (d->out_n > 0 && d->out == NULL)
        return false;
    return true;
}

static void fill_indeg(const zcs_sim *sim, uint32_t *indeg)
{
    uint32_t i = 0;
    while (i < sim->edge_count) {
        const zcs_edge *e = &sim->edges[i];
        if (e->direct_feedthrough)
            indeg[e->dst]++;
        i++;
    }
}

static uint32_t pick_source(const uint32_t *indeg, const uint8_t *seen, uint32_t n)
{
    uint32_t i = 0;
    while (i < n) {
        if (seen[i] == 0 && indeg[i] == 0)
            return i;
        i++;
    }
    return n;
}

static void relax_indeg(const zcs_sim *sim, uint32_t *indeg, uint32_t src)
{
    uint32_t i = 0;
    while (i < sim->edge_count) {
        const zcs_edge *e = &sim->edges[i];
        if (e->direct_feedthrough && e->src == src && indeg[e->dst] > 0)
            indeg[e->dst]--;
        i++;
    }
}

/* Kahn on direct-feedthrough edges only. Delayed edges do not order a step
 * and do not form an algebraic loop. Lowest index wins a tie. */
static bool rebuild_topo(zcs_sim *sim)
{
    uint32_t indeg[ZCS_NODE_CAP];
    uint8_t seen[ZCS_NODE_CAP];
    uint32_t n = sim->node_count;
    uint32_t placed = 0;
    uint32_t i = 0;
    while (i < n) {
        indeg[i] = 0;
        seen[i] = 0;
        i++;
    }
    fill_indeg(sim, indeg);
    while (placed < n) {
        uint32_t pick = pick_source(indeg, seen, n);
        if (pick == n) {
            sim->topo_ok = false;
            return false;
        }
        seen[pick] = 1;
        sim->order[placed] = pick;
        placed++;
        relax_indeg(sim, indeg, pick);
    }
    sim->order_count = placed;
    sim->topo_ok = true;
    return true;
}

void zcs_init(zcs_sim *sim)
{
    if (sim == NULL)
        return;
    memset(sim, 0, sizeof *sim);
    sim->topo_ok = true;
}

bool zcs_add_node(zcs_sim *sim, const zcs_node_desc *desc, uint32_t *out_index)
{
    zcs_node *n;
    if (out_index != NULL)
        *out_index = 0;
    if (sim == NULL || out_index == NULL || !desc_ok(desc))
        return false;
    if (sim->node_count >= ZCS_NODE_CAP)
        return false;
    n = &sim->nodes[sim->node_count];
    memset(n, 0, sizeof *n);
    n->dt_s = desc->dt_s;
    n->t0_s = sim->t_s;
    n->t_s = sim->t_s;
    n->state = desc->state;
    n->state_n = desc->state_n;
    n->out = desc->out;
    n->out_n = desc->out_n;
    n->step = desc->step;
    n->user = desc->user;
    n->wave_hold = scalar_out(n);
    sim->node_count++;
    if (!rebuild_topo(sim)) {
        sim->node_count--;
        memset(n, 0, sizeof *n);
        return false;
    }
    *out_index = sim->node_count - 1;
    return true;
}

bool zcs_add_edge(zcs_sim *sim, uint32_t src, uint32_t dst, bool direct_feedthrough)
{
    zcs_edge *e;
    if (sim == NULL)
        return false;
    if (src >= sim->node_count || dst >= sim->node_count)
        return false;
    if (sim->edge_count >= ZCS_EDGE_CAP)
        return false;
    e = &sim->edges[sim->edge_count];
    memset(e, 0, sizeof *e);
    e->src = src;
    e->dst = dst;
    e->direct_feedthrough = direct_feedthrough;
    sim->edge_count++;
    if (!rebuild_topo(sim)) {
        sim->edge_count--;
        memset(e, 0, sizeof *e);
        rebuild_topo(sim);
        return false;
    }
    return true;
}

static bool event_is_earlier(double t, uint64_t seq, const zcs_event *e)
{
    if (t < e->time_s)
        return true;
    if (t > e->time_s)
        return false;
    return seq < e->seq_id;
}

static uint32_t insert_at(const zcs_sim *sim, double t, uint64_t seq)
{
    uint32_t i = 0;
    while (i < sim->event_count) {
        if (event_is_earlier(t, seq, &sim->events[i]))
            return i;
        i++;
    }
    return i;
}

static void shift_event(zcs_sim *sim, uint32_t at, const zcs_event *ev)
{
    uint32_t tail = sim->event_count - at;
    if (tail > 0) {
        memmove(&sim->events[at + 1], &sim->events[at],
                (size_t)tail * sizeof *ev);
    }
    sim->events[at] = *ev;
    sim->event_count++;
}

bool zcs_schedule_event(zcs_sim *sim, double time_s, uint32_t node, uint64_t tag)
{
    zcs_event ev;
    uint64_t seq;
    uint32_t at;
    if (sim == NULL || !isfinite(time_s) || time_s < sim->t_s)
        return false;
    if (sim->event_count >= ZCS_EVENT_CAP || sim->next_seq == UINT64_MAX)
        return false;
    seq = sim->next_seq;
    sim->next_seq++;
    memset(&ev, 0, sizeof ev);
    ev.time_s = time_s;
    ev.seq_id = seq;
    ev.node = node;
    ev.tag = tag;
    at = insert_at(sim, time_s, seq);
    shift_event(sim, at, &ev);
    return true;
}

/* Products k*dt for commensurate rates are not always the same double.
 * Barriers inside this window are one timestamp. */
static double barrier_eps(double t)
{
    return 1e-12 * fmax(1.0, fabs(t));
}

static bool due_on_barrier(double when, double due)
{
    return due <= when + barrier_eps(when);
}

static bool node_when(const zcs_node *n, double target, double *when)
{
    double next;
    if (n->steps == UINT64_MAX)
        return false;
    /* Use the same tolerance at the target as within a shared wave. */
    next = n->t0_s + (double)(n->steps + 1) * n->dt_s;
    if (!isfinite(next) || !due_on_barrier(target, next))
        return false;
    *when = next;
    return true;
}

static void snapshot(zcs_sim *sim)
{
    uint32_t i = 0;
    while (i < sim->node_count) {
        sim->nodes[i].wave_hold = scalar_out(&sim->nodes[i]);
        i++;
    }
}

static void widen(zcs_edge *e, double y)
{
    if (!e->seen) {
        e->held = y;
        e->lo = y;
        e->hi = y;
        e->seen = true;
        return;
    }
    if (y < e->lo)
        e->lo = y;
    if (y > e->hi)
        e->hi = y;
}

static void track_out(zcs_sim *sim, uint32_t src)
{
    double y = scalar_out(&sim->nodes[src]);
    uint32_t i = 0;
    while (i < sim->edge_count) {
        zcs_edge *e = &sim->edges[i];
        if (e->direct_feedthrough && e->src == src)
            widen(e, y);
        i++;
    }
}

static void consume_span(zcs_sim *sim, zcs_edge *e)
{
    double span = e->hi - e->lo;
    double y;
    if (span > sim->max_coupling_err)
        sim->max_coupling_err = span;
    y = scalar_out(&sim->nodes[e->src]);
    e->held = y;
    e->lo = y;
    e->hi = y;
}

static void take_coupling(zcs_sim *sim, uint32_t dst)
{
    uint32_t i = 0;
    while (i < sim->edge_count) {
        zcs_edge *e = &sim->edges[i];
        if (e->direct_feedthrough && e->dst == dst && e->seen)
            consume_span(sim, e);
        i++;
    }
}

static double edge_input(const zcs_sim *sim, const zcs_edge *e)
{
    const zcs_node *src = &sim->nodes[e->src];
    if (e->direct_feedthrough)
        return scalar_out(src);
    return src->wave_hold;
}

static size_t gather(zcs_sim *sim, uint32_t dst)
{
    size_t n = 0;
    uint32_t i = 0;
    while (i < sim->edge_count) {
        zcs_edge *e = &sim->edges[i];
        if (e->dst == dst) {
            sim->in_buf[n] = edge_input(sim, e);
            n++;
        }
        i++;
    }
    return n;
}

static void step_one(zcs_sim *sim, uint32_t id, double when)
{
    zcs_node *n = &sim->nodes[id];
    size_t nin = 0;
    take_coupling(sim, id);
    nin = gather(sim, id);
    n->step(when, n->dt_s, n->state, n->state_n,
            sim->in_buf, nin, n->out, n->out_n, n->user);
    n->t_s = when;
    n->steps++;
    sim->steps_total++;
    track_out(sim, id);
}

static bool step_wave(zcs_sim *sim, double when, double target, bool preview)
{
    bool stepped = false;
    uint32_t i = 0;
    while (i < sim->order_count) {
        uint32_t id = sim->order[i];
        double due = 0.0;
        if (node_when(&sim->nodes[id], target, &due) && due_on_barrier(when, due)) {
            stepped = true;
            if (preview)
                sim->nodes[id].steps++;
            else
                step_one(sim, id, due);
        }
        i++;
    }
    return stepped;
}

static void remember(zcs_sim *sim, const zcs_event *ev)
{
    if (sim->fired_count >= ZCS_FIRED_CAP)
        return;
    sim->fired[sim->fired_count] = *ev;
    sim->fired_count++;
}

static void pop_head(zcs_sim *sim)
{
    zcs_event ev = sim->events[0];
    uint32_t tail = sim->event_count - 1;
    remember(sim, &ev);
    if (tail > 0) {
        memmove(&sim->events[0], &sim->events[1],
                (size_t)tail * sizeof ev);
    }
    sim->event_count = tail;
    memset(&sim->events[tail], 0, sizeof ev);
    sim->events_fired++;
}

static void fire_wave(zcs_sim *sim, double when)
{
    while (sim->event_count > 0 && due_on_barrier(when, sim->events[0].time_s))
        pop_head(sim);
}

static bool consider_due(bool any, double best, double due, double *best_out)
{
    if (!any || due < best) {
        *best_out = due;
        return true;
    }
    return false;
}

static bool earliest(const zcs_sim *sim, double target, double *when)
{
    bool any = false;
    double best = 0.0;
    uint32_t i = 0;
    while (i < sim->node_count) {
        double due = 0.0;
        if (node_when(&sim->nodes[i], target, &due)) {
            if (consider_due(any, best, due, &best))
                any = true;
        }
        i++;
    }
    if (sim->event_count > 0 && due_on_barrier(target, sim->events[0].time_s)) {
        if (consider_due(any, best, sim->events[0].time_s, &best))
            any = true;
    }
    if (!any)
        return false;
    *when = best;
    return true;
}

static void write_stats(const zcs_sim *sim, zcs_stats *out)
{
    out->t_s = sim->t_s;
    out->max_coupling_err = sim->max_coupling_err;
    out->steps = sim->steps_total;
    out->events_fired = sim->events_fired;
}

static bool advance_refused(const zcs_sim *sim, double target)
{
    if (sim == NULL || !sim->topo_ok)
        return true;
    if (!isfinite(target) || target < sim->t_s)
        return true;
    /* Reject oversized spans without walking a million trial waves. */
    for (uint32_t i = 0; i < sim->node_count; i++) {
        if (target - sim->t_s > ZCS_WAVE_GUARD * sim->nodes[i].dt_s)
            return true;
    }
    return false;
}

/* If each clock stays below its share, even completely disjoint clocks
 * and a separate wave for every queued event fit without a preview. */
static bool needs_preview(const zcs_sim *sim, double target)
{
    if (!sim->node_count)
        return false;
    uint32_t share = (ZCS_WAVE_GUARD - sim->event_count) / sim->node_count;
    for (uint32_t i = 0; i < sim->node_count; i++) {
        zcs_node clock = sim->nodes[i];
        double due;
        if (UINT64_MAX - clock.steps < share)
            continue;
        clock.steps += share - 1;
        if (node_when(&clock, target, &due))
            return true;
    }
    return false;
}

/* Count actual barriers without calling models or touching caller buffers.
 * A separate event wave must leave room below the guard. Coincident events
 * cost no extra waves. */
static bool over_cap(const zcs_sim *sim, double target)
{
    zcs_sim trial = *sim;
    uint32_t waves = 0;
    bool separate_event = false;
    double when;
    while (earliest(&trial, target, &when)) {
        if (++waves > ZCS_WAVE_GUARD)
            return true;
        if (!step_wave(&trial, when, target, true))
            separate_event = true;
        fire_wave(&trial, when);
    }
    return separate_event && waves == ZCS_WAVE_GUARD;
}

bool zcs_advance_to(zcs_sim *sim, double target_t_s, zcs_stats *out_stats)
{
    double when;
    if (out_stats == NULL)
        return false;
    memset(out_stats, 0, sizeof *out_stats);
    if (advance_refused(sim, target_t_s))
        return false;
    if (needs_preview(sim, target_t_s) && over_cap(sim, target_t_s))
        return false;
    while (earliest(sim, target_t_s, &when)) {
        snapshot(sim);
        step_wave(sim, when, target_t_s, false);
        fire_wave(sim, when);
        sim->t_s = when;
    }
    sim->t_s = target_t_s;
    write_stats(sim, out_stats);
    return true;
}

static bool bounds_finite(double a, double b, double fa, double fb)
{
    if (!isfinite(a) || !isfinite(b))
        return false;
    if (!isfinite(fa) || !isfinite(fb))
        return false;
    return true;
}

static bool bracket_ok(double a, double b, double fa, double fb)
{
    if (!bounds_finite(a, b, fa, fb) || !(b > a))
        return false;
    if (fa == 0.0 || fb == 0.0)
        return true;
    return signbit(fa) != signbit(fb);
}

static double midpoint(double a, double b)
{
    return a + (b - a) * 0.5;
}

static bool secant_inside(double a, double b, double fa, double fb, double *c)
{
    double den = fb - fa;
    double guess;
    if (!isfinite(den) || den == 0.0)
        return false;
    guess = b - fb * (b - a) / den;
    if (!isfinite(guess) || !(guess > a) || !(guess < b))
        return false;
    *c = guess;
    return true;
}

static void swap_ends(double *a, double *fa, double *b, double *fb)
{
    double tb = *a;
    double tf = *fa;
    *a = *b;
    *fa = *fb;
    *b = tb;
    *fb = tf;
}

static bool order_shrink(double *a, double *b, double *fa, double *fb, double width)
{
    if (*a > *b)
        swap_ends(a, fa, b, fb);
    if (!(*b > *a))
        return false;
    if ((*b - *a) >= width)
        return false;
    return true;
}

static bool illinois_ends(double a, double b, double fa, double fb,
                          double c, double fc,
                          double *na, double *nb, double *nfa, double *nfb)
{
    if (signbit(fc) != signbit(fb)) {
        *na = b;
        *nfa = fb;
    } else {
        double halved = fa * 0.5;
        if (halved == 0.0 || !isfinite(halved))
            return false;
        *na = a;
        *nfa = halved;
    }
    *nb = c;
    *nfb = fc;
    return true;
}

static bool apply_illinois(double *a, double *b, double *fa, double *fb,
                           double c, double fc)
{
    double width = *b - *a;
    double na = 0.0;
    double nb = 0.0;
    double nfa = 0.0;
    double nfb = 0.0;
    if (width < 0.0)
        width = -width;
    if (!illinois_ends(*a, *b, *fa, *fb, c, fc, &na, &nb, &nfa, &nfb))
        return false;
    if (!order_shrink(&na, &nb, &nfa, &nfb, width))
        return false;
    *a = na;
    *b = nb;
    *fa = nfa;
    *fb = nfb;
    return true;
}

static bool apply_bisect(double *a, double *b, double *fa, double *fb,
                         double c, double fc)
{
    if (!(c > *a) || !(c < *b))
        return false;
    if (signbit(fc) == signbit(*fa)) {
        *a = c;
        *fa = fc;
    } else {
        *b = c;
        *fb = fc;
    }
    return true;
}

static bool accept_end(double a, double b, double fa, double fb,
                       double tol, double *out)
{
    if (fa == 0.0) {
        *out = a;
        return true;
    }
    if (fb == 0.0) {
        *out = b;
        return true;
    }
    if ((b - a) <= tol) {
        *out = midpoint(a, b);
        return true;
    }
    return false;
}

static bool eval_inside(zcs_signal_fn fn, void *user, double c, double *fc)
{
    double y = fn(c, user);
    if (!isfinite(y))
        return false;
    *fc = y;
    return true;
}

static void collapse_root(double *a, double *b, double *fa, double *fb, double c)
{
    *a = c;
    *b = c;
    *fa = 0.0;
    *fb = 0.0;
}

static int take_illinois(zcs_signal_fn fn, void *user,
                         double *a, double *b, double *fa, double *fb)
{
    double c = 0.0;
    double fc = 0.0;
    if (!secant_inside(*a, *b, *fa, *fb, &c))
        return ZCS_STEP_BISECT;
    if (!eval_inside(fn, user, c, &fc))
        return ZCS_STEP_FAIL;
    if (fc == 0.0) {
        collapse_root(a, b, fa, fb, c);
        return ZCS_STEP_OK;
    }
    if (!apply_illinois(a, b, fa, fb, c, fc))
        return ZCS_STEP_BISECT;
    return ZCS_STEP_OK;
}

static int take_bisect(zcs_signal_fn fn, void *user,
                       double *a, double *b, double *fa, double *fb)
{
    double c = midpoint(*a, *b);
    double fc = 0.0;
    if (!eval_inside(fn, user, c, &fc))
        return ZCS_STEP_FAIL;
    if (fc == 0.0) {
        collapse_root(a, b, fa, fb, c);
        return ZCS_STEP_OK;
    }
    if (!apply_bisect(a, b, fa, fb, c, fc))
        return ZCS_STEP_FAIL;
    return ZCS_STEP_OK;
}

static bool refine(zcs_signal_fn fn, void *user,
                   double *a, double *b, double *fa, double *fb,
                   double tol, uint32_t max_iter, double *out)
{
    uint32_t k = 0;
    while (k < max_iter) {
        int st;
        if (accept_end(*a, *b, *fa, *fb, tol, out))
            return true;
        st = take_illinois(fn, user, a, b, fa, fb);
        if (st == ZCS_STEP_FAIL)
            return false;
        if (st == ZCS_STEP_BISECT)
            st = take_bisect(fn, user, a, b, fa, fb);
        if (st == ZCS_STEP_FAIL)
            return false;
        if (accept_end(*a, *b, *fa, *fb, tol, out))
            return true;
        k++;
    }
    return false;
}

static bool tol_ok(double tol, uint32_t max_iter)
{
    if (max_iter == 0 || !(tol > 0.0) || !isfinite(tol))
        return false;
    return true;
}

bool zcs_locate_zero_crossing(zcs_signal_fn fn, void *user,
                              double t_lo, double t_hi,
                              double time_tol_s, uint32_t max_iter,
                              double *out_t)
{
    double fa;
    double fb;
    if (out_t == NULL)
        return false;
    *out_t = 0.0;
    if (fn == NULL || !tol_ok(time_tol_s, max_iter))
        return false;
    if (!isfinite(t_lo) || !isfinite(t_hi))
        return false;
    fa = fn(t_lo, user);
    fb = fn(t_hi, user);
    if (!bracket_ok(t_lo, t_hi, fa, fb))
        return false;
    if (fa == 0.0) {
        *out_t = t_lo;
        return true;
    }
    if (fb == 0.0) {
        *out_t = t_hi;
        return true;
    }
    return refine(fn, user, &t_lo, &t_hi, &fa, &fb, time_tol_s, max_iter, out_t);
}

static bool blob_size(const zcs_sim *sim, size_t *out)
{
    size_t n = 0;
    uint32_t i = 0;
    while (i < sim->node_count) {
        size_t sn = sim->nodes[i].state_n;
        size_t on = sim->nodes[i].out_n;
        if (sn > SIZE_MAX / sizeof(double) || on > SIZE_MAX / sizeof(double))
            return false;
        if (!size_add(&n, sn * sizeof(double)))
            return false;
        if (!size_add(&n, on * sizeof(double)))
            return false;
        i++;
    }
    *out = n;
    return true;
}

size_t zcs_checkpoint_size(const zcs_sim *sim)
{
    size_t blob = 0;
    size_t total = 0;
    if (sim == NULL || !blob_size(sim, &blob))
        return 0;
    if (!size_add(&total, sizeof(struct zcs_ckpt_hdr)))
        return 0;
    if (!size_add(&total, sizeof(zcs_sim)))
        return 0;
    if (!size_add(&total, blob))
        return 0;
    return total;
}

static size_t store_blob(const zcs_sim *sim, unsigned char *dst)
{
    size_t off = 0;
    uint32_t i = 0;
    while (i < sim->node_count) {
        const zcs_node *n = &sim->nodes[i];
        size_t sb = n->state_n * sizeof(double);
        size_t ob = n->out_n * sizeof(double);
        if (sb > 0) {
            memcpy(dst + off, n->state, sb);
            off += sb;
        }
        if (ob > 0) {
            memcpy(dst + off, n->out, ob);
            off += ob;
        }
        i++;
    }
    return off;
}

static void load_blob(const zcs_sim *sim, const unsigned char *src)
{
    size_t off = 0;
    uint32_t i = 0;
    while (i < sim->node_count) {
        const zcs_node *n = &sim->nodes[i];
        size_t sb = n->state_n * sizeof(double);
        size_t ob = n->out_n * sizeof(double);
        if (sb > 0) {
            memcpy(n->state, src + off, sb);
            off += sb;
        }
        if (ob > 0) {
            memcpy(n->out, src + off, ob);
            off += ob;
        }
        i++;
    }
}

bool zcs_checkpoint(const zcs_sim *sim, void *buf, size_t cap)
{
    size_t need = zcs_checkpoint_size(sim);
    struct zcs_ckpt_hdr hdr;
    unsigned char *dst;
    size_t blob;
    if (sim == NULL || buf == NULL || need == 0 || cap < need)
        return false;
    blob = need - sizeof hdr - sizeof(zcs_sim);
    if (blob > UINT32_MAX || sizeof(zcs_sim) > UINT32_MAX)
        return false;
    hdr.magic = ZCS_CKPT_MAGIC;
    hdr.version = ZCS_CKPT_VERSION;
    hdr.sim_bytes = (uint32_t)sizeof(zcs_sim);
    hdr.blob_bytes = (uint32_t)blob;
    dst = buf;
    memcpy(dst, &hdr, sizeof hdr);
    memcpy(dst + sizeof hdr, sim, sizeof *sim);
    store_blob(sim, dst + sizeof hdr + sizeof *sim);
    return true;
}

static bool same_bindings(const zcs_sim *live, const zcs_sim *saved)
{
    uint32_t i = 0;
    if (live->node_count != saved->node_count)
        return false;
    while (i < live->node_count) {
        const zcs_node *a = &live->nodes[i];
        const zcs_node *b = &saved->nodes[i];
        if (a->state != b->state || a->out != b->out)
            return false;
        if (a->state_n != b->state_n || a->out_n != b->out_n)
            return false;
        i++;
    }
    return true;
}

static bool hdr_ok(const struct zcs_ckpt_hdr *hdr, size_t len, size_t blob)
{
    size_t need = sizeof *hdr + sizeof(zcs_sim);
    if (hdr->magic != ZCS_CKPT_MAGIC || hdr->version != ZCS_CKPT_VERSION)
        return false;
    if (hdr->sim_bytes != (uint32_t)sizeof(zcs_sim))
        return false;
    if (hdr->blob_bytes != blob)
        return false;
    if (!size_add(&need, blob))
        return false;
    return len >= need;
}

bool zcs_rollback(zcs_sim *sim, const void *buf, size_t len)
{
    struct zcs_ckpt_hdr hdr;
    zcs_sim saved;
    const unsigned char *src;
    size_t blob = 0;
    if (sim == NULL || buf == NULL || len < sizeof hdr)
        return false;
    src = buf;
    memcpy(&hdr, src, sizeof hdr);
    if (len < sizeof hdr + sizeof saved)
        return false;
    memcpy(&saved, src + sizeof hdr, sizeof saved);
    if (!blob_size(&saved, &blob) || !hdr_ok(&hdr, len, blob))
        return false;
    if (!same_bindings(sim, &saved))
        return false;
    load_blob(&saved, src + sizeof hdr + sizeof saved);
    memcpy(sim, &saved, sizeof saved);
    return true;
}
