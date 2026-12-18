/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zlogic/zlogic.h"

struct link {
    uint16_t gate, next;
};

struct simulation {
    const struct zlg_circuit *circuit;
    struct zlg_result *result;
    struct zlg_event *heap;
    size_t size, capacity, peak;
    uint64_t seq;
    struct zlg_trace_entry *trace;
    size_t trace_capacity;
    uint16_t head[ZLG_MAX_NETS];
    struct link links[3 * ZLG_MAX_GATES + 1];
    uint16_t used;
};

static enum zlg_val binary(enum zlg_val v)
{
    return v == ZLG_Z ? ZLG_X : v;
}

static enum zlg_val invert(enum zlg_val v)
{
    if (v == ZLG_X) return ZLG_X;
    return v == ZLG_0 ? ZLG_1 : ZLG_0;
}

static enum zlg_val combine(enum zlg_val a, enum zlg_val b, enum zlg_val dominant)
{
    if (a == dominant || b == dominant) return dominant;
    return a == b ? a : ZLG_X;
}

static enum zlg_val select_data(enum zlg_val a, enum zlg_val b, enum zlg_val c)
{
    if (c == ZLG_X) return a == b ? a : ZLG_X;
    return c == ZLG_0 ? a : b;
}

static enum zlg_val logic(enum zlg_kind kind, enum zlg_val a,
                          enum zlg_val b, enum zlg_val c)
{
    switch (kind) {
    case ZLG_NOT: return invert(a);
    case ZLG_AND: return combine(a, b, ZLG_0);
    case ZLG_OR: return combine(a, b, ZLG_1);
    case ZLG_NAND: return invert(combine(a, b, ZLG_0));
    case ZLG_NOR: return invert(combine(a, b, ZLG_1));
    case ZLG_XOR:
        if (a == ZLG_X || b == ZLG_X) return ZLG_X;
        return a == b ? ZLG_0 : ZLG_1;
    case ZLG_MUX2: return select_data(a, b, c);
    case ZLG_BUF_TRI:
        if (b == ZLG_X) return ZLG_X;
        return b == ZLG_0 ? ZLG_Z : a;
    case ZLG_DFF: break;
    }
    return ZLG_X;
}

static bool earlier(struct zlg_event a, struct zlg_event b)
{
    if (a.change.time_ps == b.change.time_ps) return a.seq < b.seq;
    return a.change.time_ps < b.change.time_ps;
}

static enum zlg_status push(struct simulation *s, struct zlg_trace_entry change)
{
    if (s->size == s->capacity || s->seq == UINT64_MAX) return ZLG_ERR_QUEUE;
    struct zlg_event event = {change, s->seq++};
    size_t i = s->size++;
    if (s->size > s->peak) s->peak = s->size;
    while (i > 0) {
        size_t parent = (i - 1) / 2;
        if (!earlier(event, s->heap[parent])) break;
        s->heap[i] = s->heap[parent];
        i = parent;
    }
    s->heap[i] = event;
    return ZLG_OK;
}

static struct zlg_trace_entry pop(struct simulation *s)
{
    struct zlg_trace_entry change = s->heap[0].change;
    struct zlg_event last = s->heap[--s->size];
    size_t i = 0;
    while (i < s->size / 2) {
        size_t child = 2 * i + 1;
        if (child + 1 < s->size && earlier(s->heap[child + 1], s->heap[child]))
            ++child;
        if (!earlier(s->heap[child], last)) break;
        s->heap[i] = s->heap[child];
        i = child;
    }
    s->heap[i] = last;
    return change;
}

static void connect(struct simulation *s, uint16_t net, uint16_t gate)
{
    s->links[++s->used] = (struct link){gate, s->head[net]};
    s->head[net] = s->used;
}

static bool gate_ok(const struct zlg_gate *g, size_t n)
{
    return (unsigned)g->kind <= ZLG_DFF && g->delay_ps && g->out < n &&
           g->a < n && g->b < n && g->c < n;
}

static bool build_fanout(struct simulation *s)
{
    const struct zlg_circuit *c = s->circuit;
    size_t n = c->net_count;
    /* Prepend in reverse so ties follow circuit declaration order. */
    for (size_t i = c->gate_count; i > 0; --i) {
        const struct zlg_gate *g = &c->gates[i - 1];
        if (!gate_ok(g, n)) return false;
        connect(s, g->a, i - 1);
        if (g->kind != ZLG_NOT && g->b != g->a) connect(s, g->b, i - 1);
        if ((g->kind == ZLG_DFF || g->kind == ZLG_MUX2) &&
            g->c != g->a && g->c != g->b) connect(s, g->c, i - 1);
    }
    return true;
}

static enum zlg_status evaluate(struct simulation *s, const struct zlg_gate *g,
                                struct zlg_trace_entry e, enum zlg_val old)
{
    const enum zlg_val *v = s->result->nets;
    enum zlg_val a = binary(v[g->a]), b = binary(v[g->b]), c = binary(v[g->c]);
    enum zlg_val value;
    if (g->kind == ZLG_DFF) {
        bool rising = e.net_id == g->b && old == ZLG_0 && b == ZLG_1;
        if (c == ZLG_1) value = ZLG_0;
        else if (rising) value = c == ZLG_0 ? a : ZLG_X;
        else if (e.net_id == g->c && c == ZLG_X) value = ZLG_X;
        else return ZLG_OK;
    } else {
        value = logic(g->kind, a, b, c);
    }
    if (g->delay_ps > UINT64_MAX - e.time_ps) return ZLG_ERR_TIME;
    return push(s, (struct zlg_trace_entry){e.time_ps + g->delay_ps, g->out, value});
}

static enum zlg_status step(struct simulation *s)
{
    struct zlg_trace_entry e = pop(s);
    struct zlg_result *r = s->result;
    ++r->events;
    enum zlg_val old = r->nets[e.net_id];
    if (old == e.value) return ZLG_OK;
    if (r->trace_count == s->trace_capacity) return ZLG_ERR_TRACE;
    s->trace[r->trace_count++] = e;
    r->nets[e.net_id] = e.value;
    for (uint16_t i = s->head[e.net_id]; i; i = s->links[i].next) {
        const struct zlg_gate *g = &s->circuit->gates[s->links[i].gate];
        enum zlg_status status = evaluate(s, g, e, old);
        if (status != ZLG_OK) return status;
    }
    return ZLG_OK;
}

static enum zlg_status simulate(struct simulation *s, uint64_t budget)
{
    const struct zlg_circuit *c = s->circuit;
    if (!build_fanout(s)) return ZLG_ERR_ARGUMENT;
    for (size_t i = 0; i < c->net_count; ++i) s->result->nets[i] = ZLG_X;
    for (size_t i = 0; i < c->input_count; ++i) {
        struct zlg_trace_entry e = c->inputs[i];
        if (e.net_id >= c->net_count || (unsigned)e.value > ZLG_Z)
            return ZLG_ERR_ARGUMENT;
        enum zlg_status status = push(s, e);
        if (status != ZLG_OK) return status;
    }
    while (s->size) {
        if (s->result->events == budget) return ZLG_ERR_EVENT_LIMIT;
        enum zlg_status status = step(s);
        if (status != ZLG_OK) return status;
    }
    return ZLG_OK;
}

static bool circuit_ok(const struct zlg_circuit *c)
{
    return c && c->net_count && c->net_count <= ZLG_MAX_NETS &&
           c->gate_count <= ZLG_MAX_GATES && (!c->gate_count || c->gates) &&
           (!c->input_count || c->inputs);
}

enum zlg_status zlg_run(const struct zlg_circuit *circuit,
                        struct zlg_event *queue, size_t queue_capacity,
                        struct zlg_trace_entry *trace, size_t trace_capacity,
                        uint64_t max_events, struct zlg_result *result)
{
    if (!result) return ZLG_ERR_ARGUMENT;
    *result = (struct zlg_result){0};
    if (!circuit_ok(circuit) || !queue || !trace || !queue_capacity || !trace_capacity)
        return ZLG_ERR_ARGUMENT;
    struct simulation s = {
        .circuit = circuit, .result = result, .heap = queue,
        .capacity = queue_capacity, .trace = trace, .trace_capacity = trace_capacity
    };
    enum zlg_status status = simulate(&s, max_events);
    if (status != ZLG_OK) {
        for (size_t i = 0; i < s.peak; ++i) queue[i] = (struct zlg_event){0};
        for (size_t i = 0; i < result->trace_count; ++i)
            trace[i] = (struct zlg_trace_entry){0};
        *result = (struct zlg_result){0};
    }
    return status;
}
