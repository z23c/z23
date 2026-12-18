/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zaipath/zaipath.h"

enum { max_cells = 4096, absent = UINT16_MAX };

static bool grid_ok(const struct zap_grid *g)
{
    return g && g->cost_cells && g->width && g->height &&
           g->width <= 128 && g->height <= 128 && g->width * g->height <= max_cells;
}

static bool inside(const struct zap_grid *g, struct zap_coord p)
{
    return p.x < g->width && p.y < g->height;
}

static uint16_t index_of(const struct zap_grid *g, struct zap_coord p)
{
    return (uint16_t)(p.y * g->width + p.x);
}

static struct zap_coord point(const struct zap_grid *g, uint16_t i)
{
    return (struct zap_coord){i % g->width, i / g->width};
}

static bool open_cell(const struct zap_grid *g, struct zap_coord p)
{
    return inside(g, p) && g->cost_cells[index_of(g, p)];
}

static bool clear_corner(const struct zap_grid *g, struct zap_coord a, struct zap_coord b)
{
    return g->cost_cells[a.y * g->width + b.x] && g->cost_cells[b.y * g->width + a.x];
}

struct search {
    const struct zap_grid *grid;
    struct zap_coord goal;
    uint32_t scale; /* Zero selects reverse Dijkstra. */
    uint32_t *dist;
    uint32_t score[max_cells];
    uint16_t parent[max_cells], heap[max_cells], pos[max_cells];
    uint32_t size;
};

static void init(struct search *s, const struct zap_grid *g, uint32_t *dist)
{
    s->grid = g;
    s->dist = dist;
    s->size = 0;
    s->scale = 255;
    for (uint32_t i = 0; i < g->width * g->height; ++i) {
        dist[i] = UINT32_MAX;
        s->pos[i] = absent;
        if (g->cost_cells[i] && g->cost_cells[i] < s->scale)
            s->scale = g->cost_cells[i];
    }
}

static uint32_t gap(uint16_t a, uint16_t b)
{
    return a > b ? a - b : b - a;
}

static uint32_t estimate(const struct search *s, uint16_t i)
{
    if (!s->scale)
        return 0;
    struct zap_coord p = point(s->grid, i);
    uint32_t dx = gap(p.x, s->goal.x), dy = gap(p.y, s->goal.y);
    uint32_t diag = s->grid->allow_diagonal ? (dx < dy ? dx : dy) : 0;
    return (10 * (dx + dy) - 6 * diag) * s->scale;
}

static bool before(const struct search *s, uint16_t a, uint16_t b)
{
    return s->score[a] < s->score[b] || (s->score[a] == s->score[b] && a < b);
}

static void place(struct search *s, uint32_t slot, uint16_t i)
{
    s->heap[slot] = i;
    s->pos[i] = (uint16_t)slot;
}

/* Each cell has one heap slot. A shorter route can only move it upward. */
static void offer(struct search *s, uint16_t i, uint16_t from, uint32_t cost)
{
    if (cost >= s->dist[i])
        return;
    s->dist[i] = cost;
    s->parent[i] = from;
    s->score[i] = cost + estimate(s, i);
    uint32_t slot = s->pos[i];
    if (slot == absent)
        slot = s->size++;
    while (slot) {
        uint32_t up = (slot - 1) / 2;
        if (!before(s, i, s->heap[up]))
            break;
        place(s, slot, s->heap[up]);
        slot = up;
    }
    place(s, slot, i);
}

static uint16_t pop(struct search *s)
{
    uint16_t first = s->heap[0], last = s->heap[--s->size];
    s->pos[first] = absent;
    uint32_t slot = 0;
    while (2 * slot + 1 < s->size) {
        uint32_t child = 2 * slot + 1;
        if (child + 1 < s->size && before(s, s->heap[child + 1], s->heap[child]))
            ++child;
        if (!before(s, s->heap[child], last))
            break;
        place(s, slot, s->heap[child]);
        slot = child;
    }
    if (s->size)
        place(s, slot, last);
    return first;
}

static void expand(struct search *s, uint16_t i)
{
    const struct zap_grid *g = s->grid;
    struct zap_coord a = point(g, i);
    for (int dy = -1; dy <= 1; ++dy) {
        for (int dx = -1; dx <= 1; ++dx) {
            if (!dx && !dy)
                continue;
            struct zap_coord b = {(uint16_t)(a.x + dx), (uint16_t)(a.y + dy)};
            if (!open_cell(g, b))
                continue;
            bool diagonal = dx && dy;
            if (diagonal && (!g->allow_diagonal || !clear_corner(g, a, b)))
                continue;
            uint16_t j = index_of(g, b);
            /* Reverse edges retain the forward destination's weight. */
            uint32_t weight = g->cost_cells[s->scale ? j : i];
            offer(s, j, i, s->dist[i] + (diagonal ? 14u : 10u) * weight);
        }
    }
}

static bool trace_path(const struct search *s, uint16_t end, struct zap_coord *path,
                       uint32_t cap, struct zap_result *res)
{
    uint32_t n = 0;
    for (uint16_t i = end; i != absent; i = s->parent[i])
        ++n;
    if (n > cap)
        return false;
    res->path_len = n;
    res->total_cost = s->dist[end];
    res->found = true;
    for (uint16_t i = end; i != absent; i = s->parent[i])
        path[--n] = point(s->grid, i);
    return true;
}

bool zap_astar(const struct zap_grid *g, struct zap_coord start, struct zap_coord goal,
               struct zap_coord *path, uint32_t cap, struct zap_result *res)
{
    if (!res)
        return false;
    *res = (struct zap_result){0};
    if (!grid_ok(g) || !path || !cap || !open_cell(g, start) || !open_cell(g, goal))
        return false;
    struct search s;
    uint32_t dist[max_cells];
    init(&s, g, dist);
    s.goal = goal;
    offer(&s, index_of(g, start), absent, 0);
    while (s.size) {
        uint16_t i = pop(&s);
        ++res->nodes_expanded;
        if (i == index_of(g, goal))
            return trace_path(&s, i, path, cap, res);
        expand(&s, i);
    }
    return true;
}

bool zap_dijkstra_field(const struct zap_grid *g, const struct zap_coord *goals,
                        uint32_t count, uint32_t *field)
{
    if (!grid_ok(g) || !goals || !count || !field)
        return false;
    for (uint32_t k = 0; k < count; ++k)
        if (!inside(g, goals[k]))
            return false;
    struct search s;
    init(&s, g, field);
    s.scale = 0;
    for (uint32_t k = 0; k < count; ++k)
        if (open_cell(g, goals[k]))
            offer(&s, index_of(g, goals[k]), absent, 0);
    while (s.size)
        expand(&s, pop(&s));
    return true;
}

/* Compare the next vertical and horizontal boundary times by cross multiplication.
   At an exact vertex both side cells belong to the supercover. */
static bool visible(const struct zap_grid *g, struct zap_coord a, struct zap_coord b)
{
    uint32_t dx = gap(a.x, b.x), dy = gap(a.y, b.y);
    int sx = a.x < b.x ? 1 : -1, sy = a.y < b.y ? 1 : -1;
    uint32_t tx = dy, ty = dx;
    while (a.x != b.x || a.y != b.y) {
        struct zap_coord prev = a;
        bool step_x = tx <= ty, step_y = ty <= tx;
        if (step_x) {
            a.x += sx;
            tx += 2 * dy;
        }
        if (step_y) {
            a.y += sy;
            ty += 2 * dx;
        }
        if (step_x && step_y && !clear_corner(g, prev, a))
            return false;
        if (!open_cell(g, a))
            return false;
    }
    return true;
}

bool zap_smooth_path(const struct zap_grid *g, const struct zap_coord *in, uint32_t len,
                     struct zap_coord *out, uint32_t cap, uint32_t *out_len)
{
    if (!out_len)
        return false;
    *out_len = 0;
    if (!grid_ok(g) || !in || !len || !out || !cap)
        return false;
    for (uint32_t i = 0; i < len; ++i)
        if (!open_cell(g, in[i]))
            return false;
    uint32_t n = 1, at = 0;
    out[0] = in[0];
    while (at < len - 1) {
        uint32_t next = len - 1;
        while (next > at && !visible(g, in[at], in[next]))
            --next;
        if (next == at || n == cap)
            return false;
        out[n++] = in[next];
        at = next;
    }
    *out_len = n;
    return true;
}
