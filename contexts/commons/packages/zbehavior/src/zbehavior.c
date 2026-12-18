/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic navigation, behavior trees, integer utility. */

#include "zbehavior/zbehavior.h"

#include <string.h>

enum { ZBT_MAX_DEPTH = 32, ZBT_DEPTH_MAX = 32, ZBT_WHITE = 0, ZBT_GRAY = 1, ZBT_BLACK = 2 };

enum { ZNAV_OPEN = 1, ZNAV_CLOSED = 2 };

static const int8_t k_dx[8] = {1, -1, 0, 0, 1, 1, -1, -1};
static const int8_t k_dy[8] = {0, 0, 1, -1, 1, -1, 1, -1};
static const uint8_t k_step[8] = {10, 10, 10, 10, 14, 14, 14, 14};

static uint32_t cell_count(uint32_t width, uint32_t height)
{
    if (width == 0 || height == 0 || height > UINT32_MAX / width)
        return 0;
    return width * height;
}

size_t znav_workspace_bytes(uint32_t width, uint32_t height)
{
    uint32_t n = cell_count(width, height);
    if (n == 0)
        return 0;
#if SIZE_MAX / 32u < UINT32_MAX
    if ((size_t)n > SIZE_MAX / sizeof(struct znav_cell))
        return 0;
    if ((size_t)n > SIZE_MAX / sizeof(uint32_t))
        return 0;
#endif
    size_t cells = (size_t)n * sizeof(struct znav_cell);
    size_t heap = (size_t)n * sizeof(uint32_t);
#if SIZE_MAX / 32u < UINT32_MAX
    if (cells > SIZE_MAX - heap)
        return 0;
#endif
    return cells + heap;
}

static bool cell_blocked(const struct znav_grid *grid, uint32_t x, uint32_t y)
{
    return grid->blocked[(size_t)y * grid->width + x] != 0;
}

static uint32_t abs_u(uint32_t a, uint32_t b)
{
    return a > b ? a - b : b - a;
}

static bool mul_add(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t *out)
{
    if (b != 0 && a > UINT32_MAX / b)
        return false;
    if (d != 0 && c > UINT32_MAX / d)
        return false;
    uint32_t left = a * b;
    uint32_t right = c * d;
    if (left > UINT32_MAX - right)
        return false;
    *out = left + right;
    return true;
}

static uint32_t heur(uint32_t x, uint32_t y, uint32_t gx, uint32_t gy, int conn)
{
    uint32_t dx = abs_u(x, gx);
    uint32_t dy = abs_u(y, gy);
    uint32_t h = 0;
    if (conn == ZNAV_CARDINAL) {
        if (dx > UINT32_MAX - dy)
            return 0;
        if (!mul_add(dx + dy, 10u, 0, 0, &h))
            return 0;
        return h;
    }
    uint32_t lo = dx < dy ? dx : dy;
    uint32_t hi = dx > dy ? dx : dy;
    if (!mul_add(lo, 14u, hi - lo, 10u, &h))
        return 0;
    return h;
}

static bool buffers_ok(const struct znav_query *q, uint32_t n)
{
    if (!q->cells || !q->heap || !q->path)
        return false;
    if (q->grid->blocked_len < (size_t)n)
        return false;
    if (q->cell_count < (size_t)n || q->heap_count < (size_t)n)
        return false;
    return q->connectivity == ZNAV_CARDINAL || q->connectivity == ZNAV_OCTILE;
}

static bool ends_open(const struct znav_query *q)
{
    if (q->start_x >= q->grid->width || q->start_y >= q->grid->height)
        return false;
    if (q->goal_x >= q->grid->width || q->goal_y >= q->grid->height)
        return false;
    if (cell_blocked(q->grid, q->start_x, q->start_y))
        return false;
    return !cell_blocked(q->grid, q->goal_x, q->goal_y);
}

static bool args_ok(const struct znav_query *q, const struct znav_result *out,
                    uint32_t *n_out)
{
    if (!q || !out || !q->grid || !q->grid->blocked)
        return false;
    uint32_t n = cell_count(q->grid->width, q->grid->height);
    if (!n || !buffers_ok(q, n) || !ends_open(q))
        return false;
    *n_out = n;
    return true;
}

static bool heap_before(const struct znav_cell *nodes, uint32_t a, uint32_t b)
{
    if (nodes[a].f != nodes[b].f)
        return nodes[a].f < nodes[b].f;
    if (nodes[a].h != nodes[b].h)
        return nodes[a].h < nodes[b].h;
    return a < b;
}

static void heap_swap(struct znav_cell *nodes, uint32_t *heap, uint32_t i, uint32_t j)
{
    uint32_t a = heap[i];
    uint32_t b = heap[j];
    heap[i] = b;
    heap[j] = a;
    nodes[a].heap_ix = j;
    nodes[b].heap_ix = i;
}

static void sift_up(struct znav_cell *nodes, uint32_t *heap, uint32_t i)
{
    while (i > 0) {
        uint32_t parent = (i - 1u) / 2u;
        if (!heap_before(nodes, heap[i], heap[parent]))
            break;
        heap_swap(nodes, heap, i, parent);
        i = parent;
    }
}

static void sift_down(struct znav_cell *nodes, uint32_t *heap, uint32_t n, uint32_t i)
{
    for (;;) {
        if (i > (UINT32_MAX - 1u) / 2u)
            break;
        uint32_t left = i * 2u + 1u;
        uint32_t best = i;
        if (left < n && heap_before(nodes, heap[left], heap[best]))
            best = left;
        if (left + 1u < n && heap_before(nodes, heap[left + 1u], heap[best]))
            best = left + 1u;
        if (best == i)
            break;
        heap_swap(nodes, heap, i, best);
        i = best;
    }
}

static void heap_push(struct znav_cell *nodes, uint32_t *heap, uint32_t *hn, uint32_t cell)
{
    uint32_t i = *hn;
    heap[i] = cell;
    nodes[cell].heap_ix = i;
    nodes[cell].state = ZNAV_OPEN;
    *hn = i + 1u;
    sift_up(nodes, heap, i);
}

static uint32_t heap_pop(struct znav_cell *nodes, uint32_t *heap, uint32_t *hn)
{
    uint32_t cell = heap[0];
    uint32_t last = *hn - 1u;
    *hn = last;
    nodes[cell].heap_ix = UINT32_MAX;
    if (last > 0) {
        heap[0] = heap[last];
        nodes[heap[0]].heap_ix = 0;
        sift_down(nodes, heap, last, 0);
    }
    return cell;
}

static bool step_axis(uint32_t v, int8_t delta, uint32_t limit, uint32_t *out)
{
    if (delta < 0) {
        if (v == 0)
            return false;
        *out = v - 1u;
    } else if (delta > 0) {
        if (v == UINT32_MAX)
            return false;
        *out = v + 1u;
    } else {
        *out = v;
    }
    return *out < limit;
}

static bool corner_open(const struct znav_grid *g, uint32_t x, uint32_t y, int dir)
{
    if (dir < 4)
        return true;
    uint32_t sx = 0;
    uint32_t sy = 0;
    uint32_t tx = 0;
    uint32_t ty = 0;
    if (!step_axis(x, k_dx[dir], g->width, &sx) || !step_axis(y, 0, g->height, &sy))
        return false;
    if (!step_axis(x, 0, g->width, &tx) || !step_axis(y, k_dy[dir], g->height, &ty))
        return false;
    if (cell_blocked(g, sx, sy))
        return false;
    return !cell_blocked(g, tx, ty);
}

static bool neighbor_at(const struct znav_query *q, uint32_t x, uint32_t y, int dir,
                        uint32_t *nx, uint32_t *ny)
{
    if (!step_axis(x, k_dx[dir], q->grid->width, nx))
        return false;
    if (!step_axis(y, k_dy[dir], q->grid->height, ny))
        return false;
    if (cell_blocked(q->grid, *nx, *ny))
        return false;
    if (q->connectivity == ZNAV_OCTILE && q->no_corner_cut &&
        !corner_open(q->grid, x, y, dir))
        return false;
    return true;
}

static void relax(struct znav_cell *nodes, uint32_t *heap, uint32_t *hn,
                  uint32_t cur, uint32_t nxt, uint32_t step, uint32_t h)
{
    struct znav_cell *node = &nodes[nxt];
    if (node->state == ZNAV_CLOSED)
        return;
    if (nodes[cur].g > UINT32_MAX - step)
        return;
    uint32_t g = nodes[cur].g + step;
    if (g > UINT32_MAX - h)
        return;
    if (node->state == ZNAV_OPEN && g >= node->g)
        return;
    node->g = g;
    node->h = h;
    node->f = g + h;
    node->parent = cur;
    if (node->state == ZNAV_OPEN)
        sift_up(nodes, heap, node->heap_ix);
    else
        heap_push(nodes, heap, hn, nxt);
}

static void expand(const struct znav_query *q, struct znav_cell *nodes,
                   uint32_t *heap, uint32_t *hn, uint32_t cur)
{
    uint32_t x = cur % q->grid->width;
    uint32_t y = cur / q->grid->width;
    int dirs = q->connectivity == ZNAV_CARDINAL ? 4 : 8;
    for (int dir = 0; dir < dirs; dir++) {
        uint32_t nx = 0;
        uint32_t ny = 0;
        if (!neighbor_at(q, x, y, dir, &nx, &ny))
            continue;
        uint32_t nxt = ny * q->grid->width + nx;
        uint32_t h = heur(nx, ny, q->goal_x, q->goal_y, q->connectivity);
        relax(nodes, heap, hn, cur, nxt, k_step[dir], h);
    }
}

static bool write_path(const struct znav_cell *nodes, const struct znav_query *q,
                       uint32_t n, uint32_t goal, struct znav_result *out)
{
    uint32_t start = q->start_y * q->grid->width + q->start_x;
    uint32_t len = 0;
    uint32_t cursor = goal;
    while (len <= n) {
        len++;
        if (cursor == start)
            break;
        if (nodes[cursor].parent == UINT32_MAX || nodes[cursor].parent >= n)
            return false;
        cursor = nodes[cursor].parent;
    }
    if (cursor != start || len == 0)
        return false;
    if (len > q->path_cap) {
        out->found = false;
        out->rejected = true;
        out->length = len;
        out->cost = nodes[goal].g;
        return false;
    }
    cursor = goal;
    for (uint32_t i = len; i > 0; i--) {
        q->path[i - 1u] = cursor;
        if (cursor != start)
            cursor = nodes[cursor].parent;
    }
    out->found = true;
    out->rejected = false;
    out->length = len;
    out->cost = nodes[goal].g;
    return true;
}

static void seed_start(struct znav_cell *nodes, uint32_t *heap, uint32_t *hn,
                       const struct znav_query *q, uint32_t start)
{
    nodes[start].g = 0;
    nodes[start].h = heur(q->start_x, q->start_y, q->goal_x, q->goal_y, q->connectivity);
    nodes[start].f = nodes[start].h;
    nodes[start].parent = UINT32_MAX;
    heap_push(nodes, heap, hn, start);
}

static void reject(struct znav_result *out)
{
    if (!out)
        return;
    out->found = false;
    out->rejected = true;
    out->length = 0;
    out->cost = 0;
}

bool znav_grid_find_path(const struct znav_query *query, struct znav_result *out)
{
    uint32_t n = 0;
    if (!args_ok(query, out, &n)) {
        reject(out);
        return false;
    }
    out->found = false;
    out->rejected = false;
    out->length = 0;
    out->cost = 0;
    struct znav_cell *nodes = query->cells;
    uint32_t *heap = query->heap;
    memset(nodes, 0, (size_t)n * sizeof(*nodes));
    uint32_t start = query->start_y * query->grid->width + query->start_x;
    uint32_t goal = query->goal_y * query->grid->width + query->goal_x;
    uint32_t hn = 0;
    seed_start(nodes, heap, &hn, query, start);
    while (hn > 0) {
        uint32_t cur = heap_pop(nodes, heap, &hn);
        if (nodes[cur].state == ZNAV_CLOSED)
            continue;
        nodes[cur].state = ZNAV_CLOSED;
        if (cur == goal)
            return write_path(nodes, query, n, goal, out);
        expand(query, nodes, heap, &hn, cur);
    }
    return false;
}

/* ---------- behavior tree ---------- */

static bool tree_ptr(const struct zbt_tree *tree)
{
    if (!tree || tree->node_count == 0 || tree->node_count > UINT16_MAX)
        return false;
    if (!tree->nodes)
        return false;
    if (tree->child_index_count > 0 && !tree->child_index)
        return false;
    return true;
}

static int shape_of(const struct zbt_node *node, uint32_t index_count)
{
    uint32_t begin = node->child_begin;
    uint32_t count = node->child_count;
    if (begin > index_count || count > index_count - begin)
        return ZBT_BAD_INDEX;
    if (node->kind == ZBT_LEAF)
        return count == 0 ? ZBT_OK : ZBT_BAD_SHAPE;
    if (node->kind == ZBT_INVERTER || node->kind == ZBT_REPEAT_N)
        return count == 1 ? ZBT_OK : ZBT_BAD_SHAPE;
    if (node->kind == ZBT_SEQUENCE || node->kind == ZBT_SELECTOR)
        return ZBT_OK;
    return ZBT_BAD_SHAPE;
}

static int walk(const struct zbt_tree *tree, uint8_t *color, uint8_t *memo_height,
                uint32_t idx, uint32_t depth)
{
    if (depth > ZBT_MAX_DEPTH)
        return ZBT_BAD_DEPTH;
    if (color[idx] == ZBT_GRAY)
        return ZBT_BAD_CYCLE;
    if (color[idx] == ZBT_BLACK)
        return ZBT_OK;
    int shape = shape_of(&tree->nodes[idx], tree->child_index_count);
    if (shape != ZBT_OK)
        return shape;
    color[idx] = ZBT_GRAY;
    const struct zbt_node *node = &tree->nodes[idx];
    uint8_t below = 0;
    for (uint16_t c = 0; c < node->child_count; c++) {
        uint16_t child = tree->child_index[node->child_begin + c];
        if ((uint32_t)child >= tree->node_count)
            return ZBT_BAD_INDEX;
        /* A deeper path into an already measured subtree must fail closed. */
        if (color[child] == ZBT_BLACK &&
            depth - 1u + memo_height[child] > ZBT_MAX_DEPTH)
            return ZBT_BAD_DEPTH;
        int rc = walk(tree, color, memo_height, child, depth + 1u);
        if (rc != ZBT_OK)
            return rc;
        if (memo_height[child] > below)
            below = memo_height[child];
    }
    if (below >= ZBT_DEPTH_MAX)
        return ZBT_BAD_DEPTH;
    memo_height[idx] = (uint8_t)(below + 1u);
    color[idx] = ZBT_BLACK;
    return ZBT_OK;
}

int zbt_validate(const struct zbt_tree *tree, uint8_t *color, uint8_t *depth,
                 uint32_t slot_count)
{
    if (!tree_ptr(tree) || !color || !depth || slot_count < tree->node_count)
        return ZBT_BAD_ARG;
    memset(color, 0, tree->node_count);
    memset(depth, 0, tree->node_count);
    for (uint32_t i = 0; i < tree->node_count; i++) {
        int rc = walk(tree, color, depth, i, 1u);
        if (rc != ZBT_OK)
            return rc;
    }
    return ZBT_OK;
}

static enum zbt_status tick_at(const struct zbt_tree *tree, struct zbt_slot *mem,
                               uint32_t idx, int depth, zbt_leaf_fn leaf, void *ctx);

static void clear_cursor(struct zbt_slot *mem, uint32_t idx)
{
    mem[idx].step = 0;
    mem[idx].running = 0;
}

static bool child_slot(const struct zbt_tree *tree, uint32_t idx, uint16_t slot,
                       uint32_t *child)
{
    const struct zbt_node *node = &tree->nodes[idx];
    uint32_t at = (uint32_t)node->child_begin + slot;
    if ((uint32_t)slot >= node->child_count || at >= tree->child_index_count)
        return false;
    uint32_t c = tree->child_index[at];
    if (c >= tree->node_count)
        return false;
    *child = c;
    return true;
}

static enum zbt_status tick_list(const struct zbt_tree *tree, struct zbt_slot *mem,
                                 uint32_t idx, int depth, zbt_leaf_fn leaf, void *ctx,
                                 bool sequence)
{
    const struct zbt_node *node = &tree->nodes[idx];
    uint16_t slot = mem[idx].running ? mem[idx].step : 0;
    enum zbt_status stop = sequence ? ZBT_FAILURE : ZBT_SUCCESS;
    enum zbt_status pass = sequence ? ZBT_SUCCESS : ZBT_FAILURE;
    for (; slot < node->child_count; slot++) {
        uint32_t child = 0;
        if (!child_slot(tree, idx, slot, &child))
            return ZBT_FAILURE;
        enum zbt_status st = tick_at(tree, mem, child, depth + 1, leaf, ctx);
        if (st == ZBT_RUNNING) {
            mem[idx].running = 1;
            mem[idx].step = slot;
            return ZBT_RUNNING;
        }
        if (st == stop) {
            clear_cursor(mem, idx);
            return stop;
        }
    }
    clear_cursor(mem, idx);
    return pass;
}

static enum zbt_status tick_invert(const struct zbt_tree *tree, struct zbt_slot *mem,
                                   uint32_t idx, int depth, zbt_leaf_fn leaf, void *ctx)
{
    uint32_t child = 0;
    if (!child_slot(tree, idx, 0, &child))
        return ZBT_FAILURE;
    enum zbt_status st = tick_at(tree, mem, child, depth + 1, leaf, ctx);
    if (st == ZBT_RUNNING)
        return ZBT_RUNNING;
    clear_cursor(mem, idx);
    return st == ZBT_SUCCESS ? ZBT_FAILURE : ZBT_SUCCESS;
}

static void rewind_child(struct zbt_slot *mem, uint32_t child)
{
    mem[child].step = 0;
    mem[child].running = 0;
}

static enum zbt_status tick_repeat(const struct zbt_tree *tree, struct zbt_slot *mem,
                                   uint32_t idx, int depth, zbt_leaf_fn leaf, void *ctx)
{
    uint16_t need = tree->nodes[idx].aux;
    uint16_t done = mem[idx].running ? mem[idx].step : 0;
    uint32_t child = 0;
    if (!child_slot(tree, idx, 0, &child))
        return ZBT_FAILURE;
    while (done < need) {
        enum zbt_status st = tick_at(tree, mem, child, depth + 1, leaf, ctx);
        if (st == ZBT_RUNNING) {
            mem[idx].running = 1;
            mem[idx].step = done;
            return ZBT_RUNNING;
        }
        if (st == ZBT_FAILURE) {
            clear_cursor(mem, idx);
            return ZBT_FAILURE;
        }
        done++;
        rewind_child(mem, child);
    }
    clear_cursor(mem, idx);
    return ZBT_SUCCESS;
}

static enum zbt_status tick_at(const struct zbt_tree *tree, struct zbt_slot *mem,
                               uint32_t idx, int depth, zbt_leaf_fn leaf, void *ctx)
{
    if (depth > ZBT_DEPTH_MAX || idx >= tree->node_count)
        return ZBT_FAILURE;
    uint8_t kind = tree->nodes[idx].kind;
    if (kind == ZBT_LEAF)
        return leaf ? leaf(&tree->nodes[idx], ctx) : ZBT_FAILURE;
    if (kind == ZBT_SEQUENCE)
        return tick_list(tree, mem, idx, depth, leaf, ctx, true);
    if (kind == ZBT_SELECTOR)
        return tick_list(tree, mem, idx, depth, leaf, ctx, false);
    if (kind == ZBT_INVERTER)
        return tick_invert(tree, mem, idx, depth, leaf, ctx);
    if (kind == ZBT_REPEAT_N)
        return tick_repeat(tree, mem, idx, depth, leaf, ctx);
    return ZBT_FAILURE;
}

enum zbt_status zbt_tick(const struct zbt_tree *tree, struct zbt_slot *mem,
                         uint32_t mem_count, zbt_leaf_fn leaf, void *ctx)
{
    if (!tree_ptr(tree) || !mem || mem_count < tree->node_count)
        return ZBT_FAILURE;
    return tick_at(tree, mem, 0, 1, leaf, ctx);
}

/* ---------- utility ---------- */

enum { ZUTIL_FULL = 10000 };

static int axis_of(int32_t value, int32_t min, int32_t max, int32_t *axis)
{
    if (max < min)
        return 0;
    if (max == min) {
        *axis = value == min ? ZUTIL_FULL : 0;
        return 1;
    }
    if (value <= min) {
        *axis = 0;
        return 1;
    }
    if (value >= max) {
        *axis = ZUTIL_FULL;
        return 1;
    }
    int64_t num = ((int64_t)value - (int64_t)min) * (int64_t)ZUTIL_FULL;
    int64_t den = (int64_t)max - (int64_t)min;
    *axis = (int32_t)(num / den);
    return 1;
}

bool zutil_score(const struct zutil_action *action, int32_t *score)
{
    if (!action || !score)
        return false;
    if (action->count > 0 && !action->items)
        return false;
    uint64_t acc = 0;
    uint64_t weights = 0;
    for (uint32_t i = 0; i < action->count; i++) {
        const struct zutil_consideration *item = &action->items[i];
        if (item->weight_bp < 0)
            return false;
        int32_t axis = 0;
        if (!axis_of(item->value, item->min, item->max, &axis))
            return false;
        if (item->weight_bp == 0)
            continue;
        uint64_t term = (uint64_t)axis * (uint64_t)item->weight_bp;
        uint64_t weight = (uint64_t)item->weight_bp;
        if (UINT64_MAX - term < acc || UINT64_MAX - weight < weights)
            return false;
        acc += term;
        weights += weight;
    }
    if (weights == 0) {
        *score = 0;
        return true;
    }
    uint64_t mixed = acc / weights;
    if (mixed > ZUTIL_FULL)
        mixed = ZUTIL_FULL;
    *score = (int32_t)mixed;
    return true;
}

struct zutil_choice zutil_select_best(const struct zutil_action *actions, uint32_t count)
{
    struct zutil_choice choice = {0};
    if (!actions || count == 0)
        return choice;
    int32_t best = 0;
    bool any = false;
    for (uint32_t i = 0; i < count; i++) {
        int32_t score = 0;
        if (!zutil_score(&actions[i], &score)) {
            choice.ok = false;
            choice.index = 0;
            choice.score = 0;
            return choice;
        }
        if (!any || score > best) {
            any = true;
            best = score;
            choice.index = i;
            choice.score = score;
        }
    }
    choice.ok = any;
    return choice;
}
