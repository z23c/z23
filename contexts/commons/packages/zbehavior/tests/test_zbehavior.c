/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: optimality, resume, tie-break, and overflow tests for zbehavior. */

#include "zbehavior/zbehavior.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fails;

static void expect(int cond, const char *msg)
{
    if (cond)
        return;
    fprintf(stderr, "FAIL %s\n", msg);
    g_fails++;
}

enum { SMALL_W = 5, SMALL_H = 5, SMALL_N = 25 };

struct nav_buf {
    struct znav_cell cells[64];
    uint32_t heap[64];
    uint32_t path[64];
    uint32_t again[64];
};

static void query_of(struct znav_query *q, const struct znav_grid *grid,
                     struct nav_buf *buf, uint32_t sx, uint32_t sy,
                     uint32_t gx, uint32_t gy, int conn, bool cut)
{
    memset(q, 0, sizeof(*q));
    q->grid = grid;
    q->start_x = sx;
    q->start_y = sy;
    q->goal_x = gx;
    q->goal_y = gy;
    q->connectivity = conn;
    q->no_corner_cut = cut;
    q->cells = buf->cells;
    q->cell_count = 64;
    q->heap = buf->heap;
    q->heap_count = 64;
    q->path = buf->path;
    q->path_cap = 64;
}

static uint32_t bfs4(const uint8_t *blocked, uint32_t w, uint32_t h,
                     uint32_t start, uint32_t goal, uint32_t *dist, uint32_t *queue)
{
    uint32_t n = w * h;
    for (uint32_t i = 0; i < n; i++)
        dist[i] = UINT32_MAX;
    uint32_t head = 0;
    uint32_t tail = 0;
    dist[start] = 0;
    queue[tail++] = start;
    static const int8_t dx[4] = {1, -1, 0, 0};
    static const int8_t dy[4] = {0, 0, 1, -1};
    while (head < tail) {
        uint32_t u = queue[head++];
        if (u == goal)
            return dist[u];
        uint32_t x = u % w;
        uint32_t y = u / w;
        for (int k = 0; k < 4; k++) {
            int xx = (int)x + dx[k];
            int yy = (int)y + dy[k];
            if (xx < 0 || yy < 0 || (uint32_t)xx >= w || (uint32_t)yy >= h)
                continue;
            uint32_t v = (uint32_t)yy * w + (uint32_t)xx;
            if (blocked[v] || dist[v] != UINT32_MAX)
                continue;
            dist[v] = dist[u] + 1u;
            queue[tail++] = v;
        }
    }
    return UINT32_MAX;
}

static void test_open_row(void)
{
    uint8_t blocked[SMALL_N];
    memset(blocked, 0, sizeof blocked);
    struct znav_grid grid = {SMALL_W, SMALL_H, blocked, sizeof blocked};
    struct nav_buf buf;
    struct znav_query q;
    struct znav_result r;
    size_t need = znav_workspace_bytes(SMALL_W, SMALL_H);
    expect(need > 0 && need <= sizeof(buf.cells) + sizeof(buf.heap), "workspace bytes");
    query_of(&q, &grid, &buf, 0, 0, 4, 0, ZNAV_CARDINAL, false);
    expect(znav_grid_find_path(&q, &r) && r.found && !r.rejected, "open row found");
    expect(r.length == 5 && r.cost == 40, "open row cost");
    expect(buf.path[0] == 0 && buf.path[4] == 4, "open row ends");
    memcpy(buf.again, buf.path, r.length * sizeof(uint32_t));
    expect(znav_grid_find_path(&q, &r) && r.length == 5, "open row rerun");
    expect(memcmp(buf.again, buf.path, 5u * sizeof(uint32_t)) == 0, "bit identical");
}

static void test_wall(void)
{
    uint8_t blocked[SMALL_N];
    memset(blocked, 0, sizeof blocked);
    blocked[1] = 1;
    blocked[6] = 1;
    blocked[11] = 1;
    struct znav_grid grid = {SMALL_W, SMALL_H, blocked, sizeof blocked};
    struct nav_buf buf;
    struct znav_query q;
    struct znav_result r;
    query_of(&q, &grid, &buf, 0, 2, 2, 2, ZNAV_CARDINAL, false);
    expect(znav_grid_find_path(&q, &r) && r.found, "wall found");
    uint32_t dist[SMALL_N];
    uint32_t queue[SMALL_N];
    uint32_t steps = bfs4(blocked, SMALL_W, SMALL_H, 2u * SMALL_W, 2u * SMALL_W + 2u,
                          dist, queue);
    expect(steps != UINT32_MAX && r.cost == steps * 10u, "wall optimal");
    expect(r.length == steps + 1u, "wall length");
}

static void test_corner(void)
{
    uint8_t blocked[4] = {0, 0, 1, 0};
    struct znav_grid grid = {2, 2, blocked, sizeof blocked};
    struct nav_buf buf;
    struct znav_query q;
    struct znav_result r;
    query_of(&q, &grid, &buf, 0, 0, 1, 1, ZNAV_OCTILE, false);
    expect(znav_grid_find_path(&q, &r) && r.found, "cut allowed");
    expect(r.cost == 14 && r.length == 2, "diagonal step");
    query_of(&q, &grid, &buf, 0, 0, 1, 1, ZNAV_OCTILE, true);
    expect(znav_grid_find_path(&q, &r) && r.found, "no cut");
    expect(r.cost == 20 && r.length == 3, "corner walked around");
    expect(buf.path[0] == 0 && buf.path[1] == 1 && buf.path[2] == 3, "corner cells");
}

static void test_unreachable_and_reject(void)
{
    uint8_t blocked[SMALL_N];
    memset(blocked, 0, sizeof blocked);
    for (uint32_t y = 0; y < SMALL_H; y++)
        blocked[y * SMALL_W + 2u] = 1;
    struct znav_grid grid = {SMALL_W, SMALL_H, blocked, sizeof blocked};
    struct nav_buf buf;
    struct znav_query q;
    struct znav_result r;
    query_of(&q, &grid, &buf, 0, 0, 4, 4, ZNAV_CARDINAL, false);
    expect(!znav_grid_find_path(&q, &r) && !r.found && !r.rejected, "unreachable");
    query_of(&q, &grid, &buf, 0, 0, 9, 0, ZNAV_CARDINAL, false);
    expect(!znav_grid_find_path(&q, &r) && r.rejected, "oob goal");
    expect(!znav_grid_find_path(NULL, &r) && r.rejected, "null query");
    query_of(&q, &grid, &buf, 0, 0, 4, 4, ZNAV_CARDINAL, false);
    blocked[0] = 1;
    expect(!znav_grid_find_path(&q, &r) && r.rejected, "blocked start");
    blocked[0] = 0;
    q.cell_count = 1;
    expect(!znav_grid_find_path(&q, &r) && r.rejected && !r.found, "tiny workspace");
    q.cell_count = 64;
    grid.blocked_len = 3;
    expect(!znav_grid_find_path(&q, &r) && r.rejected && !r.found, "short mask");
    expect(znav_workspace_bytes(0, 4) == 0, "zero width");
    expect(znav_workspace_bytes(65536u, 65536u) == 0, "overflow product");
    q.grid = NULL;
    expect(!znav_grid_find_path(&q, &r) && r.rejected, "null grid");
}

static void test_short_path(void)
{
    uint8_t blocked[SMALL_N];
    memset(blocked, 0, sizeof blocked);
    struct znav_grid grid = {SMALL_W, SMALL_H, blocked, sizeof blocked};
    struct nav_buf buf;
    struct znav_query q;
    struct znav_result r;
    query_of(&q, &grid, &buf, 0, 0, 4, 0, ZNAV_CARDINAL, false);
    q.path_cap = 2;
    expect(!znav_grid_find_path(&q, &r) && r.rejected && !r.found && r.length == 5,
           "short path buffer");
    q.path_cap = 64;
    expect(znav_grid_find_path(&q, &r) && r.found && !r.rejected, "path cap restored");
}

enum { MAZE = 100, MAZE_N = 10000 };

static struct znav_cell g_maze_cells[MAZE_N];
static uint32_t g_maze_heap[MAZE_N];
static uint8_t g_maze_blocked[MAZE_N];
static uint32_t g_maze_path[MAZE_N];
static uint32_t g_maze_copy[MAZE_N];
static uint32_t g_bfs_dist[MAZE_N];
static uint32_t g_bfs_q[MAZE_N];

static void paint_maze(void)
{
    memset(g_maze_blocked, 0, sizeof g_maze_blocked);
    for (uint32_t x = 1; x < MAZE; x += 2u) {
        uint32_t door = (x * 17u) % MAZE;
        for (uint32_t y = 0; y < MAZE; y++) {
            if (y != door)
                g_maze_blocked[y * MAZE + x] = 1;
        }
    }
}

static void test_maze100(void)
{
    paint_maze();
    struct znav_grid grid = {MAZE, MAZE, g_maze_blocked, sizeof g_maze_blocked};
    size_t need = znav_workspace_bytes(MAZE, MAZE);
    expect(need > 0 && need <= sizeof g_maze_cells + sizeof g_maze_heap, "maze workspace");
    struct znav_query q;
    memset(&q, 0, sizeof q);
    q.grid = &grid;
    q.goal_x = MAZE - 2u;
    q.goal_y = MAZE - 1u;
    q.connectivity = ZNAV_CARDINAL;
    q.cells = g_maze_cells;
    q.cell_count = MAZE_N;
    q.heap = g_maze_heap;
    q.heap_count = MAZE_N;
    q.path = g_maze_path;
    q.path_cap = MAZE_N;
    struct znav_result r;
    clock_t t0 = clock();
    bool found = znav_grid_find_path(&q, &r);
    clock_t t1 = clock();
    uint64_t ticks = t1 >= t0 ? (uint64_t)(t1 - t0) : 0;
    uint64_t us = ticks * 1000000ull / (uint64_t)CLOCKS_PER_SEC;
    printf("maze100_us %llu cost %u length %u\n",
           (unsigned long long)us, r.cost, r.length);
    expect(found && r.found && !r.rejected, "maze found");
    uint32_t goal = (MAZE - 1u) * MAZE + (MAZE - 2u);
    uint32_t steps = bfs4(g_maze_blocked, MAZE, MAZE, 0, goal, g_bfs_dist, g_bfs_q);
    expect(steps != UINT32_MAX && r.cost == steps * 10u, "maze optimal");
    expect(r.length == steps + 1u, "maze length");
    memcpy(g_maze_copy, g_maze_path, (size_t)r.length * sizeof(uint32_t));
    expect(znav_grid_find_path(&q, &r), "maze rerun");
    expect(memcmp(g_maze_copy, g_maze_path, (size_t)r.length * sizeof(uint32_t)) == 0,
           "maze identical");
}

static enum zbt_status scripted(const struct zbt_node *node, void *ctx)
{
    uint8_t *script = ctx;
    uint8_t slot = script[0];
    script[0] = (uint8_t)(slot + 1u);
    return (enum zbt_status)script[1u + node->aux];
}

static void test_tree(void)
{
    struct zbt_node nodes[8];
    uint16_t kids[8];
    memset(nodes, 0, sizeof nodes);
    nodes[0].kind = ZBT_SEQUENCE;
    nodes[0].child_begin = 0;
    nodes[0].child_count = 2;
    nodes[1].kind = ZBT_LEAF;
    nodes[1].aux = 0;
    nodes[2].kind = ZBT_LEAF;
    nodes[2].aux = 1;
    kids[0] = 1;
    kids[1] = 2;
    struct zbt_tree tree = {nodes, 3, kids, 2};
    uint8_t color[8];
    uint8_t depth[8];
    expect(zbt_validate(&tree, color, depth, 8) == ZBT_OK, "seq valid");
    struct zbt_slot mem[8];
    memset(mem, 0, sizeof mem);
    uint8_t script[8] = {0, ZBT_SUCCESS, ZBT_SUCCESS};
    expect(zbt_tick(&tree, mem, 8, scripted, script) == ZBT_SUCCESS, "seq success");

    memset(mem, 0, sizeof mem);
    uint8_t fail_script[8] = {0, ZBT_SUCCESS, ZBT_FAILURE};
    expect(zbt_tick(&tree, mem, 8, scripted, fail_script) == ZBT_FAILURE, "seq fail");

    nodes[0].kind = ZBT_SELECTOR;
    memset(mem, 0, sizeof mem);
    uint8_t sel[8] = {0, ZBT_FAILURE, ZBT_SUCCESS};
    expect(zbt_tick(&tree, mem, 8, scripted, sel) == ZBT_SUCCESS, "selector");

    nodes[0].kind = ZBT_INVERTER;
    nodes[0].child_count = 1;
    memset(mem, 0, sizeof mem);
    uint8_t inv[8] = {0, ZBT_SUCCESS};
    expect(zbt_tick(&tree, mem, 8, scripted, inv) == ZBT_FAILURE, "inverter");

    nodes[0].kind = ZBT_REPEAT_N;
    nodes[0].aux = 3;
    nodes[0].child_count = 1;
    memset(mem, 0, sizeof mem);
    uint8_t rep[8] = {0, ZBT_SUCCESS, ZBT_SUCCESS, ZBT_SUCCESS};
    expect(zbt_tick(&tree, mem, 8, scripted, rep) == ZBT_SUCCESS, "repeat");
    expect(rep[0] == 3, "repeat calls");
}

struct run_leaf {
    int calls;
    int left;
};

static enum zbt_status run_then_ok(const struct zbt_node *node, void *ctx)
{
    struct run_leaf *bag = ctx;
    bag->calls++;
    if (node->aux == 0 && bag->left > 0) {
        bag->left--;
        return ZBT_RUNNING;
    }
    return ZBT_SUCCESS;
}

static void test_running(void)
{
    struct zbt_node nodes[3];
    uint16_t kids[2] = {1, 2};
    memset(nodes, 0, sizeof nodes);
    nodes[0].kind = ZBT_SEQUENCE;
    nodes[0].child_count = 2;
    nodes[1].kind = ZBT_LEAF;
    nodes[1].aux = 0;
    nodes[2].kind = ZBT_LEAF;
    nodes[2].aux = 1;
    struct zbt_tree tree = {nodes, 3, kids, 2};
    struct zbt_slot mem[3];
    memset(mem, 0, sizeof mem);
    struct run_leaf bag = {0, 2};
    expect(zbt_tick(&tree, mem, 3, run_then_ok, &bag) == ZBT_RUNNING, "run1");
    expect(zbt_tick(&tree, mem, 3, run_then_ok, &bag) == ZBT_RUNNING, "run2");
    expect(zbt_tick(&tree, mem, 3, run_then_ok, &bag) == ZBT_SUCCESS, "run3");
    expect(bag.calls == 4, "resumed then second leaf");
}

static enum zbt_status count_leaf(const struct zbt_node *node, void *ctx)
{
    int *calls = ctx;
    calls[node->aux]++;
    if (node->aux == 1 && calls[1] == 1)
        return ZBT_RUNNING;
    return ZBT_SUCCESS;
}

static void test_resume_nonzero_slot(void)
{
    struct zbt_node nodes[4];
    uint16_t kids[3] = {1, 2, 3};
    memset(nodes, 0, sizeof nodes);
    nodes[0].kind = ZBT_SEQUENCE;
    nodes[0].child_count = 3;
    nodes[1].kind = ZBT_LEAF;
    nodes[1].aux = 0;
    nodes[2].kind = ZBT_LEAF;
    nodes[2].aux = 1;
    nodes[3].kind = ZBT_LEAF;
    nodes[3].aux = 2;
    struct zbt_tree tree = {nodes, 4, kids, 3};
    struct zbt_slot mem[4];
    memset(mem, 0, sizeof mem);
    int calls[3] = {0, 0, 0};
    expect(zbt_tick(&tree, mem, 4, count_leaf, calls) == ZBT_RUNNING, "slot1 running");
    expect(calls[0] == 1 && calls[1] == 1 && calls[2] == 0, "slot0 once before resume");
    expect(mem[0].running == 1 && mem[0].step == 1, "cursor parked on slot 1");
    expect(zbt_tick(&tree, mem, 4, count_leaf, calls) == ZBT_SUCCESS, "slot1 resume");
    expect(calls[0] == 1 && calls[1] == 2 && calls[2] == 1, "slot0 not rerun");
}

static void test_validate_rejects(void)
{
    struct zbt_node nodes[40];
    uint16_t kids[40];
    memset(nodes, 0, sizeof nodes);
    memset(kids, 0, sizeof kids);
    nodes[0].kind = ZBT_SEQUENCE;
    nodes[0].child_count = 1;
    nodes[1].kind = ZBT_SEQUENCE;
    nodes[1].child_begin = 1;
    nodes[1].child_count = 1;
    kids[0] = 1;
    kids[1] = 0;
    struct zbt_tree tree = {nodes, 2, kids, 2};
    uint8_t color[40];
    uint8_t depth[40];
    expect(zbt_validate(&tree, color, depth, 40) == ZBT_BAD_CYCLE, "cycle");

    nodes[0].kind = ZBT_LEAF;
    nodes[0].child_count = 1;
    kids[0] = 9;
    tree.node_count = 1;
    tree.child_index_count = 1;
    expect(zbt_validate(&tree, color, depth, 40) == ZBT_BAD_SHAPE ||
               zbt_validate(&tree, color, depth, 40) == ZBT_BAD_INDEX,
           "bad leaf");

    memset(nodes, 0, sizeof nodes);
    for (uint16_t i = 0; i < 33; i++) {
        nodes[i].kind = ZBT_SEQUENCE;
        nodes[i].child_begin = i;
        nodes[i].child_count = i == 32 ? 0 : 1;
        kids[i] = (uint16_t)(i + 1u);
    }
    tree.nodes = nodes;
    tree.node_count = 33;
    tree.child_index = kids;
    tree.child_index_count = 33;
    expect(zbt_validate(&tree, color, depth, 40) == ZBT_BAD_DEPTH, "depth 33");

    tree.node_count = 32;
    nodes[31].child_count = 0;
    expect(zbt_validate(&tree, color, depth, 40) == ZBT_OK, "depth 32");
    expect(zbt_validate(NULL, color, depth, 40) == ZBT_BAD_ARG, "null tree");

    struct zbt_node dag[2];
    uint16_t shared[64];
    memset(dag, 0, sizeof dag);
    dag[0].kind = ZBT_SEQUENCE;
    dag[0].child_count = 64;
    dag[1].kind = ZBT_LEAF;
    for (uint16_t i = 0; i < 64; i++)
        shared[i] = 1;
    struct zbt_tree wide = {dag, 2, shared, 64};
    uint8_t wide_color[2];
    uint8_t wide_depth[2];
    expect(zbt_validate(&wide, wide_color, wide_depth, 2) == ZBT_OK, "shared leaf dag");
    expect(wide_depth[0] == 2 && wide_depth[1] == 1, "shared leaf height");
}

static void test_validate_deep_chain(void)
{
    enum { N = 2000 };
    static struct zbt_node nodes[N];
    static uint16_t kids[N];
    static uint8_t color[N];
    static uint8_t height[N];
    memset(nodes, 0, sizeof nodes);
    for (uint16_t i = 0; i < N; i++) {
        nodes[i].kind = ZBT_SEQUENCE;
        nodes[i].child_begin = i;
        nodes[i].child_count = (uint16_t)(i + 1u == N ? 0u : 1u);
        kids[i] = (uint16_t)(i + 1u);
    }
    struct zbt_tree tree = {nodes, N, kids, N - 1u};
    expect(zbt_validate(&tree, color, height, N) == ZBT_BAD_DEPTH, "depth 2000");
}

static void test_utility(void)
{
    struct zutil_consideration low = {25, 0, 100, 10000};
    struct zutil_consideration high = {75, 0, 100, 10000};
    struct zutil_action actions[3];
    actions[0].items = &low;
    actions[0].count = 1;
    actions[1].items = &high;
    actions[1].count = 1;
    struct zutil_choice pick = zutil_select_best(actions, 2);
    expect(pick.ok && pick.index == 1 && pick.score == 7500, "best score");

    struct zutil_consideration same = {50, 0, 100, 10000};
    actions[1].items = &same;
    actions[0].items = &same;
    pick = zutil_select_best(actions, 2);
    expect(pick.ok && pick.index == 0 && pick.score == 5000, "tie low index");

    struct zutil_consideration sat = {100000, 0, 100, 10000};
    struct zutil_action one = {&sat, 1};
    int32_t score = -1;
    expect(zutil_score(&one, &score) && score == 10000, "saturate high");
    sat.value = -100000;
    expect(zutil_score(&one, &score) && score == 0, "saturate low");

    struct zutil_consideration huge = {50, 0, 100, INT32_MAX};
    one.items = &huge;
    expect(zutil_score(&one, &score) && score == 5000, "wide weight");

    struct zutil_consideration ends[2] = {
        {100, 0, 100, INT32_MAX},
        {0, 0, 100, INT32_MAX},
    };
    one.items = ends;
    one.count = 2;
    expect(zutil_score(&one, &score) && score == 5000, "weight average");

    struct zutil_consideration bad = {1, 5, 4, 10};
    one.items = &bad;
    one.count = 1;
    expect(!zutil_score(&one, &score), "inverted range");
    actions[0].items = &bad;
    actions[0].count = 1;
    actions[1].items = &same;
    actions[1].count = 1;
    pick = zutil_select_best(actions, 2);
    expect(!pick.ok, "select rejects bad action");

    struct zutil_consideration edge = {INT32_MAX, INT32_MIN, INT32_MAX, 10000};
    one.items = &edge;
    expect(zutil_score(&one, &score) && score == 10000, "int32 ends");
    edge.value = INT32_MIN;
    expect(zutil_score(&one, &score) && score == 0, "int32 min value");
    expect(!zutil_select_best(NULL, 2).ok, "null actions");

    enum { OVER_N = 860000 };
    static struct zutil_consideration over[OVER_N];
    for (uint32_t i = 0; i < OVER_N; i++) {
        over[i].value = 100;
        over[i].min = 0;
        over[i].max = 100;
        over[i].weight_bp = INT32_MAX;
    }
    struct zutil_action heavy = {over, OVER_N};
    expect(!zutil_score(&heavy, &score), "weighted sum overflow");
}

int main(void)
{
    test_open_row();
    test_wall();
    test_corner();
    test_unreachable_and_reject();
    test_short_path();
    test_maze100();
    test_tree();
    test_running();
    test_resume_nonzero_slot();
    test_validate_rejects();
    test_validate_deep_chain();
    test_utility();
    if (g_fails) {
        fprintf(stderr, "%d failed\n", g_fails);
        return 1;
    }
    printf("ok\n");
    return 0;
}
