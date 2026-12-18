/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znav/znav.h"
#include "znav_internal.h"

#include <math.h>

static int znav_grid_shape(const struct znav_grid *grid, size_t *count)
{
    size_t n;
    if (!grid || !count || grid->width == 0 || grid->height == 0)
        return 0;
    n = (size_t)grid->width;
    if ((size_t)grid->height > SIZE_MAX / n)
        return 0;
    n *= (size_t)grid->height;
    if (n > UINT32_MAX)
        return 0;
    if (grid->weights && grid->weight_count < n)
        return 0;
    *count = n;
    return 1;
}

int znavi_grid_valid(const struct znav_grid *grid, size_t *count)
{
    size_t i;
    size_t n;
    if (!znav_grid_shape(grid, &n))
        return 0;
    for (i = 0; grid->weights && i < n; i++) {
        double w = grid->weights[i];
        if (!isfinite(w) || w < 0.0 || (w > 0.0 && w < 1.0))
            return 0;
    }
    *count = n;
    return 1;
}

static double znav_grid_heuristic(const struct znav_grid *grid,
                                  uint32_t cell, uint32_t goal,
                                  bool diagonal)
{
    uint32_t x = cell % grid->width;
    uint32_t y = cell / grid->width;
    uint32_t gx = goal % grid->width;
    uint32_t gy = goal / grid->width;
    double dx = fabs((double)x - (double)gx);
    double dy = fabs((double)y - (double)gy);
    double low = dx < dy ? dx : dy;
    if (!diagonal)
        return dx + dy;
    return dx + dy + (sqrt(2.0) - 2.0) * low;
}

static enum znav_status znav_grid_relax(const struct znav_grid *grid,
                                        struct znav_workspace *work,
                                        uint32_t current, uint32_t next,
                                        uint32_t goal, bool diagonal,
                                        double distance)
{
    struct znav_node *node = &work->nodes[next];
    double g;
    if (node->state == 2 || znav_weight(grid, next) == 0.0)
        return ZNAV_OK;
    g = work->nodes[current].g + distance * znav_weight(grid, next);
    if (!isfinite(g))
        return ZNAV_INVALID;
    if (node->state == 1 && g >= node->g)
        return ZNAV_OK;
    node->g = g;
    node->h = znav_grid_heuristic(grid, next, goal, diagonal);
    node->f = g + node->h;
    node->parent = current;
    if (node->state == 1)
        znavi_heap_up(work, node->heap_index);
    else
        znavi_heap_push(work, next);
    return ZNAV_OK;
}

static enum znav_status znav_grid_visit(const struct znav_grid *grid,
                                        struct znav_workspace *work,
                                        uint32_t current, uint32_t goal,
                                        bool diagonal)
{
    static const int dx[8] = {0, 1, 0, -1, 1, 1, -1, -1};
    static const int dy[8] = {-1, 0, 1, 0, -1, 1, 1, -1};
    uint32_t x = current % grid->width;
    uint32_t y = current / grid->width;
    int direction;
    int limit = diagonal ? 8 : 4;
    for (direction = 0; direction < limit; direction++) {
        int64_t nx = (int64_t)x + dx[direction];
        int64_t ny = (int64_t)y + dy[direction];
        uint32_t next;
        double distance = direction < 4 ? 1.0 : sqrt(2.0);
        enum znav_status status;
        if (nx < 0 || ny < 0 || nx >= grid->width || ny >= grid->height)
            continue;
        next = (uint32_t)ny * grid->width + (uint32_t)nx;
        if (direction >= 4 &&
            (znav_weight(grid, y * grid->width + (uint32_t)nx) == 0.0 ||
             znav_weight(grid, (uint32_t)ny * grid->width + x) == 0.0))
            continue;
        status = znav_grid_relax(grid, work, current, next, goal, diagonal,
                                 distance);
        if (status != ZNAV_OK)
            return status;
    }
    return ZNAV_OK;
}

static enum znav_status znav_grid_result(struct znav_workspace *work,
                                         uint32_t start, uint32_t goal,
                                         uint32_t *path, size_t capacity,
                                         size_t *path_count)
{
    size_t count = 0;
    uint32_t at = goal;
    for (;;) {
        count++;
        if (at == start)
            break;
        at = work->nodes[at].parent;
        if (at == UINT32_MAX || count > work->node_count)
            return ZNAV_INVALID;
    }
    *path_count = count;
    if (!path || capacity < count)
        return ZNAV_NO_SPACE;
    at = goal;
    while (count > 0) {
        path[--count] = at;
        if (at != start)
            at = work->nodes[at].parent;
    }
    return ZNAV_OK;
}

enum znav_status znav_find_path_grid(const struct znav_grid *grid,
                                     uint32_t start, uint32_t goal,
                                     bool diagonal,
                                     struct znav_workspace *work,
                                     uint32_t *path, size_t path_capacity,
                                     size_t *path_count)
{
    size_t count;
    if (!path_count)
        return ZNAV_INVALID;
    *path_count = 0;
    if (!znavi_grid_valid(grid, &count) || start >= count || goal >= count ||
        !znavi_work_valid(work, count))
        return ZNAV_INVALID;
    if (znav_weight(grid, start) == 0.0 || znav_weight(grid, goal) == 0.0)
        return ZNAV_UNREACHABLE;
    znavi_work_reset(work, count);
    work->nodes[start].g = 0.0;
    work->nodes[start].h = znav_grid_heuristic(grid, start, goal, diagonal);
    work->nodes[start].f = work->nodes[start].h;
    znavi_heap_push(work, start);
    while (work->open_size > 0) {
        uint32_t current = znavi_heap_pop(work);
        if (current == goal)
            return znav_grid_result(work, start, goal, path, path_capacity,
                                    path_count);
        work->nodes[current].state = 2;
        {
            enum znav_status status =
                znav_grid_visit(grid, work, current, goal, diagonal);
            if (status != ZNAV_OK)
                return status;
        }
    }
    return ZNAV_UNREACHABLE;
}
