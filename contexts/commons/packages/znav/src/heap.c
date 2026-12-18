/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znav/znav.h"
#include "znav_internal.h"

#include <math.h>

int znavi_work_valid(struct znav_workspace *work, size_t count)
{
    if (!work || !work->nodes || !work->open)
        return 0;
    return work->node_count >= count && work->open_capacity >= count;
}

void znavi_work_reset(struct znav_workspace *work, size_t count)
{
    size_t i;
    work->open_size = 0;
    for (i = 0; i < count; i++) {
        work->nodes[i].state = 0;
        work->nodes[i].parent = UINT32_MAX;
        work->nodes[i].parent_portal = UINT32_MAX;
        work->nodes[i].heap_index = UINT32_MAX;
    }
}

static int znav_heap_less(const struct znav_workspace *work,
                          uint32_t a, uint32_t b)
{
    const struct znav_node *na = &work->nodes[a];
    const struct znav_node *nb = &work->nodes[b];
    if (na->f != nb->f)
        return na->f < nb->f;
    if (na->h != nb->h)
        return na->h < nb->h;
    return a < b;
}

static void znav_heap_swap(struct znav_workspace *work, size_t a, size_t b)
{
    uint32_t tmp = work->open[a];
    work->open[a] = work->open[b];
    work->open[b] = tmp;
    work->nodes[work->open[a]].heap_index = (uint32_t)a;
    work->nodes[work->open[b]].heap_index = (uint32_t)b;
}

void znavi_heap_up(struct znav_workspace *work, size_t at)
{
    while (at > 0) {
        size_t parent = (at - 1) / 2;
        if (!znav_heap_less(work, work->open[at], work->open[parent]))
            break;
        znav_heap_swap(work, at, parent);
        at = parent;
    }
}

void znavi_heap_down(struct znav_workspace *work, size_t at)
{
    for (;;) {
        size_t left = at * 2 + 1;
        size_t right = left + 1;
        size_t best = at;
        if (left < work->open_size &&
            znav_heap_less(work, work->open[left], work->open[best]))
            best = left;
        if (right < work->open_size &&
            znav_heap_less(work, work->open[right], work->open[best]))
            best = right;
        if (best == at)
            return;
        znav_heap_swap(work, at, best);
        at = best;
    }
}

void znavi_heap_push(struct znav_workspace *work, uint32_t node)
{
    size_t at = work->open_size++;
    work->open[at] = node;
    work->nodes[node].heap_index = (uint32_t)at;
    work->nodes[node].state = 1;
    znavi_heap_up(work, at);
}

uint32_t znavi_heap_pop(struct znav_workspace *work)
{
    uint32_t result = work->open[0];
    work->open_size--;
    work->nodes[result].heap_index = UINT32_MAX;
    if (work->open_size > 0) {
        work->open[0] = work->open[work->open_size];
        work->nodes[work->open[0]].heap_index = 0;
        znavi_heap_down(work, 0);
    }
    return result;
}
