/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "sky_combat/world_aoi.h"

#include <string.h>

enum { NEAR_ROWS = 16, FAIR_ROWS = 5, ENTER_MM = 1800000, RETAIN_MM = 2000000 };

static_assert(1 + NEAR_ROWS + FAIR_ROWS == WORLD_AOI_MAX_ROWS);
static_assert(RETAIN_MM < WORLD_AOI_CELL_MM);
static_assert(WORLD_AOI_GRID_BUCKETS > WORLD_AOI_MAX_PLAYERS);
static_assert((WORLD_AOI_GRID_BUCKETS & (WORLD_AOI_GRID_BUCKETS - 1u)) == 0);
static_assert(ZNETPLAY_HEADER_BYTES + WORLD_AOI_MAX_ROWS *
              (ZNETPLAY_MAX_RECORD_BYTES + 4u) <= WORLD_AOI_PACKET_BYTES);

static int32_t cell_coord(int32_t mm)
{
    int32_t cell = mm / WORLD_AOI_CELL_MM;
    if (mm % WORLD_AOI_CELL_MM < 0)
        --cell;
    return cell;
}

static size_t bucket_for(const struct world_aoi_grid *g, const int32_t cell[3])
{
    uint32_t hash = (uint32_t)((uintmax_t)(uint32_t)cell[0] * UINT32_C(0x8da6b343) ^
                               (uintmax_t)(uint32_t)cell[1] * UINT32_C(0xd8163841) ^
                               (uintmax_t)(uint32_t)cell[2] * UINT32_C(0xcb1ab31f));
    hash ^= hash >> 16;
    const size_t mask = WORLD_AOI_GRID_BUCKETS - 1u;
    size_t slot = hash & mask;
    while (g->buckets[slot].head != 0 &&
           memcmp(g->buckets[slot].cell, cell, sizeof g->buckets[slot].cell) != 0)
        slot = (slot + 1u) & mask;
    return slot;
}

static size_t id_lower_bound(const uint32_t *ids, size_t count, uint32_t id)
{
    size_t first = 0;
    while (first < count) {
        size_t mid = first + (count - first) / 2u;
        if (ids[mid] < id)
            first = mid + 1u;
        else
            count = mid;
    }
    return first;
}

static void add_id(struct world_aoi_grid *g, uint32_t id, uint16_t source)
{
    size_t index = id_lower_bound(g->ids, g->count, id);
    if (index < g->count && g->ids[index] == id)
        return;
    size_t tail = g->count - index;
    memmove(g->ids + index + 1u, g->ids + index, tail * sizeof g->ids[0]);
    memmove(g->nodes + index + 1u, g->nodes + index, tail * sizeof g->nodes[0]);
    g->ids[index] = id;
    g->nodes[index] = (struct world_aoi_node){.source_index = source};
    ++g->count;
}

void world_aoi_grid_rebuild(struct world_aoi_grid *g,
                            const struct znetplay_entity_state *entities, size_t count)
{
    memset(g->buckets, 0, sizeof g->buckets);
    g->entities = entities;
    g->count = 0;
    for (size_t i = 0; i < count && i < WORLD_AOI_MAX_PLAYERS; ++i)
        add_id(g, entities[i].entity_id, (uint16_t)i);

    /* Prepend in reverse ID order so dense cell lists are stable and sorted. */
    for (size_t n = g->count; n > 0; --n) {
        struct world_aoi_node *node = &g->nodes[n - 1u];
        const int32_t *pos = entities[node->source_index].pos_mm;
        int32_t cell[3] = {cell_coord(pos[0]), cell_coord(pos[1]), cell_coord(pos[2])};
        struct world_aoi_bucket *bucket = &g->buckets[bucket_for(g, cell)];
        if (bucket->head == 0)
            memcpy(bucket->cell, cell, sizeof cell);
        node->next = bucket->head;
        bucket->head = (uint16_t)n;
    }
}

static void sync_roster(struct world_aoi_viewer *viewer, const struct world_aoi_grid *g)
{
    size_t bytes = g->count * sizeof g->ids[0];
    if (g->count == viewer->count && memcmp(g->ids, viewer->ids, bytes) == 0)
        return;
    uint64_t last[WORLD_AOI_MAX_PLAYERS] = {0};
    size_t old = 0;
    for (size_t i = 0; i < g->count; ++i) {
        while (old < viewer->count && viewer->ids[old] < g->ids[i])
            ++old;
        if (old < viewer->count && viewer->ids[old] == g->ids[i])
            last[i] = viewer->last_included[old];
    }
    memcpy(viewer->ids, g->ids, bytes);
    memcpy(viewer->last_included, last, g->count * sizeof last[0]);
    viewer->count = g->count;
}

static uint64_t distance_sq(const int32_t a[3], const int32_t b[3], int64_t radius)
{
    uint64_t total = 0;
    for (size_t i = 0; i < 3; ++i) {
        int64_t d = (int64_t)a[i] - b[i];
        if (d < -radius || d > radius)
            return UINT64_MAX;
        total += (uint64_t)(d * d);
    }
    return total;
}

struct nearby {
    uint64_t distance;
    uint16_t index, priority;
    bool retained;
};

static bool nearer(struct nearby a, struct nearby b)
{
    if (a.priority != b.priority)
        return a.priority > b.priority;
    if (a.distance != b.distance)
        return a.distance < b.distance;
    if (a.retained != b.retained)
        return a.retained;
    return a.index < b.index;
}

struct selection {
    struct nearby near[NEAR_ROWS];
    uint16_t eligible[WORLD_AOI_MAX_PLAYERS];
    size_t near_count, eligible_count;
};

static void consider_near(struct selection *s, struct nearby candidate)
{
    s->eligible[s->eligible_count++] = candidate.index;
    size_t n = s->near_count;
    if (n == NEAR_ROWS) {
        if (!nearer(candidate, s->near[n - 1u]))
            return;
        --n;
    } else {
        ++s->near_count;
    }
    while (n > 0 && nearer(candidate, s->near[n - 1u])) {
        s->near[n] = s->near[n - 1u];
        --n;
    }
    s->near[n] = candidate;
}

static void collect_cell(const struct world_aoi_grid *g, const struct world_aoi_viewer *viewer,
                         struct selection *s, uint16_t link, size_t self,
                         const int32_t origin[3], const uint16_t *priorities)
{
    for (; link != 0; link = g->nodes[link - 1u].next) {
        uint16_t index = link - 1u;
        if (index == self)
            continue;
        uint16_t source = g->nodes[index].source_index;
        uint64_t last = viewer->last_included[index];
        bool retained = last != 0 && last == viewer->selection_tick;
        int64_t radius = retained ? RETAIN_MM : ENTER_MM;
        uint64_t d = distance_sq(origin, g->entities[source].pos_mm, radius);
        if (d <= (uint64_t)(radius * radius))
            consider_near(s, (struct nearby){d, index, priorities ? priorities[source] : 0,
                                              retained});
    }
}

static void collect_neighborhood(const struct world_aoi_grid *g,
                                 const struct world_aoi_viewer *viewer, struct selection *s,
                                 size_t self, const int32_t origin[3], const uint16_t *priorities)
{
    int32_t center[3] = {cell_coord(origin[0]), cell_coord(origin[1]), cell_coord(origin[2])};
    for (int dz = -1; dz <= 1; ++dz) {
        for (int dy = -1; dy <= 1; ++dy) {
            for (int dx = -1; dx <= 1; ++dx) {
                int32_t cell[3] = {center[0] + dx, center[1] + dy, center[2] + dz};
                collect_cell(g, viewer, s, g->buckets[bucket_for(g, cell)].head, self,
                              origin, priorities);
            }
        }
    }
}

struct fair_row {
    uint64_t last;
    uint16_t index;
};

static bool older(struct fair_row a, struct fair_row b)
{
    return a.last == b.last ? a.index < b.index : a.last < b.last;
}

static void consider_fair(struct fair_row rows[FAIR_ROWS], size_t *count,
                          struct fair_row candidate)
{
    size_t n = *count;
    if (n == FAIR_ROWS) {
        if (!older(candidate, rows[n - 1u]))
            return;
        --n;
    } else {
        ++*count;
    }
    while (n > 0 && older(candidate, rows[n - 1u])) {
        rows[n] = rows[n - 1u];
        --n;
    }
    rows[n] = candidate;
}

static size_t choose_rows(const struct selection *s, const struct world_aoi_viewer *viewer,
                          size_t self, uint16_t rows[WORLD_AOI_MAX_ROWS])
{
    bool primary[WORLD_AOI_MAX_PLAYERS] = {0};
    size_t count = 0;
    if (self < viewer->count)
        rows[count++] = (uint16_t)self;
    for (size_t i = 0; i < s->near_count; ++i) {
        uint16_t index = s->near[i].index;
        primary[index] = true;
        rows[count++] = index;
    }
    struct fair_row fair[FAIR_ROWS];
    size_t fair_count = 0;
    for (size_t i = 0; i < s->eligible_count; ++i) {
        uint16_t index = s->eligible[i];
        if (!primary[index])
            consider_fair(fair, &fair_count,
                          (struct fair_row){viewer->last_included[index], index});
    }
    for (size_t i = 0; i < fair_count; ++i)
        rows[count++] = fair[i].index;
    return count;
}

static void sort_rows(uint16_t *rows, size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        uint16_t index = rows[i];
        size_t j = i;
        while (j > 0 && rows[j - 1u] > index) {
            rows[j] = rows[j - 1u];
            --j;
        }
        rows[j] = index;
    }
}

size_t world_aoi_select(const struct world_aoi_grid *g, struct world_aoi_viewer *viewer,
                        uint32_t self_entity_id, const int32_t observer_pos_mm[3],
                        const uint16_t *priorities,
                        struct znetplay_entity_state out[WORLD_AOI_MAX_ROWS])
{
    sync_roster(viewer, g);
    size_t self = id_lower_bound(g->ids, g->count, self_entity_id);
    const int32_t *origin = observer_pos_mm;
    if (self < g->count && g->ids[self] == self_entity_id)
        origin = g->entities[g->nodes[self].source_index].pos_mm;
    else
        self = g->count;
    if (!origin)
        return 0;

    struct selection s = {.near_count = 0, .eligible_count = 0};
    collect_neighborhood(g, viewer, &s, self, origin, priorities);
    uint16_t rows[WORLD_AOI_MAX_ROWS];
    size_t count = choose_rows(&s, viewer, self, rows);
    sort_rows(rows, count);
    ++viewer->selection_tick;
    for (size_t i = 0; i < count; ++i) {
        uint16_t index = rows[i];
        viewer->last_included[index] = viewer->selection_tick;
        out[i] = g->entities[g->nodes[index].source_index];
    }
    return count;
}

static bool serial_after(uint32_t a, uint32_t b)
{
    uint32_t distance = a - b;
    return distance != 0 && distance <= UINT32_MAX / 2u;
}

static size_t recent_slot(const struct world_viewer_history *history, size_t age)
{
    return (history->next + WORLD_AOI_HISTORY_SIZE - 1u - age) % WORLD_AOI_HISTORY_SIZE;
}

static size_t snapshot_age(const struct world_viewer_history *history, uint32_t id)
{
    for (size_t i = 0; i < history->count; ++i) {
        const struct world_view_snapshot *snapshot = &history->snapshots[recent_slot(history, i)];
        if (snapshot->snapshot_id == id)
            return i;
    }
    return history->count;
}

bool world_viewer_history_record(struct world_viewer_history *history,
                                 uint32_t snapshot_id, uint32_t tick,
                                 const struct znetplay_entity_state *entities, size_t count)
{
    if (count > WORLD_AOI_MAX_ROWS || (count != 0 && !entities))
        return false;
    if (history->count != 0 &&
        !serial_after(snapshot_id, history->snapshots[recent_slot(history, 0)].snapshot_id))
        return false;
    size_t age = snapshot_age(history, snapshot_id);
    if (age < history->count)
        return false;
    for (size_t i = 1; i < count; ++i) {
        if (entities[i - 1u].entity_id >= entities[i].entity_id)
            return false;
    }
    struct world_view_snapshot *snapshot = &history->snapshots[history->next];
    if (history->has_ack && history->next == history->ack_slot)
        history->has_ack = false;
    snapshot->snapshot_id = snapshot_id;
    snapshot->tick = tick;
    snapshot->count = count;
    if (count != 0)
        memmove(snapshot->entities, entities, count * sizeof entities[0]);
    history->next = (history->next + 1u) % WORLD_AOI_HISTORY_SIZE;
    if (history->count < WORLD_AOI_HISTORY_SIZE)
        ++history->count;
    return true;
}

bool world_viewer_history_ack(struct world_viewer_history *history, uint32_t snapshot_id)
{
    size_t age = snapshot_age(history, snapshot_id);
    if (age == history->count)
        return false;
    size_t slot = recent_slot(history, age);
    size_t ack_age = (history->next + WORLD_AOI_HISTORY_SIZE - 1u - history->ack_slot) %
                     WORLD_AOI_HISTORY_SIZE;
    if (history->has_ack && age >= ack_age)
        return false;
    history->ack_slot = slot;
    history->ack_snapshot_id = snapshot_id;
    history->has_ack = true;
    return true;
}

const struct world_view_snapshot *
world_viewer_history_baseline(const struct world_viewer_history *history)
{
    if (!history->has_ack)
        return NULL;
    return &history->snapshots[history->ack_slot];
}

enum znetplay_status world_viewer_history_encode(
    const struct world_viewer_history *history, const struct znetplay_entity_state *entities,
    size_t count, uint32_t tick, uint8_t *out, size_t out_cap,
    struct znetplay_delta_encode_result *result)
{
    if (count > WORLD_AOI_MAX_ROWS)
        return ZNETPLAY_ERR_CAPACITY;
    const struct world_view_snapshot *baseline = world_viewer_history_baseline(history);
    enum znetplay_status rc = znetplay_delta_encode(
        baseline ? baseline->entities : NULL, baseline ? baseline->count : 0,
        entities, count, baseline ? baseline->tick : 0, tick, 0, out, out_cap, result);
    if (rc == ZNETPLAY_OK && result->more)
        return ZNETPLAY_ERR_MTU;
    return rc;
}
