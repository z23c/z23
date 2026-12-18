/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znpcqual/znpcqual.h"
#include "zaipath/zaipath.h"
#include "zbehavior/zbehavior.h"
#include "zcharacter/zcharacter.h"
#include "zcrowd/zcrowd.h"

#include <math.h>
#include <string.h>

enum { width = 36, height = 24, cap = 12, nodes = 5 };
static const double radius = 0.2;

struct npc {
    struct zchar_controller body;
    struct zap_coord path[cap];
    unsigned next, transitions;
    enum znq_mode mode;
    struct zbt_slot memory[nodes];
};

struct court {
    uint8_t cost[width * height];
    struct zchar_aabb walls[ZNQ_AGENTS];
    struct npc npc[ZNQ_AGENTS];
    struct zcr_agent crowd[ZNQ_AGENTS];
};

/* Six intersecting pairs. Prefer the paved axes until forced off by a wall. */
static struct zap_coord lane(unsigned i, unsigned along)
{
    unsigned x = (i / 2 % 3) * 12, y = (i / 6) * 12;
    return (struct zap_coord){x + (i % 2 ? 5 : along), y + (i % 2 ? along : 5)};
}

static void layout(struct court *c)
{
    memset(c->cost, 2, sizeof c->cost);
    for (unsigned i = 0; i < ZNQ_AGENTS; ++i) {
        for (unsigned k = 1; k <= 10; ++k) {
            struct zap_coord p = lane(i, k);
            c->cost[p.y * width + p.x] = k == 8 ? 0 : 1;
        }
        struct zap_coord w = lane(i, 8);
        c->walls[i] = (struct zchar_aabb){
            {w.x - 0.5, 0, w.y - 0.5}, {w.x + 0.5, 3, w.y + 0.5}
        };
    }
}

static bool plan(struct court *c, unsigned i, struct znq_report *r)
{
    struct npc *n = &c->npc[i];
    struct zap_grid grid = {width, height, c->cost, false};
    struct zap_coord start = lane(i, 1), goal = lane(i, 10);
    struct zap_result result;
    if (!zap_astar(&grid, start, goal, n->path, cap, &result) ||
        !result.found || result.path_len != cap)
        return false;
    struct zap_coord last = start;
    for (unsigned j = 0; j < result.path_len; ++j) {
        struct zap_coord p = n->path[j];
        if (p.x >= width || p.y >= height || !c->cost[p.y * width + p.x])
            return false;
        if (fabs(p.x - (double)last.x) + fabs(p.y - (double)last.y) != (j != 0))
            return false;
        last = p;
    }
    if (last.x != goal.x || last.y != goal.y)
        return false;
    ++r->paths;
    r->longest_path = result.path_len;
    n->next = 1;
    zchar_controller_init(&n->body, radius, 1.8);
    n->body.position[0] = start.x;
    n->body.position[2] = start.y;
    /* Track avoidance velocities within one frame, including sharp turns. */
    n->body.acceleration = 900;
    return true;
}

static const struct zbt_node branches[] = {
    {.kind = ZBT_SELECTOR, .child_count = 4},
    {.kind = ZBT_LEAF, .aux = ZNQ_EVADE},
    {.kind = ZBT_LEAF, .aux = ZNQ_RECOVER},
    {.kind = ZBT_LEAF, .aux = ZNQ_GOAL},
    {.kind = ZBT_LEAF, .aux = ZNQ_PATROL}
};
static const uint16_t children[] = {1, 2, 3, 4};
static const struct zbt_tree tree = {branches, nodes, children, 4};

struct events {
    bool threat, recovering, goal;
    enum znq_mode action;
};

static enum zbt_status choose(const struct zbt_node *leaf, void *ctx)
{
    struct events *e = ctx;
    if ((leaf->aux == ZNQ_EVADE && !e->threat) ||
        (leaf->aux == ZNQ_RECOVER && !e->recovering) ||
        (leaf->aux == ZNQ_GOAL && !e->goal))
        return ZBT_FAILURE;
    e->action = leaf->aux;
    return ZBT_SUCCESS;
}

static bool decide(struct npc *n, unsigned tick, struct znq_report *r)
{
    /* A threat behind the patrol takes priority over the new destination. */
    struct events e = {.threat = tick >= 12 && tick < 54,
                       .recovering = tick >= 54 && tick < 66, .goal = tick >= 30};
    if (zbt_tick(&tree, n->memory, nodes, choose, &e) != ZBT_SUCCESS)
        return false;
    if (!tick || e.action != n->mode) {
        static const unsigned expected[] = {0, 12, 54, 66};
        if (n->transitions >= 4 || e.action != n->transitions ||
            tick != expected[n->transitions])
            return false;
        n->mode = e.action;
        ++n->transitions;
        ++r->entries[n->mode];
    }
    return true;
}

static void steer(struct npc *n, struct zcr_agent *a)
{
    const struct zchar_controller *b = &n->body;
    *a = (struct zcr_agent){.x = b->position[0], .y = b->position[2],
                            .vx = b->velocity[0], .vy = b->velocity[2],
                            .radius = radius, .max_speed = b->run_speed};
    while (n->next < cap) {
        struct zap_coord p = n->path[n->next];
        double dx = p.x - a->x, dy = p.y - a->y, d = hypot(dx, dy);
        /* Steer to turns, skipping intermediate collinear cells. */
        struct zap_coord prev = n->path[n->next - 1];
        bool straight = false;
        if (n->next + 1 < cap) {
            struct zap_coord after = n->path[n->next + 1];
            straight = prev.x == after.x || prev.y == after.y;
        }
        if (d < 0.08 || straight) {
            ++n->next;
            continue;
        }
        static const double speed[] = {2, 6, 2, 5};
        double scale = fmin(speed[n->mode] / d, ZNQ_HZ);
        a->pref_vx = dx * scale;
        a->pref_vy = dy * scale;
        break;
    }
}

/* Reject even a swept bounding box touching a wall. */
static bool clear_walls(const struct zchar_world *world, const double *old,
                        const double *now)
{
    for (size_t i = 0; i < world->aabb_count; ++i) {
        const struct zchar_aabb *w = &world->aabbs[i];
        if (fmax(old[0], now[0]) + radius >= w->min[0] &&
            fmin(old[0], now[0]) - radius <= w->max[0] &&
            fmax(old[2], now[2]) + radius >= w->min[2] &&
            fmin(old[2], now[2]) - radius <= w->max[2])
            return false;
    }
    return true;
}

static uint64_t hash_word(uint64_t h, uint32_t word)
{
    for (unsigned j = 0; j < 4; ++j) {
        h = (h ^ (word & 255u)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

static bool move(struct npc *n, const struct zcr_agent *a,
                 const struct zchar_world *world, struct znq_report *r)
{
    struct zchar_controller *b = &n->body;
    double old[3] = {b->position[0], 0, b->position[2]};
    struct zchar_input input = {.move = {a->vx / b->run_speed, a->vy / b->run_speed},
                                .run = true};
    if (!zchar_step(b, &input, world, 1.0 / ZNQ_HZ) || !b->grounded ||
        !clear_walls(world, old, b->position))
        return false;
    double x = b->position[0], y = b->position[2];
    if (!(x >= 0 && x < width && y >= 0 && y < height))
        return false;
    ++r->steps;
    r->running_steps += b->state == ZCHAR_RUN;
    r->avoidance_ticks += hypot(a->vx - a->pref_vx, a->vy - a->pref_vy) > 0.01;
    r->digest = hash_word(r->digest, n->mode);
    r->digest = hash_word(r->digest, b->state);
    r->digest = hash_word(r->digest, (uint32_t)(x * 1000 + 0.5));
    r->digest = hash_word(r->digest, (uint32_t)(y * 1000 + 0.5));
    return true;
}

/* Minimize squared relative distance along the actual controller segments. */
static double closest(const double *a, const double *b, const double *p, const double *q)
{
    double x = a[0] - b[0], y = a[2] - b[2];
    double dx = p[0] - q[0] - x, dy = p[2] - q[2] - y;
    double norm = dx * dx + dy * dy;
    double t = norm > 0 ? fmin(1, fmax(0, -(x * dx + y * dy) / norm)) : 0;
    return hypot(x + t * dx, y + t * dy);
}

static bool frame(struct court *c, unsigned tick, struct znq_report *r)
{
    const struct zchar_plane floor = {{0, 1, 0}, 0};
    const struct zchar_world world = {c->walls, ZNQ_AGENTS, &floor, 1};
    const struct zcr_cfg cfg = {.neighbor_dist = 2, .time_horizon_s = 0.4f, .sep_weight = 1};
    struct zcr_agent scratch[ZNQ_AGENTS];
    double old[ZNQ_AGENTS][3];
    for (unsigned i = 0; i < ZNQ_AGENTS; ++i) {
        struct npc *n = &c->npc[i];
        if (!decide(n, tick, r))
            return false;
        memcpy(old[i], n->body.position, sizeof old[i]);
        steer(n, &c->crowd[i]);
    }
    if (!zcr_step_crowd(c->crowd, ZNQ_AGENTS, &cfg, 1.0f / ZNQ_HZ, scratch))
        return false;
    for (unsigned i = 0; i < ZNQ_AGENTS; ++i) {
        if (!move(&c->npc[i], &c->crowd[i], &world, r))
            return false;
        for (unsigned j = 0; j < i; ++j) {
            double d = closest(old[i], old[j], c->npc[i].body.position,
                               c->npc[j].body.position);
            if (!(d > 2 * radius))
                return false;
            r->min_distance = fmin(r->min_distance, d);
        }
    }
    return true;
}

static bool replay(struct znq_report *r)
{
    struct court c = {0};
    uint8_t color[nodes], depth[nodes];
    if (zbt_validate(&tree, color, depth, nodes) != ZBT_OK)
        return false;
    r->digest = UINT64_C(14695981039346656037);
    r->min_distance = width + height;
    layout(&c);
    for (unsigned i = 0; i < ZNQ_AGENTS; ++i)
        if (!plan(&c, i, r))
            return false;
    for (unsigned tick = 0; tick < ZNQ_TICKS; ++tick)
        if (!frame(&c, tick, r))
            return false;
    for (unsigned i = 0; i < ZNQ_AGENTS; ++i) {
        const struct npc *n = &c.npc[i];
        struct zap_coord goal = lane(i, 10);
        const double *p = n->body.position;
        if (n->transitions == 4 && n->next == cap && n->body.state == ZCHAR_IDLE &&
            hypot(goal.x - p[0], goal.y - p[2]) < 0.08)
            ++r->arrivals;
    }
    return r->arrivals == ZNQ_AGENTS && r->avoidance_ticks && r->running_steps;
}

bool znq_run_suite(struct znq_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    struct znq_report first = {0}, second = {0};
    if (!replay(&first) || !replay(&second) || first.digest != second.digest)
        return false;
    *out = first;
    return true;
}
