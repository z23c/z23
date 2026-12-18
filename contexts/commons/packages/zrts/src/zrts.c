/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrts/zrts.h"
#include <string.h>

enum { SIDE = ZRTS_SIDE, N = ZRTS_CELLS, S = ZRTS_SCALE, MASK = ZRTS_MAX - 1, LIMIT = SIDE * S };
static uint32_t center(uint32_t x) { return x * S + S / 2; }
static uint32_t cell_at(uint32_t x, uint32_t y) { return y / S * SIDE + x / S; }
static uint32_t cell(const struct zrts_world *w, uint32_t i) { return cell_at(w->x[i], w->y[i]); }
static uint32_t id(const struct zrts_world *w, uint32_t i)
{
    return w->generation[i] * ZRTS_MAX + i;
}

bool zrts_live(const struct zrts_world *w, uint32_t h)
{
    uint32_t i = h & MASK;
    return i < w->used && w->hp[i] && id(w, i) == h;
}

void zrts_init(struct zrts_world *w, uint32_t seed)
{
    memset(w, 0, sizeof *w);
    w->rng = seed;
    w->gold[0] = w->gold[1] = 100;
}

uint32_t zrts_spawn(struct zrts_world *w, uint32_t c, uint32_t team, uint32_t type)
{
    if (c >= N || w->blocked[c] || team > 1 || type > 1)
        return 0;
    uint32_t i = w->used;
    if (w->alive < i) {
        i = 0;
        while (i < w->used && (w->hp[i] || w->generation[i] == UINT32_MAX / ZRTS_MAX))
            i++;
    }
    if (i == ZRTS_MAX)
        return 0;
    if (i == w->used)
        w->used++;
    w->alive++;
    w->generation[i]++;
    w->x[i] = center(c % SIDE);
    w->y[i] = center(c / SIDE);
    w->team[i] = team;
    w->unit_type[i] = type;
    w->hp[i] = 100 + type * 50;
    w->vx[i] = w->vy[i] = 0;
    w->state[i] = w->target[i] = w->cooldown[i] = 0;
    w->goal[i] = w->waypoint[i] = c;
    return id(w, i);
}

void zrts_index(struct zrts_world *w)
{
    memset(w->count, 0, sizeof w->count);
    for (uint32_t i = 0; i < w->used; i++) {
        if (!w->hp[i])
            continue;
        uint32_t c = cell(w, i), k = w->count[c]++;
        if (k < ZRTS_BUCKET)
            w->bucket[c][k] = (uint16_t)i;
    }
}

struct nearby {
    uint32_t best, dist;
    int dx, dy;
};
static int sign(int x) { return (x > 0) - (x < 0); }
static void consider(const struct zrts_world *w, uint32_t i, uint32_t j, struct nearby *q)
{
    if (j == i || !w->hp[j])
        return;
    int x = (int)w->x[i] - (int)w->x[j], y = (int)w->y[i] - (int)w->y[j];
    uint32_t d = x * x + y * y;
    if (d < 96 * 96) {
        q->dx += d ? sign(x) : (i < j ? -1 : 1);
        q->dy += sign(y);
    }
    if (w->team[i] == w->team[j] || d > q->dist)
        return;
    if (d < q->dist || j < q->best) {
        q->best = j;
        q->dist = d;
    }
}

static void visit(const struct zrts_world *w, uint32_t i, uint32_t c, struct nearby *q)
{
    if (w->count[c] > ZRTS_BUCKET) {
        for (uint32_t j = 0; j < w->used; j++)
            if (cell(w, j) == c)
                consider(w, i, j, q);
    } else
        for (uint32_t k = 0; k < w->count[c]; k++)
            consider(w, i, w->bucket[c][k], q);
}

static int bound(int x, int hi) { return x < 0 ? 0 : x > hi ? hi : x; }
static struct nearby query(const struct zrts_world *w, uint32_t i, uint32_t radius)
{
    int r = bound((int)(radius > 2 * LIMIT ? 2 * LIMIT : radius), 2 * LIMIT);
    int x = w->x[i], y = w->y[i];
    struct nearby q = {ZRTS_MAX, (uint32_t)(r * r), 0, 0};
    for (int b = bound(y - r, LIMIT - 1) / S; b <= bound(y + r, LIMIT - 1) / S; b++)
        for (int a = bound(x - r, LIMIT - 1) / S; a <= bound(x + r, LIMIT - 1) / S; a++)
            visit(w, i, b * SIDE + a, &q);
    return q;
}

uint32_t zrts_nearest(const struct zrts_world *w, uint32_t h, uint32_t r)
{
    if (!zrts_live(w, h))
        return 0;
    uint32_t j = query(w, h & MASK, r).best;
    return j == ZRTS_MAX ? 0 : id(w, j);
}

/* A* with a dense open set. Lowest cell wins equal f scores. */
struct search {
    uint16_t cost[N], first[N], score[N];
};
static int magnitude(int x) { return x < 0 ? -x : x; }
static int distance(int a, int b)
{
    return magnitude(a % SIDE - b % SIDE) + magnitude(a / SIDE - b / SIDE);
}

static int minimum(const struct search *s)
{
    int best = -1, score = UINT16_MAX;
    for (int i = 0; i < N; i++)
        if (s->score[i] < score) {
            score = s->score[i];
            best = i;
        }
    return best;
}

static void expand(const struct zrts_world *w, struct search *s, int c, int goal)
{
    const int offsets[] = {-SIDE, -1, 1, SIDE};
    for (int k = 0; k < 4; k++) {
        int n = c + offsets[k];
        if (n < 0 || n >= N || distance(n, c) != 1 || w->blocked[n])
            continue;
        if (s->cost[n] <= s->cost[c] + 1)
            continue;
        s->cost[n] = s->cost[c] + 1;
        s->first[n] = s->cost[c] ? s->first[c] : n;
        s->score[n] = s->cost[n] + distance(n, goal);
    }
}

bool zrts_next(const struct zrts_world *w, uint32_t start, uint32_t goal, uint32_t *next)
{
    if (start >= N || goal >= N || w->blocked[start] || w->blocked[goal])
        return false;
    struct search s;
    memset(&s, 255, sizeof s);
    s.cost[start] = s.score[start] = 0;
    s.first[start] = start;
    for (;;) {
        int c = minimum(&s);
        if (c < 0)
            return false;
        if (c == (int)goal) {
            *next = s.first[c];
            return true;
        }
        s.score[c] = UINT16_MAX;
        expand(w, &s, c, goal);
    }
}

static bool buy(struct zrts_world *w, const struct zrts_command *c)
{
    if (c->team > 1 || w->gold[c->team] < 10)
        return false;
    if (!zrts_spawn(w, c->cell, c->team, c->unit_type))
        return false;
    w->gold[c->team] -= 10;
    return true;
}

bool zrts_command(struct zrts_world *w, const struct zrts_command *c)
{
    if (w->tick != c->tick)
        return false;
    if (c->order == ZRTS_SPAWN)
        return buy(w, c);
    if (!zrts_live(w, c->actor))
        return false;
    uint32_t i = c->actor & MASK;
    if (c->order == ZRTS_MOVE) {
        uint32_t here = cell(w, i), next;
        if (!zrts_next(w, here, c->cell, &next))
            return false;
        w->goal[i] = c->cell;
        w->waypoint[i] = here;
        w->target[i] = 0;
    } else if (c->order == ZRTS_ATTACK) {
        if (!zrts_live(w, c->target) || w->team[i] == w->team[c->target & MASK])
            return false;
        w->target[i] = c->target;
    } else
        return false;
    w->state[i] = c->order;
    return true;
}

static int speed(int delta) { return bound(delta + 64, 128) - 64; }
static void follow(struct zrts_world *w, uint32_t i)
{
    uint32_t c = w->waypoint[i];
    if (w->x[i] == center(c % SIDE) && w->y[i] == center(c / SIDE)) {
        if (c == w->goal[i] || !zrts_next(w, c, w->goal[i], &c)) {
            w->state[i] = ZRTS_IDLE;
            return;
        }
        w->waypoint[i] = c;
    }
    w->vx[i] = speed((int)center(c % SIDE) - (int)w->x[i]);
    w->vy[i] = speed((int)center(c / SIDE) - (int)w->y[i]);
}

static void fire(struct zrts_world *w, uint32_t i, uint32_t j)
{
    if (w->cooldown[i] || j == ZRTS_MAX)
        return;
    int x = (int)w->x[i] - (int)w->x[j], y = (int)w->y[i] - (int)w->y[j];
    if (x * x + y * y > S * S)
        return;
    w->rng = w->rng * 1664525u + 1013904223u;
    w->damage[j] += 10 + 4 * w->unit_type[i] + (w->rng >> 30);
    w->cooldown[i] = 5;
}

static void plan(struct zrts_world *w, uint32_t i)
{
    struct nearby q = query(w, i, S);
    w->vx[i] = w->vy[i] = 0;
    if (w->cooldown[i])
        w->cooldown[i]--;
    if (w->state[i] == ZRTS_MOVE) {
        follow(w, i);
        return;
    }
    if (w->state[i] == ZRTS_ATTACK) {
        if (zrts_live(w, w->target[i]))
            q.best = w->target[i] & MASK;
        else {
            w->state[i] = ZRTS_IDLE;
            w->target[i] = 0;
        }
    }
    w->vx[i] = sign(q.dx) * 8;
    w->vy[i] = sign(q.dy) * 8;
    fire(w, i, q.best);
}

static void advance(struct zrts_world *w, uint32_t i)
{
    uint32_t x = bound((int)w->x[i] + w->vx[i], LIMIT - 1);
    uint32_t y = bound((int)w->y[i] + w->vy[i], LIMIT - 1);
    if (!w->blocked[cell_at(x, y)]) {
        w->x[i] = x;
        w->y[i] = y;
    }
    if (w->damage[i] >= w->hp[i]) {
        w->hp[i] = 0;
        w->alive--;
        w->gold[1 - w->team[i]] += 3;
    } else
        w->hp[i] -= w->damage[i];
}

void zrts_step(struct zrts_world *w)
{
    zrts_index(w);
    memset(w->damage, 0, sizeof w->damage);
    for (uint32_t i = 0; i < w->used; i++)
        if (w->hp[i])
            plan(w, i);
    for (uint32_t i = 0; i < w->used; i++)
        if (w->hp[i])
            advance(w, i);
    w->tick++;
    w->gold[0]++;
    w->gold[1]++;
}

/* One representation for hashing, comparison and transmission. */
enum { GLOBAL = 24, UNIT = 52, HEADER = 20 + GLOBAL, RECORD = 4 + UNIT };
static const uint64_t offset = UINT64_C(14695981039346656037);
static uint64_t hash(uint64_t h, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * UINT64_C(1099511628211);
    return h;
}

static void put(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t get(const uint8_t *p)
{
    unsigned shift = 0;
    uint32_t value = 0;
    while (shift < 32u) {
        value |= (uint32_t)(*p++) << shift;
        shift += 8u;
    }
    return value;
}

static void put64(uint8_t *p, uint64_t v)
{
    put(p, (uint32_t)v);
    put(p + 4, v >> 32);
}

static uint64_t get64(const uint8_t *p) { return get(p) | ((uint64_t)get(p + 4) << 32); }
static void globals(const struct zrts_world *w, uint8_t *p)
{
    put(p, w->tick);
    put(p + 4, w->rng);
    put(p + 8, w->gold[0]);
    put(p + 12, w->gold[1]);
    put(p + 16, w->used);
    put(p + 20, w->alive);
}

static void pack(const struct zrts_world *w, uint32_t i, uint8_t *p)
{
    put(p, w->generation[i]);
    put(p + 4, w->x[i]);
    put(p + 8, w->y[i]);
    put(p + 12, w->vx[i] + 64);
    put(p + 16, w->vy[i] + 64);
    put(p + 20, w->target[i]);
    put(p + 24, w->team[i]);
    put(p + 28, w->hp[i]);
    put(p + 32, w->cooldown[i]);
    put(p + 36, w->unit_type[i]);
    put(p + 40, w->state[i]);
    put(p + 44, w->goal[i]);
    put(p + 48, w->waypoint[i]);
}

uint64_t zrts_state_digest(const struct zrts_world *w)
{
    uint8_t buf[UNIT];
    globals(w, buf);
    uint64_t h = hash(hash(offset, w->blocked, N), buf, GLOBAL);
    for (uint32_t i = 0; i < w->used; i++) {
        pack(w, i, buf);
        h = hash(h, buf, UNIT);
    }
    return h;
}

size_t zrts_encode(const struct zrts_world *base, const struct zrts_world *w, uint8_t *out,
                   size_t cap)
{
    if (cap < HEADER + 8 || base->used > w->used || memcmp(base->blocked, w->blocked, N))
        return 0;
    memcpy(out, "ZRT1", 4);
    put64(out + 4, zrts_state_digest(base));
    put64(out + 12, zrts_state_digest(w));
    globals(w, out + 20);
    size_t n = HEADER;
    for (uint32_t i = 0; i < w->used; i++) {
        uint8_t a[UNIT], b[UNIT];
        pack(w, i, a);
        if (i < base->used) {
            pack(base, i, b);
            if (!memcmp(a, b, UNIT))
                continue;
        }
        if (cap - n < RECORD + 8)
            return 0;
        put(out + n, i);
        memcpy(out + n + 4, a, UNIT);
        n += RECORD;
    }
    put64(out + n, hash(offset, out, n));
    return n + 8;
}

static bool valid_unit(const struct zrts_world *w, uint32_t i)
{
    return w->generation[i] && w->generation[i] <= UINT32_MAX / ZRTS_MAX && w->x[i] < LIMIT &&
           w->y[i] < LIMIT && !w->blocked[cell(w, i)] && w->team[i] < 2 && w->hp[i] <= 150 &&
           w->cooldown[i] <= 5 && w->unit_type[i] < 2 && w->state[i] <= ZRTS_ATTACK &&
           w->goal[i] < N && w->waypoint[i] < N;
}

static bool unpack(struct zrts_world *w, uint32_t i, const uint8_t *p)
{
    if (get(p + 12) > 128 || get(p + 16) > 128)
        return false;
    w->generation[i] = get(p);
    w->x[i] = get(p + 4);
    w->y[i] = get(p + 8);
    w->vx[i] = (int)get(p + 12) - 64;
    w->vy[i] = (int)get(p + 16) - 64;
    w->target[i] = get(p + 20);
    w->team[i] = get(p + 24);
    w->hp[i] = get(p + 28);
    w->cooldown[i] = get(p + 32);
    w->unit_type[i] = get(p + 36);
    w->state[i] = get(p + 40);
    w->goal[i] = get(p + 44);
    w->waypoint[i] = get(p + 48);
    return valid_unit(w, i);
}

static bool records(struct zrts_world *w, const uint8_t *p, size_t n)
{
    uint32_t old = w->used, lower = 0;
    w->tick = get(p + 20);
    w->rng = get(p + 24);
    w->gold[0] = get(p + 28);
    w->gold[1] = get(p + 32);
    w->used = get(p + 36);
    w->alive = get(p + 40);
    if (w->used < old || w->used > ZRTS_MAX)
        return false;
    for (size_t k = HEADER; k < n; k += RECORD) {
        uint32_t i = get(p + k);
        if (i < lower || i >= w->used || i > old)
            return false;
        if (i == old)
            old++;
        else {
            uint8_t buf[UNIT];
            pack(w, i, buf);
            if (!memcmp(buf, p + k + 4, UNIT))
                return false;
        }
        if (!unpack(w, i, p + k + 4))
            return false;
        lower = i + 1;
    }
    uint32_t alive = 0;
    for (uint32_t i = 0; i < w->used; i++)
        alive += w->hp[i] != 0;
    return old == w->used && alive == w->alive;
}

bool zrts_decode(struct zrts_world *client, struct zrts_world *scratch, const uint8_t *p,
                 size_t len)
{
    if (client == scratch || len < HEADER + 8 || len > ZRTS_PACKET_MAX ||
        (len - HEADER - 8) % RECORD)
        return false;
    if (memcmp(p, "ZRT1", 4) || get64(p + len - 8) != hash(offset, p, len - 8))
        return false;
    if (get64(p + 4) != zrts_state_digest(client))
        return false;
    *scratch = *client;
    if (!records(scratch, p, len - 8) || get64(p + 12) != zrts_state_digest(scratch))
        return false;
    *client = *scratch;
    return true;
}

struct json {
    char *p;
    size_t n, cap;
};
static void emit(struct json *j, char c)
{
    if (j->n < j->cap)
        j->p[j->n++] = c;
}

static void number(struct json *j, const char *label, uint64_t v)
{
    while (*label)
        emit(j, *label++);
    char digits[20];
    size_t n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n)
        emit(j, digits[--n]);
}

size_t zrts_inspect_json(const struct zrts_world *w, char *out, size_t cap)
{
    struct json j = {out, 0, cap};
    number(&j, "{\"tick\":", w->tick);
    number(&j, ",\"alive\":", w->alive);
    number(&j, ",\"gold\":[", w->gold[0]);
    number(&j, ",", w->gold[1]);
    number(&j, "],\"state_digest\":\"", zrts_state_digest(w));
    emit(&j, '"');
    emit(&j, '}');
    if (j.n == cap)
        return 0;
    out[j.n] = 0;
    return j.n;
}

bool zrts_battle_init(struct zrts_world *w, uint32_t seed)
{
    zrts_init(w, seed);
    for (uint32_t i = 0; i < 10000; i++) {
        uint32_t h = zrts_spawn(w, i % 2500, (i / 2500) % 2, 1);
        if (!h)
            return false;
    }
    return true;
}

bool zrts_playtest_run(struct zrts_world *w, uint32_t seed)
{
    if (!zrts_battle_init(w, seed))
        return false;
    for (int t = 0; t < 20; t++)
        zrts_step(w);
    return true;
}
