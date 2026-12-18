/* SPDX-License-Identifier: Apache-2.0 */
#include <zbvh/zbvh.h>
#include <math.h>
#include <time.h>

enum { bodies = 1024, frames = 20 };
static struct zbvh_dyn_node pool[2*bodies-1];
static struct zbvh_dyn_tree moving;
static struct zbvh_aabb body[bodies];
static int32_t handles[bodies];
static struct zbvh_pair contacts[4*bodies];
static uint32_t visible_ids[bodies];
static const struct zbvh_frustum view = {.planes = {
    {{1,0,0},-8}, {{-1,0,0},46}, {{0,1,0},-12}, {{0,-1,0},80},
    {{0,0,1},-1}, {{0,0,-1},6}
}};

static struct zbvh_aabb position(unsigned i, unsigned step)
{
    float x = (i%32)*2.0f + ((i*13 + step*7)%9)*0.125f;
    float y = (i/32)*3.0f;
    float z = ((i/4 + step/4)%8)*1.0f;
    return (struct zbvh_aabb){{x,y,z},{x+2,y+2,z+1}};
}

static bool advance(unsigned frame)
{
    for (unsigned j = 0; j < 200; ++j) {
        unsigned i = (frame*200 + j)*73 % bodies;
        body[i] = position(i, frame+1);
        if (!zbvh_dyn_move(&moving, handles[i], body[i])) return false;
        if (j < 8) {
            if (!zbvh_dyn_remove(&moving, handles[i])) return false;
            handles[i] = zbvh_dyn_insert(&moving, body[i], i);
            if (handles[i] < 0) return false;
        }
    }
    return true;
}

static bool contact(struct zbvh_aabb a, struct zbvh_aabb b)
{
    return a.min.x <= b.max.x && b.min.x <= a.max.x &&
           a.min.y <= b.max.y && b.min.y <= a.max.y &&
           a.min.z <= b.max.z && b.min.z <= a.max.z;
}

static bool check_pairs(uint64_t total)
{
    static bool seen[bodies][bodies];
    if (total > 4*bodies) return false;
    for (uint64_t i = 0; i < total; ++i) {
        unsigned a = contacts[i].a, b = contacts[i].b;
        if (a >= b || b >= bodies || seen[a][b]) return false;
        seen[a][b] = true;
    }
    for (unsigned i = 0; i < bodies; ++i) {
        for (unsigned j = i+1; j < bodies; ++j) {
            if (contact(body[i], body[j]) != seen[i][j]) return false;
            seen[i][j] = false;
        }
    }
    return true;
}

static bool check_visible(unsigned total)
{
    bool seen[bodies] = {};
    if (total > bodies) return false;
    for (unsigned i = 0; i < total; ++i) {
        unsigned id = visible_ids[i];
        if (id >= bodies || seen[id]) return false;
        seen[id] = true;
    }
    struct zbvh_aabb clip = {{8,12,1},{46,80,6}};
    for (unsigned i = 0; i < bodies; ++i)
        if (contact(body[i], clip) != seen[i]) return false;
    return true;
}

static int height_at(int32_t i, int32_t parent)
{
    if (i < 0 || i >= moving.capacity || pool[i].parent != parent) return -1;
    const struct zbvh_dyn_node *n = pool + i;
    if (!n->height) return 0;
    int a = height_at(n->child[0], i);
    int b = height_at(n->child[1], i);
    if (a < 0 || b < 0 || a-b > 1 || b-a > 1) return -1;
    return n->height == 1 + (a > b ? a : b) ? n->height : -1;
}

static bool qualify_motion(bool benchmark)
{
    if (!zbvh_dyn_init(&moving, pool, 2*bodies-1, 0.5f)) return false;
    for (unsigned i = 0; i < bodies; ++i) {
        body[i] = position(i, 0);
        handles[i] = zbvh_dyn_insert(&moving, body[i], i);
        if (handles[i] < 0) return false;
    }
    clock_t elapsed = 0, peak = 0;
    for (unsigned i = 0; i < frames; ++i) {
        clock_t start = clock();
        if (!advance(i)) return false;
        uint64_t pairs = zbvh_dyn_query_pairs(&moving, contacts, 4*bodies);
        unsigned hits = zbvh_dyn_query_frustum(&moving, &view, visible_ids, bodies);
        clock_t dt = clock() - start;
        elapsed += dt;
        if (dt > peak) peak = dt;
        if (height_at(moving.root, -1) < 0) return false;
        if (!check_pairs(pairs) || !check_visible(hits)) return false;
    }
    if (benchmark) printf("20 frames, updates + pairs + frustum CPU ms mean %.4f peak %.4f\n",
           elapsed*1000.0/CLOCKS_PER_SEC/frames, peak*1000.0/CLOCKS_PER_SEC);
    return true;
}

static double linear_distance(struct zbvh_aabb b, struct zbvh_ray r)
{
    double lo = r.t_min, hi = r.t_max;
    double a[] = {b.min.x,b.min.y,b.min.z}, z[] = {b.max.x,b.max.y,b.max.z};
    double p[] = {r.origin.x,r.origin.y,r.origin.z}, d[] = {r.dir.x,r.dir.y,r.dir.z};
    for (unsigned k = 0; k < 3; ++k) {
        if (!d[k]) {
            if (p[k] < a[k] || p[k] > z[k]) return INFINITY;
        } else {
            double x = (a[k]-p[k])/d[k], y = (z[k]-p[k])/d[k];
            lo = fmax(lo, fmin(x,y));
            hi = fmin(hi, fmax(x,y));
        }
    }
    return lo <= hi ? lo : INFINITY;
}

static bool check_ray(struct zbvh_ray r, struct zbvh_hit h)
{
    double best = INFINITY;
    unsigned index = 0;
    for (unsigned i = 0; i < bodies; ++i) {
        double t = linear_distance(body[i], r);
        if (t < best) {
            best = t;
            index = i;
        }
    }
    if (!isfinite(best)) return !h.hit;
    return h.hit && h.prim_index == index && fabs(h.t-best) <= 1e-5;
}

static bool same_box_hit(struct zbvh_hit a, struct zbvh_hit b, struct zbvh_hit h)
{
    return a.hit == b.hit && a.t == b.t && a.prim_index == b.prim_index &&
           h.hit == b.hit && h.t == b.t && h.user_id == b.prim_index;
}

static bool qualify_wide(void)
{
    static struct zbvh_node binary_nodes[2*bodies];
    static struct zbvh_node4 lanes[bodies];
    uint32_t order[bodies];
    struct zbvh_tree t;
    struct zbvh_wide4 w;
    if (!zbvh_build(&t,binary_nodes,2*bodies,order,bodies,body,bodies)) return false;
    if (zbvh_wide4_build(&w,lanes,1,&t) || !zbvh_wide4_build(&w,lanes,bodies,&t)) return false;
    unsigned narrow = 0, wide = 0, found = 0;
    for (unsigned i = 0; i < 1000; ++i) {
        struct zbvh_vec3 p = body[i*71%bodies].min;
        p.x += 0.75f;
        p.y += 1;
        p.z = i%2 ? 12 : -4;
        struct zbvh_ray ray = {p,{(int)(i%5)*0.05f-0.1f, i%3 ? 0 : -0.125f, i%2 ? -1 : 1},0,20};
        struct zbvh_hit a, b, h;
        uint32_t x, y;
        zbvh_raycast(&t,body,bodies,ray,&a,&x);
        zbvh_wide4_raycast(&w,body,bodies,ray,&b,&y);
        zbvh_dyn_raycast(&moving,ray,&h);
        if (!check_ray(ray,b) || !same_box_hit(a,b,h)) return false;
        narrow += x;
        wide += y;
        found += b.hit;
    }
    printf("1000 rays (%u hits), binary %u wide %u node visits\n", found, narrow, wide);
    return found && found < 1000 && wide && narrow >= 2*wide;
}
