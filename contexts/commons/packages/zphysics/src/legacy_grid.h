/* SPDX-License-Identifier: Apache-2.0 */
/* Private to zphysics.c. Index the second member of each pair in bounded
 * tiles. Re-query after corrections so a moving first member can reach new
 * neighbors during the same pass. */
enum { tile_size = 8192 };
typedef struct {
    Body *base;
    double width;
    unsigned size;
    unsigned short head[tile_size+1], next[tile_size], prev[tile_size];
} Grid;

static double reach(const Body *a)
{
    Vec h = a->half_extents;
    if (a->shape == ZPHYSICS_AABB)
        return fmax(h.x,fmax(h.y,h.z));
    return a->radius + (a->shape == ZPHYSICS_CAPSULE ? a->half_height : 0);
}

static unsigned cell(double x, double w)
{
    double r = fmod(floor(x/w),tile_size);
    return isfinite(r) ? (unsigned)(r+tile_size) : 0;
}

static unsigned hash_cell(unsigned x, unsigned y, unsigned z)
{
    return (x*73856093u ^ y*19349663u ^ z*83492791u) % tile_size;
}

static unsigned bucket(const Grid *g, const Body *b)
{
    if (2.01*reach(b) > g->width)
        return tile_size;
    Vec p = b->position;
    return hash_cell(cell(p.x,g->width),cell(p.y,g->width),cell(p.z,g->width));
}

static void insert_body(Grid *g, unsigned j, unsigned k)
{
    g->prev[j] = 0;
    g->next[j] = g->head[k];
    if (g->head[k])
        g->prev[g->head[k]-1] = (unsigned short)(j+1);
    g->head[k] = (unsigned short)(j+1);
}

static unsigned neighbor(Grid *g, Vec p, unsigned start)
{
    unsigned x = cell(p.x,g->width), y = cell(p.y,g->width), z = cell(p.z,g->width);
    unsigned best = g->size;
    for (unsigned d = 0; d <= 27; ++d) {
        unsigned k = d == 27 ? tile_size : hash_cell(x+d%3-1,y+d/3%3-1,z+d/9-1);
        for (unsigned link = g->head[k]; link; link = g->next[link-1])
            if (link > start && link-1 < best)
                best = link-1;
    }
    return best;
}

static void move_body(Grid *g, unsigned j, unsigned old)
{
    unsigned k = bucket(g,g->base+j);
    if (k == old)
        return;
    if (g->prev[j])
        g->next[g->prev[j]-1] = g->next[j];
    else
        g->head[old] = g->next[j];
    if (g->next[j])
        g->prev[g->next[j]-1] = g->prev[j];
    insert_body(g,j,k);
}

static void grid_row(Grid *g, Body *a, unsigned start, double beta)
{
    /* Bound the cost of repeated queries in crowded cells. */
    unsigned queries = 2.01*reach(a) > g->width ? 0 : 16;
    while (start < g->size) {
        unsigned j = queries ? neighbor(g,a->position,start) : start;
        if (j == g->size)
            return;
        if (queries)
            --queries;
        Body *b = g->base+j;
        unsigned k = bucket(g,b);
        solve_pair(a,b,beta);
        move_body(g,j,k);
        start = j+1;
    }
}

static void solve_grid(Body *b, size_t n, double beta)
{
    double mean = 0, largest = 0;
    for (size_t i = 0; i < n; ++i) {
        double r = reach(&b[i]);
        mean += r/n;
        largest = fmax(largest,r);
    }
    double width = fmax(1e-30,2.01*fmin(largest,4*mean));
    for (size_t begin = 0; begin < n; ) {
        unsigned size = n-begin < tile_size ? (unsigned)(n-begin) : tile_size;
        Grid g = {.base=b+begin, .width=width, .size=size};
        for (unsigned j = 0; j < size; ++j)
            insert_body(&g,j,bucket(&g,g.base+j));
        for (size_t i = 0; i+1 < begin+size; ++i)
            grid_row(&g,b+i,i < begin ? 0 : (unsigned)(i-begin+1),beta);
        begin += size;
    }
}
