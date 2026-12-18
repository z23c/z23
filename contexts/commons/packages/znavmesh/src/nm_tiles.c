// SPDX-License-Identifier: Apache-2.0
#include "znavmesh/znavmesh.h"
#ifdef ZNVM_IMPLEMENTATION
static const int dx[] = {0, 1, -1, 0, 0}, dy[] = {0, 0, 0, 1, -1},
                 reverse[] = {0, 2, 1, 4, 3};
static int slot(int x, int y) {
  return (unsigned)y % ZNVM_GRID * ZNVM_GRID + (unsigned)x % ZNVM_GRID;
}
static int neighbor(const znvm_tile *t, int d) {
  return slot(t->tx + dx[d], t->ty + dy[d]);
}
static const znvm_polygon *polygon(const znvm_mesh *m, int id) {
  return &m->tiles[id / ZNVM_POLYS].poly[id % ZNVM_POLYS];
}
static vec end_of(const znvm_polygon *p, size_t i) {
  return p->v[(i + 1) % p->count];
}
static bool convex(const znvm_polygon *p, double x, double y) {
  if (p->count < 3 || p->count > ZNVM_VERTS)
    return false;
  for (size_t i = 0; i < p->count; i++) {
    vec a = p->v[i], b = end_of(p, i);
    if (!valid_vec(a) || a.x < x || a.y < y || a.x > x + ZNVM_SIDE ||
        a.y > y + ZNVM_SIDE)
      return false;
    for (size_t j = 0; j < p->count; j++) {
      if (j == i || j == (i + 1) % p->count)
        continue;
      if (!(turn(a, b, p->v[j]) > 1e-10))
        return false;
    }
  }
  return true;
}
static bool separated(const znvm_polygon *a, const znvm_polygon *b) {
  for (size_t i = 0; i < a->count; i++) {
    bool outside = true;
    for (size_t j = 0; j < b->count; j++)
      if (turn(a->v[i], end_of(a, i), b->v[j]) > 0)
        outside = false;
    if (outside)
      return true;
  }
  return false;
}
static bool valid_tile(const znvm_tile *t) {
  if (!t->count || t->count > ZNVM_POLYS || fabs((double)t->tx) > 1000000 ||
      fabs((double)t->ty) > 1000000)
    return false;
  for (size_t i = 0; i < t->count; i++) {
    const znvm_polygon *a = &t->poly[i];
    if (!convex(a, t->tx * ZNVM_SIDE, t->ty * ZNVM_SIDE))
      return false;
    for (size_t j = 0; j < i; j++) {
      const znvm_polygon *b = &t->poly[j];
      if (!separated(a, b) && !separated(b, a))
        return false;
    }
  }
  return true;
}
typedef struct {
  vec left, right;
} gate;
// The source edge runs right to left when crossing out of a CCW cell.
static bool shared(vec a, vec b, vec c, vec d, gate *out) {
  vec axis = sub(b, a);
  if (turn(a, b, c) != 0 || turn(a, b, d) != 0)
    return false;
  double hi = dot(sub(c, a), axis), lo = dot(sub(d, a), axis),
         len = dot(axis, axis);
  if (hi <= lo || hi <= 0 || lo >= len)
    return false;
  *out = (gate){hi < len ? c : b, lo > 0 ? d : a};
  return true;
}
static bool portal(const znvm_mesh *m, int from, int to, gate *out) {
  const znvm_polygon *a = polygon(m, from), *b = polygon(m, to);
  for (size_t i = 0; i < a->count; i++)
    for (size_t j = 0; j < b->count; j++)
      if (shared(a->v[i], end_of(a, i), b->v[j], end_of(b, j), out))
        return true;
  return false;
}
static void stitch(znvm_mesh *m, int id, int d) {
  const znvm_tile *t = &m->tiles[id / ZNVM_POLYS];
  int s = neighbor(t, d);
  const znvm_tile *other = &m->tiles[s];
  if (other->tx != t->tx + dx[d] || other->ty != t->ty + dy[d])
    return;
  for (size_t j = 0; j < other->count; j++) {
    int to = s * ZNVM_POLYS + (int)j;
    gate edge;
    if (to == id || !portal(m, id, to, &edge))
      continue;
    m->links[id][d] |= 1u << j;
    m->links[to][reverse[d]] |= 1u << (id % ZNVM_POLYS);
  }
}
znvm_status znvm_attach(znvm_mesh *m, const znvm_tile *t) {
  if (!m || !t || overlaps(m, sizeof *m, t, sizeof *t) || !valid_tile(t))
    return ZNVM_ERR_INVALID;
  int s = slot(t->tx, t->ty);
  if (m->tiles[s].count)
    return ZNVM_ERR_OCCUPIED;
  m->tiles[s] = *t;
  for (size_t i = 0; i < t->count; i++) {
    int id = s * ZNVM_POLYS + (int)i;
    const znvm_polygon *p = &t->poly[i];
    vec center = {0};
    for (size_t j = 0; j < p->count; j++)
      center = add(center, p->v[j]);
    m->centers[id] = mul(center, 1.0 / p->count);
    for (int d = 0; d < 5; d++)
      stitch(m, id, d);
  }
  return ZNVM_OK;
}
znvm_status znvm_detach(znvm_mesh *m, int x, int y) {
  if (!m)
    return ZNVM_ERR_INVALID;
  int s = slot(x, y);
  znvm_tile *t = &m->tiles[s];
  if (!t->count || t->tx != x || t->ty != y)
    return ZNVM_ERR_INVALID;
  for (int d = 0; d < 5; d++) {
    int base = neighbor(t, d) * ZNVM_POLYS;
    for (int j = 0; j < ZNVM_POLYS; j++)
      m->links[base + j][reverse[d]] = 0;
  }
  memset(m->links + s * ZNVM_POLYS, 0, ZNVM_POLYS * sizeof m->links[0]);
  *t = (znvm_tile){0};
  return ZNVM_OK;
}
#endif
