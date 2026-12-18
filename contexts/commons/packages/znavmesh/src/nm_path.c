// SPDX-License-Identifier: Apache-2.0
#include "znavmesh/znavmesh.h"
#ifdef ZNVM_IMPLEMENTATION
static bool contains(const znvm_polygon *p, vec v) {
  for (size_t i = 0; i < p->count; i++)
    if (turn(p->v[i], end_of(p, i), v) < 0)
      return false;
  return true;
}
static int select_node(const znvm_mesh *m, const znvm_search *s, vec goal) {
  int best = -1;
  double score = DBL_MAX;
  for (int i = 0; i < ZNVM_NODES; i++) {
    if (s->closed[i] || s->cost[i] == DBL_MAX)
      continue;
    double f = s->cost[i] + norm(sub(m->centers[i], goal));
    if (f < score) {
      best = i;
      score = f;
    }
  }
  return best;
}
static void relax(const znvm_mesh *m, znvm_search *s, int id) {
  for (int d = 0; d < 5; d++) {
    unsigned mask = m->links[id][d];
    int base = neighbor(&m->tiles[id / ZNVM_POLYS], d) * ZNVM_POLYS;
    for (int j = 0; mask; j++, mask >>= 1) {
      int to = base + j;
      if (!(mask & 1) || s->closed[to])
        continue;
      double cost = s->cost[id] + norm(sub(m->centers[id], m->centers[to]));
      if (cost < s->cost[to]) {
        s->cost[to] = cost;
        s->parent[to] = id;
      }
    }
  }
}
// Store the corridor in reverse, including both terminal cells.
static int search(const znvm_mesh *m, znvm_search *s, vec start, vec goal) {
  for (int i = 0; i < ZNVM_NODES; i++) {
    s->closed[i] = false;
    s->cost[i] = DBL_MAX;
    s->parent[i] = -1;
    if ((size_t)(i % ZNVM_POLYS) >= m->tiles[i / ZNVM_POLYS].count)
      continue;
    if (!contains(polygon(m, i), start))
      continue;
    if (contains(polygon(m, i), goal)) {
      s->corridor[0] = i;
      return 1;
    }
    s->cost[i] = norm(sub(start, m->centers[i]));
  }
  for (;;) {
    int id = select_node(m, s, goal);
    if (id < 0)
      return 0;
    if (contains(polygon(m, id), goal)) {
      int n = 0;
      for (; id >= 0; id = s->parent[id])
        s->corridor[n++] = id;
      return n;
    }
    s->closed[id] = true;
    relax(m, s, id);
  }
}
static bool same(vec a, vec b) { return a.x == b.x && a.y == b.y; }
static void append(znvm_route *r, vec v) {
  vec last = r->points[r->count - 1];
  if (same(last, v))
    return;
  r->length += norm(sub(v, last));
  r->points[r->count++] = v;
}
static znvm_status funnel(const znvm_mesh *m, const int *ids, int n, vec goal,
                          znvm_route *r) {
  vec apex = r->points[0], left = apex, right = apex;
  int li = n, ri = n;
  for (int i = n - 1; i >= 0; i--) {
    gate g = {goal, goal};
    if (i && !portal(m, ids[i], ids[i - 1], &g))
      return ZNVM_ERR_INVALID;
    if (turn(apex, right, g.right) >= 0) {
      if (!same(apex, left) && !same(apex, right) &&
          turn(apex, left, g.right) >= 0) {
        append(r, left);
        apex = right = left;
        i = ri = li;
        continue;
      }
      right = g.right;
      ri = i;
    }
    if (turn(apex, left, g.left) <= 0) {
      if (!same(apex, right) && !same(apex, left) &&
          turn(apex, right, g.left) <= 0) {
        append(r, right);
        apex = left = right;
        i = li = ri;
        continue;
      }
      left = g.left;
      li = i;
    }
  }
  append(r, goal);
  return ZNVM_OK;
}
znvm_status znvm_path(const znvm_mesh *m, vec start, vec goal, znvm_search *s,
                      znvm_route *r) {
  if (!m || !s || !r || !valid_vec(start) || !valid_vec(goal))
    return ZNVM_ERR_INVALID;
  if (overlaps(m, sizeof *m, s, sizeof *s) ||
      overlaps(m, sizeof *m, r, sizeof *r) ||
      overlaps(s, sizeof *s, r, sizeof *r))
    return ZNVM_ERR_INVALID;
  int n = search(m, s, start, goal);
  *r = (znvm_route){0};
  if (!n)
    return ZNVM_ERR_NO_PATH;
  r->points[r->count++] = start;
  return funnel(m, s->corridor, n, goal, r);
}
#endif
