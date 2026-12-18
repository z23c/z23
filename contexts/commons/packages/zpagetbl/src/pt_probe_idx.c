// SPDX-License-Identifier: Apache-2.0
#include "zpt_internal.h"
#include <math.h>

static bool finite_point(zpt_point p) {
  return isfinite(p.pos[0]) && isfinite(p.pos[1]) && isfinite(p.pos[2]);
}
static bool before(zpt_probe a, zpt_probe b, unsigned axis) {
  float x = a.center.pos[axis], y = b.center.pos[axis];
  return x < y || (x == y && a.probe_id < b.probe_id);
}
// Every half-open interval stores its root at the midpoint.
static void partition_tree(zpt_probe *p, size_t n, unsigned axis) {
  if (n < 2)
    return;
  for (size_t i = 1; i < n; i++) {
    zpt_probe v = p[i];
    size_t j = i;
    while (j && before(v, p[j - 1], axis)) {
      p[j] = p[j - 1];
      j--;
    }
    p[j] = v;
  }
  size_t mid = n / 2;
  partition_tree(p, mid, (axis + 1) % 3);
  partition_tree(p + mid + 1, n - mid - 1, (axis + 1) % 3);
}
zpt_status zpt_probe_build(zpt_index *idx, zpt_probe *p, size_t cap,
                           size_t count) {
  if (!cap || count > cap)
    return ZPT_ERR_CAPACITY;
  if (cap > SIZE_MAX / sizeof(*p))
    return ZPT_ERR_OVERFLOW;
  if (!zpt_disjoint((zpt_span){idx, sizeof(*idx)},
                    (zpt_span){p, cap * sizeof(*p)}))
    return ZPT_ERR_INVALID;
  float largest = 0;
  for (size_t i = 0; i < count; i++) {
    if (!finite_point(p[i].center) || !isfinite(p[i].radius) || p[i].radius < 0)
      return ZPT_ERR_INVALID;
    for (size_t j = 0; j < i; j++)
      if (p[i].probe_id == p[j].probe_id)
        return ZPT_ERR_DUPLICATE;
    if (p[i].radius > largest)
      largest = p[i].radius;
  }
  partition_tree(p, count, 0);
  *idx = (zpt_index){p, cap, count, largest};
  return ZPT_OK;
}
typedef struct {
  zpt_point center;
  double radius, reach2;
  zpt_hit *hits;
  size_t limit, used;
  bool sphere;
} query;
static double distance2(zpt_point a, zpt_point b) {
  double x = (double)a.pos[0] - b.pos[0], y = (double)a.pos[1] - b.pos[1],
         z = (double)a.pos[2] - b.pos[2];
  return x * x + y * y + z * z;
}
static bool nearer(zpt_hit a, zpt_hit b) {
  return a.dist2 < b.dist2 || (a.dist2 == b.dist2 && a.probe_id < b.probe_id);
}
static void consider(query *q, const zpt_probe *p) {
  if (!(p->flags & ZPT_ACTIVE))
    return;
  zpt_hit h = {distance2(q->center, p->center), p->probe_id};
  double sum = q->radius + p->radius;
  if (q->sphere && h.dist2 > sum * sum)
    return;
  if (!q->hits) {
    q->used++;
    return;
  }
  size_t i = q->used;
  while (i && nearer(h, q->hits[i - 1])) {
    if (i < q->limit)
      q->hits[i] = q->hits[i - 1];
    i--;
  }
  if (i < q->limit)
    q->hits[i] = h;
  if (q->used < q->limit)
    q->used++;
  if (!q->sphere && q->used == q->limit)
    q->reach2 = q->hits[q->used - 1].dist2;
}
static void visit(query *q, const zpt_probe *p, size_t n, unsigned axis) {
  if (!n)
    return;
  size_t mid = n / 2;
  double delta = (double)q->center.pos[axis] - p[mid].center.pos[axis];
  unsigned next = (axis + 1) % 3;
  const zpt_probe *right = p + mid + 1;
  size_t nr = n - mid - 1;
  consider(q, p + mid);
  if (delta < 0)
    visit(q, p, mid, next);
  else
    visit(q, right, nr, next);
  // Equality can still improve the id tie-break or touch a sphere.
  if (delta * delta > q->reach2)
    return;
  if (delta < 0)
    visit(q, right, nr, next);
  else
    visit(q, p, mid, next);
}
static zpt_status run(const zpt_index *idx, query q, zpt_hit *hits, size_t cap,
                      size_t *written) {
  if (cap > SIZE_MAX / sizeof(*hits))
    return ZPT_ERR_OVERFLOW;
  zpt_span dst = {hits, cap * sizeof(*hits)},
           size = {written, sizeof(*written)};
  if (!finite_point(q.center) || !zpt_index_output(idx, size))
    return ZPT_ERR_INVALID;
  if (cap && (!zpt_index_output(idx, dst) || !zpt_disjoint(size, dst)))
    return ZPT_ERR_INVALID;
  double reach = q.radius + idx->max_radius;
  q.reach2 = q.sphere ? reach * reach : INFINITY;
  if (q.limit > idx->count)
    q.limit = idx->count;
  if (cap < q.limit) {
    query count = q;
    visit(&count, idx->nodes, idx->count, 0);
    if (count.used > cap)
      return ZPT_ERR_CAPACITY;
    q.limit = count.used;
  }
  q.hits = hits;
  if (q.limit)
    visit(&q, idx->nodes, idx->count, 0);
  *written = q.used;
  return ZPT_OK;
}
zpt_status zpt_probe_knn(const zpt_index *idx, zpt_point center, size_t k,
                         zpt_hit *hits, size_t cap, size_t *written) {
  return run(idx, (query){.center = center, .limit = k}, hits, cap, written);
}
zpt_status zpt_probe_radius(const zpt_index *idx, zpt_point center, float r,
                            zpt_hit *hits, size_t cap, size_t *written) {
  if (!isfinite(r) || r < 0)
    return ZPT_ERR_INVALID;
  return run(
      idx,
      (query){.center = center, .radius = r, .sphere = true, .limit = SIZE_MAX},
      hits, cap, written);
}
