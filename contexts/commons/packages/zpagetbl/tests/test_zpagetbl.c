// SPDX-License-Identifier: Apache-2.0
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <zpagetbl/zpagetbl.h>

static void pages(void) {
  zpt_slot slots[4];
  zpt_table t;
  zpt_page p = {{0, 0}, 100, ZPT_RESIDENT | ZPT_PINNED}, copy;
  zpt_handle h, old[64];
  assert(zpt_init(&t, slots, 0) == ZPT_ERR_CAPACITY);
  assert(zpt_init(&t, slots, SIZE_MAX) == ZPT_ERR_OVERFLOW);
  assert(zpt_init(&t, (void *)&t, 1) == ZPT_ERR_INVALID);
  assert(!zpt_init(&t, slots, 4));
  assert(!zpt_bind(&t, 0, p, &h));
  assert(t.resident_bytes == 100 && t.pinned_bytes == 100);
  assert(zpt_evict(&t, h) == ZPT_ERR_PINNED);
  assert(zpt_bind(&t, 0, p, &h) == ZPT_ERR_PINNED);
  assert(!zpt_set_flags(&t, h, ZPT_STREAMING));
  assert(!t.resident_bytes && !t.pinned_bytes);
  for (size_t i = 0; i < 64; i++) {
    old[i] = h;
    if (i % 2 == 0) {
      assert(!zpt_evict(&t, h));
      assert(zpt_resolve(&t, h, &copy) == ZPT_ERR_STALE);
      assert(zpt_lookup(&t, p.key, &h) == ZPT_ERR_MISSING);
    }
    p.key.page_idx++;
    p.flags = ZPT_RESIDENT | ZPT_DIRTY;
    assert(!zpt_bind(&t, 0, p, &h));
    assert(h.generation == old[i].generation + 1 + (i % 2 == 0));
    for (size_t j = 0; j <= i; j++) {
      assert(zpt_resolve(&t, old[j], &copy) == ZPT_ERR_STALE);
      assert(zpt_evict(&t, old[j]) == ZPT_ERR_STALE);
      assert(zpt_set_flags(&t, old[j], 0) == ZPT_ERR_STALE);
    }
    assert(t.count == 1 && t.resident_bytes == 100);
  }
}
static void full_table(void) {
  zpt_slot slots[4];
  zpt_table t;
  zpt_handle h;
  zpt_page p = {{1, 0}, 1, ZPT_RESIDENT}, copy;
  assert(!zpt_init(&t, slots, 4));
  for (unsigned i = 0; i < 4; i++) {
    p.key.page_idx = i;
    assert(!zpt_bind(&t, i, p, &h));
  }
  assert(zpt_bind(&t, 4, p, &h) == ZPT_ERR_CAPACITY);
  assert(zpt_bind(&t, 0, p, &h) == ZPT_ERR_DUPLICATE);
  assert(zpt_bind(&t, 0, p, (void *)slots) == ZPT_ERR_INVALID);
  p.key.mesh_id++;
  p.byte_size = UINT64_MAX;
  assert(zpt_bind(&t, 0, p, &h) == ZPT_ERR_OVERFLOW);
  assert(t.resident_bytes == 4);
  assert(!zpt_evict(&t, (zpt_handle){0, 1}));
  for (unsigned i = 1; i < 4; i++) {
    assert(!zpt_lookup(&t, (zpt_key){1, i}, &h));
    assert(!zpt_resolve(&t, h, &copy));
    assert(copy.key.page_idx == i && h.slot == i);
  }
  slots[3].generation = UINT64_MAX;
  assert(zpt_evict(&t, (zpt_handle){3, UINT64_MAX}) == ZPT_ERR_OVERFLOW);
  assert(zpt_resolve(&t, (zpt_handle){SIZE_MAX, 1}, &copy) == ZPT_ERR_STALE);
}

enum { N = 512 };
static uint32_t seed = 77;
static float coordinate(void) {
  seed = seed * 1664525u + 1013904223u;
  return (float)(seed >> 16) / 512 - 64;
}
static zpt_point point(void) {
  zpt_point p;
  for (unsigned i = 0; i < 3; i++)
    p.pos[i] = coordinate();
  return p;
}
// Full scan and shell sort of the original unpartitioned input.
static size_t oracle(const zpt_probe *probes, zpt_point center, float radius,
                     zpt_hit *out) {
  size_t n = 0;
  for (unsigned i = 0; i < N; i++) {
    if (!(probes[i].flags & ZPT_ACTIVE))
      continue;
    double d = 0;
    for (unsigned a = 0; a < 3; a++) {
      double diff = (double)probes[i].center.pos[a] - center.pos[a];
      d += diff * diff;
    }
    double r = (double)radius + probes[i].radius;
    if (radius < 0 || d <= r * r)
      out[n++] = (zpt_hit){d, probes[i].probe_id};
  }
  for (size_t gap = n / 2; gap; gap /= 2) {
    for (size_t i = gap; i < n; i++) {
      for (size_t j = i; j >= gap; j -= gap) {
        zpt_hit a = out[j - gap], b = out[j];
        if (a.dist2 < b.dist2 ||
            (a.dist2 == b.dist2 && a.probe_id < b.probe_id))
          break;
        out[j] = a;
        out[j - gap] = b;
      }
    }
  }
  return n;
}
static void compare(const zpt_hit *actual, size_t n, const zpt_hit *expected,
                    size_t want) {
  assert(n == want);
  for (size_t i = 0; i < n; i++) {
    assert(actual[i].probe_id == expected[i].probe_id);
    assert(!memcmp(&actual[i].dist2, &expected[i].dist2, sizeof(double)));
  }
}
static void randomized(void) {
  zpt_probe probes[N], nodes[N];
  zpt_index idx;
  for (unsigned i = 0; i < N; i++) {
    probes[i] =
        (zpt_probe){N - i, point(), (float)(i % 11), i % 9 ? ZPT_ACTIVE : 0};
    if (i < 64)
      probes[i].center = (zpt_point){{(float)(i % 32) - 16, 0, 0}};
  }
  memcpy(nodes, probes, sizeof(nodes));
  assert(!zpt_probe_build(&idx, nodes, N, N));
  for (size_t i = 0; i <= 500; i++) {
    zpt_point c = i ? point() : (zpt_point){0};
    size_t k = i % 23 == 0 ? SIZE_MAX : i % 37, n;
    zpt_hit actual[N], expected[N];
    size_t want = oracle(probes, c, -1, expected);
    assert(!zpt_probe_knn(&idx, c, k, actual, N, &n));
    compare(actual, n, expected, k < want ? k : want);
    float radius = (float)(i % 81);
    want = oracle(probes, c, radius, expected);
    assert(!zpt_probe_radius(&idx, c, radius, actual, N, &n));
    compare(actual, n, expected, want);
  }
}
static void validation(void) {
  zpt_index idx;
  zpt_probe p[2] = {{1, {{0, 0, 0}}, 0, 1}, {2, {{0, 0, 0}}, 0, 1}};
  zpt_hit hit = {42, 12};
  zpt_point c = {0};
  size_t n = 4;
  assert(zpt_probe_build(&idx, p, 0, 0) == ZPT_ERR_CAPACITY);
  assert(zpt_probe_build(&idx, p, 1, 2) == ZPT_ERR_CAPACITY);
  assert(zpt_probe_build(&idx, p, SIZE_MAX, 1) == ZPT_ERR_OVERFLOW);
  assert(zpt_probe_build(&idx, (void *)&idx, 1, 1) == ZPT_ERR_INVALID);
  assert(!zpt_probe_build(&idx, p, 2, 0));
  assert(!zpt_probe_knn(&idx, c, 10, NULL, 0, &n));
  assert(n == 0);
  assert(!zpt_probe_radius(&idx, c, 1, NULL, 0, &n));
  assert(n == 0);
  p[0].radius = -1;
  assert(zpt_probe_build(&idx, p, 2, 2) == ZPT_ERR_INVALID);
  p[0].radius = 0;
  p[0].center.pos[1] = NAN;
  assert(zpt_probe_build(&idx, p, 2, 2) == ZPT_ERR_INVALID);
  p[0].center = c;
  assert(!zpt_probe_build(&idx, p, 2, 2));
  assert(!zpt_probe_knn(&idx, c, 0, NULL, 0, &n));
  assert(zpt_probe_radius(&idx, c, -1, &hit, 1, &n) == ZPT_ERR_INVALID);
  assert(zpt_probe_radius(&idx, c, INFINITY, &hit, 1, &n) == ZPT_ERR_INVALID);
  assert(zpt_probe_knn(&idx, c, 1, (void *)p, 1, &n) == ZPT_ERR_INVALID);
  assert(zpt_probe_knn(&idx, c, 1, &hit, 1, (void *)&hit) == ZPT_ERR_INVALID);
  assert(zpt_probe_knn(&idx, c, 1, &hit, SIZE_MAX, &n) == ZPT_ERR_OVERFLOW);
  assert(zpt_probe_knn(&idx, c, 2, &hit, 1, &n) == ZPT_ERR_CAPACITY);
  assert(zpt_probe_radius(&idx, c, 0, &hit, 1, &n) == ZPT_ERR_CAPACITY);
  assert(hit.dist2 == 42 && n == 0);
  c.pos[0] = INFINITY;
  assert(zpt_probe_knn(&idx, c, 1, &hit, 1, &n) == ZPT_ERR_INVALID);
}
static void ties(void) {
  zpt_index idx;
  zpt_probe p[] = {{7, {{1, 0, 0}}, 1, 1}, {3, {{-1, 0, 0}}, 1, 1}};
  zpt_table t;
  zpt_slot slots[2];
  zpt_handle h;
  zpt_hit hits[2];
  size_t n;
  uint64_t d, e;
  assert(!zpt_init(&t, slots, 2));
  assert(!zpt_bind(&t, 0, (zpt_page){{2, 3}, 4096, ZPT_RESIDENT}, &h));
  assert(!zpt_probe_build(&idx, p, 2, 2));
  assert(!zpt_probe_knn(&idx, (zpt_point){0}, 1, hits, 1, &n));
  assert(n == 1 && hits[0].probe_id == 3);
  assert(!zpt_probe_radius(&idx, (zpt_point){0}, 0, hits, 2, &n));
  assert(n == 2 && hits[0].probe_id == 3 && hits[1].probe_id == 7);
  assert(!zpt_digest(&t, &idx, &d));
  assert(d == UINT64_C(0x1cd9831a2455c583));
  assert(!zpt_probe_build(&idx, p, 2, 2));
  assert(!zpt_digest(&t, &idx, &e));
  assert(d == e);
  assert(!zpt_evict(&t, h));
  assert(!zpt_digest(&t, &idx, &e));
  assert(d != e);
}
int main(void) {
  pages();
  full_table();
  validation();
  ties();
  randomized();
  puts("zpagetbl: page safety and 500 random queries per oracle passed");
  return 0;
}
