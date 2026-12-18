// SPDX-License-Identifier: Apache-2.0
#include "znavmesh/znavmesh.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

static znvm_mesh mesh;
static znvm_search scratch;
static znvm_route route;
static znvm_workspace work;
typedef znvm_vec vec;

static znvm_polygon rect(double x, double y, double u, double v) {
  return (znvm_polygon){4, {{x, y}, {u, y}, {u, v}, {x, v}}};
}
static void doorway(void) {
  znvm_tile a = {0, 0, 1, {rect(0, 0, 16, 16)}};
  znvm_tile b = {1, 0, 2, {rect(16, 7, 18, 9), rect(18, 0, 32, 16)}};
  vec start = {10, 1}, goal = {24, 1};
  assert(znvm_attach(&mesh, &b) == ZNVM_OK);
  assert(znvm_attach(&mesh, &a) == ZNVM_OK);
  assert(znvm_attach(&mesh, &a) == ZNVM_ERR_OCCUPIED);
  assert(znvm_path(&mesh, start, goal, &scratch, &route) == ZNVM_OK);
  assert(route.count == 4);
  assert(fabs(route.length - (2 + 12 * sqrt(2))) < 1e-5);
  assert(route.points[1].x == 16 && route.points[1].y == 7);
  assert(route.points[2].x == 18 && route.points[2].y == 7);
  for (size_t i = 1; i < route.count; i++) {
    vec p = route.points[i - 1], q = route.points[i];
    for (int k = 0; k <= 128; k++) {
      double x = p.x + (q.x - p.x) * k / 128, y = p.y + (q.y - p.y) * k / 128;
      assert(x >= 0 && x <= 32 && y >= 0 && y <= 16);
      assert(x <= 16 || x >= 18 || (y >= 7 && y <= 9));
    }
  }
  assert(znvm_path(&mesh, goal, start, &scratch, &route) == ZNVM_OK);
  assert(fabs(route.length - (2 + 12 * sqrt(2))) < 1e-5);
  assert(znvm_path(&mesh, (vec){1, 8}, (vec){30, 8}, &scratch, &route) ==
         ZNVM_OK);
  assert(route.count == 2 && route.length == 29);
  assert(znvm_detach(&mesh, 1, 0) == ZNVM_OK);
  assert(znvm_path(&mesh, start, goal, &scratch, &route) == ZNVM_ERR_NO_PATH);
  assert(route.count == 0);
}
static void bridge(void) {
  znvm_tile bridge = {1, 0, 1, {rect(16, 0, 32, 16)}};
  znvm_tile end = {2, 0, 1, {rect(32, 0, 48, 16)}};
  vec a = {1, 4}, b = {47, 4};
  assert(znvm_attach(&mesh, &end) == ZNVM_OK);
  for (int i = 0; i < 2; i++) {
    assert(znvm_attach(&mesh, &bridge) == ZNVM_OK);
    assert(znvm_path(&mesh, a, b, &scratch, &route) == ZNVM_OK);
    assert(route.count == 2 && route.length == 46);
    assert(znvm_detach(&mesh, 1, 0) == ZNVM_OK);
    assert(znvm_path(&mesh, b, a, &scratch, &route) == ZNVM_ERR_NO_PATH);
    assert(znvm_path(&mesh, a, b, &scratch, &route) == ZNVM_ERR_NO_PATH);
  }
}
static void invalid(void) {
  znvm_tile t = {0, 1, 1, {rect(0, 16, 8, 16)}};
  assert(znvm_attach(&mesh, &t) == ZNVM_ERR_INVALID);
  t.poly[0] = rect(0, 16, 8, 24);
  t.poly[0].v[1].x = NAN;
  assert(znvm_attach(&mesh, &t) == ZNVM_ERR_INVALID);
  assert(znvm_attach(&mesh, mesh.tiles) == ZNVM_ERR_INVALID);
  assert(znvm_path(&mesh, (vec){INFINITY, 1}, (vec){1, 2}, &scratch, &route) ==
         ZNVM_ERR_INVALID);
  assert(znvm_path(&mesh, (vec){0, 0}, (vec){0, 0}, &scratch,
                   (void *)&scratch) == ZNVM_ERR_INVALID);
  znvm_agent a = {{0, 0}, {0, 0}, {3, 4}, 1, 2};
  vec v;
  assert(znvm_digest(&a, 1) == UINT64_C(0x285f88c787ee5a47));
  assert(znvm_solve(&a, 1, 1, .1, &work, &v) == ZNVM_OK);
  assert(fabs(v.x - 1.2) < 1e-12 && fabs(v.y - 1.6) < 1e-12);
  assert(znvm_solve(&a, 1, 0, .1, &work, &v) == ZNVM_ERR_INVALID);
  assert(znvm_solve(&a, 1, NAN, .1, &work, &v) == ZNVM_ERR_INVALID);
  assert(znvm_solve(&a, 1, 1, .1, &work, &a.velocity) == ZNVM_ERR_INVALID);
  assert(znvm_solve(&a, 1, 1, .1, &work, work.next) == ZNVM_ERR_INVALID);
  a.radius = 0;
  assert(znvm_solve(&a, 1, 1, .1, &work, &v) == ZNVM_ERR_INVALID);
  a.radius = 1;
  a.max_speed = -1;
  assert(znvm_solve(&a, 1, 1, .1, &work, &v) == ZNVM_ERR_INVALID);
  a.max_speed = 2;
  a.velocity.x = INFINITY;
  assert(znvm_solve(&a, 1, 1, .1, &work, &v) == ZNVM_ERR_INVALID);
}
enum { N = 16 };
static double clearance(vec a, vec b, vec va, vec vb, double dt) {
  double x = a.x - b.x, y = a.y - b.y, u = va.x - vb.x, v = va.y - vb.y;
  double speed = u * u + v * v;
  double t = speed > 0 ? -(x * u + y * v) / speed : 0;
  t = fmin(dt, fmax(0, t));
  return hypot(x + t * u, y + t * v);
}
static void capacity(void) {
  static znvm_agent agents[ZNVM_MAX_AGENTS];
  static vec output[ZNVM_MAX_AGENTS];
  for (int i = 0; i < ZNVM_MAX_AGENTS; i++)
    agents[i] = (znvm_agent){{4 * i, 0}, {1, 0}, {1, 0}, .25, 1};
  assert(znvm_solve(agents, ZNVM_MAX_AGENTS, 1, .1, &work, output) == ZNVM_OK);
  for (int i = 0; i < ZNVM_MAX_AGENTS; i++)
    assert(output[i].x == 1 && output[i].y == 0);
  assert(znvm_solve(agents, ZNVM_MAX_AGENTS + 1, 1, .1, &work, output) ==
         ZNVM_ERR_INVALID);
  agents[1].position = agents[0].position;
  assert(znvm_solve(agents, 2, 1, .1, &work, output) == ZNVM_ERR_INFEASIBLE);
  assert(output[0].x == 1 && output[1].x == 1);
}
static void projection(void) {
  znvm_agent pair[2] = {{{-2, 0}, {0, 0}, {2, 0}, .5, 2},
                        {{2, 0}, {0, 0}, {-2, 0}, .5, 2}};
  vec v[2];
  assert(znvm_solve(pair, 2, 2, .1, &work, v) == ZNVM_OK);
  assert(v[0].x == .75 && v[1].x == -.75 && v[0].y == 0 && v[1].y == 0);
  pair[0].velocity = pair[0].preferred;
  pair[1].velocity = pair[1].preferred;
  assert(znvm_solve(pair, 2, 2, .1, &work, v) == ZNVM_OK);
  assert(fabs(clearance(pair[0].position, pair[1].position, v[0], v[1], 2) -
              1) < 1e-10);
}
static uint64_t swap(void) {
  znvm_agent a[N];
  vec goal[N], v[N];
  double dt = .05, min_dist = 100;
  for (int i = 0; i < N; i++) {
    double angle = i * 2 * acos(-1) / N;
    double x = cos(angle), y = sin(angle);
    a[i] = (znvm_agent){{8 * x, 8 * y}, {0, 0}, {0, 0}, .25, 2};
    goal[i] = (vec){-8 * x, -8 * y};
  }
  for (int step = 0; step < 800; step++) {
    int arrived = 0;
    for (int i = 0; i < N; i++) {
      double x = goal[i].x - a[i].position.x, y = goal[i].y - a[i].position.y;
      double d = hypot(x, y);
      if (d < 1e-5)
        arrived++;
      assert(znvm_seek(a + i, goal[i], dt) == ZNVM_OK);
    }
    if (arrived == N) {
      printf("arrived=%d steps=%d min_distance=%.9f\n", arrived, step,
             min_dist);
      return znvm_digest(a, N);
    }
    assert(znvm_solve(a, N, 2, dt, &work, v) == ZNVM_OK);
    for (int i = 0; i < N; i++) {
      assert(hypot(v[i].x, v[i].y) <= 2.00000001);
      for (int j = 0; j < i; j++) {
        double d = clearance(a[i].position, a[j].position, v[i], v[j], dt);
        min_dist = fmin(min_dist, d);
        assert(d >= a[i].radius + a[j].radius - 1e-4);
      }
    }
    for (int i = 0; i < N; i++) {
      a[i].position.x += dt * v[i].x;
      a[i].position.y += dt * v[i].y;
      a[i].velocity = v[i];
    }
  }
  assert(false);
  return 0;
}
int main(void) {
  doorway();
  bridge();
  invalid();
  capacity();
  projection();
  uint64_t result = swap();
  assert(result && result == swap());
  return 0;
}
