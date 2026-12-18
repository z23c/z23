// SPDX-License-Identifier: Apache-2.0
#include "znavmesh/znavmesh.h"
#ifdef ZNVM_IMPLEMENTATION
static bool positive(double x) { return x >= 1e-6 && x <= 1e6; }
static bool valid_agents(const znvm_agent *a, size_t count) {
  if (!a || !count || count > ZNVM_MAX_AGENTS)
    return false;
  for (size_t i = 0; i < count; i++) {
    if (!valid_vec(a[i].position) || !valid_vec(a[i].velocity) ||
        !valid_vec(a[i].preferred) || !positive(a[i].radius) ||
        !positive(a[i].max_speed))
      return false;
  }
  return true;
}
static vec perp(vec v) { return (vec){-v.y, v.x}; }
static vec capped(vec v, double speed) {
  double length = norm(v);
  return length > speed ? mul(v, speed / length) : v;
}
// Project relative velocity onto the truncated cone. Each participant
// contributes half the signed distance to the supporting line.
static znvm_plane constraint(const znvm_agent *a, const znvm_agent *b,
                             double tau, double dt) {
  vec p = sub(b->position, a->position), v = sub(a->velocity, b->velocity);
  double d2 = dot(p, p), r = a->radius + b->radius;
  if (d2 <= r * r) {
    double distance = root(d2);
    vec n = distance > 0 ? mul(p, -1 / distance) : (vec){a < b ? 1 : -1, 0};
    return (znvm_plane){
        n, .5 * (dot(n, add(a->velocity, b->velocity)) + (r - distance) / dt)};
  }
  double horizon = tau;
  vec w = sub(v, mul(p, 1 / horizon));
  double projection = dot(w, p);
  if (projection < 0 && projection * projection > r * r * dot(w, w)) {
    double length = norm(w);
    vec n = length > 0 ? mul(w, 1 / length) : (vec){a < b ? 1 : -1, 0};
    return (znvm_plane){n, dot(n, a->velocity) + 0.5 * (r / horizon - length)};
  }
  double leg = root(d2 - r * r);
  if (cross(p, w) <= 0)
    leg = -leg;
  vec n = mul(add(mul(p, -r), mul(perp(p), leg)), 1 / d2);
  return (znvm_plane){n, 0.5 * dot(n, add(a->velocity, b->velocity))};
}
// Clip the new line against the speed disk and all earlier half-planes.
static bool project(const znvm_plane *lines, size_t i, const znvm_agent *a,
                    vec *result) {
  znvm_plane line = lines[i];
  double span = a->max_speed * a->max_speed - line.offset * line.offset;
  if (span < -1e-12)
    return false;
  double hi = root(span), lo = -hi;
  vec base = mul(line.normal, line.offset), axis = perp(line.normal);
  for (size_t j = 0; j < i; j++) {
    double slope = dot(lines[j].normal, axis);
    double delta = lines[j].offset - dot(lines[j].normal, base);
    if (fabs(slope) < 1e-14) {
      if (delta > 1e-10)
        return false;
      continue;
    }
    double bound = delta / slope;
    if (slope > 0 && bound > lo)
      lo = bound;
    if (slope < 0 && bound < hi)
      hi = bound;
    if (lo > hi + 1e-10)
      return false;
  }
  double t = dot(sub(a->preferred, base), axis);
  *result = add(base, mul(axis, t < lo ? lo : t > hi ? hi : t));
  return true;
}
static bool solve_one(const znvm_agent *a, size_t count, size_t i, double tau,
                      double dt, znvm_workspace *work) {
  vec v = capped(a[i].preferred, a[i].max_speed);
  size_t used = 0;
  for (size_t j = 0; j < count; j++) {
    if (i == j)
      continue;
    znvm_plane line = constraint(a + i, a + j, tau, dt);
    work->planes[used] = line;
    if (dot(line.normal, v) < line.offset - 1e-12 &&
        !project(work->planes, used, a + i, &v))
      return false;
    used++;
  }
  work->next[i] = v;
  return true;
}
znvm_status znvm_solve(const znvm_agent *a, size_t n, double tau, double dt,
                       znvm_workspace *w, vec *out) {
  if (!w || !out || !positive(tau) || !positive(dt) || dt > tau ||
      !valid_agents(a, n))
    return ZNVM_ERR_INVALID;
  if (overlaps(a, n * sizeof *a, w, sizeof *w) ||
      overlaps(a, n * sizeof *a, out, n * sizeof *out) ||
      overlaps(w, sizeof *w, out, n * sizeof *out))
    return ZNVM_ERR_INVALID;
  for (size_t i = 0; i < n; i++)
    if (!solve_one(a, n, i, tau, dt, w))
      return ZNVM_ERR_INFEASIBLE;
  memcpy(out, w->next, n * sizeof *out);
  return ZNVM_OK;
}
znvm_status znvm_seek(znvm_agent *a, vec goal, double dt) {
  if (!a || !positive(dt) || !valid_vec(goal) || !valid_vec(a->position) ||
      !valid_vec(a->velocity) || !positive(a->max_speed) ||
      !positive(a->radius))
    return ZNVM_ERR_INVALID;
  vec delta = sub(goal, a->position);
  vec desired = capped(mul(delta, 1 / dt), a->max_speed);
  // Exact radial symmetry admits a stationary ORCA solution. Agree on
  // a passing side when moving but making little forward progress.
  double speed = norm(a->velocity);
  if (speed > 0 && speed < 0.65 * a->max_speed && norm(delta) > 2 * a->radius)
    desired = perp(desired);
  a->preferred = desired;
  return ZNVM_OK;
}
#endif
