// SPDX-License-Identifier: Apache-2.0
#ifndef ZNVM_INTERNAL_H
#define ZNVM_INTERNAL_H
#include "znavmesh/znavmesh.h"
#include <float.h>
#include <math.h>
#include <string.h>
typedef znvm_vec vec;
static bool overlaps(const void *a, size_t n, const void *b, size_t m) {
  uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
  return x <= y ? y - x < n : x - y < m;
}
static bool valid_vec(vec v) { return fabs(v.x) <= 1e8 && fabs(v.y) <= 1e8; }
static vec sub(vec a, vec b) { return (vec){a.x - b.x, a.y - b.y}; }
static vec add(vec a, vec b) { return (vec){a.x + b.x, a.y + b.y}; }
static vec mul(vec a, double s) { return (vec){a.x * s, a.y * s}; }
static double dot(vec a, vec b) { return a.x * b.x + a.y * b.y; }
static double cross(vec a, vec b) { return a.x * b.y - a.y * b.x; }
static double turn(vec a, vec b, vec c) { return cross(sub(b, a), sub(c, a)); }
// Binary64 exponent seed and Newton refinement for the freestanding package
// link.
static double root(double x) {
  if (x <= 0)
    return 0;
  double scale = 1;
  if (x < DBL_MIN) {
    x *= 0x1p54;
    scale = 0x1p-27;
  }
  uint64_t bits;
  static_assert(sizeof bits == sizeof x && DBL_MANT_DIG == 53);
  memcpy(&bits, &x, sizeof bits);
  bits = (bits >> 1) + UINT64_C(0x1ff8000000000000);
  double y;
  memcpy(&y, &bits, sizeof y);
  for (int i = 0; i < 6; i++)
    y = 0.5 * (y + x / y);
  return y * scale;
}
static double norm(vec v) { return root(dot(v, v)); }
#endif
