/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcsg/zcsg.h"
#include <assert.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static zcsg_triangle ta[512], tb[128], tc[1024];
static zcsg_mesh a = {ta, 0, 512}, b = {tb, 0, 128}, c = {tc, 0, 1024};
static zcsg_node nodes[512];
static zcsg_polygon polys[1024];
static zcsg_workspace w = {nodes, 512, polys, 1024};
static void close_to(double x, double y) { assert(fabs(x - y) < 1e-10); }
static void properties(void) {
  zcsg_mass p;
  assert(zcsg_make_box(0, 0, 0, 2, 3, 4, &a) && a.count == 12);
  assert(zcsg_mass_properties(&a, 5, &p));
  close_to(p.volume_m3, 24);
  close_to(p.area_m2, 52);
  close_to(p.mass_kg, 120);
  double diag[] = {250, 200, 130};
  for (int i = 0; i < 3; i++) {
    close_to(p.centroid[i], 0);
    for (int j = 0; j < 3; j++)
      close_to(p.inertia_kg_m2[3 * i + j], i == j ? diag[i] : 0);
  }
  assert(zcsg_transform(&a, 0, 0, acos(-1) / 4, 1, 2, 3));
  assert(zcsg_mass_properties(&a, 5, &p));
  for (int i = 0; i < 3; i++)
    close_to(p.centroid[i], i + 1);
  close_to(p.inertia_kg_m2[1], 25);
  close_to(p.inertia_kg_m2[3], 25);
  a.count--;
  assert(!zcsg_validate_manifold(&a));
  assert(!zcsg_mass_properties(&a, 5, &p) && p.mass_kg == 0);
  a.count++;
  for (size_t i = 0; i < a.count; i++) {
    zcsg_vec tmp = ta[i].v[0];
    ta[i].v[0] = ta[i].v[1];
    ta[i].v[1] = tmp;
  }
  assert(!zcsg_validate_manifold(&a));
}
static void check_op(zcsg_op op, double volume) {
  zcsg_mass p;
  assert(zcsg_boolean(op, &a, &b, &w, &c));
  if (!volume) {
    assert(!c.count);
    return;
  }
  assert(zcsg_validate_manifold(&c));
  assert(zcsg_mass_properties(&c, 1, &p));
  close_to(p.volume_m3, volume);
}
static void booleans(void) {
  assert(zcsg_make_box(1, 1, 1, 2, 2, 2, &a));
  assert(zcsg_make_box(2, 1, 1, 2, 2, 2, &b));
  check_op(ZCSG_OP_UNION, 12);
  check_op(ZCSG_OP_INTERSECT, 4);
  check_op(ZCSG_OP_SUBTRACT, 4);
  w.node_cap = 1;
  assert(!zcsg_boolean(ZCSG_OP_UNION, &a, &b, &w, &c) && !c.count);
  w.node_cap = 512;
  w.poly_cap = 1;
  assert(!zcsg_boolean(ZCSG_OP_UNION, &a, &b, &w, &c) && !c.count);
  w.poly_cap = 1024;
  c.capacity = 1;
  assert(!zcsg_boolean(ZCSG_OP_UNION, &a, &b, &w, &c) && !c.count);
  c.capacity = 1024;
  assert(zcsg_make_box(1, 1, 1, 2, 2, 2, &b));
  check_op(ZCSG_OP_UNION, 8);
  check_op(ZCSG_OP_INTERSECT, 8);
  check_op(ZCSG_OP_SUBTRACT, 0);
  assert(zcsg_make_box(3, 1, 1, 2, 2, 2, &b));
  check_op(ZCSG_OP_UNION, 16);
  check_op(ZCSG_OP_INTERSECT, 0);
  check_op(ZCSG_OP_SUBTRACT, 8);
  assert(zcsg_make_box(0, 0, 0, 2, 2, 2, &a));
  assert(zcsg_make_prism(sqrt(.5), 4, 4, &b));
  check_op(ZCSG_OP_SUBTRACT, 6);
  assert(c.count <= a.capacity);
  memcpy(ta, tc, c.count * sizeof *ta);
  a.count = c.count;
  assert(zcsg_make_box(0, 0, 0, 4, 4, 1, &b));
  check_op(ZCSG_OP_INTERSECT, 3);
  assert(zcsg_make_box(0, 0, 0, 4, 4, 4, &a));
  assert(zcsg_make_prism(1, 1, 6, &b));
  assert(zcsg_transform(&b, .3, .5, .7, .1, .2, .3));
  check_op(ZCSG_OP_SUBTRACT, 64 - 1.5 * sqrt(3));
  check_op(ZCSG_OP_INTERSECT, 1.5 * sqrt(3));
}
static uint64_t digest(uint64_t h, const unsigned char *s, size_t n) {
  for (size_t i = 0; i < n; i++)
    h = (h ^ s[i]) * UINT64_C(1099511628211);
  return h;
}
static const char *parse_line(const char *s, const char *prefix) {
  assert(strncmp(s, prefix, strlen(prefix)) == 0);
  s += strlen(prefix);
  for (int j = 0; j < 3; j++) {
    char *end;
    double v = strtod(s, &end);
    assert(end > s && isfinite(v));
    s = end;
  }
  assert(*s == '\n');
  return s + 1;
}
static void parse(const char *s) {
  const char *header = "solid box // tolerance_mm ";
  assert(strncmp(s, header, strlen(header)) == 0);
  char *end;
  close_to(strtod(s + strlen(header), &end), .125);
  assert(*end == '\n');
  s = end + 1;
  for (size_t i = 0; i < a.count; i++) {
    s = parse_line(s, "  facet normal ");
    assert(strncmp(s, "    outer loop\n", 15) == 0);
    s += 15;
    for (int j = 0; j < 3; j++)
      s = parse_line(s, "      vertex ");
    const char *tail = "    endloop\n  endfacet\n";
    assert(strncmp(s, tail, strlen(tail)) == 0);
    s += strlen(tail);
  }
  assert(strcmp(s, "endsolid box // tolerance_mm 1.2500000000000000e-01\n") ==
         0);
}
static void exports(void) {
  unsigned char bin[684];
  char buf[8192], other[8192];
  size_t n, k;
  assert(zcsg_make_box(0, 0, 0, 2, 3, 4, &a));
  assert(zcsg_export_stl_binary(&a, "box", bin, sizeof bin, &n));
  assert(n == 84 + 50 * a.count && bin[80] == 12 && bin[81] == 0 &&
         bin[94] == 128 && bin[95] == 191);
  uint64_t h = digest(UINT64_C(14695981039346656037), bin, n);
  assert(zcsg_export_stl_ascii(&a, "box", .125, buf, sizeof buf, &n));
  assert(strlen(buf) == n);
  parse(buf);
  if (setlocale(LC_NUMERIC, "de_DE.UTF-8")) {
    assert(zcsg_export_stl_ascii(&a, "box", .125, other, sizeof other, &k));
    assert(n == k && !strcmp(buf, other));
    assert(setlocale(LC_NUMERIC, "C"));
  } else
    puts("German locale unavailable");
  h = digest(h, (const unsigned char *)buf, n);
  assert(h == UINT64_C(0xbeafa022080cf4c5));
  printf("FNV-1a-64 %016" PRIx64 "\n", h);
  assert(!zcsg_export_stl_ascii(&a, "box", .125, buf, n, &k) && !k && !buf[0]);
  assert(!zcsg_export_stl_binary(&a, "box", bin, sizeof bin - 1, &k) && !k &&
         !bin[0]);
  assert(!zcsg_export_stl_ascii(&a, "box", NAN, buf, sizeof buf, &k) && !k);
}
static void invalid_inputs(void) {
  unsigned char bin[684];
  char buf[8192];
  size_t k;
  assert(zcsg_make_box(0, 0, 0, 2, 3, 4, &a));
  ta[0].v[0].x = NAN;
  assert(!zcsg_validate_manifold(&a));
  assert(!zcsg_export_stl_binary(&a, "box", bin, sizeof bin, &k) && !k);
  assert(!zcsg_export_stl_ascii(&a, "box", .125, buf, sizeof buf, &k) && !k);
  assert(!zcsg_make_box(NAN, 0, 0, 1, 1, 1, &a) && !a.count);
  assert(!zcsg_make_prism(1, 1, SIZE_MAX, &a) && !a.count);
}
int main(void) {
  properties();
  booleans();
  exports();
  invalid_inputs();
  return 0;
}
