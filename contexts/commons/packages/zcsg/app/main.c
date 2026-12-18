/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcsg/zcsg.h"
#include <stdio.h>
int main(void) {
  zcsg_triangle tri[12];
  zcsg_mesh mesh = {tri, 0, 12};
  zcsg_mass p;
  size_t n;
  unsigned char stl[684];
  if (!zcsg_make_box(0, 0, 0, 2, 3, 4, &mesh) ||
      !zcsg_mass_properties(&mesh, 1, &p) ||
      !zcsg_export_stl_binary(&mesh, "box", stl, sizeof stl, &n)) {
    fputs("Box construction or export failed\n", stderr);
    return 1;
  }
  printf("Volume %.12g m^3, area %.12g m^2, inertia diagonal (%.12g, %.12g, "
         "%.12g) kg m^2, STL %zu bytes\n",
         p.volume_m3, p.area_m2, p.inertia_kg_m2[0], p.inertia_kg_m2[4],
         p.inertia_kg_m2[8], n);
  return 0;
}
