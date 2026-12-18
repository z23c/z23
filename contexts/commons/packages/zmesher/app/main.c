/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmesher/zmesher.h"
#include <stdio.h>

int main(void) {
    const zmsh_point square[] = {{0, 0}, {2, 0}, {2, 2}, {0, 2}, {0.7, 1.1}};
    zmsh_work work[11];
    zmsh_tri faces[4], fine[32];
    zmsh_point centered[5], points[32];
    size_t count = zmsh_delaunay_2d(square, 5, faces, 4, work, 11);
    zmsh_mesh m = {square, 5, faces, count};
    if (!zmsh_laplacian_smooth(m, centered, 5))
        return 1;
    m.points = centered;
    size_t n, k;
    if (!zmsh_refine_max_area(m, 0.25, points, 32, &n, fine, 32, &k))
        return 1;
    double area = 0;
    for (size_t i = 0; i < k; i++) {
        size_t *v = fine[i].v;
        zmsh_tri_metrics q;
        if (!zmsh_tri_quality(points[v[0]], points[v[1]], points[v[2]], &q))
            return 1;
        area += q.signed_area_m2;
    }
    printf("%zu vertices, %zu triangles, %.3f m^2\n", n, k, area);
    return 0;
}
