/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <string.h>

struct plane_cut {
    struct zds_mesh next;
    double distance[ZDS_MAX_VERTICES];
    uint16_t kept[ZDS_MAX_VERTICES];
    uint16_t edge[ZDS_MAX_VERTICES][ZDS_MAX_VERTICES];
    uint16_t cap[ZDS_MAX_VERTICES];
    uint16_t cap_count;
};

static bool push_face(struct zds_mesh *m, const uint16_t *vertices,
                      uint16_t count, int16_t neighbor)
{
    if (count < 3)
        return true;
    if (m->face_count == ZDS_MAX_FACES || count > ZDS_MAX_FACE_INDICES - m->index_count)
        return false;
    m->faces[m->face_count++] = (struct zds_face){m->index_count, count, neighbor};
    memcpy(m->indices + m->index_count, vertices, count * sizeof *vertices);
    m->index_count += count;
    return true;
}

static uint16_t intersection(struct plane_cut *cut, const struct zds_mesh *m,
                             uint16_t a, uint16_t b)
{
    if (cut->distance[a] == 0.0)
        return cut->kept[a];
    if (cut->distance[b] == 0.0)
        return cut->kept[b];
    if (a > b) {
        uint16_t saved = a;
        a = b;
        b = saved;
    }
    if (cut->edge[a][b])
        return cut->edge[a][b] - 1;
    if (cut->next.vertex_count == ZDS_MAX_VERTICES)
        return UINT16_MAX;
    double da = fabs(cut->distance[a]), db = fabs(cut->distance[b]);
    v3 pa = m->vertices[a], pb = m->vertices[b];
    v3 p = da <= db ? add(pa, scale(sub(pb, pa), da / (da + db)))
                    : add(pb, scale(sub(pa, pb), db / (da + db)));
    uint16_t index = cut->next.vertex_count++;
    cut->next.vertices[index] = p;
    cut->edge[a][b] = index + 1;
    cut->cap[cut->cap_count++] = index;
    return index;
}

static bool clip_face(struct plane_cut *cut, const struct zds_mesh *m,
                      struct zds_face face)
{
    uint16_t polygon[2 * ZDS_MAX_VERTICES], count = 0;
    const uint16_t *indices = m->indices + face.first_index;
    uint16_t a = indices[face.count - 1];
    for (uint16_t i = 0; i < face.count; ++i) {
        uint16_t b = indices[i];
        bool in_a = cut->distance[a] <= 0.0, in_b = cut->distance[b] <= 0.0;
        if (in_a != in_b) {
            uint16_t at = intersection(cut, m, a, b);
            if (at == UINT16_MAX)
                return false;
            if (count == 0 || polygon[count - 1] != at)
                polygon[count++] = at;
        }
        if (in_b && (count == 0 || polygon[count - 1] != cut->kept[b]))
            polygon[count++] = cut->kept[b];
        a = b;
    }
    if (count > 1 && polygon[count - 1] == polygon[0])
        --count;
    return push_face(&cut->next, polygon, count, face.neighbor);
}

static void order_cap(struct plane_cut *cut, v3 normal)
{
    v3 center = {0}, u, v;
    double angles[ZDS_MAX_VERTICES];
    for (uint16_t i = 0; i < cut->cap_count; ++i)
        center = add(center, cut->next.vertices[cut->cap[i]]);
    center = unit(center, cut->cap_count);
    v3 axis = fabs(normal.x) < 0.75 ? (v3){1, 0, 0} : (v3){0, 1, 0};
    u = cross(axis, normal);
    v = cross(normal, u);
    for (uint16_t i = 0; i < cut->cap_count; ++i) {
        uint16_t index = cut->cap[i];
        v3 p = sub(cut->next.vertices[index], center);
        double angle = atan2(dot(p, v), dot(p, u));
        uint16_t j = i;
        while (j > 0 && angles[j - 1] > angle) {
            angles[j] = angles[j - 1];
            cut->cap[j] = cut->cap[j - 1];
            --j;
        }
        angles[j] = angle;
        cut->cap[j] = index;
    }
}

static void map_inside(struct plane_cut *cut, const struct zds_mesh *m)
{
    for (uint16_t i = 0; i < m->vertex_count; ++i) {
        if (cut->distance[i] > 0.0)
            continue;
        uint16_t j = cut->next.vertex_count++;
        cut->next.vertices[j] = m->vertices[i];
        cut->kept[i] = j;
        if (cut->distance[i] == 0.0)
            cut->cap[cut->cap_count++] = j;
    }
}

static double plane_distance(v3 point, v3 mid, v3 normal)
{
    double distance = dot(sub(point, mid), normal);
    /* Vertices made by earlier cuts can arrive a few rounding units off
     * an incident plane. Account for the participating coordinates only. */
    double error = (fabs(point.x) + fabs(mid.x)) * fabs(normal.x) +
                   (fabs(point.y) + fabs(mid.y)) * fabs(normal.y) +
                   (fabs(point.z) + fabs(mid.z)) * fabs(normal.z);
    return fabs(distance) <= 8.0 * DBL_EPSILON * error ? 0.0 : distance;
}

bool zds_clip(struct zds_mesh *m, v3 mid, v3 normal, uint16_t neighbor)
{
    struct plane_cut cut;
    bool outside = false;
    for (uint16_t i = 0; i < m->vertex_count; ++i) {
        cut.distance[i] = plane_distance(m->vertices[i], mid, normal);
        outside |= cut.distance[i] > 0.0;
    }
    if (!outside)
        return true;
    cut.next = (struct zds_mesh){0};
    memset(cut.edge, 0, sizeof cut.edge);
    cut.cap_count = 0;
    map_inside(&cut, m);
    for (uint16_t i = 0; i < m->face_count; ++i)
        if (!clip_face(&cut, m, m->faces[i]))
            return false;
    if (cut.cap_count >= 3) {
        order_cap(&cut, normal);
        if (!push_face(&cut.next, cut.cap, cut.cap_count, (int16_t)neighbor))
            return false;
    }
    *m = cut.next;
    return true;
}
