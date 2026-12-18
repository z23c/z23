/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

struct moments {
    double volume, second[3][3];
    v3 first;
};

static void tetrahedron(struct moments *m, v3 a, v3 b, v3 c)
{
    double volume = dot(a, cross(b, c)) / 6.0;
    v3 sum = add(add(a, b), c);
    double x[] = {a.x, a.y, a.z}, y[] = {b.x, b.y, b.z};
    double z[] = {c.x, c.y, c.z}, s[] = {sum.x, sum.y, sum.z};
    m->volume += volume;
    m->first = add(m->first, scale(sum, volume / 4.0));
    for (size_t i = 0; i < 3; ++i)
        for (size_t j = i; j < 3; ++j)
            m->second[i][j] += (s[i] * s[j] + x[i] * x[j] +
                                 y[i] * y[j] + z[i] * z[j]) * (volume / 20.0);
}

static struct moments integrate(const struct zds_mesh *mesh, v3 reference)
{
    struct moments result = {0};
    for (uint16_t i = 0; i < mesh->face_count; ++i) {
        struct zds_face f = mesh->faces[i];
        const uint16_t *indices = mesh->indices + f.first_index;
        v3 a = sub(mesh->vertices[indices[0]], reference);
        for (uint16_t j = 1; j + 1 < f.count; ++j)
            tetrahedron(&result, a, sub(mesh->vertices[indices[j]], reference),
                        sub(mesh->vertices[indices[j + 1]], reference));
    }
    return result;
}

static void inertia(struct zds_cell *c, const struct moments *m, v3 center, double length)
{
    double mean[] = {center.x, center.y, center.z};
    double covariance[3][3];
    for (size_t i = 0; i < 3; ++i)
        for (size_t j = i; j < 3; ++j)
            covariance[i][j] = m->second[i][j] / m->volume - mean[i] * mean[j];
    for (size_t i = 0; i < 3; ++i) {
        for (size_t j = i; j < 3; ++j) {
            double value = i == j ? covariance[(i + 1) % 3][(i + 1) % 3] +
                                    covariance[(i + 2) % 3][(i + 2) % 3]
                                  : -covariance[i][j];
            c->inertia[i][j] = c->inertia[j][i] = ((value * length) * length) * c->mass;
        }
    }
}

bool zds_measure(struct zds_cell *c, v3 origin, double length, double density)
{
    struct zds_mesh *mesh = &c->mesh;
    if (mesh->vertex_count == 0)
        return false;
    v3 reference = mesh->vertices[0];
    struct moments m = integrate(mesh, reference);
    if (!(m.volume > 0.0))
        return false;
    v3 center = unit(m.first, m.volume);
    c->volume = ((m.volume * length) * length) * length;
    c->mass = density * c->volume;
    c->centroid = add(origin, scale(add(reference, center), length));
    inertia(c, &m, center, length);
    if (!zcontract_si_finite_mass(c->mass) || !finite_vec(c->centroid) ||
        !zds_tensor_valid(c->inertia))
        return false;
    zds_principal(c->inertia, c->principal_inertia);
    return finite_vec(vec(c->principal_inertia));
}

double zds_contact(const struct zds_mesh *mesh, struct zds_face face, v3 *center)
{
    const uint16_t *indices = mesh->indices + face.first_index;
    v3 origin = mesh->vertices[indices[0]], moment = {0};
    double area = 0.0;
    for (uint16_t i = 1; i + 1 < face.count; ++i) {
        v3 a = sub(mesh->vertices[indices[i]], origin);
        v3 b = sub(mesh->vertices[indices[i + 1]], origin);
        double triangle = 0.5 * norm(cross(a, b));
        area += triangle;
        moment = add(moment, scale(add(a, b), triangle / 3.0));
    }
    if (area > 0.0)
        *center = add(origin, unit(moment, area));
    return area;
}
