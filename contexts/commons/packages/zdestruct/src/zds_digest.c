/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void word(struct zcontract_digest *h, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (uint8_t)value;
        value >>= 8;
    }
    (void)zcontract_digest_update(h, bytes, sizeof bytes);
}

static void real(struct zcontract_digest *h, double value)
{
    double rounded = round(value * 4096.0);
    int64_t quantized = 0;
    if (rounded >= 0x1p63)
        quantized = INT64_MAX;
    else if (rounded <= -0x1p63)
        quantized = INT64_MIN;
    else if (isfinite(rounded))
        quantized = (int64_t)rounded;
    word(h, (uint64_t)quantized);
}

static void vector(struct zcontract_digest *h, v3 value)
{
    real(h, value.x);
    real(h, value.y);
    real(h, value.z);
}

static void tensor(struct zcontract_digest *h, const double m[3][3])
{
    for (size_t i = 0; i < 3; ++i)
        vector(h, vec(m[i]));
}

static void mesh(struct zcontract_digest *h, const struct zds_mesh *m)
{
    word(h, m->vertex_count);
    word(h, m->face_count);
    word(h, m->index_count);
    for (uint16_t i = 0; i < m->vertex_count; ++i)
        vector(h, m->vertices[i]);
    for (uint16_t i = 0; i < m->face_count; ++i) {
        word(h, m->faces[i].first_index);
        word(h, m->faces[i].count);
        word(h, (uint64_t)m->faces[i].neighbor);
    }
    for (uint16_t i = 0; i < m->index_count; ++i)
        word(h, m->indices[i]);
}

static void cell(struct zcontract_digest *h, const struct zds_cell *c)
{
    mesh(h, &c->mesh);
    vector(h, c->min);
    vector(h, c->max);
    vector(h, c->centroid);
    real(h, c->volume);
    real(h, c->mass);
    tensor(h, c->inertia);
    vector(h, vec(c->principal_inertia));
    word(h, c->anchored);
    word(h, c->island_id);
}

static void bond(struct zcontract_digest *h, const struct zds_bond *b)
{
    word(h, b->a);
    word(h, b->b);
    vector(h, b->centroid);
    vector(h, b->normal);
    real(h, b->area_ab);
    real(h, b->strength);
    word(h, b->broken);
}

static void island(struct zcontract_digest *h, const struct zds_island *b)
{
    word(h, b->cell_count);
    real(h, b->mass);
    tensor(h, b->inertia);
    vector(h, b->centroid);
    vector(h, b->position);
    vector(h, b->velocity);
    vector(h, b->angular_velocity);
    real(h, b->orientation.w);
    real(h, b->orientation.x);
    real(h, b->orientation.y);
    real(h, b->orientation.z);
    word(h, b->sleeping);
}

uint64_t zds_structure_digest(const struct zds_structure *s)
{
    if (!zds_counts_valid(s))
        return 0;
    struct zcontract_digest h;
    zcontract_digest_init(&h);
    word(&h, 1);
    vector(&h, s->domain_min);
    vector(&h, s->domain_max);
    word(&h, s->cell_count);
    word(&h, s->bond_count);
    word(&h, s->island_count);
    for (size_t i = 0; i < s->cell_count; ++i)
        cell(&h, &s->cells[i]);
    for (size_t i = 0; i < s->bond_count; ++i)
        bond(&h, &s->bonds[i]);
    for (size_t i = 0; i < s->island_count; ++i)
        island(&h, &s->islands[i]);
    return zcontract_digest_finish(&h);
}
