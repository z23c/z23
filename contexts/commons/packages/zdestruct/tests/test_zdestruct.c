/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include <zdestruct/zdestruct.h>

static struct zds_structure structure, snapshot;
static union { struct zds_structure structure; double min[3]; } aliased;
static const double lo[] = {0, 0, 0}, hi[] = {2, 8, 1};
static const double wall[][3] = {
    {0.5, 0.5, 0.5}, {1.5, 0.5, 0.5}, {0.5, 2.5, 0.5}, {1.5, 2.5, 0.5},
    {0.5, 4.5, 0.5}, {1.5, 4.5, 0.5}, {0.5, 6.5, 0.5}, {1.5, 6.5, 0.5}
};
static const double strike[] = {1, 1.5, 0.5}, punch[] = {0, 4, 0};

static void build_wall(void)
{
    assert(zds_voronoi_build(&structure, lo, hi, wall, 8, 2, 1) == ZCONTRACT_OK);
}

static void near(double actual, double expected, double tolerance)
{
    assert(fabs(actual - expected) < tolerance);
}

static void conservation(const double min[3], const double max[3])
{
    double volume = 0.0, mass = 0.0, first[3] = {0};
    double expected = (max[0] - min[0]) * (max[1] - min[1]) * (max[2] - min[2]);
    for (size_t i = 0; i < structure.cell_count; ++i) {
        const struct zds_cell *c = &structure.cells[i];
        volume += c->volume;
        mass += c->mass;
        first[0] += c->centroid.x * c->mass;
        first[1] += c->centroid.y * c->mass;
        first[2] += c->centroid.z * c->mass;
    }
    double relative = fabs(volume - expected) / expected;
    double com_error = 0.0;
    for (size_t i = 0; i < 3; ++i)
        com_error = fmax(com_error, fabs(first[i] / mass - (min[i] + max[i]) / 2.0));
    assert(relative < 1e-5 && com_error < 1e-5);
    printf("cells=%zu volume_relative_error=%.3e com_max_error_m=%.3e\n",
           structure.cell_count, relative, com_error);
}

static void irregular_partition(void)
{
    const double min[] = {-3, -2, 5}, max[] = {7, 6, 9};
    double seeds[ZDS_MAX_CELLS][3];
    for (size_t i = 0; i < ZDS_MAX_CELLS; ++i) {
        seeds[i][0] = min[0] + (double)((i * 97) % 257) / 32.0;
        seeds[i][1] = min[1] + (double)((i * 149) % 251) / 32.0;
        seeds[i][2] = min[2] + (double)((i * 67) % 127) / 32.0;
    }
    assert(zds_voronoi_build(&structure, min, max, seeds, ZDS_MAX_CELLS, 3, 2) ==
           ZCONTRACT_OK);
    conservation(min, max);
    for (size_t i = 0; i < structure.bond_count; ++i) {
        const struct zds_bond *b = &structure.bonds[i];
        double plane = 0.0;
        const double face[] = {b->centroid.x, b->centroid.y, b->centroid.z};
        assert(b->a < b->b && b->area_ab > 0.0);
        for (size_t j = 0; j < 3; ++j)
            plane += (face[j] - 0.5 * (seeds[b->a][j] + seeds[b->b][j])) *
                     (seeds[b->b][j] - seeds[b->a][j]);
        near(plane, 0.0, 1e-12);
        near(b->strength, 2 * b->area_ab, 1e-12);
    }
}

static void oblique_partition(void)
{
    const double max[] = {1, 1, 1};
    const double seeds[][3] = {{0, 0, 0}, {1, 1, 1}};
    assert(zds_voronoi_build(&structure, lo, max, seeds, 2, 1, 1) == ZCONTRACT_OK);
    conservation(lo, max);
    const struct zds_cell *c = &structure.cells[0];
    const struct zds_bond *b = &structure.bonds[0];
    assert(structure.bond_count == 1);
    near(c->volume, 0.5, 1e-14);
    near(c->centroid.x, 35.0 / 96.0, 1e-14);
    near(b->area_ab, 3.0 * sqrt(3.0) / 4.0, 1e-14);
    near(b->centroid.x, 0.5, 1e-14);
    near(b->centroid.y, 0.5, 1e-14);
    near(b->centroid.z, 0.5, 1e-14);
}

static void lattice_partition(void)
{
    const double max[] = {5, 7, 3};
    double seeds[ZDS_MAX_CELLS][3];
    for (size_t i = 0; i < ZDS_MAX_CELLS; ++i) {
        seeds[i][0] = (0.5 + (double)(i % 4)) * 1.25;
        seeds[i][1] = (0.5 + (double)(i / 4 % 4)) * 1.75;
        seeds[i][2] = (0.5 + (double)(i / 16)) * 0.75;
    }
    assert(zds_voronoi_build(&structure, lo, max, seeds, ZDS_MAX_CELLS, 1, 1) ==
           ZCONTRACT_OK);
    conservation(lo, max);
    assert(structure.bond_count == 3 * 3 * 4 * 4);
}

static void fracture(void)
{
    const double tap[] = {0, 0.1, 0};
    size_t broken, islands;
    build_wall();
    conservation(lo, hi);
    assert(structure.bond_count == 10);
    const struct zds_cell *base = &structure.cells[0];
    assert(base->anchored && structure.cells[1].anchored);
    near(base->mass, 3.0, 1e-12);
    near(base->principal_inertia[0], 0.5, 1e-8);
    near(base->principal_inertia[1], 0.8125, 1e-8);
    near(base->principal_inertia[2], 0.8125, 1e-8);
    memcpy(&snapshot, &structure, sizeof snapshot);
    assert(zds_apply_impact(&structure, strike, tap, 0.6, &broken, &islands) == ZCONTRACT_OK);
    assert(broken == 0 && islands == 0 && memcmp(&snapshot, &structure, sizeof structure) == 0);
    printf("tap_broken=%zu tap_islands=%zu\n", broken, islands);
    assert(zds_apply_impact(&structure, strike, punch, 0.6, &broken, &islands) == ZCONTRACT_OK);
    assert(broken == 2 && islands == 1 && structure.island_count == 1);
    assert(!structure.cells[0].island_id && !structure.cells[1].island_id);
    for (size_t i = 2; i < structure.cell_count; ++i)
        assert(structure.cells[i].island_id == 1);
    const struct zds_island *body = &structure.islands[0];
    assert(body->cell_count == 6);
    near(body->mass, 26.0, 1e-12);
    near(body->centroid.y, 4.75, 1e-12);
    near(body->inertia[0][0], 26.0 * (6.5 * 6.5 + 1) / 12.0, 1e-12);
    near(body->inertia[1][1], 26.0 * (4 + 1) / 12.0, 1e-12);
    near(body->inertia[2][2], 26.0 * (6.5 * 6.5 + 4) / 12.0, 1e-12);
    near(body->inertia[0][1], 0.0, 1e-12);
    near(body->velocity.y, 4.0 / 26.0, 1e-12);
    printf("punch_broken=%zu punch_islands=%zu island_cells=%u\n",
           broken, islands, (unsigned)body->cell_count);
}

static void flight(void)
{
    const struct zds_island *body = &structure.islands[0];
    double initial_height = body->position.y, initial_speed = body->velocity.y;
    assert(zds_step_debris(&structure, 0.1, 0.4, 0.2) == ZCONTRACT_OK);
    near(body->velocity.y, initial_speed - 0.981, 1e-12);
    near(body->position.y, initial_height + initial_speed * 0.1 - 0.04905, 1e-12);
    bool bounced = false;
    double impact_speed = sqrt(initial_speed * initial_speed + 2 * 9.81 * 1.5);
    for (size_t i = 0; i < 800 && !body->sleeping; ++i) {
        double before = body->velocity.y;
        assert(zds_step_debris(&structure, 0.01, 0.4, 0.2) == ZCONTRACT_OK);
        assert(body->position.y >= 3.25 - 1e-12);
        if (!bounced && before < 0.0 && body->velocity.y > 0.0) {
            assert(body->velocity.y <= 0.4 * impact_speed + 1e-12);
            bounced = true;
        }
    }
    assert(bounced && body->sleeping && body->velocity.y == 0.0);
    near(body->position.y, 3.25, 1e-12);
    assert(memcmp(snapshot.cells, structure.cells, 2 * sizeof structure.cells[0]) == 0);
}

static void split_moving_island(void)
{
    const double glancing[] = {2, 3, 0};
    const double high_point[] = {1, 5.5, 0.5}, second[] = {0, 50, 0};
    size_t broken, added;
    build_wall();
    assert(zds_apply_impact(&structure, strike, glancing, 0.6, &broken, &added) ==
           ZCONTRACT_OK);
    const struct zds_island *body = &structure.islands[0];
    near(body->angular_velocity.z, 6.5 / body->inertia[2][2], 1e-12);
    assert(zds_step_debris(&structure, 0.01, 0.4, 0.2) == ZCONTRACT_OK);
    assert(body->orientation.z > 0 && body->position.x > 1);
    assert(zds_apply_impact(&structure, high_point, second, 0.6, &broken, &added) ==
           ZCONTRACT_OK);
    assert(broken == 2 && added == 1 && structure.island_count == 2);
    assert(structure.islands[0].cell_count == 4 && structure.islands[1].cell_count == 2);
    near(structure.islands[0].mass + structure.islands[1].mass, 26.0, 1e-12);
}

static void detach_multiple(void)
{
    const double impulse[] = {0, 30, 0};
    size_t broken, added;
    build_wall();
    assert(zds_apply_impact(&structure, strike, impulse, 10, &broken, &added) ==
           ZCONTRACT_OK);
    assert(broken == 10 && added == 6 && structure.island_count == 6);
    for (size_t i = 0; i < 6; ++i) {
        assert(structure.cells[i + 2].island_id == i + 1);
        assert(structure.islands[i].cell_count == 1);
    }
}

static void invalid_build(void)
{
    double overlap[4] = {0, 0, 0, 1};
    const double nan_box[] = {2, NAN, 1}, flat[] = {2, 0, 1};
    const double outside[][3] = {{0, 0, 0}, {3, 0, 0}};
    const double duplicate[][3] = {{0, 0, 0}, {-0.0, 0, 0}};
    const double infinite[][3] = {{0, 0, 0}, {0, INFINITY, 0}};
    const double (*const bad_seeds[])[3] = {NULL, outside, duplicate, infinite};
    memcpy(&snapshot, &structure, sizeof snapshot);
    for (size_t i = 0; i < sizeof bad_seeds / sizeof bad_seeds[0]; ++i)
        assert(zds_voronoi_build(&structure, lo, hi, bad_seeds[i], 2, 2, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, hi, wall, 1, 2, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, hi, wall, 65, 2, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, hi, wall, 8, 0, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, hi, wall, 8, NAN, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, hi, wall, 8, 2, INFINITY) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, nan_box, wall, 8, 2, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, lo, flat, wall, 8, 2, 1) != ZCONTRACT_OK);
    assert(zds_voronoi_build(&structure, overlap, overlap + 1, wall, 8, 2, 1) != ZCONTRACT_OK);
    static const unsigned char unchanged[sizeof aliased];
    assert(zds_voronoi_build(&aliased.structure, aliased.min, hi, wall, 8, 2, 1) !=
           ZCONTRACT_OK);
    assert(memcmp(&aliased, unchanged, sizeof aliased) == 0);
    assert(zds_voronoi_build(NULL, lo, hi, wall, 8, 2, 1) != ZCONTRACT_OK);
    assert(memcmp(&structure, &snapshot, sizeof structure) == 0);
}

static void invalid_impact(void)
{
    const double bad[] = {0, NAN, INFINITY};
    double overlapping[4] = {0, 0, 0, 1};
    size_t outputs[] = {7, 8}, expected[] = {7, 8};
    assert(zds_apply_impact(&structure, strike, punch, 0, outputs, outputs + 1) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, strike, punch, NAN, outputs, outputs + 1) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, bad, punch, 1, outputs, outputs + 1) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, strike, bad, 1, outputs, outputs + 1) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, strike, punch, 1, outputs, outputs) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, strike, NULL, 1, outputs, outputs + 1) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, strike, punch, 1, outputs, NULL) != ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, strike, punch, 1, &structure.bond_count, outputs) !=
           ZCONTRACT_OK);
    assert(zds_apply_impact(&structure, overlapping, overlapping + 1, 1, outputs, outputs + 1) !=
           ZCONTRACT_OK);
    assert(memcmp(outputs, expected, sizeof outputs) == 0);
    assert(memcmp(&structure, &snapshot, sizeof structure) == 0);
}

static void unrepresentable_mesh(void)
{
    const double min[] = {1e16, 0, 0}, max[] = {1e16 + 4, 1, 1};
    const double seeds[][3] = {{1e16, 0.5, 0.5}, {1e16 + 2, 0.5, 0.5}};
    assert(zds_voronoi_build(&structure, min, max, seeds, 2, 1, 1) ==
           ZCONTRACT_OUT_OF_RANGE);
    const double tilted[][3] = {{1e16, 0, 0.5}, {1e16 + 2, 1, 0.5}};
    assert(zds_voronoi_build(&structure, min, max, tilted, 2, 1, 1) ==
           ZCONTRACT_OUT_OF_RANGE);
    const double thin[] = {1e-90, 1, 1e-90};
    const double along_y[][3] = {{5e-91, 0.25, 5e-91}, {5e-91, 0.75, 5e-91}};
    assert(zds_voronoi_build(&structure, lo, thin, along_y, 2, 1, 1) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(memcmp(&structure, &snapshot, sizeof structure) == 0);
}

static void invalid_step(void)
{
    assert(zds_step_debris(&structure, 0, 0.4, 0.2) != ZCONTRACT_OK);
    assert(zds_step_debris(&structure, INFINITY, 0.4, 0.2) != ZCONTRACT_OK);
    assert(zds_step_debris(&structure, 0.01, NAN, 0.2) != ZCONTRACT_OK);
    assert(zds_step_debris(&structure, 0.01, 0.4, -1) != ZCONTRACT_OK);
    assert(zds_step_debris(NULL, 0.01, 0.4, 0.2) != ZCONTRACT_OK);
    assert(memcmp(&structure, &snapshot, sizeof structure) == 0);
}

int main(void)
{
    irregular_partition();
    oblique_partition();
    lattice_partition();
    detach_multiple();
    split_moving_island();
    fracture();
    flight();
    invalid_build();
    unrepresentable_mesh();
    invalid_impact();
    invalid_step();
    uint64_t digest = zds_structure_digest(&structure);
    assert(digest == UINT64_C(0xadf29d25f347a86c));
    assert(zds_structure_digest(NULL) == 0);
    snapshot.domain_min.x = -0.0;
    assert(zds_structure_digest(&snapshot) == digest);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
