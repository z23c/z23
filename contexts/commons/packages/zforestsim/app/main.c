/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zforestsim/zforestsim.h"

#include <stdio.h>

static enum zcontract_err seed_stand(zfs_stand *stand)
{
    for (unsigned x = 18; x <= 82; x += 8)
        for (unsigned z = 18; z <= 82; z += 8) {
            zfs_species_id id = ((x - 18) / 8 + 2 * ((z - 18) / 8)) % ZFS_SPECIES_COUNT;
            const zfs_species *g = zfs_species_get(id);
            zfs_tree tree = {.x = x, .z = z, .age_yr = 25 + (x + z) % 21,
                .height_m = g->max_height_m * 0.65, .crown_radius_m = g->max_crown_radius_m * 0.8,
                .dbh_m = g->max_dbh_m * 0.5, .vigor = 1, .light = 1, .species_id = id, .alive = true};
            enum zcontract_err err = zfs_plant(stand, &tree);
            if (err != ZCONTRACT_OK)
                return err;
        }
    return ZCONTRACT_OK;
}

static enum zcontract_err report(const zfs_stand *stand)
{
    size_t living[ZFS_SPECIES_COUNT] = {0}, snags = 0, logs = 0;
    double light;
    enum zcontract_err err = zfs_light_at(stand, 50, 50, 1, 0.5, &light);
    if (err != ZCONTRACT_OK)
        return err;
    for (size_t i = 0; i < stand->count; ++i) {
        const zfs_tree *tree = &stand->trees[i];
        if (tree->alive)
            ++living[tree->species_id];
        else if (tree->wood == ZFS_SNAG)
            ++snags;
        else
            ++logs;
    }
    printf("%4llu %5zu %5zu %5zu %6zu %5zu %4zu %9.3f\n",
           (unsigned long long)stand->year, living[ZFS_PIONEER_PINE], living[ZFS_CANOPY_OAK],
           living[ZFS_SHADE_FIR], living[ZFS_UNDERSTORY_SHRUB], snags, logs, light);
    return ZCONTRACT_OK;
}

static enum zcontract_err simulate(void)
{
    static zfs_tree trees[640];
    zfs_stand stand;
    enum zcontract_err err = zfs_init(&stand, trees, sizeof trees / sizeof *trees, 100, 100, 1618);
    if (err != ZCONTRACT_OK)
        return err;
    err = seed_stand(&stand);
    if (err != ZCONTRACT_OK)
        return err;
    err = zfs_clear_circle(&stand, 50, 50, 25);
    if (err != ZCONTRACT_OK)
        return err;
    puts("Year  Pine   Oak   Fir Shrubs Snags Logs Gap light");
    for (unsigned year = 0; year <= 40; year += 10) {
        if (year > 0) {
            err = zfs_step_year(&stand, 0.85, 0.95, 10);
            if (err != ZCONTRACT_OK)
                return err;
        }
        err = report(&stand);
        if (err != ZCONTRACT_OK)
            return err;
    }
    return ZCONTRACT_OK;
}

int main(void)
{
    enum zcontract_err err = simulate();
    if (err == ZCONTRACT_OK)
        return 0;
    fprintf(stderr, "Forest simulation failed (%d)\n", err);
    return 1;
}
