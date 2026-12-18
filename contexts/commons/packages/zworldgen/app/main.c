/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zworldgen selftest
 *   zworldgen selftest
 */
#include "zworldgen/zworldgen.h"

#include <stdio.h>
#include <string.h>

static int selftest_terrain(void)
{
    int16_t a[16];
    int16_t b[16];
    if (!zterrain_generate_chunk(11u, -1, 4, 4, 3, a)) return 1;
    if (!zterrain_generate_chunk(11u, 0, 4, 4, 3, b)) return 1;
    for (int y = 0; y < 4; y++) {
        if (a[y * 4 + 3] != b[y * 4]) return 1;
    }
    char json[384];
    if (zterrain_chunk_summary(11u, -1, 4, 4, 3, a, json, sizeof json) == 0) return 1;
    if (!strstr(json, "\"biomes\"")) return 1;
    return 0;
}

static int selftest_world(void)
{
    struct zworld_pos p = {1000000, 0, 0, 1024.f, 0.f, 0.f};
    if (!zworld_pos_normalize(&p)) return 1;
    if (p.sector_x != 1000001) return 1;
    if (p.local_x != 0.f) return 1;
    struct zprocgen_rect rooms[64];
    struct zprocgen_rect roads[256];
    struct zprocgen_layout_out lay = {rooms, 64, 0, roads, 256, 0};
    if (!zprocgen_layout_generate(5u, 48, 48, &lay)) return 1;
    if (lay.room_count == 0) return 1;
    return 0;
}

static int selftest_particles(void)
{
    float px[8], py[8], pz[8], vx[8], vy[8], vz[8], life[8], maxl[8];
    uint8_t kind[8];
    uint32_t rgba[8];
    struct zparticle_soa pool = {
        px, py, pz, vx, vy, vz, life, maxl, kind, rgba, 8u, 0u
    };
    if (!zparticle_bind(&pool)) return 1;
    if (!zparticle_spawn(&pool, 0.f, 0.f, 0.f, 0.f, 1.f, 0.f, 5.f, 5.f, 1u, 0u)) return 1;
    uint32_t expired = 0;
    if (!zparticle_step(&pool, 10.f, -9.8f, 0.f, &expired)) return 1;
    if (expired != 1u) return 1;
    return 0;
}

static int selftest(void)
{
    if (selftest_terrain()) return 1;
    if (selftest_world()) return 1;
    if (selftest_particles()) return 1;
    printf("zworldgen selftest ok\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0) return selftest();
    fprintf(stderr, "usage: zworldgen selftest\n");
    return 1;
}
