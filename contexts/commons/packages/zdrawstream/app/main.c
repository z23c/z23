/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrawstream/zdrawstream.h"

#include <inttypes.h>
#include <stdio.h>
#include <time.h>

enum { WORKERS = 4, DRAWS_PER_WORKER = 4096, DRAWS = WORKERS * DRAWS_PER_WORKER };

static zds_draw_item worker_items[WORKERS][DRAWS_PER_WORKER];
static zds_draw_item work[DRAWS], scratch[DRAWS];
static zds_draw_indexed_indirect indirect[DRAWS];
static uint32_t instance_ids[DRAWS];
static zds_batch batches[DRAWS];

static uint32_t next_random(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static bool generate_city(zds_stream streams[WORKERS], size_t *pso_switches)
{
    uint32_t prior_pso = 0;
    *pso_switches = 0;
    for (unsigned worker = 0; worker < WORKERS; ++worker) {
        uint32_t rng = UINT32_C(0x738c4a17) + worker;
        streams[worker] = (zds_stream){worker_items[worker], DRAWS_PER_WORKER};
        for (unsigned i = 0; i < DRAWS_PER_WORKER; ++i) {
            const uint32_t block = next_random(&rng) % 96;
            const uint32_t pso = block % 12;
            const bool glass = next_random(&rng) % 8 == 0;
            const float depth = (float)(next_random(&rng) & 65535) / 65536.0f;
            const uint32_t mesh = 3 * block + (glass ? 2u : (depth >= 0.5f));
            zds_key_fields fields = {
                .render_pass = glass, .layer = block / 48,
                .blend_mode = glass, .pso_id = pso, .material_id = block,
            };
            zds_draw_item *item = &worker_items[worker][i];
            *item = (zds_draw_item){
                .geometry_id = glass, .mesh_id = mesh, .index_count = 36,
                .first_index = mesh * 36, .vertex_offset = (int32_t)mesh * 24,
                .instance_id = worker * DRAWS_PER_WORKER + i,
            };
            if (!zds_encode_depth(depth, false, &fields.depth_key) ||
                !zds_pack_key(fields, &item->key))
                return false;

            *pso_switches += (worker || i) && prior_pso != pso;
            prior_pso = pso;
        }
    }
    return true;
}

static uint64_t hash_u32(uint64_t hash, uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8) {
        hash ^= (value >> shift) & 255;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t digest(zds_result result)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < result.indirect_draws_after; ++i) {
        const zds_draw_indexed_indirect cmd = indirect[i];
        hash = hash_u32(hash, cmd.index_count);
        hash = hash_u32(hash, cmd.instance_count);
        hash = hash_u32(hash, cmd.first_index);
        hash = hash_u32(hash, (uint32_t)cmd.vertex_offset);
        hash = hash_u32(hash, cmd.first_instance);
    }
    for (size_t i = 0; i < result.instance_count; ++i)
        hash = hash_u32(hash, instance_ids[i]);
    for (size_t i = 0; i < result.batch_count; ++i) {
        const zds_batch batch = batches[i];
        hash = hash_u32(hash, batch.first_draw);
        hash = hash_u32(hash, batch.draw_count);
        hash = hash_u32(hash, batch.render_pass);
        hash = hash_u32(hash, batch.layer);
        hash = hash_u32(hash, batch.blend_mode);
        hash = hash_u32(hash, batch.pso_id);
        hash = hash_u32(hash, batch.material_id);
        hash = hash_u32(hash, batch.geometry_id);
    }
    return hash;
}

int main(void)
{
    zds_stream streams[WORKERS];
    size_t count;
    size_t before;
    if (!generate_city(streams, &before) ||
        !zds_merge_streams(streams, WORKERS, work, DRAWS, &count)) {
        fputs("City draw stream generation failed\n", stderr);
        return 1;
    }

    const clock_t start = clock();
    const bool sorted = zds_sort(work, count, scratch, DRAWS);
    const clock_t end = clock();
    const zds_output output = {indirect, DRAWS, instance_ids, DRAWS, batches, DRAWS};
    zds_result result;
    if (!sorted || !zds_compact(work, count, &output, &result) ||
        start == (clock_t)-1 || end == (clock_t)-1 || end < start) {
        fputs("City draw stream compilation or timing failed\n", stderr);
        return 1;
    }

    printf("Open World city: %zu draws from %u workers\n", count, (unsigned)WORKERS);
    printf("Sort CPU time: %.0f us\n", ((double)end - (double)start) * 1e6 / CLOCKS_PER_SEC);
    printf("PSO switches: %zu -> %zu\n", before, result.pso_switches_after);
    printf("Indirect draw compaction: %zu -> %zu (%.2fx), %zu MDI batches\n",
           result.draw_calls_before, result.indirect_draws_after,
           (double)result.draw_calls_before / (double)result.indirect_draws_after,
           result.batch_count);
    printf("FNV-1a-64: %016" PRIx64 "\n", digest(result));
    return 0;
}
