/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zscene selftest; builds a tiny scene and verifies edit history. */

#include "zscene/zscene.h"
#include <time.h>

#include <stdio.h>
#include <string.h>

static unsigned char storage[65536];

static int scene_setup(struct zscene *s, zscene_node_t *root_out,
                       zscene_node_t *child_out)
{
    size_t needed = zscene_bytes_needed(4, 4, 8);
    if (!needed || needed > sizeof(storage) ||
        !zscene_init(s, storage, needed, 4, 4, 8)) {
        fprintf(stderr, "zscene: init failed\n");
        return 1;
    }
    zscene_node_t root = zscene_node_create(s, "root", ZSCENE_NODE_NULL);
    zscene_node_t child = zscene_node_create(s, "child", root);
    const float root_pos[3] = {3.0f, 0.0f, 0.0f};
    const float child_pos[3] = {2.0f, 0.0f, 0.0f};
    const float rot[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    const float scale[3] = {1.0f, 1.0f, 1.0f};
    if (!child || !zscene_node_set_local_trs(s, root, root_pos, rot, scale) ||
        !zscene_node_set_local_trs(s, child, child_pos, rot, scale) ||
        !zscene_update_world_transforms(s)) {
        fprintf(stderr, "zscene: scene setup failed\n");
        return 1;
    }
    *root_out = root;
    *child_out = child;
    return 0;
}

static int scene_transaction(struct zscene *s, zscene_node_t child)
{
    union zscene_prop_value value = {.i64 = 100};
    if (!zscene_tx_begin(s) ||
        !zscene_prop_set(s, child, "health", ZSCENE_PROP_I64, &value) ||
        !zscene_tx_commit(s) || !zscene_undo(s) || !zscene_redo(s)) {
        fprintf(stderr, "zscene: transaction failed\n");
        return 1;
    }
    return 0;
}

static int scene_verify(struct zscene *s, zscene_node_t root,
                        zscene_node_t child)
{
    union zscene_prop_value out;
    float world[3], rot[4], scale[3];
    char json[2048];
    size_t json_len;
    if (!zscene_prop_get(s, child, "health", ZSCENE_PROP_I64, &out) ||
        out.i64 != 100 ||
        !zscene_node_get_world_trs(s, child, world, rot, scale) ||
        world[0] != 5.0f ||
        !zscene_inspect_json(s, root, json, sizeof(json), &json_len) ||
        !strstr(json, "\"name\":\"health\"")) {
        fprintf(stderr, "zscene: invariant broken\n");
        return 1;
    }
    if (printf("ok: zscene nodes=%u child-x=%.1f health=%lld json=%zu\n",
               zscene_node_count(s), (double)world[0], (long long)out.i64,
               json_len) < 0 || fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "zscene: output write failed\n");
        return 1;
    }
    return 0;
}

static int benchmark(void)
{
    enum { rows = 10000, passes = 512 };
    static alignas(64) unsigned char
        memory[rows * ZSC_ECS_ROW_BYTES + ZSC_ECS_PAD_BYTES];
    struct zsc_columns data;
    struct zsc_ecs_world w;
    if (!zsc_ecs_columns_carve(memory, sizeof memory, rows, &data) ||
        !zsc_ecs_init(&w, data, rows, NULL))
        return 1;
    for (unsigned i = 0; i < rows; ++i) {
        if (!zsc_ecs_spawn(&w, 1, 0))
            return 1;
        data.vel_x[i] = i + 1;
        data.vel_y[i] = 2;
        data.vel_z[i] = -1;
    }
    clock_t start = clock();
    for (unsigned pass = 0; pass < passes; ++pass) {
        for (unsigned i = 0; i < rows; ++i) {
            data.pos_x[i] += data.vel_x[i];
            data.pos_y[i] += data.vel_y[i];
            data.pos_z[i] += data.vel_z[i];
        }
    }
    clock_t end = clock();
    double sum = 0;
    for (unsigned i = 0; i < rows; ++i)
        sum += data.pos_x[i] + data.pos_y[i] + data.pos_z[i];
    if (start == (clock_t)-1 || end <= start ||
        sum != (double)passes * rows * (rows + 3) / 2)
        return 1;
    double ms = 1000.0 * ((double)end - (double)start) / CLOCKS_PER_SEC;
    return printf("SoA entities=%d passes=%d cpu_ms=%.3f ms_per_pass=%.6f "
                  "million_updates_per_s=%.2f checksum=%.0f\n",
                  rows, passes, ms, ms / passes, rows * passes / (ms * 1000), sum) < 0 ||
           fflush(stdout) != 0;
}

static int selftest(void)
{
    struct zscene s;
    zscene_node_t root, child;
    if (scene_setup(&s, &root, &child) || scene_transaction(&s, child))
        return 1;
    return scene_verify(&s, root, child) || benchmark();
}

int main(int argc, char **argv)
{
    if (argc == 1)
        return benchmark();
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zscene selftest\n");
    return 2;
}
