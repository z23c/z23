/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zrigedit/zrigedit.h"
#include "zcontract/zcontract.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum {
    ROOT, PELVIS, SPINE, HEAD, L_SHOULDER, R_SHOULDER, L_ELBOW, R_ELBOW,
    L_WRIST, R_WRIST, L_KNEE, R_KNEE, BONES, VERTICES = 16
};

typedef struct {
    zrg_bone bones[BONES];
    zrg_vert_weights vertices[VERTICES];
} humanoid;

#define BONE(parent, label, x, y, partner) \
    {.parent_index = parent, .name = label, .local_pos = {x, y, 0}, \
     .local_quat_xyzw = {0, 0, 0, 1}, .swing_limit_rad = {1, 1}, \
     .twist_min_rad = -0.5f, .twist_max_rad = 0.5f, .mirror_partner_index = partner}

static void make_humanoid(humanoid *fixture)
{
    static const zrg_bone bones[BONES] = {
        BONE(ZRG_NO_BONE, "root", 0, 0, ZRG_NO_BONE),
        BONE(ROOT, "pelvis", 0, 1, ZRG_NO_BONE),
        BONE(PELVIS, "spine", 0, 0.35f, ZRG_NO_BONE),
        BONE(SPINE, "head", 0, 0.4f, ZRG_NO_BONE),
        BONE(SPINE, "left shoulder", 0.2f, 0.25f, R_SHOULDER),
        BONE(SPINE, "right shoulder", -0.2f, 0.25f, L_SHOULDER),
        BONE(L_SHOULDER, "left elbow", 0.3f, 0, R_ELBOW),
        BONE(R_SHOULDER, "right elbow", -0.3f, 0, L_ELBOW),
        BONE(L_ELBOW, "left wrist", 0.25f, 0, R_WRIST),
        BONE(R_ELBOW, "right wrist", -0.25f, 0, L_WRIST),
        /* The two hip sockets share the pelvis; knee offsets span the thighs. */
        BONE(PELVIS, "left knee", 0.14f, -0.45f, R_KNEE),
        BONE(PELVIS, "right knee", -0.14f, -0.45f, L_KNEE)
    };
    static const zrg_vert_weights noisy[] = {
        {{L_SHOULDER, SPINE, ROOT, ROOT}, {0.22f, 0.50f, 0, 0}},
        {{L_ELBOW, L_SHOULDER, ROOT, ROOT}, {0.65f, 0.70f, 0, 0}},
        {{R_KNEE, PELVIS, ROOT, HEAD}, {0.52f, 0.25f, -0.05f, 1e-8f}},
        {{R_WRIST, R_ELBOW, ROOT, ROOT}, {0.75f, 0.60f, 1e-9f, 0}}
    };
    memset(fixture, 0, sizeof *fixture);
    memcpy(fixture->bones, bones, sizeof bones);
    for (uint32_t i = 0; i < BONES; ++i)
        fixture->bones[i].bone_id = 100 + i;
    for (size_t i = 0; i < VERTICES; ++i)
        fixture->vertices[i] = (zrg_vert_weights){{SPINE, PELVIS, ROOT, HEAD}, {0.75f, 0.25f, 0, 0}};
    memcpy(fixture->vertices, noisy, sizeof noisy);
}

static zrg_rig rig_view(humanoid *fixture)
{
    return (zrg_rig){fixture->bones, BONES, fixture->vertices, VERTICES};
}

static void hash_word(struct zcontract_digest *digest, uint32_t word)
{
    uint8_t bytes[4];
    for (size_t i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(word >> (8 * i));
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void hash_floats(struct zcontract_digest *digest, const float *values, size_t count)
{
    /* Encode finite binary32 fixture values as sign, exponent and significand. */
    for (size_t i = 0; i < count; ++i) {
        int exponent;
        float fraction = frexpf(fabsf(values[i]), &exponent);
        hash_word(digest, signbit(values[i]) ? 1u : 0u);
        hash_word(digest, (uint32_t)exponent);
        hash_word(digest, (uint32_t)ldexpf(fraction, 24));
    }
}

static uint64_t rig_digest(const humanoid *fixture)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < BONES; ++i) {
        const zrg_bone *b = &fixture->bones[i];
        hash_word(&digest, b->bone_id);
        hash_word(&digest, (uint32_t)b->parent_index);
        assert(zcontract_digest_update(&digest, b->name, sizeof b->name) == ZCONTRACT_OK);
        hash_floats(&digest, b->local_pos, 3);
        hash_floats(&digest, b->local_quat_xyzw, 4);
        hash_floats(&digest, b->swing_limit_rad, 2);
        hash_floats(&digest, &b->twist_min_rad, 1);
        hash_floats(&digest, &b->twist_max_rad, 1);
        hash_word(&digest, (uint32_t)b->mirror_partner_index);
    }
    for (size_t i = 0; i < VERTICES; ++i) {
        for (size_t j = 0; j < ZRG_INFLUENCES; ++j)
            hash_word(&digest, fixture->vertices[i].bone_idx[j]);
        hash_floats(&digest, fixture->vertices[i].weight, ZRG_INFLUENCES);
    }
    return zcontract_digest_finish(&digest);
}

static void assert_normalized(const zrg_rig *rig)
{
    for (size_t v = 0; v < rig->vertex_count; ++v) {
        const zrg_vert_weights *vertex = &rig->vertices[v];
        double sum = 0;
        for (size_t j = 0; j < ZRG_INFLUENCES; ++j) {
            assert(vertex->bone_idx[j] < rig->bone_count);
            assert(vertex->weight[j] >= 0);
            if (j)
                assert(vertex->weight[j - 1] >= vertex->weight[j]);
            sum += vertex->weight[j];
        }
        assert(fabs(sum - 1) <= 1e-6);
    }
}

static void mirror_shoulders(zrg_history *history, const zrg_rig *rig)
{
    const float pos[] = {0.35f, 0.27f, 0.03f};
    const float quat[] = {0.5f, 0.5f, 0.5f, 0.5f};
    const float swing[] = {0.6f, 1.1f};
    const uint32_t left[] = {L_SHOULDER, L_ELBOW, L_WRIST, L_KNEE};
    assert(zrg_set_bone_rest(history, L_SHOULDER, pos, quat) == ZRG_OK);
    assert(zrg_set_joint_limits(history, L_SHOULDER, swing, -0.4f, 0.9f) == ZRG_OK);

    zrg_validation_report report;
    assert(zrg_validate(rig, &report) == ZRG_E_INVALID_RIG);
    assert(report.symmetry_errors == 1 && report.max_symmetry_err_m > 0.1);
    assert(zrg_mirror_side(history, left, sizeof left / sizeof left[0]) == ZRG_OK);
    const zrg_bone *right = &rig->bones[R_SHOULDER];
    const float reflected_pos[] = {-pos[0], pos[1], pos[2]};
    const float reflected_quat[] = {quat[0], -quat[1], -quat[2], quat[3]};
    assert(memcmp(right->local_pos, reflected_pos, sizeof reflected_pos) == 0);
    assert(memcmp(right->local_quat_xyzw, reflected_quat, sizeof reflected_quat) == 0);
    assert(memcmp(right->swing_limit_rad, swing, sizeof swing) == 0);
    assert(right->twist_min_rad == -0.4f && right->twist_max_rad == 0.9f);
    assert(zrg_validate(rig, &report) == ZRG_OK);
    assert(report.max_symmetry_err_m < 1e-6);
}

static uint64_t test_humanoid(void)
{
    humanoid fixture, initial, final;
    make_humanoid(&fixture);
    memcpy(&initial, &fixture, sizeof initial);
    uint64_t initial_digest = rig_digest(&fixture);
    zrg_rig rig = rig_view(&fixture);
    unsigned char storage[4 * sizeof fixture];
    zrg_history history;
    assert(zrg_history_init(&history, &rig, storage, sizeof storage) == ZRG_OK);

    zrg_validation_report report;
    assert(zrg_validate(&rig, &report) == ZRG_E_INVALID_RIG);
    assert(report.weight_errors == 4 && report.symmetry_errors == 0);
    zrg_weight_report repair;
    assert(zrg_normalize_weights(&history, &repair) == ZRG_OK);
    assert(repair.repaired_vertices == 4 && fabs(repair.max_before_drift - 0.35) < 1e-6);
    assert(rig.vertices[0].bone_idx[0] == SPINE && rig.vertices[0].bone_idx[1] == L_SHOULDER);
    assert(rig.vertices[2].weight[2] == 0 && rig.vertices[2].weight[3] == 0);
    assert(zrg_validate(&rig, &report) == ZRG_OK && report.weight_errors == 0);
    assert_normalized(&rig);

    mirror_shoulders(&history, &rig);
    memcpy(&final, &fixture, sizeof final);
    uint64_t final_digest = rig_digest(&fixture);
    assert(zrg_reparent_bone(&history, PELVIS, L_KNEE) == ZRG_E_CYCLE);
    assert(memcmp(&fixture, &final, sizeof fixture) == 0);
    assert(zrg_normalize_weights(&history, &repair) == ZRG_OK && repair.repaired_vertices == 0);

    for (size_t i = 0; i < 4; ++i)
        assert(zrg_undo(&history) == ZRG_OK);
    assert(zrg_undo(&history) == ZRG_E_EMPTY);
    assert(memcmp(&fixture, &initial, sizeof fixture) == 0);
    assert(rig_digest(&fixture) == initial_digest);
    for (size_t i = 0; i < 4; ++i)
        assert(zrg_redo(&history) == ZRG_OK);
    assert(zrg_redo(&history) == ZRG_E_EMPTY);
    assert(memcmp(&fixture, &final, sizeof fixture) == 0);
    assert(rig_digest(&fixture) == final_digest);
    return final_digest;
}

static void test_invalid_edits(void)
{
    humanoid fixture, before;
    make_humanoid(&fixture);
    zrg_rig rig = rig_view(&fixture);
    unsigned char storage[sizeof fixture] = {0};
    unsigned char saved[sizeof storage];
    zrg_history history;
    assert(zrg_history_init(&history, &rig, storage, sizeof storage) == ZRG_OK);
    memcpy(saved, storage, sizeof saved);
    memcpy(&before, &fixture, sizeof before);
    const struct {
        uint32_t bone;
        const float *pos, *quat;
        zrg_status expected;
    } cases[] = {
        {ROOT, nullptr, (const float[]){0, 0, 0, 1}, ZRG_E_ARG},
        {ROOT, (const float[]){0, 0, 0}, nullptr, ZRG_E_ARG},
        {ROOT, (const float[]){NAN, 0, 0}, (const float[]){0, 0, 0, 1}, ZRG_E_REST},
        {ROOT, (const float[]){0, INFINITY, 0}, (const float[]){0, 0, 0, 1}, ZRG_E_REST},
        {ROOT, (const float[]){0, 0, 0}, (const float[]){0, NAN, 0, 1}, ZRG_E_REST},
        {ROOT, (const float[]){0, 0, 0}, (const float[]){0, 0, 0, 2}, ZRG_E_REST},
        {BONES, (const float[]){0, 0, 0}, (const float[]){0, 0, 0, 1}, ZRG_E_INDEX}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        assert(zrg_set_bone_rest(&history, cases[i].bone, cases[i].pos, cases[i].quat) ==
               cases[i].expected);
        assert(memcmp(&fixture, &before, sizeof fixture) == 0);
    }
    assert(zrg_set_joint_limits(&history, ROOT, (const float[]){1, 1}, 1, -1) == ZRG_E_LIMITS);
    assert(zrg_set_joint_limits(&history, ROOT, (const float[]){1, INFINITY}, -1, 1) == ZRG_E_LIMITS);
    assert(zrg_reparent_bone(&history, ROOT, HEAD) == ZRG_E_CYCLE);
    assert(zrg_mirror_side(&history, (const uint32_t[]){L_SHOULDER, R_SHOULDER}, 2) == ZRG_E_MIRROR);
    assert(zrg_mirror_side(&history, (const uint32_t[]){L_SHOULDER, BONES}, 2) == ZRG_E_INDEX);
    assert(zrg_undo(nullptr) == ZRG_E_ARG);
    assert(zrg_undo(&history) == ZRG_E_EMPTY);
    assert(memcmp(&fixture, &before, sizeof fixture) == 0);
    assert(memcmp(storage, saved, sizeof storage) == 0);
}

static void test_invalid_skin(void)
{
    humanoid fixture, before;
    make_humanoid(&fixture);
    zrg_rig rig = rig_view(&fixture);
    static const struct { uint32_t bone; float weight; zrg_status expected; } cases[] = {
        {ROOT, NAN, ZRG_E_WEIGHT}, {ROOT, INFINITY, ZRG_E_WEIGHT}, {BONES, 0, ZRG_E_INDEX}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        unsigned char storage[sizeof fixture] = {0};
        fixture.vertices[VERTICES - 1].bone_idx[3] = cases[i].bone;
        fixture.vertices[VERTICES - 1].weight[3] = cases[i].weight;
        memcpy(&before, &fixture, sizeof before);
        zrg_history history;
        assert(zrg_history_init(&history, &rig, storage, sizeof storage) == ZRG_OK);
        zrg_weight_report report = {97, 3.0};
        assert(zrg_normalize_weights(&history, &report) == cases[i].expected);
        assert(report.repaired_vertices == 97 && report.max_before_drift == 3.0);
        assert(memcmp(&fixture, &before, sizeof fixture) == 0);
        assert(zrg_undo(&history) == ZRG_E_EMPTY);
    }
}

static void test_capacity_and_branching(void)
{
    humanoid fixture, before;
    make_humanoid(&fixture);
    zrg_rig rig = rig_view(&fixture);
    unsigned char storage[sizeof fixture];
    zrg_history history = {0};
    zrg_rig overflow = rig;
    overflow.vertex_count = SIZE_MAX;
    assert(zrg_history_init(&history, &rig, nullptr, sizeof storage) == ZRG_E_ARG);
    assert(zrg_history_init(&history, &overflow, storage, sizeof storage) == ZRG_E_CAPACITY);
    assert(zrg_history_init(&history, &rig, storage, zrg_snapshot_size(&rig) - 1) == ZRG_E_CAPACITY);
    assert(zrg_history_init(&history, &rig, storage, zrg_snapshot_size(&rig)) == ZRG_OK);
    assert(zrg_reparent_bone(&history, HEAD, L_WRIST) == ZRG_OK);
    assert(rig.bones[HEAD].parent_index == L_WRIST);
    memcpy(&before, &fixture, sizeof before);
    zrg_weight_report report = {97, 3.0};
    assert(zrg_normalize_weights(&history, &report) == ZRG_E_CAPACITY);
    assert(report.repaired_vertices == 97 && report.max_before_drift == 3.0);
    assert(memcmp(&fixture, &before, sizeof fixture) == 0);
    assert(zrg_undo(&history) == ZRG_OK && rig.bones[HEAD].parent_index == SPINE);
    assert(zrg_reparent_bone(&history, HEAD, R_WRIST) == ZRG_OK);
    assert(zrg_redo(&history) == ZRG_E_EMPTY);
}

static void test_hierarchy_and_fallback(void)
{
    zrg_bone bones[] = {
        BONE(1, "child", 0, 0, ZRG_NO_BONE), BONE(ZRG_NO_BONE, "root", 0, 0, ZRG_NO_BONE),
        BONE(0, "leaf", 0, 0, ZRG_NO_BONE)
    };
    zrg_vert_weights vertex = {{0, 2, 0, 2}, {-0.25f, 1e-7f, 0, 0}};
    zrg_rig rig = {bones, 3, &vertex, 1};
    zrg_validation_report report;
    bones[0].parent_index = 2;
    assert(zrg_validate(&rig, &report) == ZRG_E_INVALID_RIG && report.hierarchy_errors == 1);
    bones[0].parent_index = 3;
    assert(zrg_validate(&rig, &report) == ZRG_E_INVALID_RIG && report.hierarchy_errors == 1);
    bones[0].parent_index = ZRG_NO_BONE;
    assert(zrg_validate(&rig, &report) == ZRG_E_INVALID_RIG && report.hierarchy_errors == 1);
    bones[0].parent_index = 1;

    unsigned char storage[sizeof bones + sizeof vertex];
    zrg_history history;
    zrg_weight_report repair;
    assert(zrg_history_init(&history, &rig, storage, sizeof storage) == ZRG_OK);
    assert(zrg_normalize_weights(&history, &repair) == ZRG_OK && repair.repaired_vertices == 1);
    assert(vertex.bone_idx[0] == 1 && vertex.weight[0] == 1);
    assert(zrg_validate(&rig, &report) == ZRG_OK);
}

static void test_weight_floor(void)
{
    zrg_bone bone = BONE(ZRG_NO_BONE, "root", 0, 0, ZRG_NO_BONE);
    zrg_vert_weights vertices[] = {
        /* The last weight reaches the floor after normalization. */
        {{0, 0, 0, 0}, {1, 0.87f, 0.39f, 0.000002260002247567172f}},
        /* The scaled cutoff also drops 1.5e-6, which clears the raw cutoff. */
        {{0, 0, 0, 0}, {2, 2e-5f, 1e-7f, 1.5e-6f}}
    };
    zrg_rig rig = {&bone, 1, vertices, 2};
    unsigned char storage[sizeof bone + sizeof vertices];
    zrg_history history;
    zrg_weight_report report;
    assert(zrg_history_init(&history, &rig, storage, sizeof storage) == ZRG_OK);
    assert(zrg_normalize_weights(&history, &report) == ZRG_OK && report.repaired_vertices == 2);
    assert_normalized(&rig);
    assert(vertices[0].weight[3] >= ZRG_WEIGHT_EPSILON);
    assert(vertices[1].weight[1] > ZRG_WEIGHT_EPSILON);
    assert(vertices[1].weight[2] == 0 && vertices[1].weight[3] == 0);
    assert(zrg_normalize_weights(&history, &report) == ZRG_OK && report.repaired_vertices == 0);
}

int main(void)
{
    uint64_t digest = test_humanoid();
    test_invalid_edits();
    test_invalid_skin();
    test_capacity_and_branching();
    test_hierarchy_and_fallback();
    test_weight_floor();
    assert(digest == UINT64_C(0xd4d158cc4a04f8a9));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
