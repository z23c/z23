/* SPDX-License-Identifier: Apache-2.0 */

#include "zanim/zanim.h"

#include <stdio.h>
#include <string.h>

static int fail(const char *msg)
{
    fprintf(stderr, "zanim: %s\n", msg);
    return 1;
}

static int selftest_ik(void)
{
    zanim_vec3 root = {0.f, 0.f, 0.f};
    zanim_vec3 mid = {0.f, 1.f, 0.f};
    zanim_vec3 tip = {0.f, 2.f, 0.f};
    zanim_vec3 pole = {0.f, 0.f, 1.f};
    zanim_vec3 target = {0.f, 0.f, 0.f};
    zanim_vec3 om;
    zanim_vec3 ot;
    if (zanim_solve_2bone_ik(root, mid, tip, target, pole, &om, &ot) != 0)
        return fail("ik");
    if (ot.x != ot.x || ot.y != ot.y || ot.z != ot.z)
        return fail("ik nan");
    return 0;
}

static int selftest_mesh(void)
{
    zmesh_vertex verts[24];
    uint32_t idx[36];
    uint32_t nv = 0;
    uint32_t ni = 0;
    zanim_vec3 lo;
    zanim_vec3 hi;
    if (zmesh_gen_box(2.f, 2.f, 2.f, verts, 24, idx, 36, &nv, &ni) != 0)
        return fail("box");
    if (nv != 24u || ni != 36u)
        return fail("box counts");
    if (zmesh_compute_aabb(verts, nv, &lo, &hi) != 0)
        return fail("aabb");
    if (lo.x > -0.9f || hi.x < 0.9f)
        return fail("aabb range");
    return 0;
}

static int selftest_mat(void)
{
    zmaterial m;
    char buf[192];
    memset(&m, 0, sizeof m);
    m.base_color[0] = 1.f;
    m.base_color[1] = 1.f;
    m.base_color[2] = 1.f;
    m.base_color[3] = 1.f;
    m.roughness = 0.5f;
    if (zmaterial_to_json(&m, buf, sizeof buf) != 0)
        return fail("json");
    if (zmaterial_to_json(&m, buf, 4) == 0 || buf[0] != 0)
        return fail("json short");
    return 0;
}

static int selftest_animation(void)
{
    zanim_trs pose = {.r.w = 1, .s = {1, 1, 1}}, turn = pose, decoded;
    zanim_bone root = {-1, pose};
    zanim_dq palette[4] = {0};
    zanim_vec3 x = {1, 0, 0}, p, n;
    float mask = 1, weights[] = {0.5f, 0.5f, 0, 0};
    uint8_t clip[52];
    turn.r = (zanim_quat){0, 0, 1, 0};
    if (zanim_layer(&pose, &turn, &mask, 1, 1, true, &turn) ||
        zanim_encode(&turn, 1, 1, clip, sizeof clip) ||
        zanim_decode(clip, sizeof clip, 1, 1, &decoded))
        return fail("layer or clip");
    if (zanim_dq_from_trs(pose, palette) ||
        zanim_fk(&root, &decoded, 1, &turn, palette+1) ||
        zanim_skin4(palette, weights, x, x, &p, &n))
        return fail("skinning");
    if (!(p.y > 0.99999f && n.y > 0.99999f))
        return fail("twist radius");
    return 0;
}

static int selftest(void)
{
    zanim_bone bone;
    zanim_key key;
    zanim_channel ch;
    zanim_trs pose;
    memset(&bone, 0, sizeof bone);
    bone.parent_idx = -1;
    bone.bind.r.w = 1.f;
    bone.bind.s.x = 1.f;
    bone.bind.s.y = 1.f;
    bone.bind.s.z = 1.f;
    if (zanim_validate_skeleton(&bone, 1) != 0)
        return fail("skeleton");
    memset(&key, 0, sizeof key);
    key.pose = bone.bind;
    ch.keys = &key;
    ch.count = 1;
    if (zanim_sample_clip(&ch, 1, 0.f, ZANIM_SAMPLE_CLAMP, &pose) != 0)
        return fail("sample");
    if (selftest_animation() || selftest_ik() || selftest_mesh() || selftest_mat())
        return 1;
    printf("ok\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "selftest") == 0))
        return selftest();
    fprintf(stderr, "usage: zanim selftest\n");
    return 1;
}
