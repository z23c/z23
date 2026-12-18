/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim/zanim.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fails;

static void expect(int cond, const char *name)
{
    if (!cond) {
        fprintf(stderr, "fail: %s\n", name);
        g_fails++;
    }
}

static int near(float a, float b)
{
    float d = a - b;
    if (d < 0.f)
        d = -d;
    return d < 1e-4f;
}

static int vec_near(zanim_vec3 a, float x, float y, float z)
{
    return near(a.x, x) && near(a.y, y) && near(a.z, z);
}

static int quat_near(zanim_quat a, float x, float y, float z, float w)
{
    int same = near(a.x, x) && near(a.y, y) && near(a.z, z) && near(a.w, w);
    int flip = near(a.x, -x) && near(a.y, -y) && near(a.z, -z) && near(a.w, -w);
    return same || flip;
}

static zanim_trs ident(float x, float y, float z)
{
    zanim_trs p;
    memset(&p, 0, sizeof p);
    p.t.x = x;
    p.t.y = y;
    p.t.z = z;
    p.r.w = 1.f;
    p.s.x = 1.f;
    p.s.y = 1.f;
    p.s.z = 1.f;
    return p;
}

static void test_topology(void)
{
    zanim_bone bones[3];
    memset(bones, 0, sizeof bones);
    bones[0].parent_idx = -1;
    bones[0].bind = ident(0.f, 0.f, 0.f);
    bones[1].parent_idx = 0;
    bones[1].bind = ident(0.f, 1.f, 0.f);
    bones[2].parent_idx = 1;
    bones[2].bind = ident(0.f, 1.f, 0.f);
    expect(zanim_validate_skeleton(bones, 3) == 0, "topo ok");
    bones[0].parent_idx = 1;
    expect(zanim_validate_skeleton(bones, 3) != 0, "forward parent");
    bones[0].parent_idx = -1;
    bones[2].parent_idx = 2;
    expect(zanim_validate_skeleton(bones, 3) != 0, "self parent");
    bones[1].parent_idx = 1;
    bones[2].parent_idx = 0;
    expect(zanim_validate_skeleton(bones, 3) != 0, "cycle parent");
    bones[1].parent_idx = -2;
    expect(zanim_validate_skeleton(bones, 3) != 0, "parent below -1");
    expect(zanim_validate_skeleton(NULL, 1) != 0, "null skeleton");
}

static void test_sample(void)
{
    zanim_key keys[2];
    zanim_channel ch;
    zanim_trs out;
    float nan = nanf("");
    memset(keys, 0, sizeof keys);
    keys[0].time = 0.f;
    keys[0].pose = ident(0.f, 0.f, 0.f);
    keys[1].time = 2.f;
    keys[1].pose = ident(4.f, 0.f, 0.f);
    keys[1].pose.s.x = 3.f;
    ch.keys = keys;
    ch.count = 2;
    expect(zanim_sample_clip(&ch, 1, 1.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "sample mid rc");
    expect(near(out.t.x, 2.f), "sample mid x");
    expect(near(out.s.x, 2.f), "sample mid scale");
    expect(zanim_sample_clip(&ch, 1, 9.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "clamp rc");
    expect(near(out.t.x, 4.f), "clamp end");
    expect(zanim_sample_clip(&ch, 1, -1.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "clamp start rc");
    expect(near(out.t.x, 0.f), "clamp start");
    expect(zanim_sample_clip(&ch, 1, 2.5f, ZANIM_SAMPLE_LOOP, &out) == 0,
           "loop rc");
    expect(near(out.t.x, 1.f), "loop wrap 0.25 of span");
    keys[0].pose.r = (zanim_quat){0.f, 0.f, 0.f, 1.f};
    keys[1].time = 1.f;
    keys[1].pose = ident(0.f, 0.f, 0.f);
    keys[1].pose.r = (zanim_quat){0.f, 0.f, 0.f, -1.f};
    expect(zanim_sample_clip(&ch, 1, 0.5f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "antipode rc");
    expect(quat_near(out.r, 0.f, 0.f, 0.f, 1.f), "antipodal shortest path");
    keys[1].pose.r = (zanim_quat){0.f, 1.f, 0.f, 0.f};
    expect(zanim_sample_clip(&ch, 1, 0.5f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "slerp rc");
    expect(quat_near(out.r, 0.f, 0.70710678f, 0.f, 0.70710678f), "slerp 90");
    keys[1].time = -1.f;
    expect(zanim_sample_clip(&ch, 1, 0.5f, ZANIM_SAMPLE_CLAMP, &out) != 0,
           "unsorted");
    keys[1].time = nan;
    expect(zanim_sample_clip(&ch, 1, 0.f, ZANIM_SAMPLE_CLAMP, &out) != 0,
           "nan time");
    keys[1].time = 1.f;
    expect(zanim_sample_clip(&ch, 1, nan, ZANIM_SAMPLE_CLAMP, &out) != 0,
           "nan query");
    keys[0].pose = ident(0.f, 0.f, 0.f);
    keys[0].pose.r = (zanim_quat){0.f, 0.f, 0.f, 0.f};
    ch.count = 1;
    expect(zanim_sample_clip(&ch, 1, 0.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "single zero quat rc");
    expect(quat_near(out.r, 0.f, 0.f, 0.f, 1.f), "single zero quat identity");
    keys[0].pose.r = (zanim_quat){1e20f, 0.f, 0.f, 1e20f};
    expect(zanim_sample_clip(&ch, 1, 0.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "single huge quat rc");
    expect(quat_near(out.r, 0.70710678f, 0.f, 0.f, 0.70710678f),
           "single huge quat unit");
    keys[0].time = 0.f;
    keys[0].pose = ident(0.f, 0.f, 0.f);
    keys[1].time = 1.f;
    keys[1].pose = ident(0.f, 0.f, 0.f);
    keys[1].pose.r = (zanim_quat){0.f, 0.f, 0.f, 0.f};
    ch.count = 2;
    expect(zanim_sample_clip(&ch, 1, 4.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "final zero quat rc");
    expect(quat_near(out.r, 0.f, 0.f, 0.f, 1.f), "final zero quat identity");
    keys[1].pose.r = (zanim_quat){1e20f, 0.f, 0.f, 1e20f};
    expect(zanim_sample_clip(&ch, 1, 4.f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "final huge quat rc");
    expect(quat_near(out.r, 0.70710678f, 0.f, 0.f, 0.70710678f),
           "final huge quat unit");
    keys[1].pose.r = (zanim_quat){0.f, 0.70710678f, 0.f, 0.70710678f};
    expect(zanim_sample_clip(&ch, 1, 0.25f, ZANIM_SAMPLE_CLAMP, &out) == 0,
           "slerp vs nlerp rc");
    expect(quat_near(out.r, 0.f, 0.19509032f, 0.f, 0.98078528f), "slerp quarter");
    expect(!quat_near(out.r, 0.f, 0.18736555f, 0.f, 0.98229026f),
           "slerp distinct from nlerp");
}

static void test_blend_fk(void)
{
    zanim_trs a = ident(0.f, 0.f, 0.f);
    zanim_trs b = ident(4.f, 0.f, 0.f);
    zanim_trs out;
    zanim_bone bones[2];
    zanim_trs local[2];
    zanim_trs world[2];
    expect(zanim_blend_poses(&a, &b, 1, 0.25f, &out) == 0, "blend rc");
    expect(near(out.t.x, 1.f), "blend x");
    expect(zanim_blend_poses(&a, &b, 1, 1.5f, &out) != 0, "blend weight");
    memset(bones, 0, sizeof bones);
    bones[0].parent_idx = -1;
    bones[0].bind = ident(0.f, 0.f, 0.f);
    bones[1].parent_idx = 0;
    bones[1].bind = ident(0.f, 0.f, 0.f);
    local[0] = ident(1.f, 0.f, 0.f);
    local[1] = ident(1.f, 0.f, 0.f);
    local[0].r = (zanim_quat){0.f, 0.f, 0.70710678f, 0.70710678f};
    expect(zanim_eval_world_poses(bones, local, 2, world) == 0, "fk rc");
    expect(vec_near(world[1].t, 1.f, 1.f, 0.f), "fk rotated child");
    local[0].r = (zanim_quat){0.f, 0.f, 0.f, 0.f};
    local[1] = ident(0.f, 1.f, 0.f);
    expect(zanim_eval_world_poses(bones, local, 2, world) == 0, "fk zero quat rc");
    expect(vec_near(world[1].t, 1.f, 1.f, 0.f), "fk zero quat is identity");
    expect(quat_near(world[0].r, 0.f, 0.f, 0.f, 1.f), "fk parent identity");
    local[0].r = (zanim_quat){1e20f, 0.f, 0.f, 1e20f};
    expect(zanim_eval_world_poses(bones, local, 2, world) == 0, "fk huge quat rc");
    expect(vec_near(world[1].t, 1.f, 0.f, 1.f), "fk huge quat rotates child");
}

static int len_near(zanim_vec3 a, zanim_vec3 b, float want)
{
    float dx = a.x - b.x;
    float dy = a.y - b.y;
    float dz = a.z - b.z;
    return near(sqrtf(dx * dx + dy * dy + dz * dz), want);
}

static int len_rel(zanim_vec3 a, zanim_vec3 b, float want)
{
    double dx = (double)a.x - (double)b.x;
    double dy = (double)a.y - (double)b.y;
    double dz = (double)a.z - (double)b.z;
    double got = hypot(dx, hypot(dy, dz));
    double scale = fabs((double)want);
    if (scale < 1e-30)
        scale = 1e-30;
    return fabs(got - (double)want) <= scale * 1e-3;
}

static int finite3(zanim_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static void test_ik(void)
{
    zanim_vec3 root = {0.f, 0.f, 0.f};
    zanim_vec3 mid = {0.f, 1.f, 0.f};
    zanim_vec3 tip = {0.f, 2.f, 0.f};
    zanim_vec3 pole = {0.f, 1.f, 1.f};
    zanim_vec3 target = {1.f, 0.f, 0.f};
    zanim_vec3 om;
    zanim_vec3 ot;
    zanim_vec3 far = {10.f, 0.f, 0.f};
    zanim_vec3 collapsed = {0.f, 0.f, 0.f};
    expect(zanim_solve_2bone_ik(root, mid, tip, target, pole, &om, &ot) == 0,
           "ik reach rc");
    expect(len_near(om, root, 1.f), "ik l1");
    expect(len_near(ot, om, 1.f), "ik l2");
    expect(vec_near(ot, 1.f, 0.f, 0.f), "ik tip on target");
    expect(zanim_solve_2bone_ik(root, mid, tip, far, pole, &om, &ot) == 0,
           "ik stretch rc");
    expect(len_near(om, root, 1.f), "ik stretch l1");
    expect(len_near(ot, om, 1.f), "ik stretch l2");
    expect(vec_near(ot, 2.f, 0.f, 0.f), "ik stretch tip");
    expect(zanim_solve_2bone_ik(root, mid, tip, collapsed, pole, &om, &ot) == 0,
           "ik collapse rc");
    expect(finite3(om) && finite3(ot), "ik collapse finite");
    expect(len_near(om, root, 1.f), "ik collapse l1");
    expect(len_near(ot, om, 1.f), "ik collapse l2");
    expect(vec_near(ot, 0.f, 0.f, 0.f), "ik collapse tip");
    far.x = 1e20f;
    expect(zanim_solve_2bone_ik(root, mid, tip, far, pole, &om, &ot) == 0,
           "ik huge reach rc");
    expect(len_near(om, root, 1.f), "ik huge l1");
    expect(len_near(ot, om, 1.f), "ik huge l2");
    expect(vec_near(ot, 2.f, 0.f, 0.f), "ik huge full extension");
    mid.x = 2e-7f;
    mid.y = 0.f;
    tip.x = 3e-7f;
    tip.y = 0.f;
    target.x = 0.f;
    target.y = 0.f;
    target.z = 0.f;
    expect(zanim_solve_2bone_ik(root, mid, tip, target, pole, &om, &ot) == 0,
           "ik tiny rc");
    expect(len_rel(om, root, 2e-7f), "ik tiny l1");
    expect(len_rel(ot, om, 1e-7f), "ik tiny l2");
    expect(len_rel(ot, root, 1e-7f), "ik tiny folded reach");
}
