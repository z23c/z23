/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcollision/zcollision.h"

#include <float.h>
#include <math.h>
#include <stdio.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (cond)
        return;
    fprintf(stderr, "fail %s\n", msg);
    g_fail++;
}

static int near(float a, float b)
{
    float d = a - b;
    if (d < 0.f)
        d = -d;
    return d <= 1e-3f;
}

static int unit_n(struct zcol_vec3 n);

static int vnear(struct zcol_vec3 a, float x, float y, float z)
{
    return near(a.x, x) && near(a.y, y) && near(a.z, z);
}

static int zero_contact(struct zcol_contact c)
{
    return !c.hit && c.depth == 0.f && c.normal.x == 0.f && c.normal.y == 0.f &&
           c.normal.z == 0.f && c.point.x == 0.f && c.point.y == 0.f &&
           c.point.z == 0.f;
}

static int zero_sweep(struct zcol_sweep s)
{
    return !s.hit && s.toi == 0.f && s.normal.x == 0.f && s.normal.y == 0.f &&
           s.normal.z == 0.f && s.point.x == 0.f && s.point.y == 0.f &&
           s.point.z == 0.f;
}

static struct zcol_aabb make_box(float x0, float y0, float z0, float x1, float y1, float z1)
{
    struct zcol_aabb a;
    a.min.x = x0;
    a.min.y = y0;
    a.min.z = z0;
    a.max.x = x1;
    a.max.y = y1;
    a.max.z = z1;
    return a;
}

static struct zcol_vec3 vec(float x, float y, float z)
{
    struct zcol_vec3 v;
    v.x = x;
    v.y = y;
    v.z = z;
    return v;
}

#include "primitive.h"
#include "regression.h"
#include "range.h"
static void test_motion(void)
{
    struct zcol_obb wall=obb_id(vec(0,0,0),.025f,2,1);
    wall.axes[0]=vec(.8f,.6f,0);
    wall.axes[1]=vec(-.6f,.8f,0);
    struct zcol_sweep w;
    struct zcol_vec3 step=vec(200.f/60,0,0);
    float expected=(1.6f-.125f)/(.8f*step.x);
    expect(zcol_sweep_sphere_obb(sph(-2,0,0,.1f),step,&wall,&w),"thin tilted hit");
    expect(near(w.toi,expected) && vnear(w.normal,-.8f,-.6f,0),"sphere time and normal");
    expect(vnear(w.point,-2+step.x*expected+.08f,.06f,0),"sphere witness");
    expect(!zcol_sweep_sphere_obb(sph(-2,0,1.101f,.1f),step,&wall,&w) && zero_sweep(w),
           "sphere skims edge");
    expect(zcol_sweep_capsule_obb(cap(-2,0,-2,-2,0,2,.1f),step,&wall,&w) &&
           near(w.toi,expected) && vnear(w.normal,-.8f,-.6f,0),"capsule middle");
    expect(!zcol_sweep_capsule_obb(cap(-2,0,1.101f,-2,0,2,.1f),step,&wall,&w) &&
           zero_sweep(w),"capsule misses");
    struct zcol_vec3 x[8],y[8];
    cube_at(x,-2,0,0,.1f);
    cube_at(y,0,0,0,.025f);
    struct zcol_motion a={.hull={x,8},.pivot={-2,0,0},.linear_velocity={200,0,0}};
    struct zcol_motion b={.hull={y,8}};
    expect(zcol_ccd_convex_toi(&a,&b,1.f/60,&w) && near(w.toi,1.875f/step.x) &&
           near(w.point.x,-.025f) && vnear(w.normal,-1,0,0),"convex thin hit");
    cube_at(x,0,0,0,.05f);
    for (int i=0;i<8;i++) x[i].x*=40;
    cube_at(y,0,1.5f,0,.05f);
    a.pivot=vec(0,0,0);
    a.linear_velocity=vec(0,0,0);
    a.angular_velocity=vec(0,0,acosf(-1));
    b.pivot=vec(0,1.5f,0);
    float angle=acosf(.05f/hypotf(1.45f,.05f))-atan2f(.05f,1.45f);
    expect(zcol_ccd_convex_toi(&b,&a,1,&w) && near(w.toi,angle/acosf(-1)),
           "angular-only mid-step hit");
    cube_at(y,0,2.2f,0,.05f);
    expect(!zcol_ccd_convex_toi(&a,&b,1,&w) && zero_sweep(w),"rotating miss");
    cube_at(x,0,0,0,1e-10f);
    cube_at(y,1e-9f,0,0,1e-10f);
    b.pivot=vec(1e-9f,0,0);
    a.angular_velocity=vec(0,0,0);
    expect(!zcol_ccd_convex_toi(&a,&b,1,&w) && zero_sweep(w),"tiny gap");
}

static void test_patch(void)
{
    struct zcol_obb slab=obb_id(vec(0,0,0),3,.5f,3);
    struct zcol_obb box=obb_id(vec(0,.99f,0),.5f,.5f,.5f);
    slab.axes[0]=vec(.8f,0,.6f);
    slab.axes[2]=vec(-.6f,0,.8f);
    struct zcol_manifold m,t;
    expect(zcol_manifold_obb(&box,&slab,&m) && m.count==4 && vnear(m.normal,0,1,0),
           "flat stack");
    box.center.x+=.001f;
    expect(zcol_manifold_obb(&box,&slab,&t) && t.count==4,"shift stack");
    unsigned corners=0;
    for (unsigned i=0;i<m.count;i++) {
        struct zcol_vec3 p=m.points[i].point;
        corners|=1u<<((p.x>0)+2*(p.z>0));
        expect(near(fabsf(p.x),.5f) && near(fabsf(p.z),.5f) && near(m.points[i].depth,.01f),
               "clipped corner");
        expect(m.points[i].feature_id==t.points[i].feature_id,"persistent id");
        for (unsigned j=0;j<i;j++)
            expect(m.points[i].feature_id!=m.points[j].feature_id,"unique id");
    }
    expect(corners==15,"all corners");
    slab.half_extents=vec(.5f,.5f,.5f);
    expect(zcol_manifold_obb(&box,&slab,&m) && m.count==4,"octagon reduction");
    box.center.y=2;
    expect(!zcol_manifold_obb(&box,&slab,&m) && !m.count,"separated patch");
}

static struct zcol_body moving_body(void)
{
    return (struct zcol_body){.axes={{1,0,0},{0,1,0},{0,0,1}},.inv_mass=1,.I_inv={1,1,1}};
}

static void test_constraints(void)
{
    struct zcol_body a=moving_body(), b=moving_body();
    a.inv_mass=0;
    a.I_inv=vec(0,0,0);
    b.position=vec(1,.4f,0);
    struct zcol_joint j={.kind=ZCOL_JOINT_BALL,.anchor_b={-1,0,0}};
    expect(zcol_joint_position(&j,&a,&b),"ball projection");
    expect(hypotf(b.position.x-b.axes[0].x,b.position.y-b.axes[0].y)<1e-4f,
           "off-center anchor error");
    b=moving_body();
    b.position.x=1;
    b.velocity.y=2;
    float dt=1.f/60;
    expect(zcol_joint_velocity(&j,&a,&b,dt) && near(b.velocity.y,1) &&
           near(b.angular_velocity.z,1),"off-center impulse");
    b=moving_body();
    j=(struct zcol_joint){.kind=ZCOL_JOINT_HINGE,.axis={0,0,1},.lower=-.2f,.upper=.3f,
                          .motor_speed=2,.max_torque=6};
    float angle=0;
    for (int i=0;i<60;i++) {
        expect(zcol_joint_velocity(&j,&a,&b,dt),"hinge motor");
        if (!i) expect(near(b.angular_velocity.z,.1f),"torque cap");
        angle+=dt*b.angular_velocity.z;
        expect(angle<=.30001f && angle>=-.20001f,"hinge stop");
        b.axes[0]=vec(cosf(angle),sinf(angle),0);
        b.axes[1]=vec(-sinf(angle),cosf(angle),0);
    }
    expect(near(angle,.3f) && near(b.angular_velocity.z,0),"upper stop reached");
    b=moving_body();
    b.position=vec(3,.2f,0);
    j=(struct zcol_joint){.kind=ZCOL_JOINT_SLIDER,.axis={1,0,0},.lower=-1,.upper=1,
                          .stiffness=40,.damping=2};
    expect(zcol_joint_position(&j,&a,&b) && vnear(b.position,1,0,0),"slider stop");
    expect(zcol_joint_velocity(&j,&a,&b,dt) && b.velocity.x<0,"slider spring");
    b=moving_body();
    b.velocity.x=2;
    j=(struct zcol_joint){.kind=ZCOL_JOINT_WELD,.break_impulse_ns=2};
    expect(zcol_joint_velocity(&j,&a,&b,dt) && !j.broken && near(b.velocity.x,0),"weld holds");
    b.velocity.x=3;
    expect(!zcol_joint_velocity(&j,&a,&b,dt) && j.broken && near(b.velocity.x,3),"weld breaks");
    expect(!zcol_joint_position(&j,&a,&b),"weld remains broken");
}

static void test_shards(void)
{
    struct zcol_obb wall=obb_id(vec(1,2,3),3,2,.1f);
    struct zcol_shard s[16];
    for (unsigned count=4;count<=16;count++) {
        double mass=0, x=0,y=0,z=0,px=0,py=0,pz=0;
        expect(zcol_fracture_box(&wall,20,vec(.4f,1,2.9f),vec(0,0,60),1,count,s),"split");
        for (unsigned i=0;i<count;i++) {
            double m=s[i].mass;
            mass+=m;
            x+=m*s[i].box.center.x;
            y+=m*s[i].box.center.y;
            z+=m*s[i].box.center.z;
            px+=m*s[i].velocity.x;
            py+=m*s[i].velocity.y;
            pz+=m*s[i].velocity.z;
            expect(m>0 && s[i].velocity.z>0,"positive mass and outward motion");
        }
        expect(fabs(mass-20)<1e-6,"shard mass");
        expect(fabs(x/mass-1)<1e-6 && fabs(y/mass-2)<1e-6 && fabs(z/mass-3)<1e-6,"shard center");
        expect(fabs(px)<1e-5 && fabs(py)<1e-5 && fabs(pz-60)<1e-5,"net impulse");
    }
    expect(!zcol_fracture_box(&wall,20,wall.center,wall.center,1,17,s),"shard bound");
}

int main(void)
{
    test_aabb();
    test_sphere();
    test_capsule();
    test_obb();
    test_gjk();
    test_sweep();
    test_defects();
    test_motion();
    test_patch();
    test_constraints();
    test_shards();
    if (g_fail) {
        fprintf(stderr, "%d failure(s)\n", g_fail);
        return 1;
    }
    puts("ok");
    return 0;
}
