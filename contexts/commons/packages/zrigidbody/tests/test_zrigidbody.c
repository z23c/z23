/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigidbody/zrigidbody.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static const zr_vec inertia = {1,2,2.5};
static const zr_quat identity = {1,0,0,0};

static void sample(double x)
{
    uint64_t bits = (uint64_t)llround(x*1e6);
    for (int k=0; k<8; ++k) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void near(double x, double expected)
{
    assert(fabs(x-expected)<1e-12);
    sample(x);
}

static void matrix(zr_quat q, double r[3][3])
{
    double w=q.w, x=q.x, y=q.y, z=q.z;
    r[0][0]=1-2*(y*y+z*z); r[0][1]=2*(x*y-w*z); r[0][2]=2*(x*z+w*y);
    r[1][0]=2*(x*y+w*z); r[1][1]=1-2*(x*x+z*z); r[1][2]=2*(y*z-w*x);
    r[2][0]=2*(x*z-w*y); r[2][1]=2*(y*z+w*x); r[2][2]=1-2*(x*x+y*y);
}

static void check_axes(zr_tensor a)
{
    zr_principal p;
    assert(zr_diagonalize(a,&p));
    near(p.moments.x,1);
    near(p.moments.y,2);
    near(p.moments.z,2.5);
    double r[3][3], d[]={1,2,2.5}, det=0;
    matrix(p.axes,r);
    for (int i=0; i<3; ++i) {
        int u=(i+1)%3, v=(i+2)%3;
        det += r[0][i]*(r[1][u]*r[2][v]-r[1][v]*r[2][u]);
        for (int j=0; j<3; ++j) {
            double t=0, g=0;
            for (int k=0; k<3; ++k) {
                g += r[k][i]*r[k][j];
                for (int l=0; l<3; ++l) t += r[k][i]*a.a[k][l]*r[l][j];
            }
            near(t,i==j ? d[i] : 0);
            near(g,i==j);
        }
    }
    near(det,1);
}

static void diagonal(void)
{
    for (int n=0; n<40; ++n) {
        double r[3][3];
        zr_quat q;
        assert(zr_rotate(identity,(zr_vec){3,-2,1},n*0.17,&q));
        matrix(q,r);
        zr_tensor a = {};
        for (int i=0; i<3; ++i)
            for (int j=i; j<3; ++j)
                a.a[i][j]=a.a[j][i]=2.5*r[i][0]*r[j][0]+r[i][1]*r[j][1]+2*r[i][2]*r[j][2];
        check_axes(a);
    }
    zr_principal p;
    zr_tensor a = {{{1,0,0},{0,2,0},{0,0,3}}};
    assert(zr_diagonalize(a,&p));
    a.a[2][2]=nextafter(3,4);
    assert(!zr_diagonalize(a,&p));
    a.a[2][2]=0;
    assert(!zr_diagonalize(a,&p));
    a.a[2][2]=2;
    a.a[0][1]=0.1;
    assert(!zr_diagonalize(a,&p));
    a.a[0][1]=NAN;
    assert(!zr_diagonalize(a,&p));
}

static void shapes(void)
{
    zr_child c[8];
    for (int k=0; k<8; ++k)
        c[k]=(zr_child){ZR_BOX,1,{(k&1)+0.5,((k>>1)&1)+0.5,(k>>2)+0.5},{1,1,1},identity};
    zr_compound b;
    assert(zr_assemble(c,8,8,&b));
    near(b.mass,8);
    near(b.center.x,1); near(b.center.y,1); near(b.center.z,1);
    for (int i=0; i<3; ++i)
        for (int j=0; j<3; ++j) near(b.inertia.a[i][j],i==j ? 8.0*4/6 : 0);
    c[0]=(zr_child){ZR_SPHERE,5,{},{2,0,0},identity};
    assert(zr_assemble(c,1,8,&b));
    near(b.inertia.a[2][2],8);
    c[0]=(zr_child){ZR_CYLINDER,3,{},{2,0,4},{1,0,1,0}};
    assert(zr_assemble(c,1,8,&b));
    near(b.inertia.a[0][0],6);
    near(b.inertia.a[1][1],7);
    c[0]=(zr_child){ZR_CAPSULE,5,{},{1,0,2},identity};
    assert(zr_assemble(c,1,8,&b));
    near(b.inertia.a[0][0],3*7.0/12+2*(0.4+1+0.75));
    near(b.inertia.a[2][2],2.3);
    c[0]=(zr_child){ZR_POINT,1,{1,2,0},{},identity};
    c[1]=(zr_child){ZR_POINT,3,{-3,-2,0},{},identity};
    assert(zr_assemble(c,2,8,&b));
    near(b.center.x,-2);
    near(b.inertia.a[0][1],-12);
    near(b.inertia.a[2][2],24);
}

static void flight(int axis)
{
    zr_state s = {.orientation.w=1,.omega={0.01,5,0}};
    if (axis==0) s.omega=(zr_vec){5,0.01,0};
    if (axis==2) s.omega=(zr_vec){0,0.01,5};
    zr_diagnostics initial, d;
    assert(zr_measure(s.orientation,inertia,s.omega,&initial));
    if (axis==1) {
        near(initial.energy,25.00005);
        near(initial.momentum.x,0.01);
        near(initial.momentum.y,10);
    }
    int flips=0, sign=1, last=0;
    for (int k=1; k<=2000; ++k) {
        assert(zr_coast(&s,inertia,0.01));
        zr_quat q=s.orientation;
        assert(fabs(hypot(hypot(q.w,q.x),hypot(q.y,q.z))-1)<1e-14);
        assert(zr_measure(q,inertia,s.omega,&d));
        zr_vec l=d.momentum, a=initial.momentum;
        assert(hypot(l.x-a.x,hypot(l.y-a.y,l.z-a.z))<1e-10);
        assert(fabs(d.energy-initial.energy)<1e-10);
        double r[3][3];
        matrix(q,r);
        double alignment=r[axis][axis];
        if (axis!=1) assert(alignment>0.999);
        if (sign*alignment < -0.999) {
            if (last) assert(k-last>650 && k-last<700);
            last=k;
            ++flips;
            sign=-sign;
        }
        sample(alignment);
    }
    assert(flips==(axis==1 ? 3 : 0));
}

static void dynamics(void)
{
    zr_state s = {.orientation.w=1,.omega={1,2,3}};
    assert(zr_step(&s,2,inertia,(zr_vec){4,0,0},(zr_vec){2,-1,3},0.25));
    zr_vec w=s.omega;
    near(w.x+0.125*w.y*w.z,1.5);
    near(2*w.y-0.375*w.z*w.x,3.75);
    near(2.5*w.z+0.25*w.x*w.y,8.25);
    near(s.velocity.x,0.5);
    near(s.position.x,0.125);
    double n=hypot(w.x,hypot(w.y,w.z));
    near(s.orientation.w,cos(n/8));
    near(s.orientation.y,w.y*sin(n/8)/n);
    zr_vec rod={0.0001,1,1};
    w=(zr_vec){100,1,1};
    for (int k=0; k<2000; ++k) {
        assert(zr_implicit(rod,w,(zr_vec){},1,&w));
        assert(hypot(w.y,w.z)<0.02);
    }
    near(w.x,100);
    assert(zr_implicit((zr_vec){2,2,2},w,(zr_vec){0,4,0},1,&w));
    near(w.y,2);
}

static void guards(void)
{
    zr_child c={ZR_BOX,1,{},{1,1,1},identity};
    zr_compound b;
    assert(!zr_assemble(&c,1,1,NULL));
    assert(!zr_assemble(&c,0,1,&b));
    assert(!zr_assemble(NULL,1,1,&b));
    assert(!zr_assemble(&c,1,0,&b));
    assert(!zr_assemble(&c,SIZE_MAX,SIZE_MAX,&b));
    assert(!zr_assemble(&c,1,1,(zr_compound *)(void *)&c));
    c.size.x=DBL_MAX;
    assert(!zr_assemble(&c,1,1,&b));
    zr_state s={.orientation.w=1,.omega.x=1};
    assert(!zr_step(&s,1,inertia,(zr_vec){NAN,0,0},inertia,1));
    assert(s.omega.x==1 && s.orientation.w==1);
    assert(!zr_step(&s,0,inertia,inertia,inertia,1));
    assert(!zr_implicit((zr_vec){1,2,4},inertia,inertia,1,&s.omega));
    assert(!zr_diagonalize((zr_tensor){},NULL));
    assert(!zr_coast(NULL,inertia,1));
    assert(!zr_rotate(identity,inertia,NAN,&s.orientation));
    assert(!zr_rotate((zr_quat){},inertia,1,&s.orientation));
    assert(!zr_implicit(inertia,inertia,inertia,DBL_MAX,&s.omega));
    zr_diagnostics d;
    assert(!zr_measure(identity,inertia,(zr_vec){DBL_MAX,0,0},&d));
}

int main(void)
{
    diagonal();
    shapes();
    for (int axis=0; axis<3; ++axis) flight(axis);
    dynamics();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
