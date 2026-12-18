/* SPDX-License-Identifier: Apache-2.0 */
#include "internal6.h"

void zphys_body6_set_box_inertia(Body6 *b, double x, double y, double z)
{
    b->shape = ZPHYSICS_AABB;
    b->half[0] = x;
    b->half[1] = y;
    b->half[2] = z;
    b->inv_inertia_local[0] = 3*b->inv_mass/(y*y+z*z);
    b->inv_inertia_local[1] = 3*b->inv_mass/(x*x+z*z);
    b->inv_inertia_local[2] = 3*b->inv_mass/(x*x+y*y);
}

void zphys_body6_set_sphere_inertia(Body6 *b, double r)
{
    b->shape = ZPHYSICS_SPHERE;
    b->radius = r;
    for (int k = 0; k < 3; ++k)
        b->inv_inertia_local[k] = 2.5*b->inv_mass/(r*r);
}

void zphys_body6_set_capsule_inertia(Body6 *b, double r, double h)
{
    b->shape = ZPHYSICS_CAPSULE;
    b->radius = r;
    b->half_height = h;
    /* Uniform density. Hemisphere centroids are 3r/8 beyond the end planes. */
    double cylinder = 3*h/(3*h+2*r), caps = 2*r/(3*h+2*r);
    double axial = cylinder*r*r/2 + caps*0.4*r*r;
    double radial = cylinder*(r*r/4+h*h/3)+caps*(0.4*r*r+h*h+0.75*h*r);
    b->inv_inertia_local[1] = b->inv_mass/axial;
    b->inv_inertia_local[0] = b->inv_inertia_local[2] = b->inv_mass/radial;
}

static void rotation(const double q[4], double r[3][3])
{
    double w = q[0], x = q[1], y = q[2], z = q[3];
    r[0][0] = 1-2*(y*y+z*z);
    r[0][1] = 2*(x*y-w*z);
    r[0][2] = 2*(x*z+w*y);
    r[1][0] = 2*(x*y+w*z);
    r[1][1] = 1-2*(x*x+z*z);
    r[1][2] = 2*(y*z-w*x);
    r[2][0] = 2*(x*z-w*y);
    r[2][1] = 2*(y*z+w*x);
    r[2][2] = 1-2*(x*x+y*y);
}

void zp_tensor(const Body6 *b, bool inverse, double out[3][3])
{
    double r[3][3];
    rotation(b->quat,r);
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) {
            out[i][j] = 0;
            for (int k = 0; k < 3; ++k) {
                double d = fixed(b) ? 0 : b->inv_inertia_local[k];
                if (!inverse && d > 0)
                    d = 1/d;
                out[i][j] += r[i][k]*d*r[j][k];
            }
        }
}

void zphys_body6_inverse_inertia(const Body6 *b, double out[3][3])
{
    zp_tensor(b,true,out);
}

static double extent(const Body6 *b, const double row[3])
{
    if (b->shape == ZPHYSICS_SPHERE)
        return b->radius;
    if (b->shape == ZPHYSICS_CAPSULE)
        return b->radius + fabs(row[1])*b->half_height;
    return fabs(row[0])*b->half[0]+fabs(row[1])*b->half[1]+fabs(row[2])*b->half[2];
}

void zp_bounds(Body6 *b, struct zphys_bounds *out)
{
    double r[3][3];
    rotation(b->quat,r);
    for (int i = 0; i < 3; ++i) {
        double h = extent(b,r[i]);
        out->min[i] = b->aabb_min[i] = b->pos[i]-h;
        out->max[i] = b->aabb_max[i] = b->pos[i]+h;
    }
}

void zphys_body6_impulse(Body6 *b, const double p[3], const double j[3])
{
    if (fixed(b))
        return;
    double r[3], torque[3], inv[3][3];
    zphys_body6_inverse_inertia(b,inv);
    for (int i = 0; i < 3; ++i)
        r[i] = p[i]-b->pos[i];
    cross(r,j,torque);
    for (int i = 0; i < 3; ++i) {
        b->vel[i] += j[i]*b->inv_mass;
        b->omega[i] += inner(inv[i],torque);
    }
    if (b->sleeping) {
        b->sleeping = false;
        b->sleep_timer = 0;
    }
}

static void rotate(Body6 *b, double dt)
{
    double *q = b->quat, *v = b->omega;
    double speed = sqrt(inner(v,v)), half = speed*dt/2;
    double c = cos(half), s = speed ? sin(half)/speed : dt/2;
    double t[3], w = c*q[0]-s*inner(v,q+1);
    cross(v,q+1,t);
    for (int k = 0; k < 3; ++k)
        q[k+1] = c*q[k+1]+s*(q[0]*v[k]+t[k]);
    q[0] = w;
    double norm = sqrt(w*w+inner(q+1,q+1));
    if (!norm) {
        q[0] = 1;
        return;
    }
    for (int k = 0; k < 4; ++k)
        q[k] /= norm;
}

void zphys_body6_integrate(Body6 *b, double dt)
{
    if (fixed(b) || b->sleeping)
        return;
    double tensor[3][3], momentum[3];
    zp_tensor(b,false,tensor);
    for (int k = 0; k < 3; ++k) {
        momentum[k] = inner(tensor[k],b->omega);
        b->pos[k] += dt*b->vel[k];
    }
    rotate(b,dt);
    zphys_body6_inverse_inertia(b,tensor);
    for (int k = 0; k < 3; ++k)
        b->omega[k] = inner(tensor[k],momentum);
}
