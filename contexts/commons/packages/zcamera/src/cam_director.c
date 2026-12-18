/* SPDX-License-Identifier: Apache-2.0 */
#include "zcam_internal.h"

static double inner(const double a[4], const double b[4])
{
    return a[0]*b[0]+a[1]*b[1]+a[2]*b[2]+a[3]*b[3];
}

static bool valid(const struct zcam_pose *p)
{
    return p && zcam_finite(p->eye) && zcam_fov(p->fov_y_rad)
        && fabs(inner(p->rotation,p->rotation)-1) < 1e-9;
}

/* Postmultiply a camera orientation by a local axis rotation. */
static void rotate(double q[4], int i, double angle)
{
    int j = (i+1)%3, k = (i+2)%3;
    double c = cos(angle/2), s = sin(angle/2);
    double w = q[3]*c-q[i]*s, y = q[j]*c+q[k]*s;
    q[i] = q[i]*c+q[3]*s;
    q[k] = q[k]*c-q[j]*s;
    q[j] = y;
    q[3] = w;
}

static void basis(const double q[4], double m[16])
{
    double x = q[0], y = q[1], z = q[2], w = q[3];
    m[0] = 1-2*(y*y+z*z);
    m[4] = 2*(x*y+w*z);
    m[8] = 2*(x*z-w*y);
    m[1] = 2*(x*y-w*z);
    m[5] = 1-2*(x*x+z*z);
    m[9] = 2*(y*z+w*x);
    m[2] = 2*(x*z+w*y);
    m[6] = 2*(y*z-w*x);
    m[10] = 1-2*(x*x+y*y);
}

static bool place(struct zcam_pose *p, struct zcam_vec3 pivot, double right, double back)
{
    double m[16] = {0}, v[3] = {pivot.x,pivot.y,pivot.z};
    basis(p->rotation,m);
    for (int i = 0; i < 3; ++i) {
        v[i] += right*m[4*i]+back*m[4*i+2];
        if (!(fabs(v[i]) <= FLT_MAX)) return false;
    }
    p->eye = (struct zcam_vec3){(float)v[0],(float)v[1],(float)v[2]};
    return true;
}

bool zcam_orbit(struct zcam_vec3 pivot, double radius, double yaw, double pitch,
                double fov, struct zcam_pose *out)
{
    if (!out) return false;
    *out = (struct zcam_pose){0};
    if (!zcam_finite(pivot) || !zcam_positive(radius) || !isfinite(yaw)
        || !isfinite(pitch) || !zcam_fov(fov)) return false;
    struct zcam_pose p = {.rotation={0,0,0,1}, .fov_y_rad=fov};
    rotate(p.rotation,1,yaw);
    rotate(p.rotation,0,pitch);
    if (!place(&p,pivot,0,radius)) return false;
    *out = p;
    return true;
}

struct framing { double back, side, yaw, pitch, fov; uint32_t hidden; };

bool zcam_preset(enum zcam_shot shot, struct zcam_vec3 subject, double heading,
                 struct zcam_pose *out)
{
    static const struct framing rigs[ZCAM_SHOT_COUNT] = {
        [ZCAM_OVER_SHOULDER] = {4,.55,0,-.2,1,0},
        [ZCAM_ARCADE_MACRO] = {.7,0,0,-.65,.55,ZCAM_SUBJECT},
        [ZCAM_BOWLING_APPROACH] = {5,1,0,-.32,1,0},
        [ZCAM_BOWLING_CHASE] = {2,0,0,-.22,.85,0},
        [ZCAM_BOWLING_PIN_DECK] = {3,0,2.6,-.35,.9,0},
        [ZCAM_AVIATION_CHASE] = {18,0,0,-.18,1.2,0},
        [ZCAM_AVIATION_COCKPIT] = {0,0,0,0,1.4,ZCAM_SUBJECT},
        [ZCAM_AVIATION_FLYBY] = {30,0,1.4,-.1,.7,0},
        [ZCAM_BILLIARDS_OVERHEAD] = {3,0,0,-1.5707963267948966,.95,0}
    };
    if (!out) return false;
    *out = (struct zcam_pose){0};
    if ((unsigned)shot >= ZCAM_SHOT_COUNT || !isfinite(heading)) return false;
    struct framing r = rigs[shot];
    struct zcam_pose p = {.rotation={0,0,0,1}, .fov_y_rad=r.fov, .hidden=r.hidden};
    rotate(p.rotation,1,heading+r.yaw);
    rotate(p.rotation,0,r.pitch);
    if (!place(&p,subject,r.side,r.back)) return false;
    *out = p;
    return true;
}

static void slerp(const double a[4], const double b[4], double t, double q[4])
{
    double dot = inner(a,b);
    double angle = acos(fmin(1,fabs(dot)));
    double u = 1-t, v = t;
    if (angle > 1e-8) {
        u = sin(u*angle)/sin(angle);
        v = sin(v*angle)/sin(angle);
    }
    if (dot < 0) v = -v;
    for (int i = 0; i < 4; ++i) q[i] = u*a[i]+v*b[i];
    double length = sqrt(inner(q,q));
    for (int i = 0; i < 4; ++i) q[i] /= length;
}

bool zcam_blend(const struct zcam_pose *a, const struct zcam_pose *b,
                double time, struct zcam_pose *out)
{
    if (!out) return false;
    if (!valid(a) || !valid(b) || !(time >= 0 && time <= 1)) {
        *out = (struct zcam_pose){0};
        return false;
    }
    if (time == 0 || time == 1) {
        *out = time == 0 ? *a : *b;
        return true;
    }
    double t = time*time*(3-2*time);
    double s = time*time*time*(10+time*(-15+6*time));
    s = fmin(1,s);
    struct zcam_pose p = {
        .eye = {(float)((1-t)*a->eye.x+t*b->eye.x),
                (float)((1-t)*a->eye.y+t*b->eye.y),
                (float)((1-t)*a->eye.z+t*b->eye.z)},
        .fov_y_rad = (1-s)*a->fov_y_rad+s*b->fov_y_rad,
        .hidden = a->hidden | b->hidden
    };
    slerp(a->rotation,b->rotation,s,p.rotation);
    *out = p;
    return true;
}

bool zcam_view(const struct zcam_pose *pose, const struct zcam_motion *motion,
               struct zcam_mat4 *out)
{
    if (!out) return false;
    *out = (struct zcam_mat4){0};
    if (!valid(pose)) return false;
    struct zcam_pose p = *pose;
    double m[16] = {[15]=1};
    if (motion) {
        for (int i = 0; i < 3; ++i) {
            if (!isfinite(motion->angles[i]) || !isfinite(motion->offset[i])) return false;
            rotate(p.rotation,i,motion->angles[i]);
        }
    }
    basis(p.rotation,m);
    for (int i = 0; i < 3; ++i) {
        m[12+i] = -(m[i]*p.eye.x+m[i+4]*p.eye.y+m[i+8]*p.eye.z)
                  - (motion ? motion->offset[i] : 0);
        if (!(fabs(m[12+i]) <= FLT_MAX)) return false;
    }
    for (int i = 0; i < 16; ++i) out->m[i] = (float)m[i];
    return true;
}
