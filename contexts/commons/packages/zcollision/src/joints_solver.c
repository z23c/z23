/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct zcol_joint Joint;
typedef struct zcol_body Body;
typedef struct { Vec linear, a, b; float error; } Row;
typedef struct {
    Row row[6];
    int count;
    float coordinate;
    double matrix[6][6], rhs[6], lambda[6];
} System;

static Vec transform(const Body *b,Vec p)
{
    Vec r=vscale(b->axes[0],p.x);
    return offset(offset(r,b->axes[1],p.y),b->axes[2],p.z);
}

static Vec inertia(const Body *b,Vec p)
{
    Vec r={0};
    for (int i=0;i<3;i++)
        r=offset(r,b->axes[i],vdot(p,b->axes[i])*vcomp(b->I_inv,i));
    return r;
}

static bool valid_body(const Body *b)
{
    if (!b || !vfinite(b->position) || !vfinite(b->velocity) || !vfinite(b->angular_velocity))
        return false;
    Box frame={.axes={b->axes[0],b->axes[1],b->axes[2]}};
    Vec z=vcross(b->axes[0],b->axes[1]);
    return obb_frame(&frame) && vdot(z,b->axes[2])>0 && radius_ok(b->inv_mass) &&
           radius_ok(b->I_inv.x) && radius_ok(b->I_inv.y) && radius_ok(b->I_inv.z);
}

static bool valid_axis(const Joint *j)
{
    Vec n;
    if (!vunit(j->axis,&n) || !isfinite(j->lower) || !isfinite(j->upper) || j->lower>j->upper)
        return false;
    return true;
}

static bool valid_joint(const Joint *j)
{
    if (!j || j->broken || !vfinite(j->anchor_a) || !vfinite(j->anchor_b)) return false;
    if (j->kind==ZCOL_JOINT_BALL) return true;
    if (j->kind==ZCOL_JOINT_WELD) return radius_ok(j->break_impulse_ns);
    if (!valid_axis(j)) return false;
    if (j->kind==ZCOL_JOINT_HINGE) return radius_ok(j->max_torque) && isfinite(j->motor_speed);
    return j->kind==ZCOL_JOINT_SLIDER && radius_ok(j->stiffness) &&
           radius_ok(j->damping) && isfinite(j->rest_length);
}

static Vec perpendicular(Vec n)
{
    Vec u={0};
    vunit(vcross(n,fabsf(n.x)<0.8f?v3(1,0,0):v3(0,1,0)),&u);
    return u;
}

/* Shortest rotation between directions, with deterministic antipodal axis. */
static Vec swing(Vec a,Vec b,Vec fallback)
{
    Vec r=vcross(a,b);
    float s=sqrtf(vlen2(r)),c=vdot(a,b);
    if (s<1e-7f) return c<0?vscale(fallback,acosf(-1)):r;
    return vscale(r,atan2f(s,c)/s);
}

static void linear(System *s,Vec n,Vec ra,Vec rb,Vec error)
{
    s->row[s->count++]=(Row){n,vcross(ra,n),vcross(rb,n),vdot(error,n)};
}

static void angular(System *s,Vec n,float error)
{
    s->row[s->count++]=(Row){{0},n,n,error};
}

/* Decompose relative orientation into swing followed by axial twist.
 * For a slider the constraint axes rotate with A, so use B's anchor
 * relative to A's centre in the linear Jacobian. */
static void assemble(System *s,const Joint *j,const Body *a,const Body *b)
{
    Vec ra=transform(a,j->anchor_a),rb=transform(b,j->anchor_b);
    Vec err=vsub(vadd(b->position,rb),vadd(a->position,ra));
    bool slide=j->kind==ZCOL_JOINT_SLIDER;
    Vec axis=v3(1,0,0);
    if (slide || j->kind==ZCOL_JOINT_HINGE) vunit(j->axis,&axis);
    Vec base=perpendicular(axis);
    Vec n=transform(a,axis),u=transform(a,base),v=vcross(n,u);
    if (slide) ra=vadd(ra,err);
    linear(s,u,ra,rb,err);
    linear(s,v,ra,rb,err);
    if (!slide) linear(s,n,ra,rb,err);
    if (j->kind==ZCOL_JOINT_BALL) return;
    Vec r=swing(n,transform(b,axis),u);
    Vec other=rotate(transform(b,base),vneg(r));
    float angle=atan2f(vdot(v,other),vdot(u,other));
    angular(s,u,vdot(r,u));
    angular(s,v,vdot(r,v));
    angular(s,n,angle);
    if (slide) linear(s,n,ra,rb,err);
    if (slide || j->kind==ZCOL_JOINT_HINGE) {
        s->coordinate=s->row[5].error;
        s->row[5].error-=clampf(s->coordinate,j->lower,j->upper);
    }
}

static void effective_mass(System *s,const Body *a,const Body *b,bool position)
{
    for (int i=0;i<s->count;i++) {
        Row x=s->row[i];
        Vec ia=inertia(a,x.a),ib=inertia(b,x.b);
        for (int k=0;k<s->count;k++) {
            Row y=s->row[k];
            s->matrix[i][k]=(a->inv_mass+b->inv_mass)*vdot(x.linear,y.linear)
                            +vdot(ia,y.a)+vdot(ib,y.b);
        }
        s->rhs[i]=position ? -x.error :
            vdot(x.linear,vsub(a->velocity,b->velocity))+
            vdot(x.a,a->angular_velocity)-vdot(x.b,b->angular_velocity);
    }
}

/* Factor the positive definite constraint matrix. The last row can be
 * eliminated with a prescribed motor impulse. */
static bool solve(System *s,int count,double fixed)
{
    double l[6][6]={0};
    if (count<s->count) s->lambda[count]=fixed;
    for (int i=0;i<count;i++) {
        double y=s->rhs[i]-s->matrix[i][5]*fixed;
        for (int j=0;j<=i;j++) {
            double x=s->matrix[i][j];
            for (int k=0;k<j;k++) x-=l[i][k]*l[j][k];
            if (i==j && !(x>0)) return false;
            l[i][j]=i==j?sqrt(x):x/l[j][j];
            if (j<i) y-=l[i][j]*s->lambda[j];
        }
        s->lambda[i]=y/l[i][i];
    }
    for (int i=count-1;i>=0;i--) {
        for (int k=i+1;k<count;k++) s->lambda[i]-=l[k][i]*s->lambda[k];
        s->lambda[i]/=l[i][i];
    }
    return true;
}

static double axial_speed(const System *s)
{
    double speed=-s->rhs[5];
    for (int i=0;i<6;i++) speed+=s->matrix[5][i]*s->lambda[i];
    return speed;
}

static bool drive(System *s,const Joint *j,float dt)
{
    double original=s->rhs[5];
    if (j->kind==ZCOL_JOINT_HINGE && j->max_torque>0) {
        s->rhs[5]+=j->motor_speed;
        if (!solve(s,6,0)) return false;
        double cap=(double)dt*j->max_torque;
        if (fabs(s->lambda[5])>cap && !solve(s,5,copysign(cap,s->lambda[5]))) return false;
    } else if (j->kind==ZCOL_JOINT_SLIDER) {
        double k=j->stiffness, d=j->damping+dt*k;
        if (d>0) {
            double m=s->matrix[5][5];
            s->matrix[5][5]+=1/(dt*d);
            s->rhs[5]-=k*(s->coordinate-j->rest_length)/d;
            if (!solve(s,6,0)) return false;
            s->matrix[5][5]=m;
        }
    }
    s->rhs[5]=original;
    return true;
}

static bool constrained(System *s,const Joint *j,float dt)
{
    if (j->kind==ZCOL_JOINT_BALL || j->kind==ZCOL_JOINT_WELD)
        return solve(s,s->count,0);
    if (!solve(s,5,0)) return false;
    double speed=axial_speed(s);
    if (!dt) {
        double goal=s->coordinate+speed;
        s->rhs[5]=fmin(j->upper,fmax(j->lower,goal))-s->coordinate;
        return goal>=j->lower && goal<=j->upper ? true : solve(s,6,0);
    }
    if (!drive(s,j,dt)) return false;
    speed=axial_speed(s);
    double lo=(j->lower-s->coordinate)/dt,hi=(j->upper-s->coordinate)/dt;
    if (speed>=lo && speed<=hi) return true;
    s->rhs[5]+=fmax(lo,fmin(hi,speed));
    return solve(s,6,0);
}

static bool apply(Body *b,Vec impulse,Vec torque,bool position)
{
    Vec delta=inertia(b,torque);
    if (position) {
        b->position=offset(b->position,impulse,b->inv_mass);
        Vec x=rotate(b->axes[0],delta), y=rotate(b->axes[1],delta);
        if (!vunit(x,&b->axes[0]) || !vunit(vcross(x,y),&b->axes[2])) return false;
        b->axes[1]=vcross(b->axes[2],b->axes[0]);
    } else {
        b->velocity=offset(b->velocity,impulse,b->inv_mass);
        b->angular_velocity=vadd(b->angular_velocity,delta);
    }
    return valid_body(b);
}

static bool update(const System *s,Body *a,Body *b,bool position,float *load)
{
    Vec impulse={0},ta={0},tb={0};
    for (int i=0;i<s->count;i++) {
        float f;
        if (!narrow_f(s->lambda[i],&f)) return false;
        impulse=offset(impulse,s->row[i].linear,f);
        ta=offset(ta,s->row[i].a,f);
        tb=offset(tb,s->row[i].b,f);
    }
    *load=sqrtf(vlen2(impulse)+vlen2(tb));
    return apply(a,vneg(impulse),vneg(ta),position) && apply(b,impulse,tb,position);
}

bool zcol_joint_velocity(Joint *j,Body *a,Body *b,float dt)
{
    if (!valid_joint(j) || a==b || !valid_body(a) || !valid_body(b) || !isfinite(dt) || dt<=0)
        return false;
    Body x=*a,y=*b;
    System s={0};
    assemble(&s,j,a,b);
    effective_mass(&s,a,b,false);
    float load;
    if (!constrained(&s,j,dt) || !update(&s,&x,&y,false,&load)) return false;
    if (j->kind==ZCOL_JOINT_WELD && j->break_impulse_ns>0 && load>j->break_impulse_ns) {
        j->broken=true;
        return false;
    }
    *a=x;
    *b=y;
    return true;
}

bool zcol_joint_position(const Joint *j,Body *a,Body *b)
{
    if (!valid_joint(j) || a==b || !valid_body(a) || !valid_body(b)) return false;
    Body x=*a,y=*b;
    for (int iteration=0;iteration<24;iteration++) {
        System s={0};
        assemble(&s,j,&x,&y);
        float error=0,load;
        for (int i=0;i<s.count;i++) error=fmaxf(error,fabsf(s.row[i].error));
        if (error<1e-6f) {
            *a=x;
            *b=y;
            return true;
        }
        effective_mass(&s,&x,&y,true);
        if (!constrained(&s,j,0) || !update(&s,&x,&y,true,&load)) return false;
    }
    return false;
}
