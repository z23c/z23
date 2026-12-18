/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct zcol_manifold_point Point;
typedef struct zcol_manifold Patch;
typedef struct { Vec p; uint32_t mask; } Vertex;

static int aligned(const Box *b,Vec n)
{
    int k=0;
    for (int i=1;i<3;i++)
        if (fabsf(vdot(n,b->axes[i]))>fabsf(vdot(n,b->axes[k]))) k=i;
    return k;
}

static uint32_t face(int axis,int positive)
{
    return 1u << (2*axis+positive);
}

/* Encode the two boxes' six local faces each. An intersection inherits
 * the faces common to both endpoints, plus the clipping plane. */
static void incident(const Box *b,Vec n,Vertex v[4])
{
    int k=aligned(b,n), u=(k+1)%3, w=(k+2)%3;
    int sign=vdot(b->axes[k],n)<0;
    Vec center=offset(b->center,b->axes[k],(sign?1:-1)*vcomp(b->half_extents,k));
    for (int i=0;i<4;i++) {
        int x=i==1 || i==2, y=i>=2;
        Vec p=offset(center,b->axes[u],(x?1:-1)*vcomp(b->half_extents,u));
        v[i].p=offset(p,b->axes[w],(y?1:-1)*vcomp(b->half_extents,w));
        v[i].mask=face(k,sign)|face(u,x)|face(w,y);
    }
}

static int clip(Vertex *v,int count,Vec center,Vec n,float h,uint32_t bit)
{
    Vertex next[16];
    int size=0;
    for (int i=0;i<count && size<16;i++) {
        Vertex a=v[i], b=v[(i+1)%count];
        float da=vdot(vsub(a.p,center),n)-h;
        float db=vdot(vsub(b.p,center),n)-h;
        if (da<=0 && size<16) next[size++]=a;
        if (((da<0 && db>0) || (da>0 && db<0)) && size<16) {
            Vec p=offset(a.p,vsub(b.p,a.p),da/(da-db));
            next[size++]=(Vertex){p,(a.mask&b.mask)|bit};
        }
    }
    memcpy(v,next,sizeof(Vertex)*(size_t)size);
    return size;
}

static void reduce_patch(Patch *out,const Point *p,int count)
{
    if (count<=4) {
        memcpy(out->points,p,count*sizeof *p);
        out->count=count;
        return;
    }
    float best=-1;
    for (int i=0;i<count-3;i++)
        for (int j=i+1;j<count-2;j++)
            for (int k=j+1;k<count-1;k++)
                for (int l=k+1;l<count;l++) {
                    Vec u=vsub(p[k].point,p[i].point), v=vsub(p[l].point,p[j].point);
                    float area=fabsf(vdot(out->normal,vcross(u,v)));
                    if (area>best) {
                        best=area;
                        Point quad[]={p[i],p[j],p[k],p[l]};
                        memcpy(out->points,quad,sizeof quad);
                        out->count=4;
                    }
                }
}

static bool face_patch(const Box *ref,const Box *inc,int axis,bool flip,Patch *out)
{
    Vec n=flip?out->normal:vneg(out->normal);
    uint32_t base=face(axis,vdot(ref->axes[axis],n)>0)<<6;
    Vertex v[12];
    Point p[12];
    incident(inc,n,v);
    int count=4;
    for (int i=0;i<3;i++) {
        if (i==axis) continue;
        float h=vcomp(ref->half_extents,i);
        count=clip(v,count,ref->center,ref->axes[i],h,face(i,1)<<6);
        count=clip(v,count,ref->center,vneg(ref->axes[i]),h,face(i,0)<<6);
    }
    int size=0;
    for (int i=0;i<count;i++) {
        float d=vcomp(ref->half_extents,axis)-vdot(vsub(v[i].p,ref->center),n);
        if (d < -1e-5f) continue;
        uint32_t id=base|v[i].mask;
        if (flip) id=((id&63)<<6)|(id>>6);
        p[size++]=(Point){v[i].p,fmaxf(d,0),id};
    }
    reduce_patch(out,p,size);
    return out->count>0;
}

static uint32_t edge(const Box *b,Vec n,int k,Vec ends[2])
{
    Vec center=b->center;
    uint32_t mask=0;
    for (int i=0;i<3;i++) {
        if (i==k) continue;
        int positive=vdot(b->axes[i],n)>0;
        center=offset(center,b->axes[i],(positive?1:-1)*vcomp(b->half_extents,i));
        mask|=face(i,positive);
    }
    Vec d=vscale(b->axes[k],vcomp(b->half_extents,k));
    ends[0]=vsub(center,d);
    ends[1]=vadd(center,d);
    return mask;
}

static void edge_patch(const Box *a,const Box *b,float depth,Patch *out)
{
    float best=FLT_MAX;
    int u=0,v=0;
    for (int i=0;i<3;i++)
        for (int j=0;j<3;j++) {
            Vec n;
            if (!vunit(vcross(a->axes[i],b->axes[j]),&n)) continue;
            float error=vlen2(vcross(n,out->normal));
            if (error<best) { best=error; u=i; v=j; }
        }
    Vec x[2],y[2];
    uint32_t id=edge(a,vneg(out->normal),u,x)<<6;
    id|=edge(b,out->normal,v,y);
    double pa[3],pb[3],dist;
    zcol_closest_seg(x[0],x[1],y[0],y[1],pa,pb,&dist);
    Vec p=v3((pa[0]+pb[0])/2,(pa[1]+pb[1])/2,(pa[2]+pb[2])/2);
    out->points[0]=(Point){p,depth,id};
    out->count=1;
}

bool zcol_manifold_obb(const Box *a,const Box *b,Patch *out)
{
    struct zcol_contact c;
    if (!out) return false;
    *out=(Patch){0};
    if (!zcol_sat_obb(a,b,&c)) return false;
    Patch result={.normal=c.normal};
    int i=aligned(a,c.normal),j=aligned(b,c.normal);
    float da=vlen2(vcross(a->axes[i],c.normal));
    float db=vlen2(vcross(b->axes[j],c.normal));
    if (fminf(da,db)>1e-12f) edge_patch(a,b,c.depth,&result);
    else if (!face_patch(da<=db?a:b,da<=db?b:a,da<=db?i:j,da>db,&result)) return false;
    for (uint32_t k=0;k<result.count;k++)
        if (!vfinite(result.points[k].point) || !isfinite(result.points[k].depth)) return false;
    *out=result;
    return true;
}
