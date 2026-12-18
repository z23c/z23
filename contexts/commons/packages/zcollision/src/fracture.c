/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct zcol_shard Shard;

/* Bisect the heaviest cell across its longest dimension. Keep the plane
 * near the strike, but leave at least a third of the volume on each side. */
static void split(Shard *lo,Shard *hi,Vec impact)
{
    Vec h=lo->box.half_extents;
    int k=h.y>h.x;
    if (h.z>vcomp(h,k)) k=2;
    Vec axis=lo->box.axes[k];
    float r=vcomp(h,k);
    float d=clampf(vdot(vsub(impact,lo->box.center),axis),-r/3,r/3);
    float left=(r+d)*0.5f, right=r-left;
    *hi=*lo;
    lo->box.half_extents=vsetc(h,k,left);
    hi->box.half_extents=vsetc(h,k,right);
    lo->box.center=offset(lo->box.center,axis,-right);
    hi->box.center=offset(hi->box.center,axis,left);
    lo->mass*=((double)left/r);
    hi->mass-=lo->mass;
}

static bool scatter_cells(Shard *cells,uint32_t count,double mass,Vec impact,Vec impulse,float scatter)
{
    Vec mean={0};
    for (uint32_t i=0;i<count;i++) {
        Shard *s=&cells[i];
        if (!obb_halves(&s->box) || !(s->mass>0)) return false;
        Vec radial={0};
        vunit(vsub(s->box.center,impact),&radial);
        s->velocity=vscale(radial,scatter);
        mean=offset(mean,s->velocity,(float)(s->mass/mass));
    }
    /* Remove the drift of the radial field before applying the impulse. */
    Vec bulk;
    if (!narrow_f(impulse.x/mass,&bulk.x) || !narrow_f(impulse.y/mass,&bulk.y) ||
        !narrow_f(impulse.z/mass,&bulk.z)) return false;
    for (uint32_t i=0;i<count;i++) {
        cells[i].velocity=vadd(bulk,vsub(cells[i].velocity,mean));
        if (!vfinite(cells[i].velocity)) return false;
    }
    return true;
}

static uint32_t heaviest(const Shard *cells,uint32_t count)
{
    uint32_t k=0;
    for (uint32_t j=1;j<count;j++) if (cells[j].mass>cells[k].mass) k=j;
    return k;
}

bool zcol_fracture_box(const Box *box,double mass,Vec impact,Vec impulse,
                       float scatter,uint32_t count,Shard *out)
{
    if (!out || !box || !obb_halves(box) || !obb_frame(box) || count<4 || count>16) return false;
    if (!(mass>0) || !isfinite(mass) || !vfinite(impact) || !vfinite(impulse) || !radius_ok(scatter))
        return false;
    Shard cells[16]={{.box=*box,.mass=mass}};
    for (uint32_t i=1;i<count;i++) {
        uint32_t k=heaviest(cells,i);
        split(&cells[k],&cells[i],impact);
    }
    if (!scatter_cells(cells,count,mass,impact,impulse,scatter)) return false;
    memcpy(out,cells,count*sizeof *out);
    return true;
}
