/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zs_geometry(zs_table t)
{
    return t.radius>=0.001 && t.radius<=1 && t.mass>=0.01 && t.mass<=10 &&
        t.nose>0 && t.nose<2*t.radius && t.length>=10*t.radius &&
        t.length<=100 && t.width>=10*t.radius && t.width<=100 &&
        t.mouth>2*t.radius && t.mouth<t.width && t.drop>0 && t.drop<t.mouth;
}

bool zs_preset(zs_game game, zs_table *t)
{
    if (!t) return false;
    switch (game) {
    case ZS_SNOOKER:
        *t=(zs_table){3.569,1.778,0.02625,0.142,0.036,0.089,0.043,22};
        return true;
    case ZS_EIGHT:
    case ZS_NINE:
        *t=(zs_table){2.54,1.27,0.028575,0.17,0.0363,0.116,0.058,
                      game==ZS_EIGHT ? 16u : 10u};
        return true;
    default: return false;
    }
}

static void triangle(zs_layout *l, zs_table t, zs_game game, double apex)
{
    static const unsigned eight[]={1,9,2,3,8,10,11,4,12,5,6,13,7,14,15};
    static const unsigned nine[]={1,2,3,4,9,5,6,7,8};
    double pitch=2*t.radius+1e-12;
    unsigned k=0;
    for (unsigned row=0;row<5;row++) {
        unsigned width=game==ZS_NINE && row>2 ? 5-row : row+1;
        for (unsigned col=0;col<width;col++,k++) {
            unsigned id=k+1;
            if (game==ZS_EIGHT) id=eight[k];
            if (game==ZS_NINE) id=nine[k];
            l->ball[id].p=(zs_vec){apex+row*sqrt(0.75)*pitch,
                t.width/2+(col-0.5*(width-1))*pitch,t.radius};
        }
    }
}

static uint32_t mask(unsigned count) { return (UINT32_C(1)<<count)-1; }

bool zs_rack(zs_game game, zs_layout *l)
{
    zs_table t;
    if (!l || !zs_preset(game,&t)) return false;
    *l=(zs_layout){.live=mask(t.count)};
    /* WPBSA Rules of Snooker, Section 1, Rule 1(f)(ii)-(iii): the Pink
       (Pyramid) Spot is midway between Blue (0.5 L) and the top cushion
       face (1.0 L), hence 0.75 L (about 2.677 m on a 3.569 m bed). */
    double mid=t.width/2, apex=0.75*t.length;
    l->ball[0].p=(zs_vec){0.25*t.length,mid,t.radius};
    if (game==ZS_SNOOKER) {
        l->ball[0].p=(zs_vec){0.60,mid,t.radius};
        l->ball[16].p=(zs_vec){0.737,mid-0.292,t.radius};
        l->ball[17].p=(zs_vec){0.737,mid+0.292,t.radius};
        l->ball[18].p=(zs_vec){0.737,mid,t.radius};
        l->ball[19].p=(zs_vec){t.length/2,mid,t.radius};
        l->ball[20].p=(zs_vec){apex,mid,t.radius};
        l->ball[21].p=(zs_vec){t.length-0.324,mid,t.radius};
        apex+=2*t.radius+0.0001;
    }
    triangle(l,t,game,apex);
    return true;
}

static bool slot(zs_game game, unsigned id, unsigned at)
{
    if (game==ZS_NINE) return id==at || (id!=1 && id!=9 && at!=1 && at!=9);
    if (game==ZS_EIGHT) return (id==8)==(at==8);
    return id==at || (id<=15 && at<=15);
}

static bool stationary(zs_ball b)
{
    return zs_sane(b) && zs_norm(b.v)==0 && zs_norm(b.w)==0;
}

static bool cue_place(zs_game game, zs_ball b, zs_table t)
{
    if (!stationary(b) || b.p.z!=t.radius) return false;
    if (game==ZS_SNOOKER)
        return b.p.x<=0.737 && hypot(b.p.x-0.737,b.p.y-t.width/2)<=0.292;
    return b.p.x>=t.radius && b.p.x<=t.length/4 &&
           b.p.y>=t.radius && b.p.y<=t.width-t.radius;
}

static bool spaced(const zs_layout *l, unsigned i, double radius)
{
    for (unsigned j=0;j<i;j++)
        if (zs_norm(zs_sub(l->ball[i].p,l->ball[j].p))<2*radius) return false;
    return true;
}

static unsigned reference(const zs_layout *ref, zs_vec p, unsigned count)
{
    for (unsigned j=1;j<count;j++)
        if (zs_norm(zs_sub(p,ref->ball[j].p))<=1e-8) return j;
    return count;
}

static unsigned low_corner(unsigned id, unsigned spot)
{
    return id<8 && (spot==6 || spot==15);
}

bool zs_valid_rack(zs_game game, const zs_layout *l)
{
    zs_layout ref;
    zs_table t;
    if (!l || !zs_rack(game,&ref) || l->live!=ref.live)
        return false;
    if (!zs_preset(game,&t)) return false;
    unsigned low=0;
    if (!cue_place(game,l->ball[0],t)) return false;
    for (unsigned i=1;i<t.count;i++) {
        if (!stationary(l->ball[i]) || !spaced(l,i,t.radius)) return false;
        unsigned j=reference(&ref,l->ball[i].p,t.count);
        if (j==t.count || !slot(game,i,j)) return false;
        low+=low_corner(i,j);
    }
    return game!=ZS_EIGHT || low==1;
}

static bool snooker(zs_shot s)
{
    uint32_t reds=s.remaining & 0xfffeu;
    if (s.after_last_red && (reds || (s.remaining & 0x3f0000u)!=0x3f0000u)) return false;
    if (s.target==0) return s.first<=15 && !(s.potted & ~0xfffeu);
    if (s.target<16 || s.target!=s.first) return false;
    if (!reds && !s.after_last_red && (s.remaining & mask(s.first))) return false;
    return (s.potted & ~(1u<<s.first))==0;
}

static bool eight_ball(zs_shot s)
{
    uint32_t group=s.target==1 ? 0xfeu : 0xfe00u;
    if (s.target==0) return s.first!=8 && !(s.potted & 256u);
    if (s.target!=1 && s.target!=9) return false;
    if (!(s.remaining & group)) return s.first==8;
    return (group & (1u<<s.first)) && !(s.potted & 256u);
}

bool zs_legal(zs_game game, zs_shot s)
{
    zs_table t;
    if (!zs_preset(game,&t) || s.scratch || !s.first || s.first>=t.count ||
        (s.remaining & ~mask(t.count)) || (s.remaining & 1u) ||
        !(s.remaining & (1u<<s.first)) || (s.potted & ~s.remaining)) return false;
    if (game==ZS_SNOOKER) return snooker(s);
    if (!s.rail && !s.potted) return false;
    if (game==ZS_NINE) return !(s.remaining & mask(s.first));
    return eight_ball(s);
}
