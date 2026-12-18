/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_tv.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

const struct ow_box ow_walls[OW_WALLS] = {
    {-6,-6,6,-5.8f}, {-6,-6,-5.8f,6}, {5.8f,-6,6,6},
    {-6,5.8f,-1.1f,6}, {1.1f,5.8f,6,6}
};

static float limit(float x,float lo,float hi) { return fmaxf(lo,fminf(x,hi)); }
static float angle(float a) { return atan2f(sinf(a),cosf(a)); }

static void separate(struct ow_world *w,struct ow_box b)
{
    float x=w->x-limit(w->x,b.x0,b.x1), z=w->z-limit(w->z,b.z0,b.z1);
    float d=sqrtf(x*x+z*z);
    if(d>0 && d<.34f){
        w->x+=x*(.34f/d-1);
        w->z+=z*(.34f/d-1);
    }
}

static const struct ow_box furniture[]={
    {-3.6f,.9f,-.4f,2.11f}, {-3,-1,-1,0}, {-2.2f,-5.73f,2.2f,-4.93f}
};

static void slide(struct ow_world *w, float dx, float dz)
{
    w->x=limit(w->x+dx,-80,80);
    w->z=limit(w->z+dz,-80,80);
    for(int i=0;i<OW_WALLS;i++) separate(w,ow_walls[i]);
    for(unsigned i=0;i<sizeof furniture/sizeof *furniture;i++) separate(w,furniture[i]);
    float row=12*roundf(w->x/12);
    if(row!=0){
        separate(w,(struct ow_box){row-4.5f,-7,row+4.5f,1});
        separate(w,(struct ow_box){row-4.5f,27,row+4.5f,35});
    }
}

static bool near_box(struct ow_box b,float x,float z)
{
    return x>b.x0-.15f && x<b.x1+.15f && z>b.z0-.15f && z<b.z1+.15f;
}

static bool obstructed(float x,float y,float z)
{
    static const float tops[]={1.3f,.62f,.79f};
    if(y<.16f) return true;
    float row=12*roundf(x/12);
    if(row!=0 && fabsf(row-x)<4.7f && fabsf(fabsf(z-14)-17)<4.2f) return true;
    if(fabsf(x)<6.15f && fabsf(z)<6.15f && y>4.04f) return true;
    for(int i=0;i<OW_WALLS;i++)
        if(near_box(ow_walls[i],x,z)) return true;
    for(unsigned i=0;i<sizeof furniture/sizeof *furniture;i++)
        if(y<tops[i]+.15f && near_box(furniture[i],x,z)) return true;
    return false;
}

static void camera(struct ow_world *w,float dt)
{
    float dx=-sinf(w->orbit)*cosf(w->tilt), dz=cosf(w->orbit)*cosf(w->tilt);
    float dy=sinf(w->tilt);
    float offset=limit((5-w->z)*.12f,0,.32f)*limit(6-fabsf(w->x),0,1);
    dx+=offset*cosf(w->orbit);
    dz+=offset*sinf(w->orbit);
    w->target_y=w->y+1.42f-.42f*w->crouch;
    float reach=w->arm_length+(3.65f-w->arm_length)*(1-expf(-6*dt));
    for(float t=.05f;t<=reach+.05f;t+=.05f){
        if(obstructed(w->x+t*dx,w->target_y+t*dy,w->z+t*dz)){
            reach=fminf(reach,t-.05f);
            break;
        }
    }
    w->arm_length=reach;
    w->target_x=w->x+offset*cosf(w->orbit)*reach;
    w->target_z=w->z+offset*sinf(w->orbit)*reach;
    w->eye_x=w->x+dx*reach;
    w->eye_y=w->target_y+dy*reach;
    w->eye_z=w->z+dz*reach;
}

void ow_world_set_puppet_override(struct ow_world *w,unsigned channels,struct ow_man_pose pose)
{
    w->channels=channels;
    w->puppet=pose;
}

static void override_pose(struct ow_world *w)
{
    struct ow_man_pose *p=&w->pose, q=w->puppet;
    if(w->channels&OW_HEAD){ p->head_yaw=q.head_yaw; p->head_pitch=q.head_pitch; }
    if(w->channels&OW_TORSO) p->lean=q.lean;
    if(w->channels&OW_FACE){ p->smile=q.smile; p->blink=q.blink; p->brow=q.brow; }
    for(int i=0;i<2;i++){
        if(w->channels&(OW_LEFT_ARM<<i)){ p->arm[i]=q.arm[i]; p->forearm[i]=q.forearm[i]; }
        if(w->channels&(OW_LEFT_LEG<<i)){ p->thigh[i]=q.thigh[i]; p->knee[i]=q.knee[i]; }
    }
}

static void animate(struct ow_world *w,float speed)
{
    struct ow_man_pose *p=&w->pose;
    float stride=fminf(1,speed*.22f), jump=w->y>0 ? 1:0;
    float z=w->z+5.75f, d=hypotf(w->x,z), h=1.9f-w->target_y-.22f;
    w->tv_cosine=fmaxf(0,z/fmaxf(.001f,hypotf(d,h)));
    w->tv_gain=w->tv_cosine/(1+.075f*(d*d+h*h));
    p->head_yaw=w->in_house ? limit(angle(atan2f(-w->x,z)-w->yaw),-1,1):0;
    p->head_pitch=w->in_house ? limit(atan2f(h,d),-.5f,.5f):0;
    p->lean=.2f*stride+.23f*w->crouch;
    p->smile=w->wave>0 ? 1:.25f;
    p->brow=.3f*stride+jump*.5f;
    p->blink=fmaxf(0,1-14*fabsf(fmodf(w->time,3.8f)-3));
    for(int i=0;i<2;i++){
        float swing=(i ? -1:1)*stride;
        p->arm[i]=-swing*sinf(w->phase)*.85f;
        p->forearm[i]=.15f+.65f*stride;
        p->thigh[i]=swing*sinf(w->phase)*.8f+w->crouch+.5f*jump;
        p->knee[i]=fmaxf(0,swing*cosf(w->phase))*1.1f+2*w->crouch+.8f*jump;
    }
    if(w->wave>0){ p->arm[1]=2.35f; p->forearm[1]=.65f+.5f*sinf(15*w->time); }
    override_pose(w);
}

void ow_world_step(struct ow_world *w,struct ow_input in,float dt)
{
    dt=limit(dt,0,.1f);
    w->time+=dt;
    w->wave=in.wave ? 1.2f:fmaxf(0,w->wave-dt);
    w->orbit=angle(w->orbit+in.orbit);
    w->tilt=limit(w->tilt+in.tilt,-.65f,1.15f);
    w->crouch+=(in.crouch-w->crouch)*(1-expf(-14*dt));
    if(in.jump && w->y==0) w->vy=5.5f;
    w->vy-=14*dt;
    w->y=fmaxf(0,w->y+w->vy*dt);
    if(!w->y) w->vy=0;
    float mag=hypotf(in.forward,in.right);
    float speed=(in.crouch ? 1.6f:in.sprint ? 6:3)*fminf(1,mag);
    if(speed>0){
        float a=w->orbit+atan2f(in.right,in.forward);
        w->yaw=angle(w->yaw+angle(a-w->yaw)*(1-expf(-12*dt)));
        int n=1+(int)(speed*dt/.08f);
        for(int i=0;i<n;i++) slide(w,sinf(a)*speed*dt/n,-cosf(a)*speed*dt/n);
        w->phase+=speed*dt*3.3f;
    }
    w->in_house=fabsf(w->x)<6 && fabsf(w->z)<5.9f;
    camera(w,dt);
    animate(w,speed);
}

void ow_world_init(struct ow_world *w)
{
    *w=(struct ow_world){.z=14,.tilt=.18f,.arm_length=3.65f};
    ow_world_step(w,(struct ow_input){0},0);
}

static unsigned number(char **s)
{
    char *start=*s;
    if(**s<'0' || **s>'9') return 0;
    unsigned long n=strtoul(start,s,10);
    return n<=10000000 ? (unsigned)n:0;
}

static bool field(struct ow_video *v,char *s)
{
    char tag=*s++;
    switch(tag){
    case 'W': v->width=number(&s); break;
    case 'H': v->height=number(&s); break;
    case 'F':
        v->num=number(&s);
        if(*s++!=':') return false;
        v->den=number(&s);
        break;
    case 'C':
        return !strcmp(s,"420") || !strcmp(s,"420jpeg") ||
               !strcmp(s,"420mpeg2") || !strcmp(s,"420paldv");
    default: return true;
    }
    return !*s;
}

static bool dimensions(struct ow_video v)
{
    return v.width && v.width<=1280 && v.height && v.height<=720 &&
           !(v.width%2) && !(v.height%2);
}

bool ow_video_header(FILE *f,struct ow_video *v)
{
    char line[1024];
    if(!fgets(line,sizeof line,f) || !strchr(line,'\n') || strncmp(line,"YUV4MPEG2 ",10)) return false;
    *v=(struct ow_video){.num=30,.den=1};
    char *s=line+10;
    while(*s){
        s+=strspn(s," \r\n");
        if(!*s) break;
        char *end=s+strcspn(s," \r\n");
        *end=0;
        if(!field(v,s)) return false;
        s=end+1;
    }
    return dimensions(*v) && v->num && v->den;
}

static uint8_t component(int n)
{
    return n<0 ? 0:n>=65536 ? 255:(uint8_t)(n/256);
}

static void pixel(uint8_t *out,int r,int g,int b,unsigned sum[3])
{
    out[0]=component(r);
    out[1]=component(g);
    out[2]=component(b);
    out[3]=255;
    for(int k=0;k<3;k++) sum[k]+=out[k];
}

bool ow_video_frame(FILE *f,struct ow_video v,uint8_t *planes,uint8_t *rgba,uint8_t rgb[3])
{
    char line[1024];
    if(!dimensions(v) || !fgets(line,sizeof line,f) || !strchr(line,'\n') ||
       strncmp(line,"FRAME",5) || !strchr(" \r\n",line[5])) return false;
    unsigned n=v.width*v.height, sum[3]={0};
    if(fread(planes,1,n+n/2,f)!=n+n/2) return false;
    for(unsigned y=0;y<v.height;y++){
        for(unsigned x=0;x<v.width;x++){
            unsigned i=y*v.width+x, j=n+(y/2)*(v.width/2)+x/2;
            int l=298*(planes[i]-16)+128, u=planes[j]-128, r=planes[j+n/4]-128;
            pixel(rgba+4*i,l+409*r,l-100*u-208*r,l+516*u,sum);
        }
    }
    for(int k=0;k<3;k++) rgb[k]=(uint8_t)(sum[k]/n);
    return true;
}

/* A sunset over scrolling ridges and reflected bands of light. */
void ow_video_render_fallback_rgba(uint8_t *rgba,unsigned frame,uint8_t rgb[3])
{
    unsigned sum[3]={0};
    float t=frame*.025f;
    int sun=320+(int)(175*sinf(t*.31f));
    for(int x=0;x<640;x++){
        int ridge=193+(int)(26*sinf(x*.026f+t)+12*cosf(x*.053f+t*2));
        for(int y=0;y<360;y++){
            int d=(x-sun)*(x-sun)+(y-144)*(y-144);
            int r=69+y,g=42+y/2,b=154+y/5;
            if(d<3600){ r=255; g=227; b=141; }
            if(y>ridge){ r=63; g=37; b=109; }
            if(y>232){
                int glint=abs(x-sun)<(y-180)/2 && (y+frame/2)%9<4;
                r=glint ? 249:24; g=glint ? 152:73; b=142;
            }
            pixel(rgba+4*(640*y+x),r*256,g*256,b*256,sum);
        }
    }
    for(int k=0;k<3;k++) rgb[k]=(uint8_t)(sum[k]/(640*360));
}

static uint64_t ow_fnv_u32(uint64_t h, uint32_t v)
{
    for (unsigned s = 0; s < 32; s += 8)
        h = (h ^ ((v >> s) & 0xffu)) * UINT64_C(0x100000001b3);
    return h;
}

static uint64_t ow_fnv_f32(uint64_t h, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return ow_fnv_u32(h, bits);
}

uint64_t ow_world_digest(const struct ow_world *w)
{
    if (!w) return 0;
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    const float vals[] = {
        w->x, w->y, w->z, w->yaw, w->orbit, w->tilt,
        w->eye_x, w->eye_y, w->eye_z, w->arm_length, w->tv_gain
    };
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); ++i)
        h = ow_fnv_f32(h, vals[i]);
    h = ow_fnv_u32(h, w->in_house ? 1u : 0u);
    h = ow_fnv_u32(h, ((uint32_t)w->tv_bounce_rgb[0] << 16) |
                      ((uint32_t)w->tv_bounce_rgb[1] << 8) |
                      (uint32_t)w->tv_bounce_rgb[2]);
    return h;
}
