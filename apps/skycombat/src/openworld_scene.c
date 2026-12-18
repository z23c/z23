/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_scene.h"

#include <math.h>
#include <rlgl.h>

static const Color ink={28,36,54,255}, wood={161,91,56,255}, cream={255,230,187,255};
static const Color jade={34,119,116,255}, brass={255,181,66,255}, skin={198,121,79,255};

static void box(float x,float y,float z,float a,float b,float c,Color color)
{
    DrawCube((Vector3){x,y,z},a,b,c,color);
}

static Color color_bytes(const uint8_t rgb[3])
{
    return (Color){rgb[0],rgb[1],rgb[2],255};
}

static uint8_t cloud_channel(uint8_t sun,uint8_t sky)
{
    unsigned value=72+sun/2+sky/4;
    return (uint8_t)(value>255 ? 255:value);
}

static void street(float x,int i)
{
    float z=i%2 ? 9:-10;
    box(x,1.7f,z,.09f,3.4f,.09f,ink);
    box(x,3.4f,z,.44f,.55f,.44f,cream);
    box(x,3.73f,z,.55f,.12f,.55f,ink);
    for(int side=-1;side<=1;side+=2){
        float row=14+side*17;
        box(x,2.5f,row,9,5,8,i%3 ? cream:jade);
        box(x,5.2f,row,9.6f,.45f,8.6f,wood);
        for(int j=-1;j<=1;j++){
            box(x+j*2.6f,2.9f,row-side*4.02f,1.55f,2,.1f,ink);
            box(x+j*2.6f,2.9f,row-side*4.09f,1.35f,1.78f,.06f,SKYBLUE);
            box(x+j*2.6f,2.9f,row-side*4.14f,.09f,1.8f,.04f,cream);
        }
        float tx=x+5.4f,tz=14+side*6.5f;
        box(tx,1.5f,tz,.36f,3,.36f,wood);
        DrawSphere((Vector3){tx,3.6f,tz},1.76f,(Color){40,126,80,255});
        DrawSphere((Vector3){tx+.4f,4.3f,tz},1.3f,(Color){103,170,73,255});
    }
}

void ow_scene_neighborhood(const struct ow_weather_rig *weather)
{
    uint8_t ground[3],road[3],sky[3],sun[3];
    ow_weather_ground_rgb(weather,ground);
    ow_weather_road_rgb(weather,road);
    ow_weather_sky_rgb(weather,sky);
    ow_weather_sun_rgb(weather,sun);
    Color cloud={cloud_channel(sun[0],sky[0]),cloud_channel(sun[1],sky[1]),
                 cloud_channel(sun[2],sky[2]),255};
    box(0,-.09f,0,260,.14f,260,color_bytes(ground));
    box(0,-.04f,14,190,.08f,7,color_bytes(road));
    for(int i=-1;i<=1;i+=2) box(0,0,14+i*4.5f,190,.06f,2,LIGHTGRAY);
    box(0,0,7.25f,2.3f,.04f,2.5f,cream);
    for(int i=-7;i<=7;i++){
        float x=12*i;
        box(x,.01f,14,5,.02f,.13f,cream);
        if(i) street(x,i);
        DrawSphere((Vector3){x,14+i%3,-32},3,cloud);
        DrawSphere((Vector3){x+3,13+i%3,-32},2,cloud);
    }
}

void ow_scene_house(const struct ow_world *w)
{
    for(int i=0;i<OW_WALLS;i++){
        struct ow_box b=ow_walls[i];
        box((b.x0+b.x1)/2,2.1f,(b.z0+b.z1)/2,b.x1-b.x0,4.2f,b.z1-b.z0,
            i==0 ? (Color){48,67,83,255}:i<3 ? (Color){221,199,168,255}:cream);
    }
    box(0,4.15f,0,12,.1f,12,cream);
    box(0,4.23f,0,12.6f,.16f,12.6f,ink);
    for(int i=-1;i<=1;i+=2){
        box(1.17f*i,2.1f,6.04f,.14f,4.2f,.12f,wood);
        box(3.5f*i,2.2f,6.02f,2.9f,1.9f,.06f,ink);
        for(int j=-1;j<=1;j+=2)
            box(3.5f*i+.69f*j,2.2f,6.07f,1.29f,1.72f,.05f,SKYBLUE);
        box(3.5f*i,1.24f,6.14f,3.1f,.13f,.35f,wood);
        box(i*4.7f,1.8f,-5.62f,.18f,3.6f,.2f,brass);
    }
    for(int i=0;i<24;i++)
        box(i*.5f-5.75f,0,0,.5f,.035f,12,i%2 ? wood:(Color){173,103,62,255});
    box(0,.03f,-1,6,.025f,5,jade);
    box(0,.05f,-1,5.7f,.02f,4.7f,(Color){51,76,93,255});
    box(-2,.4f,1.45f,3.2f,.62f,1.1f,jade);
    box(-2,.94f,1.95f,3.2f,.72f,.32f,jade);
    for(int i=-1;i<=1;i+=2){
        box(-2+i*1.48f,.75f,1.45f,.3f,.5f,1.1f,jade);
        box(-2+i*.94f,.96f,1.54f,.6f,.58f,.26f,brass);
        box(-2+i*.76f,.27f,-.5f,.12f,.54f,.76f,ink);
    }
    box(-2,.56f,-.5f,2,.12f,1,cream);
    box(0,1.9f,-5.77f,3.4f,2,.03f,ink);
    box(0,.43f,-5.33f,4.3f,.58f,.75f,wood);
    box(0,.75f,-5.33f,4.4f,.075f,.8f,cream);
    for(int i=-1;i<=1;i++){
        box(1.4f*i,.43f,-4.94f,1.31f,.47f,.04f,ink);
        box(1.4f*i,.56f,-4.91f,.43f,.035f,.03f,brass);
    }
    for(int i=-1;i<=1;i+=2){
        box(i*3.9f,.32f,-4.9f,.65f,.64f,.65f,cream);
        box(i*3.9f,1,-4.9f,.1f,1.25f,.1f,wood);
        for(int j=0;j<5;j++)
            DrawSphere((Vector3){i*3.9f+.32f*sinf(j*2.5f),1.1f+j*.24f,-4.9f},.39f,
                j%2 ? jade:(Color){85,153,97,255});
        box(i*5.76f,.13f,0,.08f,.26f,11.6f,cream);
        box(i*5.76f,3.93f,0,.08f,.19f,11.6f,wood);
    }
    box(0,3.93f,-5.75f,11.6f,.19f,.1f,wood);
    box(0,.13f,-5.75f,11.6f,.26f,.1f,cream);
    const uint8_t *c=w->tv_bounce_rgb;
    for(int i=0;i<5;i++)
        box(0,1.9f,-5.79f+i*.002f,4.4f-i*.19f,3-i*.19f,.012f,(Color){c[0],c[1],c[2],24});
    for(int i=0;i<12;i++)
        box(0,.075f,-5.42f+i*.28f,3+i*.15f,.01f,.28f,(Color){c[0],c[1],c[2],(unsigned char)((115-i*9)*(.68f+w->tv_gain))});
}

void ow_scene_screen(Texture2D tex)
{
    rlSetTexture(tex.id);
    rlBegin(RL_QUADS);
    rlColor4ub(255,255,255,255);
    rlTexCoord2f(0,1); rlVertex3f(-1.6f,1,-5.75f);
    rlTexCoord2f(1,1); rlVertex3f(1.6f,1,-5.75f);
    rlTexCoord2f(1,0); rlVertex3f(1.6f,2.8f,-5.75f);
    rlTexCoord2f(0,0); rlVertex3f(-1.6f,2.8f,-5.75f);
    rlEnd();
    rlSetTexture(0);
}

static void joint(float x,float y,float pitch)
{
    rlPushMatrix();
    rlTranslatef(x,y,0);
    rlRotatef(pitch*RAD2DEG,1,0,0);
}

static void leg(const struct ow_man_pose *p,int i)
{
    joint(i ? .115f:-.115f,0,p->thigh[i]);
    box(0,-.2f,0,.19f,.44f,.22f,ink);
    joint(0,-.4f,-p->knee[i]);
    DrawSphere((Vector3){0},.111f,ink);
    box(0,-.18f,0,.165f,.39f,.19f,ink);
    rlTranslatef(0,-.39f,0);
    rlRotatef((p->knee[i]-p->thigh[i])*RAD2DEG,1,0,0);
    box(0,0,-.045f,.19f,.14f,.31f,cream);
    box(0,-.06f,-.045f,.2f,.04f,.32f,wood);
    rlPopMatrix();
    rlPopMatrix();
}

static void sleeve(const struct ow_man_pose *p,int i)
{
    joint(i ? .31f:-.31f,.46f,p->arm[i]);
    DrawSphere((Vector3){0},.113f,jade);
    box(0,-.14f,0,.18f,.34f,.21f,jade);
    joint(0,-.3f,p->forearm[i]);
    box(0,-.13f,0,.16f,.32f,.17f,jade);
    box(0,-.26f,0,.17f,.065f,.18f,brass);
    DrawSphere((Vector3){0,-.36f,0},.1f,skin);
    rlPopMatrix();
    rlPopMatrix();
}

static void face(const struct ow_man_pose *p)
{
    rlPushMatrix();
    rlTranslatef(0,.78f,0);
    rlRotatef(-p->head_yaw*RAD2DEG,0,1,0);
    rlRotatef((p->head_pitch+p->lean)*RAD2DEG,1,0,0);
    box(0,0,0,.325f,.37f,.31f,skin);
    box(0,.17f,0,.35f,.12f,.34f,ink);
    box(0,.055f,.125f,.35f,.23f,.1f,ink);
    box(0,-.045f,-.17f,.05f,.06f,.05f,skin);
    box(0,-.11f,-.16f,.075f,.016f,.02f,ink);
    for(int s=-1;s<=1;s+=2){
        box(s*.076f,.012f,-.16f,.034f,.052f-.045f*p->blink,.02f,ink);
        box(s*.076f,.064f+.03f*p->brow,-.16f,.07f,.018f,.02f,ink);
        box(s*.045f,-.11f+.018f*p->smile,-.16f,.03f,.023f,.02f,ink);
    }
    rlPopMatrix();
}

void ow_scene_man(const struct ow_world *w)
{
    const struct ow_man_pose *p=&w->pose;
    rlPushMatrix();
    rlTranslatef(w->x,w->y+.89f-.36f*w->crouch,w->z);
    rlRotatef(-w->yaw*RAD2DEG,0,1,0);
    box(0,0,0,.44f,.2f,.27f,ink);
    leg(p,0);
    leg(p,1);
    joint(0,0,-p->lean);
    box(0,.3f,0,.47f,.55f,.29f,jade);
    box(0,.3f,-.15f,.045f,.55f,.02f,brass);
    box(0,.4f,.15f,.47f,.08f,.02f,brass);
    box(0,.59f,0,.17f,.18f,.16f,skin);
    sleeve(p,0);
    sleeve(p,1);
    face(p);
    rlPopMatrix();
    rlPopMatrix();
}

void ow_scene_shadows_and_sky(const struct ow_world *w,
                              const struct ow_weather_rig *weather,
                              enum sky_gpu_quality_tier tier)
{
    if(tier<=SKY_QUALITY_MEDIUM){
        float lift=fmaxf(.25f,1-w->y*.45f);
        DrawCylinder((Vector3){w->x,.025f,w->z},.42f*lift,.42f*lift,.01f,12,
                     (Color){18,24,36,(unsigned char)(110*lift)});
        for(int i=-7;i<=7;i++){
            if(!i) continue;
            for(int side=-1;side<=1;side+=2){
                float tx=12*i+5.4f,tz=14+side*6.5f;
                DrawCylinder((Vector3){tx,.02f,tz},1.55f,1.55f,.01f,10,
                             (Color){18,28,24,72});
            }
        }
    }
    if(tier<=SKY_QUALITY_HIGH && weather->env.state.sky.sun.y>0){
        const zwx_vec3 sun=weather->env.state.sky.sun;
        Vector3 at={w->x+90*sun.x,w->y+90*sun.y,w->z+90*sun.z};
        uint8_t rgb[3];
        ow_weather_sun_rgb(weather,rgb);
        Color color=color_bytes(rgb);
        DrawSphere(at,4.5f,color);
        color.a=(unsigned char)(64*weather->point.cloud_transmission);
        DrawSphere(at,7.2f,color);
    }
}

static float random01(unsigned i)
{
    uint32_t x=i*UINT32_C(0x9e3779b9)+UINT32_C(0x85ebca6b);
    x^=x>>16; x*=UINT32_C(0x7feb352d); x^=x>>15;
    return (x&0xffffffu)/16777216.0f;
}

static float wrap(float value,float span)
{
    value=fmodf(value,span);
    return value<0 ? value+span:value;
}

void ow_scene_precipitation(const struct ow_world *w,
                            const struct ow_weather_rig *weather)
{
    double amount=weather->env.state.weather.precipitation;
    if(w->in_house || amount<=.05) return;
    bool snow=weather->env.state.weather.temp_c<=0;
    float wx=weather->point.wind_m_s.x,wz=weather->point.wind_m_s.z;
    Color drop=snow ? (Color){235,245,255,210}:(Color){165,205,235,150};
    drop.a=(unsigned char)fmin(240,70+170*amount);
    for(unsigned i=0;i<140;i++){
        float x=wrap(random01(i)*36+wx*w->time*.4f,36)-18;
        float z=wrap(random01(i+300)*36+wz*w->time*.4f,36)-18;
        float fall=snow ? 1.6f:11;
        float y=wrap(random01(i+600)*14-fall*w->time,14);
        Vector3 p={w->x+x,y,w->z+z};
        if(snow) DrawSphere(p,.035f+.035f*random01(i+900),drop);
        else DrawLine3D(p,(Vector3){p.x-wx*.035f,p.y+.65f,p.z-wz*.035f},drop);
    }
}

void ow_scene_fog(const struct ow_world *w,const struct ow_weather_rig *weather)
{
    if(w->in_house) return;
    double sigma=weather->point.fog.scattering+weather->point.fog.absorption;
    float opacity=(float)fmin(.72,1-exp(-35*sigma));
    if(opacity<.005f) return;
    uint8_t rgb[3];
    ow_weather_sky_rgb(weather,rgb);
    DrawRectangle(0,0,GetScreenWidth(),GetScreenHeight(),
                  (Color){rgb[0],rgb[1],rgb[2],(unsigned char)(255*opacity)});
}
