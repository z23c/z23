/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/aurora_display.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

enum {
    NIGHT = 0x071321, PANEL = 0x102538, TRACK = 0x25435a, WHITE = 0xf3fbff,
    DIM = 0xa7bfd3, CYAN = 0x69eeff, MINT = 0x7bffc4, GOLD = 0xffbc68,
    LILAC = 0xc2adff, ALERT = 0xff826b
};
typedef struct { unsigned char *data; int w, h; float scale; } canvas;

static void pixel(canvas c, int x, int y, unsigned rgb, float a)
{
    if (x < 0 || y < 0 || x >= c.w || y >= c.h || a <= 0) return;
    unsigned char *p = c.data + 4*(y*c.w+x);
    a = fminf(1, a);
    for (int i = 0; i < 3; ++i) {
        int v = (rgb >> (16-8*i)) & 255;
        p[i] = (unsigned char)(p[i] + a*(v-p[i]) + .5f);
    }
}

static void rect(canvas c, int x, int y, int w, int h, unsigned rgb)
{
    int scale = (int)c.scale;
    for (int j = y*scale; j < (y+h)*scale; ++j) {
        unsigned char *p = c.data + 4*(j*c.w+x*scale);
        for (int i = 0; i < w*scale; ++i) {
            *p++ = (unsigned char)(rgb >> 16);
            *p++ = (unsigned char)(rgb >> 8);
            *p++ = (unsigned char)rgb;
            *p++ = 255;
        }
    }
}

/* Signed distance to a round-ended stroke, with one physical pixel of falloff. */
static void line(canvas c, float x, float y, float u, float v, float radius, unsigned rgb)
{
    x *= c.scale; y *= c.scale; u *= c.scale; v *= c.scale;
    float dx = u-x, dy = v-y, r = radius*c.scale + .5f;
    float inv = 1/fmaxf(.00001f, dx*dx+dy*dy);
    int top = (int)(fminf(y,v)-r), bottom = (int)(fmaxf(y,v)+r);
    int left = (int)(fminf(x,u)-r), right = (int)(fmaxf(x,u)+r);
    for (int j = top; j <= bottom; ++j)
        for (int i = left; i <= right; ++i) {
            float a = i+.5f-x, b = j+.5f-y;
            float t = fminf(1, fmaxf(0, (a*dx+b*dy)*inv));
            a -= t*dx; b -= t*dy;
            pixel(c, i, j, rgb, r-sqrtf(a*a+b*b));
        }
}

/* Polylines on a 4 by 6 em grid. Spaces lift the pen. */
static const char *const paths[128] = {
    ['A']="060110304146 0343", ['B']="00063645443303 0030414233",
    ['C']="4130100105163645", ['D']="06003041453606", ['E']="40000646 0333",
    ['F']="400006 0333", ['G']="41301001051636454323", ['H']="0006 0343 4046",
    ['I']="0040 2026 0646", ['J']="004045361605", ['K']="0006 400346",
    ['L']="000646", ['M']="0600234046", ['N']="06004640", ['O']="103041453616050110",
    ['P']="06003041423303", ['Q']="103041453616050110 2446", ['R']="06003041423303 2346",
    ['S']="413010010213334445361605", ['T']="0040 2026", ['U']="000516364540",
    ['V']="002640", ['W']="0006234640", ['X']="0046 4006", ['Y']="002340 2326",
    ['Z']="00400646", ['0']="103041453616050110 0531", ['1']="022026 0646",
    ['2']="011030414243061646", ['3']="004023334445361605", ['4']="3036 300444",
    ['5']="40000313334445361605", ['6']="4030100105163645443303", ['7']="004016",
    ['8']="103041423313020110 1304051636454433", ['9']="43130201103041453616",
    ['/']="0640", ['-']="0343", ['_']="0646", ['.']="2626", [',']="2517",
    ['+']="0343 2125", ['%']="0640 0010120200 3444463634", [':']="2121 2525"
};

static void label(canvas c, float x, float y, float h, float width, unsigned color,
                  const char *text)
{
    if (!*text) return;
    float step = fminf(h/6, width/(6*strlen(text)));
    float radius = fmaxf(.57f, step*.51f);
    for (; *text; ++text, x += 6*step) {
        unsigned ch = (unsigned char)*text;
        if (ch >= 'a' && ch <= 'z') ch -= 32;
        const char *p = ch < 128 ? paths[ch] : NULL;
        if (!p) continue;
        float a = 0, b = 0;
        bool down = false;
        while (*p) {
            if (*p == ' ') { down = false; ++p; continue; }
            float u = x + (p[0]-'0'+.5f)*step, v = y + (p[1]-'0'+.5f)*step;
            if (down) line(c,a,b,u,v,radius,color);
            a = u; b = v; down = true;
            p += 2;
        }
    }
}

static void bar(canvas c, int x, int y, int w, int h, aurora_reading pct, unsigned color)
{
    rect(c,x,y,w,h,TRACK);
    if (pct.source) rect(c,x,y,(int)round(w*pct.value/100),h,color);
}

/* Illustrative simulation only. Longitude and latitude here are artwork. */
static void world(canvas c, int x, int y)
{
    static const unsigned char land[][2] = {
        {0,13},{16,6},{39,9},{48,4},{65,11},{57,19},{49,18},{53,25},{39,36},
        {35,45},{44,51},{32,46},{22,32},{17,19},{0,23},{255,0},
        {40,48},{56,50},{61,56},{74,60},{65,73},{54,87},{49,98},{47,74},{39,61},{255,0},
        {58,4},{84,0},{77,13},{65,20},{255,0},
        {86,35},{105,33},{115,43},{128,51},{120,62},{108,81},{100,81},{96,60},
        {82,52},{255,0},
        {86,31},{91,21},{99,19},{102,10},{110,8},{109,20},{121,12},{145,5},
        {171,9},{179,5},{207,14},{195,21},{192,30},{184,24},{178,37},{164,42},
        {166,55},{154,48},{149,37},{139,53},{130,37},{120,46},{111,31},{255,0},
        {165,70},{181,63},{186,57},{198,74},{193,88},{180,80},{165,83},{255,0},
        {147,53},{165,58},{182,54},{174,61},{157,62},{255,0}
    };
    for (int j = 0; j < 100*c.scale; ++j) {
        float row = (j+.5f)/c.scale;
        size_t first = 0;
        for (size_t i = 0; i < sizeof land/sizeof land[0]; ++i) {
            if (land[i][0] != 255) continue;
            float cross[32];
            int n = 0;
            for (size_t a = first, b = i-1; a < i; b = a++) {
                float ya = land[a][1], yb = land[b][1];
                if ((ya > row) == (yb > row)) continue;
                float u = land[a][0] + (row-ya)*(land[b][0]-land[a][0])/(yb-ya);
                int k = n++;
                while (k && cross[k-1] > u) { cross[k] = cross[k-1]; --k; }
                cross[k] = u;
            }
            for (int k = 0; k+1 < n; k += 2) {
                float l = (x+cross[k])*c.scale, r = (x+cross[k+1])*c.scale;
                for (int u = (int)l; u < r; ++u)
                    pixel(c,u,(int)(y*c.scale)+j,0x31667a,fminf(u+1,r)-fmaxf(u,l));
            }
            first = i+1;
        }
    }
    static const int ports[][2] = {{29,30},{57,66},{109,54},{169,34},{187,78}};
    for (int i = 0; i < 5; ++i) {
        float a = 98, b = 23;
        for (int k = 1; k <= 24; ++k) {
            float t = k/24.f, u = 98 + t*(ports[i][0]-98);
            float v = 23 + t*(ports[i][1]-23) - 64*t*(1-t);
            line(c,x+a,y+b,x+u,y+v,.65f,MINT);
            a = u; b = v;
        }
        line(c,x+a,y+b,x+a,y+b,2.2f,GOLD);
    }
    line(c,x+98,y+23,x+98,y+23,3,WHITE);
}

typedef struct {
    const aurora_snapshot *s;
    char v[AU_FIELD_COUNT][32];
    const char *sync;
} readings;

static void row(canvas c, int x, int y, int w, int h, const char *name, const char *value)
{
    label(c,x,y,h,w*.56f,DIM,name);
    label(c,x+w*3/5,y,h,w*.4f,WHITE,value);
}

static void hosts(canvas c, const readings *r, int x, int y, int w, int line_h)
{
    int h = line_h/3;
    for (int i = 0; i < r->s->fields[AU_TOTAL].value; ++i, y += line_h) {
        const aurora_host *host = &r->s->fleet[i];
        unsigned color = !host->online.source ? DIM : host->online.value ? MINT : ALERT;
        char cpu[32], value[40];
        aurora_format(host->cpu_pct,cpu);
        snprintf(value,sizeof value,"%s%s",cpu,host->cpu_pct.source ? "%" : "");
        label(c,x,y,h,w*.48f,WHITE,host->label);
        label(c,x+w/2,y,h,w*.18f,color,!host->online.source ? "N/A" :
              host->online.value ? "ON" : "OFF");
        label(c,x+w*7/10,y,h,w*.30f,DIM,host->cpu_pct.source ? value : "N/A");
        bar(c,x,y+h+5,w,line_h/8,host->cpu_pct,color);
    }
}

static void links(canvas c, const readings *r, int x, int y, int w)
{
    aurora_reading part = r->s->fields[AU_PEERS];
    if (part.source && part.value > 0) {
        part.value = 100*r->s->fields[AU_IN].value/part.value;
        rect(c,x,y,w,8,LILAC);
        rect(c,x,y,(int)round(w*part.value/100),8,MINT);
    } else rect(c,x,y,w,8,TRACK);
    label(c,x,y+17,12,w*.45f,MINT,"INBOUND");
    label(c,x+w/2,y+17,12,w*.5f,LILAC,"OUTBOUND");
    label(c,x,y+40,20,w*.45f,WHITE,r->v[AU_IN]);
    label(c,x+w/2,y+40,20,w*.5f,WHITE,r->v[AU_OUT]);
}

static void overview(canvas c, const readings *r)
{
    static const char *const titles[] = {"01 / ZCLASSIC","02 / PEER LINKS","03 / FLEET","04 / DEVELOPMENT"};
    static const unsigned colors[] = {CYAN,MINT,GOLD,LILAC};
    for (int i = 0; i < 4; ++i) {
        int x = 12+i*236;
        rect(c,x,51,228,237,PANEL);
        rect(c,x,51,228,3,colors[i]);
        label(c,x+10,66,13,208,colors[i],titles[i]);
    }
    label(c,22,108,26,208,WHITE,r->v[AU_HEIGHT]);
    label(c,22,148,11,208,DIM,"BLOCK HEIGHT");
    label(c,22,191,18,208,r->s->fields[AU_SYNCED].source &&
          r->s->fields[AU_SYNCED].value ? MINT : GOLD,r->sync);
    row(c,22,251,208,13,"TIP SEC",r->v[AU_TIP_SECONDS]);

    label(c,258,96,26,208,WHITE,r->v[AU_PEERS]);
    if (r->s->mode == AURORA_SIMULATION) world(c,258,135);
    else {
        links(c,r,258,142,208);
        row(c,258,221,208,12,"RX MIB/S",r->v[AU_RX_MIBPS]);
    }
    row(c,258,251,208,13,"P95 MS",r->v[AU_P95_MS]);

    char count[80];
    snprintf(count,sizeof count,"%s / %s",r->v[AU_ONLINE],r->v[AU_TOTAL]);
    label(c,494,96,24,132,WHITE,count);
    label(c,630,105,11,72,DIM,"ONLINE");
    hosts(c,r,494,139,208,36);

    label(c,730,96,28,208,WHITE,r->v[AU_LANDED]);
    label(c,730,137,11,208,DIM,"LANDED TODAY");
    row(c,730,171,208,13,"CI JOBS",r->v[AU_CI]);
    row(c,730,202,208,13,"REVIEWS",r->v[AU_WAITING]);
    row(c,730,233,208,13,"PASS %",r->v[AU_PASS_PCT]);
    bar(c,730,263,208,7,r->s->fields[AU_PASS_PCT],LILAC);
}

static void console_view(canvas c, const readings *r, enum aurora_channel ch)
{
    static const int main_field[] = {0,AU_HEIGHT,AU_PEERS,AU_RX_MIBPS,AU_ONLINE,AU_LANDED,AU_WAITING};
    static const char *const unit[] = {"","BLOCK HEIGHT","PEER CONNECTIONS","RECEIVE MIB/S",
                                       "HOSTS ONLINE","LANDED TODAY","AWAITING REVIEW"};
    rect(c,12,54,616,294,PANEL);
    label(c,34,76,15,572,DIM,unit[ch]);
    label(c,34,108,46,ch == AURORA_CH_FLEET ? 270 : 572,WHITE,r->v[main_field[ch]]);
    switch (ch) {
    case AURORA_CH_ZCLASSIC:
        label(c,34,205,29,572,CYAN,r->sync);
        row(c,34,286,572,22,"TIP AGE SEC",r->v[AU_TIP_SECONDS]);
        break;
    case AURORA_CH_NETWORK:
        links(c,r,34,194,572);
        row(c,34,291,572,22,"P95 MS",r->v[AU_P95_MS]);
        break;
    case AURORA_CH_TRAFFIC:
        row(c,34,210,572,22,"PEERS",r->v[AU_PEERS]);
        row(c,34,285,572,22,"P95 MS",r->v[AU_P95_MS]);
        break;
    case AURORA_CH_FLEET:
        row(c,327,130,268,16,"TOTAL",r->v[AU_TOTAL]);
        hosts(c,r,34,181,572,41);
        break;
    case AURORA_CH_DEVELOPMENT:
        row(c,34,210,572,22,"CI JOBS",r->v[AU_CI]);
        row(c,34,285,572,22,"REVIEWS",r->v[AU_WAITING]);
        break;
    case AURORA_CH_REVIEW:
        row(c,34,219,572,22,"FIRST PASS %",r->v[AU_PASS_PCT]);
        bar(c,34,292,572,15,r->s->fields[AU_PASS_PCT],LILAC);
        break;
    default: break;
    }
}

static bool dimensions(enum aurora_channel ch, int w, int h)
{
    if (ch == AURORA_CH_OVERVIEW)
        return (w == 960 && h == 300) || (w == 1920 && h == 600);
    return (unsigned)ch < AURORA_CHANNELS && w == 640 && h == 360;
}

static bool current(const aurora_texture *t, enum aurora_channel ch,
                    const aurora_snapshot *s, bool stale, const unsigned char *rgba, int w)
{
    return t->pixels == rgba && t->width == w && t->channel == ch &&
           t->last.generation == s->generation && t->stale == stale &&
           aurora_snapshot_equal(&t->last,s);
}

static void paint(canvas c, enum aurora_channel ch, const aurora_snapshot *s, aurora_status status)
{
    static const char *const titles[] = {"Z23 COMMAND CENTER","ZCLASSIC","PEER LINKS",
                                         "TRAFFIC","FLEET / CPU","DEVELOPMENT","REVIEW"};
    bool wall = ch == AURORA_CH_OVERVIEW;
    readings r = {.s=s};
    for (int i = 0; i < AU_FIELD_COUNT; ++i) aurora_format(s->fields[i], r.v[i]);
    r.sync = !s->fields[AU_SYNCED].source ? "UNAVAILABLE" :
             s->fields[AU_SYNCED].value ? "IN SYNC" : "SYNCING";
    rect(c,0,0,wall ? 960 : 640,wall ? 300 : 360,NIGHT);
    label(c,14,14,19,wall ? 650 : 390,WHITE,titles[ch]);
    int x = wall ? 732 : 412;
    rect(c,x,9,216,32,status.is_stale ? ALERT : s->mode == AURORA_SIMULATION ? GOLD : MINT);
    label(c,x+12,18,14,192,NIGHT,status.badge);
    if (wall) overview(c,&r);
    else console_view(c,&r,ch);
}

enum aurora_redraw aurora_display_render(aurora_texture *t, enum aurora_channel ch,
    const aurora_snapshot *s, int64_t now, unsigned char *rgba, size_t bytes, int w, int h)
{
    if (!t || !s || !s->mode || !rgba || !dimensions(ch,w,h) || bytes < (size_t)w*h*4)
        return AURORA_INVALID;
    aurora_status status = aurora_snapshot_status(s,now);
    if (current(t,ch,s,status.is_stale,rgba,w)) return AURORA_CACHED;
    paint((canvas){rgba,w,h,w == 1920 ? 2 : 1},ch,s,status);
    *t = (aurora_texture){rgba,w,h,ch,*s,status.is_stale};
    return AURORA_DRAWN;
}
