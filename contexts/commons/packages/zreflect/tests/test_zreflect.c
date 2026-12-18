// SPDX-License-Identifier: Apache-2.0
#include <zreflect/zreflect.h>
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void optics(void)
{
    double f;
    assert(zref_dielectric(1,1,1.5,&f) && fabs(f-.04) < 1e-14);
    assert(zref_dielectric(.5,1.5,1,&f) && f == 1);
    assert(zref_dielectric(0,1,1,&f) && f == 0);
    assert(zref_dielectric(.5,1,1.5,&f) && fabs(f-.08918671280221276) < 1e-13);
    assert(zref_conductor(1,2,3,&f) && fabs(f-10.0/18) < 1e-14);
    assert(zref_conductor(1,DBL_MAX,1,&f) && f == 1);
    assert(zref_conductor(1e-200,DBL_MAX,DBL_MAX,&f) && f == 1);
    assert(zref_conductor(1/DBL_MAX,DBL_MAX,DBL_MAX,&f) && fabs(f-.6) < 1e-14);
    assert(zref_metallic(1,.8,1,.3,&f) && f == .8);
    assert(zref_metallic(0,.8,0,.3,&f) && fabs(f-.7) < 1e-14);
    assert(!zref_dielectric(NAN,1,1,&f));
    assert(!zref_conductor(.5,1,INFINITY,&f));
    assert(!zref_metallic(.5,.5,.5,NAN,&f));
}

static void furnace(void)
{
    zref_pair table[26*17], pair;
    assert(zref_lut(17,26,1024,table,26*17));
    for (int i = 0; i < 26*17; ++i) {
        pair = table[i];
        assert(pair.scale >= 0 && pair.bias >= 0);
        assert(pair.scale+pair.bias <= 1+1e-12);
    }
    assert(fabs(pair.scale+pair.bias-(1-log(2))) < 1e-6);
    assert(zref_brdf(.5,0,256,&pair) && pair.bias == .03125);
    assert(zref_brdf(0,1e-100,256,&pair) && pair.scale+pair.bias <= 1);
    assert(!zref_lut(17,26,16,table,26*17-1));
    assert(!zref_brdf(.5,INFINITY,16,&pair));
    assert(!zref_brdf(.5,.5,0,&pair));
}

static const zref_probe room = {
    .axis = {{1,0,0},{0,1,0},{0,0,1}},
    .min = {-5,0,-5}, .max = {5,5,5}, .center = {1,2,-1}, .fade = 2
};

static void parallax(void)
{
    // Intersect camera -> virtual feature (5,-3,2) with the floor.
    for (int x = -4; x <= 4; ++x)
        for (int y = 1; y <= 4; ++y)
            for (int z = -4; z <= 4; ++z) {
                double t = (double)y/(y+3);
                zref_vec p = {x+t*(5-x),0,z+t*(2-z)}, hit;
                zref_vec reflected = {5-x,3+y,2-z};
                assert(zref_project(&room,p,reflected,&hit));
                assert(hypot(hypot(hit.x-4,hit.y-1),hit.z-3) < 1e-6);
            }
    zref_probe box = room;
    box.axis[0] = (zref_vec){0,0,1};
    box.axis[2] = (zref_vec){-1,0,0};
    box.max.x = 3;
    box.origin.z = 1;
    zref_vec p = {0,1,0}, ray = {0,0,DBL_TRUE_MIN}, hit;
    assert(zref_project(&box,p,ray,&hit) && hit.z == 5);
    assert(!zref_project(&box,p,ray,&box.center));
    assert(!zref_project(&box,p,(zref_vec){0},&hit));
    assert(!zref_project(&box,(zref_vec){NAN,0,0},ray,&hit));
    assert(!zref_project(&box,p,(zref_vec){0,INFINITY,1},&hit));
    box.min.x = 4;
    assert(!zref_project(&box,p,ray,&hit));
}

static void doorway(void)
{
    zref_probe rooms[] = {room,room};
    rooms[1].origin.x = 8;
    double previous = 0, w[2];
    for (int i = 0; i <= 200; ++i) {
        zref_vec p = {3+i*.01,2,0};
        assert(zref_weights(rooms,2,p,w,2));
        assert(fabs(w[0]+w[1]-1) < 1e-14);
        assert(w[1] >= previous && w[1]-previous < .008);
        previous = w[1];
    }
    assert(previous == 1);
    assert(!zref_weights(rooms,2,(zref_vec){4,2,0},&rooms[0].fade,2));
    assert(!zref_weights(rooms,2,(zref_vec){24,2,0},w,2));
    rooms[1].axis[0] = rooms[1].axis[1];
    assert(!zref_weights(rooms,2,(zref_vec){4,2,0},w,2));
}

static double variance(const zref_vec *v, int n)
{
    double sum = 0, squares = 0;
    for (int i = 0; i < n; ++i) {
        sum += v[i].x;
        squares += v[i].x*v[i].x;
    }
    return squares/n-(sum/n)*(sum/n);
}

static void environment(void)
{
    enum { side = 64, pixels = side*side, count = pixels+1024+256+64+16 };
    zref_vec map[pixels], result[count];
    double r[] = {0,.05,.3,.7,1};
    for (int i = 0; i < pixels; ++i) map[i] = (zref_vec){1,1,1};
    assert(zref_prefilter(map,side,r,5,256,result,count));
    for (int i = 0; i < count; ++i) {
        assert(fabs(result[i].x-1) <= 1e-5);
        assert(fabs(result[i].y-1) <= 1e-5);
        assert(fabs(result[i].z-1) <= 1e-5);
    }
    for (int i = 0; i < pixels; ++i)
        map[i].x = i%side < side/2 ? 12 : .25;
    assert(zref_prefilter(map,side,r,5,1024,result,count));
    assert(!memcmp(map,result,sizeof(map)));
    double last = INFINITY;
    int offset = pixels;
    for (int n = 1024; n >= 16; n /= 4) {
        double v = variance(result+offset,n);
        printf("variance %.9f\n",v);
        assert(v > 0 && v < last);
        last = v;
        offset += n;
    }
    assert(!zref_prefilter(map,side,r,1,1,map+1,pixels));
    assert(!zref_prefilter(map,side,r,5,1,result,count-1));
    r[4] = NAN;
    result[0].x = 99;
    assert(!zref_prefilter(map,side,r,5,1,result,count));
    assert(result[0].x == 99);
    map[0].x = INFINITY;
    assert(!zref_prefilter(map,side,r,1,1,result,count));
}

static double apply(const double row[4], double x, double y, double z)
{
    return row[0]*x+row[1]*y+row[2]*z+row[3];
}

static void mirror(void)
{
    zref_matrix m;
    assert(zref_mirror((zref_plane){{1,2,-2},-3},&m));
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j) {
            double x = 0;
            for (int k = 0; k < 4; ++k) x += m.m[i][k]*m.m[k][j];
            assert(fabs(x-(i == j)) < 1e-12);
        }
    double *a = m.m[0], *b = m.m[1], *c = m.m[2];
    double det = a[0]*(b[1]*c[2]-b[2]*c[1])-a[1]*(b[0]*c[2]-b[2]*c[0])
               + a[2]*(b[0]*c[1]-b[1]*c[0]);
    assert(fabs(det+1) < 1e-12);
    double d = apply(a,3,4,1)+2*apply(b,3,4,1)-2*apply(c,3,4,1)-3;
    assert(fabs(d+6) < 1e-12);
    assert(zref_mirror((zref_plane){{DBL_MAX,DBL_MAX,0},0},&m));
    assert(!zref_mirror((zref_plane){0},&m));
    assert(!zref_mirror((zref_plane){{NAN,0,1},0},&m));
}

static void clipping(void)
{
    zref_matrix p = {{{1,0,.1,0},{0,2,0,0},{0,0,-1.2,-2.2},{0,0,-1,0}}}, m;
    zref_plane plane = {{.2,.1,-1},-3};
    assert(zref_oblique(&p,plane,&m));
    for (int x = -1; x <= 1; ++x)
        for (int y = -1; y <= 1; ++y) {
            double z = .2*x+.1*y-3;
            assert(fabs(apply(m.m[2],x,y,z)+apply(m.m[3],x,y,z)) < 1e-12);
            assert(apply(m.m[2],x,y,z+.1) < z+.1);
            assert(apply(m.m[2],x,y,z-.1) > z-.1);
        }
    assert(!zref_oblique(&p,plane,&p));
    assert(!zref_oblique(&(zref_matrix){0},plane,&m));
    p.m[0][0] = INFINITY;
    assert(!zref_oblique(&p,plane,&m));
}

static void digest(void)
{
    uint8_t data[200] = {0}, a[32], b[32];
    const uint8_t expected[] = {
        0x2b,0x43,0x03,0x6c,0x22,0x9b,0xa5,0x12,0x99,0x5f,0x91,0xfd,0xb4,0x6f,0xcd,0x53,
        0x27,0xa4,0xdc,0x83,0x4d,0x86,0xd6,0xe0,0xf5,0x8a,0x08,0x05,0x33,0x46,0xdc,0x2e
    };
    assert(zref_digest(data,sizeof(data),a) && !memcmp(a,expected,32));
    assert(zref_digest(data,sizeof(data),b) && !memcmp(a,b,32));
    assert(!zref_digest(data,sizeof(data),data+1));
}

int main(void)
{
    optics();
    furnace();
    parallax();
    doorway();
    environment();
    mirror();
    clipping();
    digest();
    puts("zreflect OK");
    return 0;
}
