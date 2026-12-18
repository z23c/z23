#ifndef ZRESTIRGI_H
#define ZRESTIRGI_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zgi_vec;
typedef struct {
    zgi_vec point, normal;
    double radiance;
} zgi_sample;

typedef struct {
    zgi_sample y;
    double w_sum, p_hat, W;
    uint64_t M;
} zgi_reservoir;

typedef struct {
    const zgi_reservoir *source;
    double here, there;       /* Destination target at source, converse at destination */
    double J_source, J_base;  /* Source to destination at each respective sample */
    double u;
} zgi_pair;

typedef struct { double depth; zgi_vec normal; } zgi_surface;

bool zgi_update(zgi_reservoir *r, const zgi_sample *s, double target,
                double pdf, double u);
bool zgi_shift(zgi_vec q, zgi_vec r, zgi_sample y, double limit, double *J);
bool zgi_spatial(zgi_reservoir *dst, const zgi_reservoir *base,
                 const zgi_pair *pairs, size_t count);
bool zgi_temporal(zgi_reservoir *dst, const zgi_reservoir *base,
                  const zgi_pair *history, uint64_t M_max,
                  zgi_surface now, zgi_surface past,
                  double depth_tolerance, double min_cosine);

#endif
