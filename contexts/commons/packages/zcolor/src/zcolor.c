/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zcolor/zcolor.h>
#include <math.h>

struct rgb64 { double r, g, b; };
struct lab64 { double l, a, b; };

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool normalized(struct zcol_rgb c)
{
    return unit(c.r) && unit(c.g) && unit(c.b);
}

static double clip(double x)
{
    return fmin(1, fmax(0, x));
}

static double decode(double x)
{
    return x <= 0.04045 ? x / 12.92 : pow((x + 0.055) / 1.055, 2.4);
}

static double encode(double x)
{
    return x <= 0.0031308 ? 12.92 * x : 1.055 * pow(x, 1.0 / 2.4) - 0.055;
}

static struct rgb64 linearize(struct zcol_rgb c)
{
    return (struct rgb64){decode(c.r), decode(c.g), decode(c.b)};
}

bool zcol_srgb_to_linear(struct zcol_rgb srgb, struct zcol_rgb *out_lin)
{
    if (!out_lin) return false;
    *out_lin = (struct zcol_rgb){0};
    if (!normalized(srgb)) return false;
    struct rgb64 c = linearize(srgb);
    *out_lin = (struct zcol_rgb){c.r, c.g, c.b};
    return true;
}

bool zcol_linear_to_srgb(struct zcol_rgb lin, struct zcol_rgb *out_srgb)
{
    if (!out_srgb) return false;
    *out_srgb = (struct zcol_rgb){0};
    if (!normalized(lin)) return false;
    *out_srgb = (struct zcol_rgb){encode(lin.r), encode(lin.g), encode(lin.b)};
    return true;
}

/* Björn Ottosson's linear sRGB to OKLab matrices. */
static struct lab64 forward(struct rgb64 c)
{
    double l = cbrt(0.4122214708*c.r + 0.5363325363*c.g + 0.0514459929*c.b);
    double m = cbrt(0.2119034982*c.r + 0.6806995451*c.g + 0.1073969566*c.b);
    double s = cbrt(0.0883024619*c.r + 0.2817188376*c.g + 0.6299787005*c.b);
    return (struct lab64){
        0.2104542553*l + 0.7936177850*m - 0.0040720468*s,
        1.9779984951*l - 2.4285922050*m + 0.4505937099*s,
        0.0259040371*l + 0.7827717662*m - 0.8086757660*s
    };
}

static double cube(double x)
{
    return x*x*x;
}

static struct rgb64 inverse(struct lab64 c)
{
    double l = cube(c.l + 0.3963377774*c.a + 0.2158037573*c.b);
    double m = cube(c.l - 0.1055613458*c.a - 0.0638541728*c.b);
    double s = cube(c.l - 0.0894841775*c.a - 1.2914855480*c.b);
    return (struct rgb64){
         4.0767416621*l - 3.3077115913*m + 0.2309699292*s,
        -1.2684380046*l + 2.6097574011*m - 0.3413193965*s,
        -0.0041960863*l - 0.7034186147*m + 1.7076147010*s
    };
}

bool zcol_linear_to_oklab(struct zcol_rgb lin, struct zcol_oklab *out_lab)
{
    if (!out_lab) return false;
    *out_lab = (struct zcol_oklab){0};
    if (!normalized(lin)) return false;
    struct lab64 c = forward((struct rgb64){lin.r, lin.g, lin.b});
    *out_lab = (struct zcol_oklab){c.l, c.a, c.b};
    return true;
}

static bool in_gamut(double x)
{
    /* Allow rounding of the float OKLab coordinates at gamut boundaries. */
    return x >= -1e-6 && x <= 1.000001;
}

bool zcol_oklab_to_linear(struct zcol_oklab lab, struct zcol_rgb *out_lin)
{
    if (!out_lin) return false;
    *out_lin = (struct zcol_rgb){0};
    if (!unit(lab.l) || !isfinite(lab.a) || !isfinite(lab.b)) return false;
    struct rgb64 c = inverse((struct lab64){lab.l, lab.a, lab.b});
    if (!in_gamut(c.r) || !in_gamut(c.g) || !in_gamut(c.b)) return false;
    *out_lin = (struct zcol_rgb){clip(c.r), clip(c.g), clip(c.b)};
    return true;
}

bool zcol_mix_oklab(struct zcol_rgb a_srgb, struct zcol_rgb b_srgb, float t,
                    struct zcol_rgb *out_srgb)
{
    if (!out_srgb) return false;
    *out_srgb = (struct zcol_rgb){0};
    if (!unit(t) || !normalized(a_srgb) || !normalized(b_srgb)) return false;
    if (t == 0 || t == 1) {
        *out_srgb = t == 0 ? a_srgb : b_srgb;
        return true;
    }
    struct lab64 a = forward(linearize(a_srgb));
    struct lab64 b = forward(linearize(b_srgb));
    struct rgb64 c = inverse((struct lab64){
        a.l + t*(b.l - a.l), a.a + t*(b.a - a.a), a.b + t*(b.b - a.b)
    });
    *out_srgb = (struct zcol_rgb){encode(clip(c.r)), encode(clip(c.g)), encode(clip(c.b))};
    return true;
}

static bool radiance(float x)
{
    return isfinite(x) && x >= 0;
}

static double tone(double x, enum zcol_tonemap mode)
{
    if (mode == ZCOL_TM_REINHARD) return x / (1 + x);
    if (mode == ZCOL_TM_CLAMP) return clip(x);
    return clip(x * (2.51*x + 0.03) / (x * (2.43*x + 0.59) + 0.14));
}

bool zcol_tonemap_hdr(struct zcol_rgb hdr_lin, float exposure, enum zcol_tonemap mode,
                      struct zcol_rgb *out_ldr_lin)
{
    if (!out_ldr_lin) return false;
    *out_ldr_lin = (struct zcol_rgb){0};
    if (!radiance(hdr_lin.r) || !radiance(hdr_lin.g) || !radiance(hdr_lin.b)) return false;
    if (!isfinite(exposure) || exposure <= 0) return false;
    if (mode != ZCOL_TM_REINHARD && mode != ZCOL_TM_ACES_FILMIC && mode != ZCOL_TM_CLAMP)
        return false;
    double scale = exposure;
    *out_ldr_lin = (struct zcol_rgb){
        tone(scale*hdr_lin.r, mode), tone(scale*hdr_lin.g, mode), tone(scale*hdr_lin.b, mode)
    };
    return true;
}

static double luminance(struct rgb64 c)
{
    return 0.2126*c.r + 0.7152*c.g + 0.0722*c.b;
}

bool zcol_wcag_contrast(struct zcol_rgb fg_srgb, struct zcol_rgb bg_srgb, float *out_ratio)
{
    if (!out_ratio) return false;
    *out_ratio = 0;
    if (!normalized(fg_srgb) || !normalized(bg_srgb)) return false;
    double a = luminance(linearize(fg_srgb));
    double b = luminance(linearize(bg_srgb));
    *out_ratio = (fmax(a, b) + 0.05) / (fmin(a, b) + 0.05);
    return true;
}
