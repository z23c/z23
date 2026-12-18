/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectral/zspectral.h"
#include <float.h>
#include <math.h>
#include <string.h>

static bool visible(double nm)
{
    return nm >= 380 && nm <= 780;
}

double zs_planck(double nm, double kelvin)
{
    if (!(nm >= 1 && nm <= 1e6) || !isfinite(kelvin) || kelvin <= 0) return NAN;
    const double h = 6.62607015e-34, c = 299792458, k = 1.380649e-23;
    double m = nm * 1e-9;
    double scale = 2 * h * c * c / (m * m * m * m * m);
    if (kelvin < .01) return 0;
    double x = (h * c / (m * k)) / kelvin;
    if (x > 700) return exp(log(scale) - x);
    double den = expm1(x);
    if (den < scale / DBL_MAX) return NAN;
    return scale / den;
}

double zs_sellmeier(double nm, zs_material glass)
{
    static const double b[][3] = {
        {1.03961212, .231792344, 1.01046945},
        {1.34533359, .209073176, .937357162},
        {.3306, 4.3356, 0}
    };
    static const double c[][3] = {
        {.00600069867, .0200179144, 103.560653},
        {.00997743871, .0470450767, 111.886764},
        {.175 * .175, .106 * .106, 0}
    };
    if (!visible(nm) || (unsigned)glass > ZS_DIAMOND) return NAN;
    double l2 = nm * nm * 1e-6;
    double n2 = 1;
    for (int i = 0; i < 3; ++i)
        n2 += b[glass][i] * l2 / (l2 - c[glass][i]);
    return sqrt(n2);
}

double zs_cauchy(double nm, zs_material glass)
{
    static const double fit[][3] = {
        {1.50395669164, .004522252244, -.000035129086},
        {1.59613463682, .007608293609, .000216787665},
        {2.38051232112, .012230869245, .000183595367}
    };
    if (!visible(nm) || (unsigned)glass > ZS_DIAMOND) return NAN;
    const double *a = fit[glass];
    double x = 1e6 / (nm * nm);
    return a[0] + x * (a[1] + x * a[2]);
}

/* Optical admittances for one polarization. Evaluate the squared modulus
 * as a sum of squares to retain the null of a matched coating. */
static double airy(double a, double b, double c, double s, double t)
{
    double r = (a - b) / (a + b);
    double q = (b - c) / (b + c);
    double x = (r + q) * t, y = (r - q) * s;
    double u = (1 + r * q) * t, v = (1 - r * q) * s;
    return fmin(1, (x * x + y * y) / (u * u + v * v));
}

static double normal_component(double index, double cosine)
{
    if (index == 1) return cosine;
    return sqrt((index - 1) * (index + 1) + cosine * cosine);
}

double zs_film(double nm, double thickness, double film, double substrate, double cosine)
{
    if (!visible(nm) || !(thickness >= 0 && thickness <= 1e9) ||
        !(film >= 1 && film <= 100) || !(substrate >= 1 && substrate <= 100) ||
        !(cosine >= 0 && cosine <= 1)) return NAN;
    if (thickness == 0) film = 1;
    if (film == 1 && substrate == 1) return 0;
    if (cosine == 0) return 1;
    double b = normal_component(film, cosine);
    double c = normal_component(substrate, cosine);
    double phase = 6.2831853071795864769 * (thickness / nm) * b;
    double s = sin(phase), t = cos(phase);
    double rs = airy(cosine, b, c, s, t);
    double rp = airy(cosine, b / (film * film), c / (substrate * substrate), s, t);
    return (rs + rp) / 2;
}

static double lobe(double nm, double center, double left, double right)
{
    double x = (nm - center) * (nm < center ? left : right);
    return exp(-.5 * x * x);
}

bool zs_cie(double nm, double xyz[3])
{
    if (!xyz || !visible(nm)) return false;
    xyz[0] = .362 * lobe(nm, 442, .0624, .0374)
           + 1.056 * lobe(nm, 599.8, .0264, .0323)
           - .065 * lobe(nm, 501.1, .0490, .0382);
    xyz[1] = .821 * lobe(nm, 568.8, .0213, .0247)
           + .286 * lobe(nm, 530.9, .0613, .0322);
    xyz[2] = 1.217 * lobe(nm, 437, .0845, .0278)
           + .681 * lobe(nm, 459, .0385, .0725);
    return true;
}

static const double to_xyz[][3][3] = {
    [ZS_SRGB] = {
        {.4123907992659595, .357584339383878, .1804807884018343},
        {.2126390058715104, .715168678767756, .0721923153607337},
        {.0193308187155919, .119194779794626, .9505321522496606}},
    [ZS_REC2020] = {
        {.6369580483012914, .1446169035862083, .1688809751641721},
        {.2627002120112671, .6779980715188708, .059301716469862},
        {0, .0280726930490874, 1.060985057710791}}
};

static const double from_xyz[][3][3] = {
    [ZS_SRGB] = {
        {3.2409699419045226, -1.537383177570094, -.4986107602930034},
        {-.9692436362808796, 1.8759675015077202, .0415550574071756},
        {.0556300796969937, -.2039769588889765, 1.0569715142428786}},
    [ZS_REC2020] = {
        {1.716651187971268, -.355670783776392, -.25336628137366},
        {-.666684351832489, 1.616481236634939, .0157685458139111},
        {.017639857445311, -.042770613257809, .942103121235474}}
};

static void multiply(const double m[3][3], const double in[3], double out[3])
{
    for (int i = 0; i < 3; ++i)
        out[i] = m[i][0] * in[0] + m[i][1] * in[1] + m[i][2] * in[2];
}

bool zs_convert(zs_space from, zs_space to, const double input[3], double output[3])
{
    if (!input || !output || (unsigned)from > ZS_REC2020 || (unsigned)to > ZS_REC2020)
        return false;
    for (int i = 0; i < 3; ++i)
        if (!(fabs(input[i]) <= DBL_MAX / 32)) return false;
    double xyz[3], result[3];
    if (from == ZS_XYZ || from == to) memcpy(xyz, input, sizeof xyz);
    else multiply(to_xyz[from], input, xyz);
    if (to == ZS_XYZ || from == to) memcpy(result, xyz, sizeof result);
    else multiply(from_xyz[to], xyz, result);
    memcpy(output, result, sizeof result);
    return true;
}
