/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zphotometry/zphotometry.h"
#include <math.h>

#define PI ZPHOTOMETRY_PI

static bool valid(double x)
{
    return isfinite(x) && x >= 0;
}

static double result(double x)
{
    return valid(x) ? x : NAN;
}

double zphotometry_cone_sr(double width)
{
    if (!(width > 0 && width <= 2 * PI)) return NAN;
    double s = sin(width / 4);
    double sr = 4 * PI * s * s;
    return sr > 0 ? sr : NAN;
}

double zphotometry_cd(double lm, double sr)
{
    return valid(lm) && sr > 0 && sr <= 4 * PI ? result(lm / sr) : NAN;
}

double zphotometry_lm(double cd, double sr)
{
    return valid(cd) && sr > 0 && sr <= 4 * PI ? result(cd * sr) : NAN;
}

double zphotometry_directional_lux(double normal_lux, double incidence_cos)
{
    return valid(normal_lux) && incidence_cos >= 0 && incidence_cos <= 1
        ? normal_lux * incidence_cos : NAN;
}

double zphotometry_ray_lux(double cd, double distance, double incidence_cos)
{
    if (!isfinite(distance) || distance <= 0) return NAN;
    return result(zphotometry_directional_lux(cd, incidence_cos) / distance / distance);
}

double zphotometry_point_lux(double lm, double distance)
{
    return zphotometry_ray_lux(zphotometry_cd(lm, 4 * PI), distance, 1);
}

double zphotometry_received_lm(double lux, double area)
{
    return valid(lux) && valid(area) && area > 0 ? result(lux * area) : NAN;
}

double zphotometry_lux(double received_lm, double area)
{
    return valid(received_lm) && valid(area) && area > 0 ? result(received_lm / area) : NAN;
}

double zphotometry_nits(double lm, double area)
{
    return zphotometry_lux(lm / PI, area);
}

double zphotometry_area_lm(double nits, double area)
{
    return result(zphotometry_area_cd(nits, area, 1) * PI);
}

double zphotometry_area_cd(double nits, double area, double emission_cos)
{
    if (!valid(nits) || !valid(area) || area == 0) return NAN;
    if (!(emission_cos >= 0 && emission_cos <= 1)) return NAN;
    return result(nits * emission_cos * area);
}

static bool increasing(const double *a, size_t n)
{
    if (!a || !(a[0] >= 0)) return false;
    for (size_t i = 1; i < n; ++i)
        if (!(a[i] > a[i - 1])) return false;
    return true;
}

static bool web_valid(const zphotometry_web *w)
{
    if (!w || !w->cd || w->rows < 2 || w->cols < 1) return false;
    if (w->rows > ZPHOTOMETRY_AXIS_MAX || w->cols > ZPHOTOMETRY_AXIS_MAX) return false;
    if (w->capacity < w->rows * w->cols) return false;
    if (!increasing(w->theta, w->rows) || w->theta[w->rows - 1] > PI) return false;
    if (!increasing(w->phi, w->cols) || w->phi[w->cols - 1] >= 2 * PI) return false;
    return w->phi[0] == 0;
}

static size_t lower(const double *angles, size_t count, double value)
{
    size_t lo = 0, hi = count;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (angles[mid] <= value) lo = mid;
        else hi = mid;
    }
    return lo;
}

static double blend(double a, double b, double t)
{
    if (!valid(a) || !valid(b)) return NAN;
    return t == 1 ? b : a + (b - a) * t;
}

static double span(const zphotometry_web *w, size_t j)
{
    return (j + 1 == w->cols ? 2 * PI : w->phi[j + 1]) - w->phi[j];
}

double zphotometry_sample(const zphotometry_web *w, double theta, double phi)
{
    if (!web_valid(w) || !isfinite(phi) || !(theta >= 0 && theta <= PI)) return NAN;
    if (theta < w->theta[0] || theta > w->theta[w->rows - 1]) return 0;
    phi = fmod(phi, 2 * PI);
    if (phi < 0) phi += 2 * PI;
    size_t i = lower(w->theta, w->rows - 1, theta);
    size_t j = lower(w->phi, w->cols, phi);
    size_t k = (j + 1) % w->cols;
    double u = (theta - w->theta[i]) / (w->theta[i + 1] - w->theta[i]);
    double v = (phi - w->phi[j]) / span(w, j);
    const double *a = w->cd + i * w->cols;
    const double *b = a + w->cols;
    return blend(blend(a[j], a[k], v), blend(b[j], b[k], v), u);
}

/* Exact azimuthal mean of each piecewise linear ring. */
static double ring(const zphotometry_web *w, size_t i)
{
    const double *row = w->cd + i * w->cols;
    double mean = 0;
    for (size_t j = 0; j < w->cols; ++j) {
        double mid = blend(row[j], row[(j + 1) % w->cols], 0.5);
        mean += mid * (span(w, j) / (2 * PI));
    }
    return mean;
}

double zphotometry_flux(const zphotometry_web *w)
{
    if (!web_valid(w)) return NAN;
    double sum = 0, left = ring(w, 0);
    for (size_t i = 1; i < w->rows; ++i) {
        double right = ring(w, i);
        double h = (w->theta[i] - w->theta[i - 1]) / 2;
        double m = w->theta[i - 1] + h;
        /* Integrate the constant and slope terms about the cell midpoint.
           The series avoids cancellation in the first moment near zero. */
        double h2 = h * h;
        double moment = h < 0.01 ? h2 * (1.0 / 3 - h2 * (1.0 / 30 - h2 / 840))
                                 : sin(h) / h - cos(h);
        double base = sin(m) * sin(h);
        double tilt = cos(m) * moment;
        sum += left * (base - tilt) + right * (base + tilt);
        left = right;
    }
    return result(sum * (2 * PI));
}

bool zphotometry_camera(double f_number, double seconds, double iso, double q,
                        zphotometry_exposure *out)
{
    if (!out || !(q > 0 && q <= 1)) return false;
    if (!valid(f_number) || !valid(seconds) || !valid(iso)) return false;
    if (f_number == 0 || seconds == 0 || iso == 0) return false;
    double ev = 2 * log2(f_number) - log2(seconds) - log2(iso) + log2(100);
    double peak = exp2(ev + log2(0.78) - log2(q));
    if (!isfinite(peak) || peak <= 0 || !isfinite(1 / peak)) return false;
    *out = (zphotometry_exposure){ev, peak, 1 / peak};
    return true;
}

static double warm_y(double x, double kelvin)
{
    if (kelvin <= 2222)
        return ((-1.1063814 * x - 1.34811020) * x + 2.18555832) * x - 0.20219683;
    return ((-0.9549476 * x - 1.37418593) * x + 2.09137015) * x - 0.16748867;
}

bool zphotometry_cct(double kelvin, zphotometry_rgb *out)
{
    if (!out || !(kelvin >= 1667 && kelvin <= 25000)) return false;
    double t = 1000 / kelvin;
    double x, y;
    if (kelvin < 4000) {
        x = ((-0.2661239 * t - 0.2343589) * t + 0.8776956) * t + 0.179910;
        y = warm_y(x, kelvin);
    } else {
        x = kelvin <= 7000
            ? ((-4.607 * t + 2.9678) * t + 0.09911) * t + 0.244063
            : ((-2.0064 * t + 1.9018) * t + 0.24748) * t + 0.23704;
        y = -3 * x * x + 2.87 * x - 0.275;
    }
    double X = x / y, Z = (1 - x - y) / y;
    *out = (zphotometry_rgb){
        3.2409699419045226 * X - 1.537383177570094 - 0.4986107602930034 * Z,
        -0.9692436362808796 * X + 1.8759675015077202 + 0.0415550574071756 * Z,
        0.0556300796969937 * X - 0.2039769588889765 + 1.0569715142428786 * Z
    };
    return true;
}
