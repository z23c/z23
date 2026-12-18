/* SPDX-License-Identifier: Apache-2.0 */
#include "zaco_internal.h"

static bool inside(zaco_point p, zaco_point d)
{
    return p.x > 0 && p.x < d.x && p.y > 0 && p.y < d.y &&
           p.z > 0 && p.z < d.z;
}

static zaco_point mirror(zaco_point p, zaco_point d, unsigned face)
{
    double *coord[] = {&p.x, &p.y, &p.z};
    double size[] = {d.x, d.y, d.z};
    unsigned k = face / 2;
    *coord[k] = (face % 2 ? 2 * size[k] : 0) - *coord[k];
    return p;
}

static void insert(zaco_response *out, zaco_tap tap)
{
    size_t i = out->count++;
    while (i && out->taps[i - 1].delay_s > tap.delay_s) {
        out->taps[i] = out->taps[i - 1];
        --i;
    }
    out->taps[i] = tap;
}

static void emit(const zaco_room *r, zaco_point image, zaco_point listener,
                 unsigned first, unsigned second, zaco_response *out)
{
    double x = image.x - listener.x, y = image.y - listener.y;
    double z = image.z - listener.z;
    double distance = zaco_distance(image, listener);
    zaco_tap t = {.image = image, .delay_s = distance / ZACO_SPEED,
                  .azimuth_rad = x == 0 && y == 0 ? 0 : atan2(y, x),
                  .elevation_rad = atan2(z, hypot(x, y)),
                  .order = (first < ZACO_FACES) + (second < ZACO_FACES)};
    for (size_t i = 0; i < ZACO_BANDS; ++i) {
        double g = 1 / distance;
        if (first < ZACO_FACES) g *= 1 - r->face[first].band[i];
        if (second < ZACO_FACES) g *= 1 - r->face[second].band[i];
        t.gain_4band[i] = g;
    }
    insert(out, t);
}

bool zaco_reflections(const zaco_room *r, zaco_point source, zaco_point listener,
                      unsigned order, zaco_response *out)
{
    if (!zaco_disjoint(r, sizeof *r, out, sizeof *out) || !zaco_valid_room(r) ||
        order > 2 || !inside(source, r->size) || !inside(listener, r->size) ||
        zaco_distance(source, listener) < 1e-9) return false;
    zaco_response result = {0};
    emit(r, source, listener, ZACO_FACES, ZACO_FACES, &result);
    for (unsigned i = 0; order && i < ZACO_FACES; ++i) {
        zaco_point p = mirror(source, r->size, i);
        emit(r, p, listener, i, ZACO_FACES, &result);
        if (order < 2) continue;
        for (unsigned j = 0; j < ZACO_FACES; ++j) {
            /* Perpendicular mirrors commute. Opposite mirrors do not. */
            if (i == j || j / 2 < i / 2) continue;
            emit(r, mirror(p, r->size, j), listener, i, j, &result);
        }
    }
    if (order && result.taps[1].delay_s <= result.taps[0].delay_s) return false;
    *out = result;
    return true;
}
