/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Incremental two-dimensional linear programs over velocity half-planes. */
#include "orca_lp.h"

#include <math.h>

#define ZNAVI_EPSILON 1.0e-9

struct znavi_objective {
    struct znav_vec2 value; /* target velocity, or a unit direction */
    double speed;
    bool directional;
};

static double znavi_det(struct znav_vec2 a, struct znav_vec2 b)
{
    return a.x * b.y - a.y * b.x;
}

static double znavi_dot(struct znav_vec2 a, struct znav_vec2 b)
{
    return a.x * b.x + a.y * b.y;
}

/* Positive when velocity is on the forbidden side. */
static double znavi_excess(const struct znavi_line *line,
                           struct znav_vec2 velocity)
{
    struct znav_vec2 offset = {line->point.x - velocity.x,
                               line->point.y - velocity.y};
    return znavi_det(line->direction, offset);
}

bool znavi_orca_violates(const struct znavi_line *lines, size_t count,
                         struct znav_vec2 velocity)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (znavi_excess(&lines[i], velocity) > ZNAVI_EPSILON)
            return true;
    }
    return false;
}

/* Parameter range of line `at` inside the disc and all earlier lines. */
static bool znavi_clip(const struct znavi_line *lines, size_t at, double speed,
                       double *low, double *high)
{
    const struct znavi_line *line = &lines[at];
    double along = znavi_dot(line->point, line->direction);
    double disc = along * along + speed * speed -
                  znavi_dot(line->point, line->point);
    size_t i;
    if (disc < 0.0)
        return false;
    *low = -along - sqrt(disc);
    *high = -along + sqrt(disc);
    for (i = 0; i < at; i++) {
        struct znav_vec2 offset = {line->point.x - lines[i].point.x,
                                   line->point.y - lines[i].point.y};
        double denominator = znavi_det(line->direction, lines[i].direction);
        double numerator = znavi_det(lines[i].direction, offset);
        double t;
        if (fabs(denominator) <= ZNAVI_EPSILON) {
            if (numerator < 0.0)
                return false;
            continue;
        }
        t = numerator / denominator;
        if (denominator >= 0.0)
            *high = t < *high ? t : *high;
        else
            *low = t > *low ? t : *low;
        if (*low > *high)
            return false;
    }
    return true;
}

static bool znavi_on_line(const struct znavi_line *lines, size_t at,
                          const struct znavi_objective *objective,
                          struct znav_vec2 *result)
{
    const struct znavi_line *line = &lines[at];
    double low;
    double high;
    double t;
    if (!znavi_clip(lines, at, objective->speed, &low, &high))
        return false;
    if (objective->directional) {
        t = znavi_dot(objective->value, line->direction) > 0.0 ? high : low;
    } else {
        struct znav_vec2 offset = {objective->value.x - line->point.x,
                                   objective->value.y - line->point.y};
        t = znavi_dot(line->direction, offset);
        t = t < low ? low : t > high ? high : t;
    }
    result->x = line->point.x + t * line->direction.x;
    result->y = line->point.y + t * line->direction.y;
    return true;
}

/* Returns count, or the index of the first line that could not be met. */
static size_t znavi_plane(const struct znavi_line *lines, size_t count,
                          const struct znavi_objective *objective,
                          struct znav_vec2 *result)
{
    double length = hypot(objective->value.x, objective->value.y);
    size_t i;
    *result = objective->value;
    if (objective->directional || length > objective->speed) {
        double scale = objective->speed /
                       (objective->directional ? 1.0 : length);
        result->x *= scale;
        result->y *= scale;
    }
    for (i = 0; i < count; i++) {
        struct znav_vec2 kept = *result;
        if (znavi_excess(&lines[i], *result) <= 0.0)
            continue;
        if (!znavi_on_line(lines, i, objective, result)) {
            *result = kept;
            return i;
        }
    }
    return count;
}

/* Bisectors of line `at` and each earlier relaxable line. */
static size_t znavi_project(const struct znavi_line *lines, size_t hard,
                            size_t at, struct znavi_line *out)
{
    size_t count;
    size_t j;
    for (count = 0; count < hard; count++)
        out[count] = lines[count];
    for (j = hard; j < at; j++) {
        struct znavi_line bisector;
        double determinant = znavi_det(lines[at].direction, lines[j].direction);
        double dx = lines[j].direction.x - lines[at].direction.x;
        double dy = lines[j].direction.y - lines[at].direction.y;
        double length = hypot(dx, dy);
        if (fabs(determinant) <= ZNAVI_EPSILON) {
            if (znavi_dot(lines[at].direction, lines[j].direction) > 0.0)
                continue;
            bisector.point.x = 0.5 * (lines[at].point.x + lines[j].point.x);
            bisector.point.y = 0.5 * (lines[at].point.y + lines[j].point.y);
        } else {
            struct znav_vec2 offset = {lines[at].point.x - lines[j].point.x,
                                       lines[at].point.y - lines[j].point.y};
            double t = znavi_det(lines[j].direction, offset) / determinant;
            bisector.point.x = lines[at].point.x + t * lines[at].direction.x;
            bisector.point.y = lines[at].point.y + t * lines[at].direction.y;
        }
        if (!(length > ZNAVI_EPSILON))
            continue;
        bisector.direction.x = dx / length;
        bisector.direction.y = dy / length;
        out[count++] = bisector;
    }
    return count;
}

static void znavi_relaxed(const struct znavi_line *lines, size_t count,
                          size_t hard, size_t begin, double speed,
                          struct znav_vec2 *result)
{
    double worst = 0.0;
    size_t i;
    for (i = begin; i < count; i++) {
        struct znavi_line projected[ZNAVI_ORCA_LINES];
        struct znavi_objective objective = {
            {-lines[i].direction.y, lines[i].direction.x}, speed, true};
        struct znav_vec2 kept = *result;
        size_t total;
        if (znavi_excess(&lines[i], *result) <= worst)
            continue;
        total = znavi_project(lines, hard, i, projected);
        if (znavi_plane(projected, total, &objective, result) < total)
            *result = kept;
        worst = znavi_excess(&lines[i], *result);
    }
}

struct znav_vec2 znavi_orca_solve(const struct znavi_line *lines, size_t count,
                                  size_t hard, double speed,
                                  struct znav_vec2 preferred)
{
    struct znavi_objective objective = {preferred, speed, false};
    struct znav_vec2 result;
    size_t failed = znavi_plane(lines, count, &objective, &result);
    if (failed < count)
        znavi_relaxed(lines, count, hard, failed, speed, &result);
    return result;
}
