/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBP_INTERNAL_H
#define ZBP_INTERNAL_H

#include <math.h>
#include <zbowlphys/zbowlphys.h>

typedef struct zcontract_vec3d vec;
typedef struct zcontract_quatd quat;
#define ZBP_PI 3.14159265358979323846
#define ZBP_RAD (ZBP_PI / 180.0)
#define ZBP_G 9.80665
#define ZBP_HALF_LANE (ZBP_LANE_WIDTH_M / 2.0)
#define ZBP_SURFACE 11u
#define ZBP_MAX_TICKS UINT64_C(480000000000)

struct zbp_output {
    struct zbp_event *events;
    size_t cap, count;
    double time;
};

static inline vec v(double x, double y, double z) { return (vec){x, y, z}; }
static inline vec add(vec a, vec b) { return v(a.x + b.x, a.y + b.y, a.z + b.z); }
static inline vec scale(vec a, double k) { return v(a.x * k, a.y * k, a.z * k); }
static inline vec sub(vec a, vec b) { return add(a, scale(b, -1)); }
static inline double dot(vec a, vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static inline vec cross(vec a, vec b)
{
    return v(a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x);
}
static inline double norm(vec a) { return sqrt(dot(a, a)); }
static inline double clamp(double x, double lo, double hi) { return fmin(hi, fmax(lo, x)); }
static inline bool range(double x, double lo, double hi) { return x >= lo && x <= hi; }
static inline vec unit_or(vec a, vec fallback)
{
    double length = norm(a);
    return length > 1e-12 ? scale(a, 1.0 / length) : fallback;
}
static inline vec rot(quat q, vec a)
{
    vec r = v(q.x, q.y, q.z);
    vec t = scale(cross(r, a), 2);
    return add(add(a, scale(t, q.w)), cross(r, t));
}
static inline vec unrot(quat q, vec a) { return rot((quat){q.w,-q.x,-q.y,-q.z}, a); }
static inline double board(double x) { return 20.0 - x / ZBP_BOARD_WIDTH_M; }

struct zbp_rigid {
    struct zbp_body *body;
    const double *inertia;
    double mass;
};

vec zbp_inertia(quat q, const double i[3], vec a);
vec zbp_inverse(quat q, const double i[3], vec a);
void zbp_rotate(struct zbp_body *body, const double inertia[3]);
vec zbp_contact_velocity(const struct zbp_body *body, vec arm);
void zbp_impulse(struct zbp_rigid a, vec arm, vec impulse);
double zbp_contact(struct zbp_rigid a, struct zbp_rigid b, vec point, vec normal,
                   double restitution, double friction);
void zbp_emit(struct zbp_output *out, enum zbp_event_type type, vec p, double impulse,
              unsigned a, unsigned b, double time);
bool zbp_oil_valid(const struct zbp_lane_oil *oil);
double zbp_oil_touch(struct zbp_world *w, double load, double slip_distance, double distance);
bool zbp_spec_valid(const struct zbp_ball_spec *spec);
bool zbp_world_valid(const struct zbp_world *world);
bool zbp_overlap(const void *a, size_t an, const void *b, size_t bn);
void zbp_ball_tick(struct zbp_world *w, struct zbp_output *out);
void zbp_ball_metrics(struct zbp_ball_state *ball);
void zbp_pins_tick(struct zbp_world *w, struct zbp_output *out);
bool zbp_pin_down(const struct zbp_pin_state *pin);
const double *zbp_pin_inertia(void);
vec zbp_pin_support(const struct zbp_pin_state *pin, vec dir);
void zbp_pin_deck_points(const struct zbp_pin_state *pin, vec points[3]);
double zbp_pin_sphere(const struct zbp_pin_state *pin, vec centre, vec *point, vec *normal);
double zbp_pin_pair(const struct zbp_pin_state *a, const struct zbp_pin_state *b,
                    vec *point, vec *normal);

#endif
