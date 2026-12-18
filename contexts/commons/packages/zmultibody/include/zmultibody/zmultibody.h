#ifndef ZMULTIBODY_H
#define ZMULTIBODY_H
#include <stddef.h>

typedef struct {
    double x, y, z;
} zm_vec;
typedef struct {
    double w;
    zm_vec v;
} zm_quat;
typedef struct {
    zm_vec x, y, z;
} zm_matrix;
typedef struct {
    zm_vec position, velocity, spin;
    zm_quat rotation;
    double inverse_mass;
    zm_matrix inverse_inertia;
    unsigned quiet;
    bool asleep;
    size_t island;
    zm_vec correction, turn;
} zm_body;

typedef enum { ZM_BALL, ZM_HINGE, ZM_SLIDER, ZM_CONE, ZM_CONTACT } zm_kind;
typedef struct {
    zm_vec linear, angular_a, angular_b;
    double k, bias, low, high, impulse;
} zm_row;
typedef struct {
    size_t a, b;
    zm_kind kind;
    zm_vec anchor_a, anchor_b;
    zm_quat frame_a, frame_b;
    bool limited;
    double lower, upper, swing;
    double target, capacity;
    zm_vec normal;
    double friction;
    double cache[8];
    zm_row rows[8];
    unsigned count;
} zm_joint;
typedef struct {
    zm_body *bodies;
    size_t n;
    zm_joint *joints;
    size_t m;
    zm_vec gravity;
    double dt, beta, cfm, sleep_speed;
    unsigned iterations, projection, sleep_steps;
    size_t islands;
} zm_world;

bool zm_step(zm_world *world);
#endif
