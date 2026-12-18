/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAILPATH_H
#define ZRAILPATH_H

#include <zcontract/zcontract.h>
#include <zspline3d/zspline3d.h>

#define ZRP_MAX_SEGMENTS 32
#define ZRP_MAX_BLOCKS 32
#define ZRP_MAX_TRAINS 16
#define ZRP_MAX_CARS 16
#define ZRP_LUT_NODES 128
#define ZRP_STANDARD_GAUGE 1.435
#define ZRP_NONE SIZE_MAX

typedef enum { ZRP_MAIN, ZRP_DIVERGING } zrp_branch;
typedef enum { ZRP_GREEN, ZRP_YELLOW, ZRP_RED } zrp_aspect;
typedef enum { ZRP_REVERSE = -1, ZRP_FORWARD = 1 } zrp_direction;

typedef struct { size_t segment; double s; } zrp_location;
typedef struct {
    zs_vec position, forward, up_banked, right;
    double kappa, cant_rad;
} zrp_track_pose;

typedef struct {
    zs_curve curve;
    double max_speed_mps, gauge_m, cant_scale_m;
    unsigned blocks;
} zrp_segment_spec;

typedef struct {
    size_t target[2];
    zrp_branch selected;
} zrp_switch;

typedef struct {
    zrp_segment_spec spec;
    zs_node nodes[ZRP_LUT_NODES];
    size_t node_count, previous;
    double length;
    zrp_switch turnout;
    unsigned owner[ZRP_MAX_BLOCKS];
} zrp_segment;

typedef struct {
    double length_m, bogie_spacing_m;
} zrp_car_spec;

typedef struct {
    zrp_car_spec cars[ZRP_MAX_CARS];
    size_t car_count;
    double gap_m, mass_kg, traction_n;
    double davis_a, davis_b, davis_c;
    double service_mps2, emergency_mps2;
} zrp_train_spec;

typedef struct {
    zrp_location front, rear;
    zs_vec front_position, rear_position;
    zs_vec center, forward, up_banked, right;
} zrp_car_pose;

typedef struct {
    zrp_train_spec spec;
    zrp_location head;
    double length, velocity_mps;
    zrp_car_pose cars[ZRP_MAX_CARS];
    bool active, atp;
} zrp_train;

typedef struct {
    size_t segment_count;
    zrp_segment segments[ZRP_MAX_SEGMENTS];
    zrp_train trains[ZRP_MAX_TRAINS];
} zrp_network;

typedef struct { double throttle, brake; bool emergency; } zrp_controls;

/* Initialize caller storage once. Read network records through const views.
 * Curve arrays remain borrowed and immutable for the network's lifetime. */
enum zcontract_err zrp_init(zrp_network *network);
enum zcontract_err zrp_add_segment(zrp_network *network, zrp_segment_spec spec, size_t *id);
enum zcontract_err zrp_connect(zrp_network *network, size_t from, size_t to);
/* A turnout is identified by its incoming stem segment. */
enum zcontract_err zrp_add_switch(zrp_network *network, size_t stem, size_t main,
                                 size_t diverging);
enum zcontract_err zrp_set_switch(zrp_network *network, size_t stem, zrp_branch branch);
enum zcontract_err zrp_sample(const zrp_network *network, zrp_location where, zrp_track_pose *out);

/* Head is the front end of the consist, even during reverse travel. */
enum zcontract_err zrp_place(zrp_network *network, zrp_train_spec spec, zrp_location head,
                            size_t *id);
enum zcontract_err zrp_remove(zrp_network *network, size_t train);
enum zcontract_err zrp_step(zrp_network *network, size_t train, zrp_controls controls, double dt);
enum zcontract_err zrp_signal(const zrp_network *network, size_t segment, unsigned block,
                             zrp_direction direction, zrp_aspect *out);

#endif
