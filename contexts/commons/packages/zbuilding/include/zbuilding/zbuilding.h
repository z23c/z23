// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZBUILDING_H
#define ZBUILDING_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZBUILDING_FLOORS = 4, ZBUILDING_ROOMS = 64, ZBUILDING_WALLS = 128,
    ZBUILDING_OPENINGS = 64, ZBUILDING_STAIRS = 16, ZBUILDING_COLUMNS = 32,
    ZBUILDING_BEAMS = 32, ZBUILDING_OUTSIDE = -1
};

enum zbuilding_material { ZB_CONCRETE, ZB_TIMBER, ZB_STEEL, ZB_GLASS, ZB_MASONRY };
enum zbuilding_use { ZB_RESIDENTIAL, ZB_OFFICE, ZB_ASSEMBLY };
enum zbuilding_kind { ZB_DOOR, ZB_WINDOW };

struct zbuilding_room {
    int floor;
    double x, y, width, depth, height;
    bool habitable;
};
struct zbuilding_wall {
    int room, other; // other may be ZBUILDING_OUTSIDE
    double length, height, thickness;
    enum zbuilding_material material;
};
struct zbuilding_opening {
    int wall;
    enum zbuilding_kind kind;
    double width, height;
    bool blocked;
};
struct zbuilding_stair {
    int lower, upper; // adjacent room IDs on successive floors
    double riser, tread, headroom, guard;
};
struct zbuilding_beam {
    int floor;
    double length, width, depth;
    enum zbuilding_material material;
};

// All indices start at zero. Dimensions in m, areas in m², pressures in kPa.
struct zbuilding_plan {
    enum zbuilding_use use;
    int floors, rooms, walls, openings, stairs, beams;
    double story_height, slab_thickness, roof_thickness;
    enum zbuilding_material slab, roof, column;
    int nx, ny; // column lines from zero to the edge of the rectangular slab
    double x[ZBUILDING_COLUMNS], y[ZBUILDING_COLUMNS];
    double column_area, footing_area, soil_capacity;
    struct zbuilding_room room[ZBUILDING_ROOMS];
    struct zbuilding_wall wall[ZBUILDING_WALLS];
    struct zbuilding_opening opening[ZBUILDING_OPENINGS];
    struct zbuilding_stair stair[ZBUILDING_STAIRS];
    struct zbuilding_beam beam[ZBUILDING_BEAMS];
};

enum zbuilding_code {
    ZB_MIN_AREA, ZB_CEILING, ZB_DOOR_WIDTH, ZB_RISER, ZB_TREAD, ZB_BLONDEL,
    ZB_HEADROOM, ZB_GUARD, ZB_DAYLIGHT, ZB_NO_EXIT, ZB_BEARING
};
struct zbuilding_violation {
    enum zbuilding_code code;
    int room, element; // room, opening, stair or column index according to code
};
struct zbuilding_report {
    int count;
    struct zbuilding_violation items[4 * ZBUILDING_ROOMS + ZBUILDING_OPENINGS +
                                      5 * ZBUILDING_STAIRS + ZBUILDING_COLUMNS];
    bool reaches_exit[ZBUILDING_ROOMS];
    double daylight_ratio[ZBUILDING_ROOMS];
};
struct zbuilding_loads {
    double dead_kn[ZBUILDING_FLOORS], live_kn[ZBUILDING_FLOORS];
    double axial_kn[ZBUILDING_FLOORS][ZBUILDING_COLUMNS];
    double bearing_kpa[ZBUILDING_COLUMNS], peak_kpa, safety_factor;
};
struct zbuilding_quantities {
    double floor_m2, net_wall_m2, glazing_m2, volume_m3[5], mass_kg;
};

// Use separate input/output storage. False clears the entire supplied output.
// Validation returns true for a well-formed plan even when violations exist.
bool zbuilding_validate_code(const struct zbuilding_plan *, struct zbuilding_report *);
bool zbuilding_compute_loads(const struct zbuilding_plan *, struct zbuilding_loads *);
bool zbuilding_bill_of_quantities(const struct zbuilding_plan *, struct zbuilding_quantities *);
bool zbuilding_format_json(const struct zbuilding_plan *, char *, size_t);
void zbuilding_example_house(struct zbuilding_plan *);

// Deterministic enterable interiors. Metres in the plane: x runs along the
// street, y runs back from it, so the street front is the y = 0 edge. All
// lengths must be whole millimetres. Caller owns every byte; nothing is
// allocated. See README.md for the rules and limits.
enum { ZBLD_MAX_FLOORS = 4, ZBLD_MAX_ROOMS = 96 };

enum zbld_status {
    ZBLD_OK, ZBLD_BAD_INPUT, ZBLD_TOO_SMALL, ZBLD_NO_CAPACITY, ZBLD_ALIASED,
    ZBLD_NO_STAIR, ZBLD_UNREACHABLE
};
enum zbld_role {
    ZBLD_ENTRY_HALL, ZBLD_LIVING_ROOM, ZBLD_ARCADE_ROOM, ZBLD_KITCHEN,
    ZBLD_BEDROOM, ZBLD_HALLWAY, ZBLD_STAIRWELL
};
enum zbld_side { ZBLD_SOUTH, ZBLD_EAST, ZBLD_NORTH, ZBLD_WEST };
enum zbld_fixture_kind {
    ZBLD_TV_FRAME, ZBLD_SOFA, ZBLD_ARCADE_CABINET, ZBLD_TABLE
};

struct zbld_params {
    double width, depth;              // footprint, at most 100 m
    double min_room_dim, max_room_dim; // max >= 2 * min
    double floor_height, slab_thickness;
    double door_width;                // 1.0 to 1.2
    uint32_t floors;                  // 1 to ZBLD_MAX_FLOORS
    uint64_t seed;
};
struct zbld_rect { double x0, y0, x1, y1; };
struct zbld_room {
    struct zbld_rect area; // to wall centre lines
    uint32_t floor;
    enum zbld_role role;
};
struct zbld_door {
    int32_t room, other; // other is ZBUILDING_OUTSIDE for the front door
    enum zbld_side side; // wall of `room`
    double line;         // wall coordinate: x for east/west, y otherwise
    double start, width; // extent along the wall
};
struct zbld_window {
    int32_t room;
    enum zbld_side side;
    double line, start, width, sill, header;
};
// A switchback: two flights side by side joined by a half landing.
struct zbld_stair {
    int32_t lower, upper; // stairwell room IDs on successive floors
    uint32_t steps;       // risers; steps * riser equals the floor height
    double riser, tread;
    double flight_run;    // horizontal run of the longer flight
    double run;           // summed horizontal run of both flights
    double flight_width, headroom;
};
struct zbld_fixture {
    int32_t room;
    enum zbld_fixture_kind kind;
    struct zbld_rect area;
    double height;
};
// Every capacity must be nonzero and no two ranges may overlap.
struct zbld_storage {
    struct zbld_room *rooms;
    struct zbld_door *doors;
    struct zbld_window *windows;
    struct zbld_stair *stairs;
    struct zbld_fixture *fixtures;
    uint32_t room_cap, door_cap, window_cap, stair_cap, fixture_cap;
};
struct zbld_building {
    struct zbld_params params;
    struct zbld_storage store; // the arrays filled by zbld_generate
    uint32_t room_count, door_count, window_count, stair_count, fixture_count;
};

// On failure the building is zeroed (untouched when aliased) and the arrays
// hold unspecified partial data.
enum zbld_status zbld_generate(const struct zbld_params *, const struct zbld_storage *,
                               struct zbld_building *);
// Sizes one storey of stair. False zeroes the output.
bool zbld_solve_stair(double floor_height, double slab_thickness, struct zbld_stair *);
// Drift fingerprint of a generated building, or 0 for none. Not a signature.
uint64_t zbld_digest(const struct zbld_building *);

#endif
