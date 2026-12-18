/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCHARACTER_H
#define ZCHARACTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZCHAR_MAX_OBSTACLES = 1024,
    ZCHAR_AVATAR_MAX_SLOTS = 8,
    ZCHAR_AVATAR_NAME_CAP = 24
};

enum zchar_state {
    ZCHAR_IDLE = 0,
    ZCHAR_WALK,
    ZCHAR_RUN,
    ZCHAR_JUMP,
    ZCHAR_FALL,
    ZCHAR_SLIDE,
    ZCHAR_CROUCH
};

struct zchar_aabb {
    double min[3];
    double max[3];
};

/* dot(normal, point) = offset; the normal points into free space. */
struct zchar_plane {
    double normal[3];
    double offset;
};

struct zchar_world {
    const struct zchar_aabb *aabbs;
    size_t aabb_count;
    const struct zchar_plane *planes;
    size_t plane_count;
};

struct zchar_input {
    double move[2];
    bool run;
    bool crouch;
    bool jump;
};

/* position is the center of the capsule's bottom point, in a Y-up world.
 * coyote_time and jump_buffer are durations; the remaining fields are timers. */
struct zchar_controller {
    double position[3];
    double velocity[3];
    double radius;
    double height;
    double max_slope_deg;
    double step_height;
    double gravity;
    double air_control;
    double coyote_time;
    double jump_buffer;
    double coyote_remaining;
    double jump_buffer_remaining;
    double walk_speed;
    double run_speed;
    double acceleration;
    double jump_speed;
    double ground_normal[3];
    enum zchar_state state;
    bool grounded;
    bool ceiling_hit;
};

void zchar_controller_init(struct zchar_controller *controller,
                           double radius, double height);

/* Advance one fixed tick. Boxes and planes are static for the call. False on
 * invalid input or motion needing more than 64 collision substeps; the
 * controller is unchanged in either case. dt must be a normal positive
 * value in [DBL_MIN, 0.25]; subnormal values are rejected. */
bool zchar_step(struct zchar_controller *controller,
                const struct zchar_input *input,
                const struct zchar_world *world, double dt);

enum zchar_slot_kind {
    ZCHAR_EQUIPMENT = 1,
    ZCHAR_COSMETIC = 2
};

struct zchar_avatar_slot {
    char slot[ZCHAR_AVATAR_NAME_CAP];
    char item[ZCHAR_AVATAR_NAME_CAP];
    enum zchar_slot_kind kind;
    double scale[3];
    uint8_t color[4];
};

struct zchar_avatar {
    struct zchar_avatar_slot slots[ZCHAR_AVATAR_MAX_SLOTS];
    size_t slot_count;
    double scale[3];
    uint8_t color[4];
};

void zchar_avatar_init(struct zchar_avatar *avatar);
bool zchar_avatar_set_traits(struct zchar_avatar *avatar,
                             const double scale[3], const uint8_t color[4]);

/* Names contain 1..23 ASCII letters, digits, '_' or '-'. Slots are unique and
 * kept sorted by name. Setting an existing slot replaces its appearance. */
bool zchar_avatar_set_slot(struct zchar_avatar *avatar, const char *slot,
                           const char *item, enum zchar_slot_kind kind,
                           const double scale[3], const uint8_t color[4]);
bool zchar_avatar_clear_slot(struct zchar_avatar *avatar, const char *slot);
const struct zchar_avatar_slot *zchar_avatar_get_slot(
    const struct zchar_avatar *avatar, const char *slot);

/* FNV-1a/64 over sorted slots, colors, kinds, names and scales quantized to
 * millionths. Zero denotes an invalid avatar; padding bytes are not hashed. */
uint64_t zchar_avatar_digest(const struct zchar_avatar *avatar);

#ifdef __cplusplus
}
#endif

#endif /* ZCHARACTER_H */
