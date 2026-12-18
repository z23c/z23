/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZAVATAR_H
#define ZAVATAR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZAV_ROOT_BYTES = 32,
    ZAV_NAME_CAP = 48,
    ZAV_SLOT_LIMIT = 32,
    ZAV_PALETTE_COLORS = 3,
    ZAV_RGB_COMPONENTS = 3,
    ZAV_SNAPSHOT_VERSION = 1,
    ZAV_SNAPSHOT_BYTES = 1808
};

#define ZAV_MIN_HEIGHT_M 0.5
#define ZAV_MAX_HEIGHT_M 2.8
#define ZAV_MIN_PROPORTION 0.5
#define ZAV_MAX_PROPORTION 2.0
#define ZAV_PI 3.14159265358979323846

enum zav_posture {
    ZAV_IDLE = 0,
    ZAV_WALK = 1,
    ZAV_RUN = 2,
    ZAV_CROUCH = 3,
    ZAV_SWIM = 4,
    ZAV_SEATED = 5,
    ZAV_FLY = 6
};

struct zav_item {
    uint8_t design_root[ZAV_ROOT_BYTES];
    uint32_t quantity;
    double mass_kg;
    uint32_t equipped_mask;
};

struct zav_avatar {
    uint8_t avatar_id[ZAV_ROOT_BYTES];
    char name[ZAV_NAME_CAP];
    double height_m;
    uint32_t skeleton_preset_id;
    double head_ratio;
    double torso_ratio;
    double limb_ratio;
    double palette_rgb[ZAV_PALETTE_COLORS][ZAV_RGB_COMPONENTS];
    int32_t sx;
    int32_t sy;
    int32_t sz;
    double x;
    double y;
    double z;
    double yaw_rad;
    enum zav_posture posture;
    uint64_t revision;
    double max_carry_mass_kg;
    uint32_t item_count;
    struct zav_item items[ZAV_SLOT_LIMIT];
    bool authority_verified;
};

/* Initialize a valid avatar at the origin with default appearance and no items.
 * The identity is persistent; later mutations never change it. On failure,
 * avatar is zeroed. max_carry_mass_kg is a self-asserted cosmetic limit. */
bool zav_init(struct zav_avatar *avatar,
              const uint8_t avatar_id[ZAV_ROOT_BYTES], const char *name,
              double height_m, uint32_t skeleton_preset_id,
              double max_carry_mass_kg);

/* Names contain 1..47 printable ASCII bytes. Every accepted mutation increments
 * revision and leaves authority_verified false. Failed mutations are atomic. */
bool zav_set_name(struct zav_avatar *avatar, const char *name);
bool zav_set_appearance(
    struct zav_avatar *avatar, double head_ratio, double torso_ratio,
    double limb_ratio,
    const double palette_rgb[ZAV_PALETTE_COLORS][ZAV_RGB_COMPONENTS]);

/* Right-handed, Y-up SI meters. Yaw is radians about +Y in [-pi, pi]. */
bool zav_move(struct zav_avatar *avatar, int32_t sx, int32_t sy, int32_t sz,
              double x, double y, double z, double yaw_rad,
              enum zav_posture posture);

/* mass_kg is per unit. Add merges an equal design root and per-unit mass.
 * Remove compacts slots. Equip replaces the item's 32 equipment-slot bits. */
bool zav_inv_add(struct zav_avatar *avatar,
                 const uint8_t design_root[ZAV_ROOT_BYTES], uint32_t quantity,
                 double mass_kg);
bool zav_inv_remove(struct zav_avatar *avatar, size_t slot, uint32_t quantity);
bool zav_inv_equip(struct zav_avatar *avatar, size_t slot,
                   uint32_t equipped_mask);

/* The sum is quantity * mass_kg over occupied slots. It must be finite and no
 * greater than max_carry_mass_kg. Failure returns false and sets *out to 0. */
bool zav_total_mass_kg(const struct zav_avatar *avatar, double *out);

/* Cosmetic appearance and self-asserted stats confer no capability authority.
 * A valid avatar always has authority_verified == false. */
bool zav_validate(const struct zav_avatar *avatar);

/* Canonical binary64/little-endian encoding, including a version byte and an
 * FNV-1a-64 checksum. Encode returns 0 and clears out[0..cap) on failure.
 * Decode rejects trailing or missing bytes and zeros avatar on failure. */
size_t zav_encode_snapshot(const struct zav_avatar *avatar, uint8_t *out,
                           size_t cap);
bool zav_decode_snapshot(struct zav_avatar *avatar, const uint8_t *bytes,
                         size_t len);

/* FNV-1a-64 of the canonical snapshot preceding its checksum; 0 if invalid. */
uint64_t zav_state_hash(const struct zav_avatar *avatar);

/* ---- Portable avatar profile (zavt_) ----------------------------------
 * A second, independent descriptor: proportion morphs, a 15-joint bind-pose
 * rig, equipment sockets, clothing layers and the "ZAV1" wire envelope. It
 * does not change struct zav_avatar or the "ZAVR" snapshot. All storage is
 * caller-owned. Right-handed, Y-up SI meters; the avatar faces +Z and its
 * left side is +X. Hashes and ids are references, never authority. */

enum {
    ZAVT_JOINT_COUNT = 15,
    ZAVT_SOCKET_COUNT = 6,
    ZAVT_LAYER_LIMIT = 8,
    ZAVT_HASH_BYTES = 32,
    ZAVT_WIRE_VERSION = 1,
    ZAVT_WIRE_BYTES = 1096
};

#define ZAVT_MIN_HEIGHT_M 0.5
#define ZAVT_MAX_HEIGHT_M 3.0
#define ZAVT_MIN_RATIO 0.5
#define ZAVT_MAX_RATIO 2.0
#define ZAVT_MAX_OFFSET_M 4.0
#define ZAVT_MIN_SCALE 0.01
#define ZAVT_MAX_SCALE 100.0
/* Accepted distance of a quaternion's squared norm from 1. */
#define ZAVT_QUAT_EPSILON 1e-9

enum zavt_joint {
    ZAVT_PELVIS = 0,
    ZAVT_CHEST = 1,
    ZAVT_HEAD = 2,
    ZAVT_L_SHOULDER = 3,
    ZAVT_L_ELBOW = 4,
    ZAVT_L_HAND = 5,
    ZAVT_R_SHOULDER = 6,
    ZAVT_R_ELBOW = 7,
    ZAVT_R_HAND = 8,
    ZAVT_L_HIP = 9,
    ZAVT_L_KNEE = 10,
    ZAVT_L_FOOT = 11,
    ZAVT_R_HIP = 12,
    ZAVT_R_KNEE = 13,
    ZAVT_R_FOOT = 14
};

enum zavt_socket {
    ZAVT_HEAD_VISOR = 0,
    ZAVT_RIGHT_HAND_WEAPON = 1,
    ZAVT_LEFT_HAND_ITEM = 2,
    ZAVT_BACK_PACK = 3,
    ZAVT_CHEST_BADGE = 4,
    ZAVT_SEAT_ROOT = 5
};

/* Clothing slots. An occlusion mask has bit (1u << slot) per hidden slot. */
enum zavt_layer_slot {
    ZAVT_HAIR = 0,
    ZAVT_FACE = 1,
    ZAVT_HELMET = 2,
    ZAVT_TORSO_BASE = 3,
    ZAVT_TORSO_OUTER = 4,
    ZAVT_LEGS = 5,
    ZAVT_FEET = 6,
    ZAVT_HANDS = 7
};

/* A full helmet hides hair and face; a full outer torso hides the base. */
enum { ZAVT_FULL_COVERAGE = 1 };

struct zavt_vec3 {
    double x;
    double y;
    double z;
};

struct zavt_quat {
    double x;
    double y;
    double z;
    double w;
};

/* Uniform scale, then rotation, then translation. */
struct zavt_transform {
    struct zavt_vec3 pos;
    struct zavt_quat rot;
    double scale;
};

struct zavt_morph {
    double height_m;
    double shoulder_ratio;
    double torso_ratio;
    double arm_ratio;
    double leg_ratio;
    double head_ratio;
};

/* T-pose bind positions. Feet are at y == 0 and crown_y == height_m.
 * bone_scale[j] scales the segment ending at joint j against the same height
 * with all ratios 1; for HEAD that segment is chest to head. The skull above
 * it is not a bone: its length is crown_y - joint[ZAVT_HEAD].y. */
struct zavt_rig {
    struct zavt_vec3 joint[ZAVT_JOINT_COUNT];
    double bone_scale[ZAVT_JOINT_COUNT];
    double crown_y;
};

struct zavt_attachment {
    uint32_t socket;
    uint8_t item_hash[ZAVT_HASH_BYTES];
    struct zavt_transform local; /* relative to the socket's parent joint */
};

struct zavt_layer {
    uint32_t slot;
    uint32_t flags;
    uint8_t layer_hash[ZAVT_HASH_BYTES];
};

/* attachments[] and layers[] are sorted by socket/slot, one per value, and
 * unused entries are zero. Voice and persona ids are opaque metadata. */
struct zavt_profile {
    uint8_t identity[ZAVT_HASH_BYTES];
    struct zavt_morph morph;
    uint8_t mesh_hash[ZAVT_HASH_BYTES]; /* GLB content hash */
    uint8_t skin_hash[ZAVT_HASH_BYTES]; /* texture content hash */
    uint32_t voice_id;
    uint32_t persona_id;
    uint32_t attachment_count;
    struct zavt_attachment attachments[ZAVT_SOCKET_COUNT];
    uint32_t layer_count;
    struct zavt_layer layers[ZAVT_LAYER_LIMIT];
};

/* Every function below returns false (or 0) on invalid input. Functions with
 * an output also reject an output that overlaps any input; an overlapping
 * output is left untouched, any other failed output is zeroed. */

/* Parent joint index; -1 for the pelvis, -2 for an invalid joint. */
int zavt_joint_parent(uint32_t joint);
/* Socket to parent joint; ZAVT_JOINT_COUNT for an invalid socket. */
uint32_t zavt_socket_joint(uint32_t socket);

bool zavt_morph_validate(const struct zavt_morph *morph);
bool zavt_solve_rig(const struct zavt_morph *morph, struct zavt_rig *rig);

/* world = parent applied to local. Quaternions must be unit. A caller with a
 * posed skeleton composes its own bone transform with an attachment here. */
bool zavt_transform_compose(const struct zavt_transform *parent,
                            const struct zavt_transform *local,
                            struct zavt_transform *out);
/* Bind-pose joint in world space under the avatar root transform. */
bool zavt_joint_world(const struct zavt_rig *rig,
                      const struct zavt_transform *root, uint32_t joint,
                      struct zavt_transform *out);
bool zavt_resolve_socket(const struct zavt_rig *rig,
                         const struct zavt_transform *root,
                         const struct zavt_attachment *attachment,
                         struct zavt_transform *out);

/* identity, mesh_hash and skin_hash must be nonzero. */
bool zavt_profile_init(struct zavt_profile *profile,
                       const uint8_t identity[ZAVT_HASH_BYTES],
                       const struct zavt_morph *morph,
                       const uint8_t mesh_hash[ZAVT_HASH_BYTES],
                       const uint8_t skin_hash[ZAVT_HASH_BYTES]);
/* Add or replace by socket / slot. Failure leaves the profile unchanged. */
bool zavt_profile_attach(struct zavt_profile *profile,
                         const struct zavt_attachment *attachment);
bool zavt_profile_wear(struct zavt_profile *profile,
                       const struct zavt_layer *layer);
bool zavt_profile_validate(const struct zavt_profile *profile);
/* Bits of the clothing slots that must not be drawn. */
bool zavt_occlusion_mask(const struct zavt_profile *profile, uint32_t *mask);

/* Canonical little-endian "ZAV1" envelope of exactly ZAVT_WIRE_BYTES with an
 * FNV-1a-64 checksum (integrity only, not authentication). Encode returns 0
 * and clears out on failure; decode rejects any other length. */
size_t zavt_encode(const struct zavt_profile *profile, uint8_t *out,
                   size_t cap);
bool zavt_decode(struct zavt_profile *profile, const uint8_t *bytes,
                 size_t len);
/* Hash of the canonical envelope and the solved rig bits; 0 if invalid. */
uint64_t zavt_digest(const struct zavt_profile *profile);

#ifdef __cplusplus
}
#endif

#endif
