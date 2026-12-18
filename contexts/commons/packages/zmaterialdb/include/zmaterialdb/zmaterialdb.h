/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMATERIALDB_H
#define ZMATERIALDB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ZMDB_SOLID = 0,
    ZMDB_LIQUID = 1,
    ZMDB_GAS = 2
} zmdb_phase;

typedef enum {
    ZMDB_STEEL_A36 = 0,
    ZMDB_ALUMINUM_6061_T6,
    ZMDB_TITANIUM_6AL4V,
    ZMDB_COPPER_C110,
    ZMDB_FR4_EPOXY,
    ZMDB_CONCRETE_30MPA,
    ZMDB_SPRUCE_DRY,
    ZMDB_SILICON_MONO,
    ZMDB_RUBBER_TIRE,
    ZMDB_GLASS_SODA_LIME,
    ZMDB_WATER_20C,
    ZMDB_AIR_ISA_SL,
    ZMDB_BUILTIN_COUNT
} zmdb_id;

typedef struct {
    int id;
    char name[32];
    zmdb_phase phase;
    double density_kg_m3;
    double youngs_modulus_pa;
    double poisson_ratio;
    double yield_strength_pa;
    double thermal_cond_w_mk;
    double specific_heat_j_kgk;
    double elec_cond_s_m;
    double static_friction_steel;
    double kinetic_friction_steel;
    double temp_min_k;
    double temp_max_k;
    double rel_uncertainty;
    char provenance[48];
} zmdb_material;

typedef struct {
    zmdb_material *storage;
    size_t capacity;
    size_t count;
} zmdb_registry;

typedef struct {
    double min_yield_pa;
    double max_density_kg_m3;
    double temp_min_k;
    double temp_max_k;
} zmdb_query;

/* The registry uses storage supplied by the caller. Initialization clears
 * both the registry and storage; failure leaves the registry zeroed. */
bool zmdb_registry_init(zmdb_registry *registry, zmdb_material *storage,
                        size_t capacity);

/* Custom identifiers start at ZMDB_BUILTIN_COUNT. Names and identifiers must
 * be unique across built-ins and this registry. The material is copied. */
bool zmdb_register(zmdb_registry *registry, const zmdb_material *material);

/* A null registry searches only the immutable built-in catalog. */
const zmdb_material *zmdb_lookup_by_id(const zmdb_registry *registry, int id);
const zmdb_material *zmdb_lookup_by_name(const zmdb_registry *registry,
                                         const char *name);

/* Results are ordered by built-in identifier, then custom registration
 * order. The material envelope must contain the complete query temperature
 * range. At most out_capacity pointers are written; the array is cleared
 * first. The return value is the number of pointers stored. */
size_t zmdb_query_filter(const zmdb_registry *registry,
                         const zmdb_query *query,
                         const zmdb_material **out, size_t out_capacity);

/* Scalar helpers return false and write zero on invalid input, an
 * inapplicable phase, or a non-finite result. Elastic and specific-strength
 * helpers apply to solids only. */
bool zmdb_shear_modulus_pa(const zmdb_material *material, double *out_g);
bool zmdb_bulk_modulus_pa(const zmdb_material *material, double *out_k);
bool zmdb_thermal_diffusivity(const zmdb_material *material,
                              double *out_alpha);
bool zmdb_specific_strength(const zmdb_material *material, double *out_val);

/* A successful call reports envelope membership in out_ok. Invalid input
 * returns false and clears out_ok; an out-of-range temperature is a
 * successful check with out_ok set to false. */
bool zmdb_validate_at_temp(const zmdb_material *material, double temp_k,
                           bool *out_ok);

/* ---- Runtime asset registry: PBR, contact surface and acoustic data ----
 *
 * All state lives in caller-provided slot arrays. Serialize access to a
 * zmdb_db; "atomic" swap below means all-or-nothing, not thread-safe.
 * Handles are (slot index, generation). Live generations start at 1, so a
 * zero handle never names an object, and a destroyed handle stays stale
 * after its slot is reused. */

#define ZMDB_TEX_SLOTS 4         /* base color, normal, metal-rough, emissive */
#define ZMDB_TEX_DIM_MAX 16384u  /* largest texture side */

typedef enum {
    ZMDB_OK = 0,
    ZMDB_ERR_ARGS,   /* NULL pointer or unusable database */
    ZMDB_ERR_RANGE,  /* non-finite or out-of-range field */
    ZMDB_ERR_STALE,  /* handle does not name a live object */
    ZMDB_ERR_FULL,   /* no free slot */
    ZMDB_ERR_IN_USE  /* texture still bound by a live material */
} zmdb_status;

typedef struct {
    uint32_t index;
    uint32_t generation;
} zmdb_handle;

typedef enum {
    ZMDB_FORMAT_R8 = 0,
    ZMDB_FORMAT_RG8,
    ZMDB_FORMAT_RGBA8,
    ZMDB_FORMAT_RGBA16F,
    ZMDB_FORMAT_BC1,
    ZMDB_FORMAT_BC5,
    ZMDB_FORMAT_BC7,
    ZMDB_FORMAT_COUNT
} zmdb_format;

typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t mip_count;        /* 1 .. full chain for width x height */
    zmdb_format format;
    bool srgb;
    uint8_t content_hash[32];  /* caller-computed; stored, never verified */
} zmdb_texture_desc;

typedef struct {
    zmdb_texture_desc desc;
    uint64_t vram_bytes;       /* derived tightly packed mip-chain size */
    uint64_t revision;
} zmdb_texture_info;

typedef struct {
    float base_color[4];       /* linear RGBA, each 0..1 */
    float metallic;            /* 0..1 */
    float roughness;           /* 0..1 */
    float clearcoat;           /* 0..1 */
    float ior;                 /* 1..4 */
} zmdb_pbr;

typedef struct {
    float static_friction;     /* 0..4 */
    float dynamic_friction;    /* 0..static_friction */
    float restitution;         /* 0..1 */
    float density_kg_m3;       /* 1..30000 */
} zmdb_surface_phys;

typedef enum {
    ZMDB_SOUND_WOOD = 0,
    ZMDB_SOUND_CLOTH,
    ZMDB_SOUND_PLASTIC,
    ZMDB_SOUND_METAL,
    ZMDB_SOUND_RUBBER,
    ZMDB_SOUND_STONE,
    ZMDB_SOUND_GLASS,
    ZMDB_SOUND_SOFT_TISSUE,
    ZMDB_SOUND_FOLIAGE,
    ZMDB_SOUND_COUNT
} zmdb_sound_class;

typedef struct {
    zmdb_sound_class sound_class;
    float absorption;          /* 0..1 */
} zmdb_acoustic;

typedef struct {
    char name[32];             /* non-empty, NUL-terminated */
    zmdb_pbr pbr;
    zmdb_surface_phys physics;
    zmdb_acoustic acoustic;
    zmdb_handle textures[ZMDB_TEX_SLOTS]; /* {0, 0} means unbound */
} zmdb_asset;

/* Slot layouts are public only so callers can size storage. */
typedef struct {
    zmdb_asset asset;
    uint64_t revision;
    uint32_t generation;
    bool live;
} zmdb_material_slot;

typedef struct {
    zmdb_texture_desc desc;
    uint64_t vram_bytes;
    uint64_t revision;
    uint32_t generation;
    bool live;
} zmdb_texture_slot;

typedef struct {
    zmdb_material_slot *materials;
    zmdb_texture_slot *textures;
    uint32_t material_cap;
    uint32_t texture_cap;
} zmdb_db;

typedef enum {
    ZMDB_SURFACE_MAPLE_LANE_OILED = 0,
    ZMDB_SURFACE_MAPLE_LANE_DRY,
    ZMDB_SURFACE_WORSTED_BAIZE_CLOTH,
    ZMDB_SURFACE_PHENOLIC_RESIN_BALL,
    ZMDB_SURFACE_BRUSHED_BRASS_COIN,
    ZMDB_SURFACE_RUBBER_TIRE,
    ZMDB_SURFACE_WET_ASPHALT,
    ZMDB_SURFACE_GLASS,
    ZMDB_SURFACE_STEEL,
    ZMDB_SURFACE_WOOD,
    ZMDB_SURFACE_SKIN,
    ZMDB_SURFACE_FOLIAGE,
    ZMDB_SURFACE_COUNT
} zmdb_surface_id;

typedef struct {
    float static_friction;
    float dynamic_friction;
    float restitution;
    bool valid;                /* false (all zero) on invalid input */
} zmdb_contact;

/* Clears both slot arrays. Failure leaves db zeroed. */
zmdb_status zmdb_db_init(zmdb_db *db, zmdb_material_slot *materials,
                         uint32_t material_cap, zmdb_texture_slot *textures,
                         uint32_t texture_cap);

/* Create calls write a zero handle on failure; get calls zero the output. */
zmdb_status zmdb_texture_create(zmdb_db *db, const zmdb_texture_desc *desc,
                                zmdb_handle *out);
zmdb_status zmdb_texture_destroy(zmdb_db *db, zmdb_handle handle);
zmdb_status zmdb_texture_get(const zmdb_db *db, zmdb_handle handle,
                             zmdb_texture_info *out);
zmdb_status zmdb_material_create(zmdb_db *db, const zmdb_asset *asset,
                                 zmdb_handle *out);
zmdb_status zmdb_material_destroy(zmdb_db *db, zmdb_handle handle);
zmdb_status zmdb_material_get(const zmdb_db *db, zmdb_handle handle,
                              zmdb_asset *out, uint64_t *out_revision);

/* Replace a live material in place: same handle, revision + 1. Any failure
 * leaves the slot byte-for-byte unchanged. */
zmdb_status zmdb_material_swap(zmdb_db *db, zmdb_handle handle,
                               const zmdb_asset *asset);

/* Replace a live texture in place and add 1 to the revision of the texture
 * and of every live material that binds it. out_notified may be NULL and is
 * written only on success. */
zmdb_status zmdb_texture_swap(zmdb_db *db, zmdb_handle texture,
                              const zmdb_texture_desc *desc,
                              uint32_t *out_notified);

/* Returns the number of materials binding the texture (0 if stale) and
 * writes up to cap handles in slot order. out may be NULL. */
uint32_t zmdb_texture_users(const zmdb_db *db, zmdb_handle texture,
                            zmdb_handle *out, uint32_t cap);

zmdb_status zmdb_surface_preset(zmdb_surface_id id, zmdb_asset *out);
bool zmdb_surface_phys_valid(const zmdb_surface_phys *phys);

/* Friction is the geometric mean, restitution the maximum. Commutative. */
zmdb_contact zmdb_combine_contact(const zmdb_surface_phys *a,
                                  const zmdb_surface_phys *b);

/* Determinism checksum of all live slots; 0 for an unusable database. */
uint64_t zmdb_digest(const zmdb_db *db);

#ifdef __cplusplus
}
#endif

#endif
