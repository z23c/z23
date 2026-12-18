/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCONTAINER_H
#define ZCONTAINER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"
#include "zinventory/zinventory.h"
#include "zpersistence/zpersistence.h"

/* Interactive world containers: drawers, cabinets, refrigerators, lockers,
 * trunks and crates that hold inventory, open and close over time, lock with
 * keys, keep perishable contents cold and survive a restart.
 *
 * Ownership. A zctr_registry is a caller-allocated value type: the caller
 * provides the storage and calls zctr_init. The library allocates nothing and
 * every buffer it touches belongs to the caller. Items live in each
 * container's zinv_bag and move only through zinv, so a transfer moves the
 * whole requested quantity or changes nothing.
 *
 * Units. Kilograms, litres, seconds and degrees Celsius. open_u is the open
 * fraction in [0, 1]. Freshness is a fraction in [0, 1] per inventory slot:
 * 1 is just made, 0 is spoiled.
 *
 * Access. An actor is any nonzero identifier. The first actor that opens a
 * container holds it exclusively until it closes; other actors are refused.
 * A key is any nonzero identifier. A container registered with a key starts
 * locked, a wrong key never moves it, and the third consecutive wrong key
 * jams the lock until it is serviced with the right key.
 *
 * Errors. Every function returns ZCONTRACT_OK or one of enum zcontract_err
 * and writes no output on failure. INVALID_ARG: a NULL pointer, a
 * non-finite number, or an actor, quantity or item that must be nonzero.
 * OUT_OF_RANGE: a finite number outside its domain. STALE_HANDLE: a handle
 * that is not live in this registry. DENIED: a lock, a key or the exclusive
 * access of another actor refuses. CAPACITY: a mass, volume, slot or registry
 * limit is exceeded. NOT_FOUND: an unknown item type, or an item the source
 * bag does not hold in the requested quantity. UNSUPPORTED: an operation the
 * container has no lock for. CORRUPT: a save image that fails validation.
 */

enum {
    ZCTR_LIMIT = 32,                 /* containers in one registry */
    ZCTR_TYPE_LIMIT = 128,           /* item types in one catalog */
    ZCTR_SLOTS = ZINV_SLOT_LIMIT,    /* inventory slots in one container */
    ZCTR_SAVE_SLOTS = 1 + 2 * ZCTR_LIMIT, /* zpersistence slots in one save */
    ZCTR_JAM_FAILURES = 3,           /* consecutive wrong keys that jam a lock */
    ZCTR_SAVE_VERSION = 1,           /* save format version */
    ZCTR_TAG = 0x43                  /* type tag of every container handle */
};

/* At or below the freezing point nothing spoils; spoil_per_s is the loss per
 * second at the reference temperature and scales linearly in between. */
constexpr double ZCTR_FREEZE_C = 0.0;
constexpr double ZCTR_REFERENCE_C = 20.0;
/* Interior temperature moves toward its goal by this fraction per second. */
constexpr double ZCTR_THERMAL_RATE = 0.25;
/* Slack when comparing a staged load against a mass or volume limit. */
constexpr double ZCTR_MASS_SLACK_KG = 1e-9;
constexpr double ZCTR_VOLUME_SLACK_L = 1e-9;

enum zctr_kind { ZCTR_DRAWER = 1, ZCTR_CABINET, ZCTR_FRIDGE, ZCTR_LOCKER,
                 ZCTR_TRUNK, ZCTR_CRATE };

enum zctr_lock { ZCTR_UNLOCKED = 0, ZCTR_LOCKED = 1, ZCTR_JAMMED = 2 };

/* An item type. mass_kg is finite and positive, volume_l and spoil_per_s are
 * finite and not negative; a zero spoil_per_s never spoils. */
typedef struct {
    uint32_t item_id;
    double mass_kg;
    double volume_l;
    double spoil_per_s;
} zctr_item_type;

/* Registration limits. setpoint_c is the refrigerated interior temperature
 * of a ZCTR_FRIDGE; other kinds ignore it and follow the ambient temperature. */
typedef struct {
    double setpoint_c;
    double max_mass_kg;
    double max_volume_l;
    uint32_t max_slots;
} zctr_spec;

/* How a kind moves. open_rate is the open fraction per second; items move
 * only while open_u has reached min_access_u. */
struct zctr_kinematics {
    double open_rate;
    double min_access_u;
};

/* One physical container. Read it through zctr_lookup; change it only
 * through the functions of this header. holder is session state and is the
 * one field a save does not carry. */
typedef struct {
    zcontract_handle handle;      /* live handle, or the next one while free */
    uint32_t world_id;            /* caller's identifier of the physical object */
    uint32_t key_id;              /* 0 when the container has no lock */
    uint32_t holder;              /* actor holding exclusive access, else 0 */
    uint32_t fails;               /* consecutive wrong keys presented */
    uint32_t max_slots;           /* usable inventory slots */
    enum zctr_kind kind;
    enum zctr_lock lock;
    bool in_use;
    double open_u;                /* current open fraction */
    double target_u;              /* commanded open fraction */
    double temp_c;                /* interior temperature */
    double setpoint_c;            /* refrigeration target, 0 unless a fridge */
    double max_mass_kg;
    double max_volume_l;
    zinv_bag bag;
    double fresh[ZINV_SLOT_LIMIT]; /* freshness of each occupied slot */
} zctr_container;

/* The registry value type: the ambient temperature, the item catalog and
 * one container per slot. lifecycle is ZCONTRACT_READY after zctr_init. */
typedef struct {
    enum zcontract_lifecycle lifecycle;
    double ambient_c;
    size_t type_count;
    zctr_item_type types[ZCTR_TYPE_LIMIT];
    zctr_container containers[ZCTR_LIMIT];
} zctr_registry;

/* Install the catalog and give every slot its first handle. reg is rewritten
 * in full. Errors: INVALID_ARG (NULL, count without types, a non-finite
 * value, a zero or repeated item_id), OUT_OF_RANGE (a non-positive mass,
 * a negative volume or spoil rate), CAPACITY (count > ZCTR_TYPE_LIMIT). */
enum zcontract_err zctr_init(zctr_registry *reg, const zctr_item_type *types,
                             size_t count, double ambient_c);
enum zcontract_err zctr_set_ambient(zctr_registry *reg, double ambient_c);

/* Register the container world_id. A nonzero key_id starts it LOCKED. The
 * interior starts at the setpoint for a refrigerator and at the ambient
 * temperature otherwise. Errors: INVALID_ARG, OUT_OF_RANGE (kind, limits,
 * max_slots), DENIED (world_id already registered), CAPACITY (no free slot). */
enum zcontract_err zctr_register(zctr_registry *reg, uint32_t world_id,
                                 enum zctr_kind kind, uint32_t key_id,
                                 const zctr_spec *spec, zcontract_handle *out);
/* Remove a container together with its contents and retire its handle, so
 * every copy of it is stale. Errors: STALE_HANDLE. */
enum zcontract_err zctr_release(zctr_registry *reg, zcontract_handle handle);
enum zcontract_err zctr_lookup(const zctr_registry *reg, zcontract_handle handle,
                               const zctr_container **out);
/* The live handle of world_id, or 0 when it is not registered. */
zcontract_handle zctr_find(const zctr_registry *reg, uint32_t world_id);
size_t zctr_count(const zctr_registry *reg);
enum zcontract_err zctr_kinematics(enum zctr_kind kind, struct zctr_kinematics *out);
/* Current mass and volume of a container's contents; either output may be
 * NULL. Errors: STALE_HANDLE. */
enum zcontract_err zctr_contents(const zctr_registry *reg, zcontract_handle handle,
                                 double *mass_kg, double *volume_l);

/* Advance every container, or one container, by dt seconds: the open
 * fraction moves toward its target, the interior temperature moves toward
 * the goal set by its openness, and perishable slots lose freshness in
 * proportion to the interior temperature. Errors: INVALID_ARG (dt not a
 * finite positive number of seconds), STALE_HANDLE. */
enum zcontract_err zctr_step(zctr_registry *reg, double dt);
enum zcontract_err zctr_step_one(zctr_registry *reg, zcontract_handle handle, double dt);

/* Open: unlock with the right key when locked, then take exclusive access
 * and command the container open. An unlocked container accepts key_id 0.
 * Errors: INVALID_ARG (including key_id 0 while locked or jammed),
 * STALE_HANDLE, DENIED (held, jammed or wrong key). */
enum zcontract_err zctr_open(zctr_registry *reg, zcontract_handle handle,
                             uint32_t actor, uint32_t key_id);
/* Command it closed and give up exclusive access. Errors: INVALID_ARG,
 * STALE_HANDLE, DENIED (another actor holds it). */
enum zcontract_err zctr_close(zctr_registry *reg, zcontract_handle handle, uint32_t actor);
/* The same regardless of who holds it. Errors: STALE_HANDLE. */
enum zcontract_err zctr_force_close(zctr_registry *reg, zcontract_handle handle);
/* Lock a closed container with its key. Errors: INVALID_ARG, STALE_HANDLE,
 * DENIED (held, open, jammed or wrong key), UNSUPPORTED (no lock). */
enum zcontract_err zctr_lock(zctr_registry *reg, zcontract_handle handle,
                             uint32_t actor, uint32_t key_id);
/* Unlock with a nonzero key. Errors: INVALID_ARG, STALE_HANDLE,
 * DENIED (held, jammed or wrong key). */
enum zcontract_err zctr_unlock(zctr_registry *reg, zcontract_handle handle,
                               uint32_t actor, uint32_t key_id);
/* Clear a jam with the right nonzero key; the container is then LOCKED. Errors:
 * INVALID_ARG, STALE_HANDLE, DENIED (held or wrong key), UNSUPPORTED (not
 * jammed). */
enum zcontract_err zctr_service(zctr_registry *reg, zcontract_handle handle,
                                uint32_t actor, uint32_t key_id);

/* Move qty of item_id from the player's bag into the container, arriving
 * with freshness fresh_in. Errors: INVALID_ARG, OUT_OF_RANGE (fresh_in),
 * STALE_HANDLE, NOT_FOUND (item type, or the player holds too few), DENIED
 * (held by another actor, locked, not open enough), CAPACITY (mass, volume
 * or slots; nothing moves). */
enum zcontract_err zctr_deposit(zctr_registry *reg, zcontract_handle handle,
                                uint32_t actor, zinv_bag *player, uint32_t item_id,
                                uint32_t qty, double fresh_in);
/* Move qty of item_id from the container into the player's bag. fresh_out,
 * when not NULL, receives the unit-weighted freshness of what left. Errors:
 * INVALID_ARG, STALE_HANDLE, NOT_FOUND (too few inside), DENIED (held by
 * another actor, locked, not open enough), CAPACITY (the player has no
 * room; nothing moves). */
enum zcontract_err zctr_withdraw(zctr_registry *reg, zcontract_handle handle,
                                 uint32_t actor, zinv_bag *player, uint32_t item_id,
                                 uint32_t qty, double *fresh_out);
/* Place items as the world does, with no actor, lock or openness check.
 * Errors: INVALID_ARG, OUT_OF_RANGE (fresh_in), STALE_HANDLE, NOT_FOUND
 * (item type), CAPACITY (mass, volume or slots; nothing moves). */
enum zcontract_err zctr_stock(zctr_registry *reg, zcontract_handle handle,
                              uint32_t item_id, uint32_t qty, uint32_t max_stack,
                              double fresh_in);

/* Write the registry into count zpersistence slots, one record per slot and
 * one double-banked commit per record. Slot 0 is the header, written last;
 * slot 1 + 2 * i holds the state of registry index i and slot 2 + 2 * i its
 * inventory. write and context reach zpers_commit unchanged. A backend can
 * locate each record by counting three successful writes per slot, in slot
 * order starting at slot 1, with slot 0 last. Errors:
 * INVALID_ARG (NULL, count is not ZCTR_SAVE_SLOTS), CORRUPT (cannot encode
 * the save checksum), DEVICE_LOST (a write callback refused: reload the
 * backing image or save again). */
enum zcontract_err zctr_save(const zctr_registry *reg, zpers_slot *slots, size_t count,
                             zpers_write write, void *context);
/* Restore a registry saved by zctr_save. Nothing in reg is written until
 * every record has decoded, passed its range checks and matched the header
 * checksum. The catalog already in reg is kept: it is configuration, so
 * install it with zctr_init first. Every holder is cleared. Errors:
 * INVALID_ARG, NOT_FOUND (every slot byte is zero: nothing was ever saved),
 * CORRUPT (reg is left unchanged). */
enum zcontract_err zctr_load(zctr_registry *reg, const zpers_slot *slots, size_t count);
/* FNV-1a-64 over the canonical save image: stable across a save and load,
 * and equal to the checksum a save writes. 0 for NULL or an encoding error. */
uint64_t zctr_digest(const zctr_registry *reg);

#endif
