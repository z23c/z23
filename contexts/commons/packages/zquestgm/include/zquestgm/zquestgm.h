/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Story director for a tabletop-style campaign. All state is caller owned.
 *
 * Failure contract: a failing call returns false and zeroes its outputs
 * (result structs, counts, buffers and the destination of zqgm_decode).
 * A failing mutator leaves the campaign it was given unchanged. */
#ifndef ZQUESTGM_H
#define ZQUESTGM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZQGM_QUESTS 16u
#define ZQGM_STAGES 4u
#define ZQGM_FACTIONS 8u
#define ZQGM_REP_LIMIT 1000
#define ZQGM_DC_MAX 40u
#define ZQGM_WIN 4u  /* stage target: quest succeeds */
#define ZQGM_LOSS 5u /* stage target: quest fails */
#define ZQGM_WIRE_SIZE 616u

typedef enum {
    ZQGM_OMEN_NONE,
    ZQGM_OMEN_ECLIPSE,  /* checks are 3 harder */
    ZQGM_OMEN_TRINE,    /* checks are 2 easier */
    ZQGM_OMEN_SOLSTICE, /* reveals only */
    ZQGM_OMEN_COUNT
} zqgm_omen;

typedef enum {
    ZQGM_LOCKED = 1, /* prerequisite not yet won */
    ZQGM_ACTIVE,
    ZQGM_WON,
    ZQGM_LOST
} zqgm_status;

typedef enum {
    ZQGM_HOSTILE = 1, /* <= -500 */
    ZQGM_UNFRIENDLY,  /* <= -100 */
    ZQGM_NEUTRAL,     /* < 100 */
    ZQGM_FRIENDLY,    /* < 500 */
    ZQGM_HONORED,     /* < 900 */
    ZQGM_EXALTED
} zqgm_standing;

/* A stage with omen != ZQGM_OMEN_NONE is secret. Until it is revealed,
 * a passed check skips it along its success edge and a failed check
 * targeting it loses the quest. Applying the omen to an active or locked
 * quest or adding the quest during that omen reveals the stage.
 * Stage 0 cannot be secret,
 * and a secret stage's success edge must point forward. */
typedef struct {
    uint8_t dc; /* 1..ZQGM_DC_MAX */
    uint8_t on_success;
    uint8_t on_fail;
    uint8_t omen;
} zqgm_stage;

typedef struct {
    uint16_t id;     /* nonzero, unique */
    uint16_t prereq; /* 0, or the id of a quest already added */
    uint32_t xp;     /* granted on success */
    uint32_t gold;   /* granted on success */
    uint8_t faction;
    int16_t win_rep;
    int16_t fail_rep;
    zqgm_stage stages[ZQGM_STAGES];
} zqgm_quest_def;

typedef struct {
    zqgm_quest_def def;
    uint8_t status;
    uint8_t stage;
    uint8_t revealed; /* bit per secret stage */
} zqgm_quest;

typedef struct {
    zqgm_quest quests[ZQGM_QUESTS];
    int16_t rep[ZQGM_FACTIONS];
    uint32_t xp;
    uint32_t gold;
    uint8_t count;
    uint8_t omen;
} zqgm_state;

typedef struct {
    uint16_t quest_id;
    uint8_t from_stage;
    uint8_t to_stage; /* a stage index, ZQGM_WIN or ZQGM_LOSS */
    uint8_t dc;       /* effective difficulty after the omen */
    uint8_t status;
    uint8_t opened;   /* quests unlocked by this success */
    bool passed;
} zqgm_event;

bool zqgm_init(zqgm_state *state);
bool zqgm_add_quest(zqgm_state *state, const zqgm_quest_def *def);
/* Skill check: passes when roll >= effective difficulty. */
bool zqgm_advance_event(zqgm_state *state, uint16_t quest_id, uint8_t roll,
                        zqgm_event *out);
/* Saturates at +/-ZQGM_REP_LIMIT. */
bool zqgm_adjust_rep(zqgm_state *state, uint8_t faction, int32_t delta,
                     zqgm_standing *out);
/* Replaces the active omen; revealed stages stay revealed. */
bool zqgm_apply_omen(zqgm_state *state, zqgm_omen omen, uint32_t *revealed);

/* Fixed-size little-endian wire form with a trailing FNV-1a checksum. The
 * checksum detects corruption; it does not authenticate the sender. */
bool zqgm_encode(const zqgm_state *state, uint8_t *out, size_t cap,
                 size_t *len);
bool zqgm_decode(const uint8_t *wire, size_t len, zqgm_state *state);
bool zqgm_digest(const zqgm_state *state, uint64_t *out);

#endif
