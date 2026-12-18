/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: caller-owned physical model contract — typed multi-domain
 * ports, numerical profiles, and L0-L4 fidelity transitions.
 */
#ifndef ZMODEL_H
#define ZMODEL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Effort/flow pairs. si_exp[] is the effort dimension. */
enum zmod_domain {
    ZMOD_DOM_ELECTRICAL = 0,    /* V, A */
    ZMOD_DOM_TRANSLATIONAL = 1, /* N, m/s */
    ZMOD_DOM_ROTATIONAL = 2,    /* N·m, rad/s */
    ZMOD_DOM_THERMAL = 3,       /* K, W */
    ZMOD_DOM_HYDRAULIC = 4,     /* Pa, m^3/s */
    ZMOD_DOM_LOGIC = 5,         /* discrete 4-state */
    ZMOD_DOM_ACOUSTIC = 6       /* Pa, m^3/s */
};

enum zmod_port_dir {
    ZMOD_PORT_IN = 0,
    ZMOD_PORT_OUT = 1,
    ZMOD_PORT_BIDIR = 2
};

enum zmod_profile {
    ZMOD_PROFILE_DETERMINISTIC = 0,
    ZMOD_PROFILE_INTERACTIVE = 1,
    ZMOD_PROFILE_ENGINEERING = 2
};

enum zmod_fidelity {
    ZMOD_FID_L0_DORMANT = 0,
    ZMOD_FID_L1_BEHAVIORAL = 1,
    ZMOD_FID_L2_COMPONENT = 2,
    ZMOD_FID_L3_ENGINEERING = 3,
    ZMOD_FID_L4_SCIENTIFIC = 4
};

/* SI base order: m, kg, s, A, K, mol, cd. */
enum {
    ZMOD_SI_M = 0,
    ZMOD_SI_KG = 1,
    ZMOD_SI_S = 2,
    ZMOD_SI_A = 3,
    ZMOD_SI_K = 4,
    ZMOD_SI_MOL = 5,
    ZMOD_SI_CD = 6,
    ZMOD_SI_BASES = 7,
    ZMOD_FIDELITY_COUNT = 5,
    ZMOD_NAME_CAP = 48,
    ZMOD_PORT_CAP = 32,
    ZMOD_SAMPLE_STATE_BYTES = 56
};

struct zmod_port {
    uint16_t id;
    enum zmod_domain domain;
    enum zmod_port_dir dir;
    int8_t si_exp[ZMOD_SI_BASES];
};

struct zmod_desc {
    uint64_t id;
    char name[ZMOD_NAME_CAP];
    uint32_t version;
    uint32_t state_bytes;
    enum zmod_profile required_profile;
    uint32_t supported_fidelity_mask;
    double min_dt_s;
    double max_dt_s;
    double valid_min;
    double valid_max;
    uint32_t cost_us_per_step[ZMOD_FIDELITY_COUNT];
    const struct zmod_port *ports;
    uint32_t port_count;
};

/* Model callbacks. On false, leave every byte they were given unchanged.
 * snapshot writes exactly state_bytes, or writes nothing on false.
 * restore copies exactly state_bytes, or writes nothing on false.
 */
struct zmod_ops {
    bool (*init)(void *state, uint32_t state_bytes,
                 const struct zmod_desc *desc, enum zmod_fidelity fidelity);
    bool (*step)(void *state, uint32_t state_bytes,
                 const struct zmod_desc *desc, enum zmod_fidelity fidelity,
                 double dt, const double *effort_in, double *effort_out);
    bool (*event)(void *state, uint32_t state_bytes, uint32_t code,
                  const void *payload, uint32_t payload_bytes);
    bool (*snapshot)(const void *state, uint32_t state_bytes,
                     void *dst, uint32_t dst_bytes);
    bool (*restore)(void *state, uint32_t state_bytes,
                    const void *src, uint32_t src_bytes);
};

/* allowed_transitions bit (from * ZMOD_FIDELITY_COUNT + to).
 * radius_l3_m <= radius_l2_m <= radius_l1_m, all >= 0.
 * Closer than radius_l3_m selects L3; the outer band selects L0.
 */
struct zmod_fid_policy {
    uint32_t allowed_transitions;
    double min_dwell_s;
    double radius_l1_m;
    double radius_l2_m;
    double radius_l3_m;
};

/* Required for any transition whose numeric level decreases.
 * On false the callback must leave state unchanged.
 */
struct zmod_xfer {
    bool (*fn)(void *state, uint32_t state_bytes,
               enum zmod_fidelity from_fid, enum zmod_fidelity to_fid,
               void *user);
    void *user;
};

struct zmod_instance {
    const struct zmod_desc *desc;
    const struct zmod_ops *ops;
    void *state;
    uint32_t state_cap;
    enum zmod_fidelity fidelity;
    uint64_t revision;
    uint64_t state_hash;
    double time_s;
};

/* Integer sample plant: RC bus, DC actuator, thermal node.
 * Units: microvolt, microampere, microradian/s, microradian,
 * millikelvin, microsecond. logic is 0 off, 1 run, 2 fault, 3 hold.
 */
struct zmod_sample_state {
    int64_t v_uV;
    int64_t i_uA;
    int64_t w_urad_s;
    int64_t th_urad;
    int64_t temp_mK;
    int64_t t_us;
    uint32_t logic;
    uint32_t nstep;
};

/* FNV-1a 64. NULL with n > 0 returns the offset basis and does not read. */
uint64_t zmod_fnv1a64(const void *data, uint32_t n);

/* 1u << (from * 5 + to), or 0 when either level is outside 0..4. */
uint32_t zmod_fidelity_edge_bit(enum zmod_fidelity from_fid,
                                enum zmod_fidelity to_fid);

bool zmod_validate_desc(const struct zmod_desc *d);

/* True when both ports are well formed. *out_ok is the compatibility
 * result and is written only on success.
 */
bool zmod_port_can_connect(const struct zmod_port *a, const struct zmod_port *b,
                           bool *out_ok);

/* *out_us = cost_us_per_step[fid] * steps. Refuses an unsupported level
 * and a product that is not an exact integer in IEEE binary64.
 */
bool zmod_estimate_cost_us(const struct zmod_desc *d, enum zmod_fidelity fid,
                           uint32_t steps, double *out_us);

/* One step toward the distance band. Holds the current level while
 * dwell_s < min_dwell_s. An engineering request never returns below L3,
 * including when dwell or the one-step rule would stay lower, and fails
 * when L3 is unsupported. *out_next is written only on success.
 */
bool zmod_fidelity_select(const struct zmod_desc *d,
                          const struct zmod_fid_policy *pol,
                          enum zmod_fidelity cur, double dwell_s, double dist_m,
                          bool interacting, bool eng_req,
                          enum zmod_fidelity *out_next);

/* Downward steps require xfer->fn. Unsupported levels, missing edges,
 * and a short dwell leave the instance unchanged.
 */
bool zmod_fidelity_transition(struct zmod_instance *inst,
                              enum zmod_fidelity next, double dwell_s,
                              const struct zmod_fid_policy *pol,
                              const struct zmod_xfer *xfer);

bool zmod_instance_init(struct zmod_instance *inst, const struct zmod_desc *desc,
                        const struct zmod_ops *ops, void *state,
                        uint32_t state_cap, enum zmod_fidelity fidelity);

/* effort_in has port_count values when port_count > 0. effort_out is
 * either NULL or port_count values. dt must lie in [min_dt_s, max_dt_s].
 */
bool zmod_instance_step(struct zmod_instance *inst, double dt,
                        const double *effort_in, double *effort_out);

bool zmod_instance_event(struct zmod_instance *inst, uint32_t code,
                         const void *payload, uint32_t payload_bytes);

/* Little-endian frame: magic ZMD1, fidelity u32, revision u64, time
 * bits u64, state_bytes u32, zero u32, state, FNV-1a-64 of the state.
 * A short buffer is refused before any byte is stored.
 */
bool zmod_instance_snapshot(const struct zmod_instance *inst, void *buf,
                            uint32_t buf_bytes, uint32_t *out_bytes);

bool zmod_instance_restore(struct zmod_instance *inst, const void *buf,
                           uint32_t buf_bytes);

const struct zmod_desc *zmod_sample_desc(void);
const struct zmod_ops *zmod_sample_ops(void);

#ifdef __cplusplus
}
#endif

#endif
