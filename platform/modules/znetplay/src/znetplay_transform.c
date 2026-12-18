/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Fixed-point transform quantization and entity change masks. */

#include "znetplay/znetplay.h"

#include <math.h>
#include <string.h>

static const double k_two_pi = 6.283185307179586476925286766559;

/* ── Status Labels ───────────────────────────────────────────────────── */

const char *znetplay_status_label(enum znetplay_status status)
{
    static const char *const k_labels[] = {
        [ZNETPLAY_OK] = "ok",
        [ZNETPLAY_ERR_ARG] = "invalid_argument",
        [ZNETPLAY_ERR_NONFINITE] = "nonfinite_float",
        [ZNETPLAY_ERR_MTU] = "mtu_exceeded",
        [ZNETPLAY_ERR_ORDER] = "entity_order_violation",
        [ZNETPLAY_ERR_WIRE] = "malformed_wire",
        [ZNETPLAY_ERR_CAPACITY] = "capacity_exceeded",
        [ZNETPLAY_ERR_NOT_FOUND] = "not_found",
    };
    unsigned idx = (unsigned)status;
    if (idx < (unsigned)(sizeof(k_labels) / sizeof(k_labels[0])) && k_labels[idx])
        return k_labels[idx];
    return "unknown";
}

/* ── Quantization Helpers ────────────────────────────────────────────── */

static int32_t round_double_to_i32(double x)
{
    if (x >= 0.0) return (int32_t)(x + 0.5);
    return (int32_t)(x - 0.5);
}

enum znetplay_status znetplay_quantize_pos_i16(float value, float min_val,
                                               float max_val, int16_t *out)
{
    if (!out) return ZNETPLAY_ERR_ARG;
    if (!isfinite(value) || !isfinite(min_val) || !isfinite(max_val))
        return ZNETPLAY_ERR_NONFINITE;
    if (!(max_val > min_val)) return ZNETPLAY_ERR_ARG;
    double span = (double)max_val - (double)min_val;
    if (!isfinite(span) || span <= 0.0) return ZNETPLAY_ERR_NONFINITE;

    double clamped = (double)value;
    if (clamped < (double)min_val) clamped = (double)min_val;
    if (clamped > (double)max_val) clamped = (double)max_val;

    double norm = (clamped - (double)min_val) / span;
    double scaled = (norm * 2.0 - 1.0) * 32767.0;
    int32_t q = round_double_to_i32(scaled);
    if (q < -32767) q = -32767;
    if (q > 32767) q = 32767;
    *out = (int16_t)q;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_dequantize_pos_i16(int16_t q, float min_val,
                                                 float max_val, float *out)
{
    if (!out) return ZNETPLAY_ERR_ARG;
    if (!isfinite(min_val) || !isfinite(max_val))
        return ZNETPLAY_ERR_NONFINITE;
    if (!(max_val > min_val)) return ZNETPLAY_ERR_ARG;
    double span = (double)max_val - (double)min_val;
    if (!isfinite(span) || span <= 0.0) return ZNETPLAY_ERR_NONFINITE;

    int32_t cq = (int32_t)q;
    if (cq < -32767) cq = -32767;
    double norm = ((double)cq / 32767.0 + 1.0) * 0.5;
    *out = (float)((double)min_val + norm * span);
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_quantize_angle_u16(float radians, uint16_t *out)
{
    if (!out) return ZNETPLAY_ERR_ARG;
    if (!isfinite(radians)) return ZNETPLAY_ERR_NONFINITE;

    double wrapped = fmod((double)radians, k_two_pi);
    if (wrapped < 0.0) wrapped += k_two_pi;
    if (wrapped >= k_two_pi) wrapped = 0.0;

    int32_t q = round_double_to_i32((wrapped / k_two_pi) * 65536.0);
    if (q < 0 || q >= 65536) q = 0;
    *out = (uint16_t)q;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_dequantize_angle_u16(uint16_t q, float *out)
{
    if (!out) return ZNETPLAY_ERR_ARG;
    *out = (float)(((double)q / 65536.0) * k_two_pi);
    return ZNETPLAY_OK;
}

static bool pos_fits_i16_delta(const int32_t base_pos[3],
                               const int32_t cur_pos[3])
{
    for (size_t k = 0; k < 3u; ++k) {
        int64_t d = (int64_t)cur_pos[k] - (int64_t)base_pos[k];
        if (d < -32767 || d > 32767) return false;
    }
    return true;
}

static bool rot_equal(const struct znetplay_entity_state *a,
                      const struct znetplay_entity_state *b)
{
    return a->yaw_u16 == b->yaw_u16 && a->pitch_u16 == b->pitch_u16 &&
           a->roll_u16 == b->roll_u16;
}

static uint8_t spawn_field_mask(const struct znetplay_entity_state *target)
{
    struct znetplay_entity_state zero;
    memset(&zero, 0, sizeof(zero));

    uint8_t mask = ZNETPLAY_REC_SPAWN;
    if (memcmp(target->pos_mm, zero.pos_mm, sizeof(target->pos_mm)) != 0)
        mask |= ZNETPLAY_FIELD_POS;
    if (memcmp(target->vel_mms, zero.vel_mms, sizeof(target->vel_mms)) != 0)
        mask |= ZNETPLAY_FIELD_VEL;
    if (!rot_equal(target, &zero)) mask |= ZNETPLAY_FIELD_ROT;
    if (target->hp != 0u) mask |= ZNETPLAY_FIELD_HP;
    if (target->team != 0u) mask |= ZNETPLAY_FIELD_TEAM;
    if (target->flags != 0u) mask |= ZNETPLAY_FIELD_FLAGS;
    return mask;
}

uint8_t znetplay_entity_diff_mask(const struct znetplay_entity_state *baseline,
                                  const struct znetplay_entity_state *target)
{
    if (!target) return 0u;
    if (!baseline) return spawn_field_mask(target);

    uint8_t mask = 0u;
    if (memcmp(baseline->pos_mm, target->pos_mm, sizeof(target->pos_mm)) != 0) {
        mask |= pos_fits_i16_delta(baseline->pos_mm, target->pos_mm)
                    ? ZNETPLAY_FIELD_POS_DELTA
                    : ZNETPLAY_FIELD_POS;
    }
    if (memcmp(baseline->vel_mms, target->vel_mms, sizeof(target->vel_mms)) != 0)
        mask |= ZNETPLAY_FIELD_VEL;
    if (!rot_equal(baseline, target)) mask |= ZNETPLAY_FIELD_ROT;
    if (baseline->hp != target->hp) mask |= ZNETPLAY_FIELD_HP;
    if (baseline->team != target->team) mask |= ZNETPLAY_FIELD_TEAM;
    if (baseline->flags != target->flags) mask |= ZNETPLAY_FIELD_FLAGS;
    return mask;
}
