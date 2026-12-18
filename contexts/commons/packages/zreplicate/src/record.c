/* SPDX-License-Identifier: Apache-2.0 */
/* Purpose: allocation-free quantized replication and interest management. */

#include "zrep_internal.h"

#include <math.h>
#include <string.h>

static bool put_vec(struct zrep_bitbuf *stream, struct zrep_vec3 value,
                    float min_value, float max_value, unsigned bits)
{
    unsigned i;
    for (i = 0; i < 3; i++) {
        float component = i == 0 ? value.x : (i == 1 ? value.y : value.z);
        uint32_t quantized;
        if (!zrep_quantize_f32(component, min_value, max_value, bits, &quantized))
            return false;
        if (!zrep_bitbuf_put(stream, quantized, bits))
            return false;
    }
    return true;
}

static bool get_vec(struct zrep_bitbuf *stream, struct zrep_vec3 *value,
                    float min_value, float max_value, unsigned bits)
{
    float component[3];
    unsigned i;
    for (i = 0; i < 3; i++) {
        uint32_t quantized;
        if (!zrep_bitbuf_get(stream, bits, &quantized))
            return false;
        if (!zrep_dequantize_f32(quantized, min_value, max_value, bits,
                                 &component[i]))
            return false;
    }
    value->x = component[0];
    value->y = component[1];
    value->z = component[2];
    return true;
}

static bool put_fields(struct zrep_bitbuf *stream,
                       const struct zrep_entity_state *state,
                       const struct zrep_codec *codec, uint32_t mask)
{
    if ((mask & ZREP_FIELD_POSITION) &&
        !put_vec(stream, state->transform.position, codec->position_min,
                 codec->position_max, codec->position_bits))
        return false;
    if ((mask & ZREP_FIELD_ROTATION) &&
        !zrep_encode_quaternion(stream, &state->transform.rotation,
                                codec->quaternion_bits))
        return false;
    if ((mask & ZREP_FIELD_SCALE) &&
        !put_vec(stream, state->transform.scale, codec->scale_min,
                 codec->scale_max, codec->scale_bits))
        return false;
    if ((mask & ZREP_FIELD_VELOCITY) &&
        !put_vec(stream, state->velocity, codec->velocity_min,
                 codec->velocity_max, codec->velocity_bits))
        return false;
    if ((mask & ZREP_FIELD_FLAGS) && !zrep_bitbuf_put(stream, state->flags, 32))
        return false;
    if ((mask & ZREP_FIELD_ANIMATION) &&
        !zrep_bitbuf_put(stream, state->animation, 16))
        return false;
    if ((mask & ZREP_FIELD_HEALTH) && !zrep_bitbuf_put(stream, state->health, 16))
        return false;
    return true;
}

static bool get_meta(struct zrep_bitbuf *stream, struct zrep_entity_state *state,
                     uint32_t mask)
{
    uint32_t value;
    if (mask & ZREP_FIELD_FLAGS) {
        if (!zrep_bitbuf_get(stream, 32, &value))
            return false;
        state->flags = value;
    }
    if (mask & ZREP_FIELD_ANIMATION) {
        if (!zrep_bitbuf_get(stream, 16, &value))
            return false;
        state->animation = (uint16_t)value;
    }
    if (mask & ZREP_FIELD_HEALTH) {
        if (!zrep_bitbuf_get(stream, 16, &value))
            return false;
        state->health = (uint16_t)value;
    }
    return true;
}

static bool get_fields(struct zrep_bitbuf *stream, struct zrep_entity_state *state,
                       const struct zrep_codec *codec, uint32_t mask)
{
    if ((mask & ZREP_FIELD_POSITION) &&
        !get_vec(stream, &state->transform.position, codec->position_min,
                 codec->position_max, codec->position_bits))
        return false;
    if ((mask & ZREP_FIELD_ROTATION) &&
        !zrep_decode_quaternion(stream, codec->quaternion_bits,
                                &state->transform.rotation))
        return false;
    if ((mask & ZREP_FIELD_SCALE) &&
        !get_vec(stream, &state->transform.scale, codec->scale_min,
                 codec->scale_max, codec->scale_bits))
        return false;
    if ((mask & ZREP_FIELD_VELOCITY) &&
        !get_vec(stream, &state->velocity, codec->velocity_min,
                 codec->velocity_max, codec->velocity_bits))
        return false;
    return get_meta(stream, state, mask);
}

bool zrep_put_record(struct zrep_bitbuf *stream,
                       const struct zrep_entity_state *state,
                       const struct zrep_codec *codec, uint32_t mask)
{
    if (!zrep_bitbuf_put(stream, state->id, 32))
        return false;
    if (!zrep_bitbuf_put(stream, mask, 32))
        return false;
    return put_fields(stream, state, codec, mask);
}

bool zrep_get_record(struct zrep_bitbuf *stream, struct zrep_entity_state *state,
                       const struct zrep_codec *codec, uint32_t *mask)
{
    if (!zrep_bitbuf_get(stream, 32, &state->id))
        return false;
    if (!zrep_bitbuf_get(stream, 32, mask))
        return false;
    if ((*mask & ~(uint32_t)ZREP_FIELD_ALL) != 0)
        return false;
    return get_fields(stream, state, codec, *mask);
}

bool zrep_encode_state(const struct zrep_entity_state *state,
                       const struct zrep_codec *codec, uint8_t *out,
                       size_t out_cap, size_t *written)
{
    struct zrep_bitbuf stream;
    if (!out || !written || !zrep_record_codec_ok(codec) || !zrep_record_state_ok(state))
        return false;
    if (!zrep_bitbuf_init_write(&stream, out, out_cap))
        return false;
    if (!zrep_put_record(&stream, state, codec, ZREP_FIELD_ALL))
        return false;
    *written = zrep_bitbuf_bytes(&stream);
    return true;
}

bool zrep_decode_state(const uint8_t *bytes, size_t size,
                       const struct zrep_codec *codec,
                       struct zrep_entity_state *target, size_t *consumed)
{
    struct zrep_bitbuf stream;
    struct zrep_entity_state decoded;
    uint32_t mask;
    size_t used;
    if (!target || !zrep_record_codec_ok(codec))
        return false;
    if (!zrep_bitbuf_init_read(&stream, bytes, size))
        return false;
    memset(&decoded, 0, sizeof decoded);
    if (!zrep_get_record(&stream, &decoded, codec, &mask) || mask != ZREP_FIELD_ALL)
        return false;
    if (!zrep_record_state_ok(&decoded) || !zrep_record_padding_ok(&stream))
        return false;
    used = zrep_bitbuf_bytes(&stream);
    *target = decoded;
    if (consumed)
        *consumed = used;
    return true;
}

static bool interest_config_ok(const struct zrep_interest_config *config)
{
    if (!config || !zrep_record_vec_ok(config->observer))
        return false;
    return isfinite(config->radius) && config->radius >= 0.0f;
}

static bool interest_measure(const struct zrep_interest_item *item,
                             const struct zrep_interest_config *config,
                             double *distance_squared, double *score)
{
    double dx;
    double dy;
    double dz;
    if (!isfinite(item->priority) || item->priority < 0.0f)
        return false;
    if (!zrep_record_vec_ok(item->state.transform.position))
        return false;
    dx = (double)item->state.transform.position.x - config->observer.x;
    dy = (double)item->state.transform.position.y - config->observer.y;
    dz = (double)item->state.transform.position.z - config->observer.z;
    *distance_squared = dx * dx + dy * dy + dz * dz;
    *score = item->priority / (1.0 + *distance_squared);
    return true;
}

static bool interest_better(const struct zrep_interest_result *a,
                            const struct zrep_interest_result *b)
{
    if (a->score != b->score)
        return a->score > b->score;
    if (a->distance_squared != b->distance_squared)
        return a->distance_squared < b->distance_squared;
    if (a->entity_id != b->entity_id)
        return a->entity_id < b->entity_id;
    return a->source_index < b->source_index;
}

static void interest_sort(struct zrep_interest_result *results, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        size_t best = i;
        size_t j;
        for (j = i + 1; j < count; j++) {
            if (interest_better(&results[j], &results[best]))
                best = j;
        }
        if (best != i) {
            struct zrep_interest_result swap = results[i];
            results[i] = results[best];
            results[best] = swap;
        }
    }
}

static bool interest_validate(const struct zrep_interest_item *items,
                              size_t item_count,
                              const struct zrep_interest_config *config,
                              size_t result_cap, size_t *eligible)
{
    double radius_squared = (double)config->radius * config->radius;
    size_t i;
    *eligible = 0;
    for (i = 0; i < item_count; i++) {
        double distance_squared;
        double score;
        if (!interest_measure(&items[i], config, &distance_squared, &score))
            return false;
        if (distance_squared <= radius_squared)
            (*eligible)++;
    }
    return *eligible <= result_cap;
}

/* A zero budget selects nothing. A zero-length update carries no state. */
static void interest_apply_budget(const struct zrep_interest_item *items,
                                  struct zrep_interest_result *results,
                                  size_t eligible, size_t byte_budget,
                                  size_t *kept_out, size_t *used_out)
{
    size_t kept = 0;
    size_t used = 0;
    size_t i;
    if (byte_budget == 0) {
        *kept_out = 0;
        *used_out = 0;
        return;
    }
    for (i = 0; i < eligible; i++) {
        size_t bytes = items[results[i].source_index].encoded_bytes;
        if (bytes == 0 || bytes > byte_budget - used)
            continue;
        used += bytes;
        results[kept++] = results[i];
    }
    *kept_out = kept;
    *used_out = used;
}

bool zrep_interest_filter(const struct zrep_interest_item *items,
                          size_t item_count,
                          const struct zrep_interest_config *config,
                          struct zrep_interest_result *results,
                          size_t result_cap, size_t *result_count,
                          size_t *bytes_used)
{
    double radius_squared;
    size_t eligible = 0;
    size_t kept = 0;
    size_t used = 0;
    size_t i;
    if (!interest_config_ok(config) || !result_count)
        return false;
    if ((item_count > 0 && !items) || (result_cap > 0 && !results))
        return false;
    if (!interest_validate(items, item_count, config, result_cap, &eligible))
        return false;
    radius_squared = (double)config->radius * config->radius;
    for (i = 0; i < item_count; i++) {
        struct zrep_interest_result candidate;
        if (!interest_measure(&items[i], config, &candidate.distance_squared,
                              &candidate.score))
            return false;
        if (candidate.distance_squared > radius_squared)
            continue;
        candidate.source_index = i;
        candidate.entity_id = items[i].state.id;
        results[kept++] = candidate;
    }
    interest_sort(results, kept);
    interest_apply_budget(items, results, eligible, config->byte_budget,
                          &kept, &used);
    *result_count = kept;
    if (bytes_used)
        *bytes_used = used;
    return true;
}
