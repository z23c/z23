/* SPDX-License-Identifier: Apache-2.0 */
/* Purpose: allocation-free quantized replication and interest management. */

#include "zrep_internal.h"

#include <math.h>
#include <string.h>

static const double k_two_pi = 6.283185307179586476925286766559;
static const float k_quat_limit = 0.70710678118654752440f;

static bool range_ok(float min_value, float max_value, unsigned bits)
{
    if (!isfinite(min_value) || !isfinite(max_value))
        return false;
    if (!(max_value > min_value))
        return false;
    return bits >= 1 && bits <= 32;
}

bool zrep_quantize_f32(float value, float min_value, float max_value,
                       unsigned bits, uint32_t *out)
{
    double clamped;
    double normalized;
    double scaled;
    uint64_t maximum;
    uint64_t quantized;
    if (!out || !range_ok(min_value, max_value, bits) || !isfinite(value))
        return false;
    maximum = (1ull << bits) - 1u;
    clamped = value;
    if (clamped < min_value)
        clamped = min_value;
    if (clamped > max_value)
        clamped = max_value;
    normalized = (clamped - min_value) / ((double)max_value - min_value);
    scaled = normalized * (double)maximum;
    quantized = (uint64_t)floor(scaled + 0.5);
    *out = (uint32_t)quantized;
    return true;
}

bool zrep_dequantize_f32(uint32_t value, float min_value, float max_value,
                         unsigned bits, float *out)
{
    uint64_t maximum;
    double t;
    double decoded;
    if (!out || !range_ok(min_value, max_value, bits))
        return false;
    maximum = (1ull << bits) - 1u;
    if ((uint64_t)value > maximum)
        return false;
    /* Endpoints skip interpolation. min + (max - min) * t cancels to 0
     * when the span is not exact (min=-2^60, max=-1, t=1). */
    if (value == 0u) {
        *out = min_value;
        return true;
    }
    if ((uint64_t)value >= maximum) {
        *out = max_value;
        return true;
    }
    t = (double)value / (double)maximum;
    decoded = (1.0 - t) * (double)min_value + t * (double)max_value;
    if (decoded < (double)min_value)
        decoded = (double)min_value;
    if (decoded > (double)max_value)
        decoded = (double)max_value;
    *out = (float)decoded;
    return true;
}

bool zrep_quantize_angle(float radians, unsigned bits, uint32_t *out)
{
    double wrapped;
    uint64_t levels;
    uint64_t quantized;
    if (!out || !isfinite(radians) || bits < 1 || bits > 32)
        return false;
    wrapped = fmod((double)radians, k_two_pi);
    if (wrapped < 0.0)
        wrapped += k_two_pi;
    levels = 1ull << bits;
    quantized = (uint64_t)floor(wrapped * (double)levels / k_two_pi + 0.5);
    if (quantized >= levels)
        quantized = 0;
    *out = (uint32_t)quantized;
    return true;
}

bool zrep_dequantize_angle(uint32_t value, unsigned bits, float *out)
{
    uint64_t levels;
    if (!out || bits < 1 || bits > 32)
        return false;
    levels = 1ull << bits;
    if ((uint64_t)value >= levels)
        return false;
    *out = (float)((double)value * k_two_pi / (double)levels);
    return true;
}

bool zrep_bitbuf_init_write(struct zrep_bitbuf *stream, uint8_t *bytes,
                            size_t capacity)
{
    if (!stream || (capacity > 0 && !bytes) || capacity > SIZE_MAX / 8)
        return false;
    memset(stream, 0, sizeof *stream);
    stream->output = bytes;
    stream->capacity = capacity;
    if (capacity > 0)
        memset(bytes, 0, capacity);
    return true;
}

bool zrep_bitbuf_init_read(struct zrep_bitbuf *stream, const uint8_t *bytes,
                           size_t capacity)
{
    if (!stream || (capacity > 0 && !bytes) || capacity > SIZE_MAX / 8)
        return false;
    memset(stream, 0, sizeof *stream);
    stream->input = bytes;
    stream->capacity = capacity;
    return true;
}

size_t zrep_bitbuf_bytes(const struct zrep_bitbuf *stream)
{
    if (!stream)
        return 0;
    return stream->bit_position / 8 + (stream->bit_position % 8 != 0);
}

size_t zrep_bitbuf_remaining(const struct zrep_bitbuf *stream)
{
    size_t total;
    if (!stream || stream->capacity > SIZE_MAX / 8)
        return 0;
    total = stream->capacity * 8;
    if (stream->bit_position > total)
        return 0;
    return total - stream->bit_position;
}

bool zrep_bitbuf_put(struct zrep_bitbuf *stream, uint32_t value, unsigned bits)
{
    unsigned i;
    if (!stream || !stream->output || bits < 1 || bits > 32)
        return false;
    if (bits < 32 && value >= (1u << bits))
        return false;
    if (bits > zrep_bitbuf_remaining(stream))
        return false;
    for (i = 0; i < bits; i++) {
        size_t byte = stream->bit_position / 8;
        unsigned offset = (unsigned)(stream->bit_position % 8);
        if ((value & (1u << i)) != 0)
            stream->output[byte] |= (uint8_t)(1u << offset);
        stream->bit_position++;
    }
    return true;
}

bool zrep_bitbuf_get(struct zrep_bitbuf *stream, unsigned bits, uint32_t *value)
{
    uint32_t decoded = 0;
    unsigned i;
    if (!stream || !stream->input || !value || bits < 1 || bits > 32)
        return false;
    if (bits > zrep_bitbuf_remaining(stream))
        return false;
    for (i = 0; i < bits; i++) {
        size_t byte = stream->bit_position / 8;
        unsigned offset = (unsigned)(stream->bit_position % 8);
        if ((stream->input[byte] & (uint8_t)(1u << offset)) != 0)
            decoded |= 1u << i;
        stream->bit_position++;
    }
    *value = decoded;
    return true;
}

bool zrep_record_padding_ok(const struct zrep_bitbuf *stream)
{
    unsigned used = (unsigned)(stream->bit_position % 8);
    uint8_t mask;
    if (used == 0)
        return true;
    if (!stream->input || stream->bit_position / 8 >= stream->capacity)
        return false;
    mask = (uint8_t)(0xffu << used);
    return (stream->input[stream->bit_position / 8] & mask) == 0;
}

static bool quat_components(const struct zrep_quat *input, double q[4])
{
    double norm;
    if (!input || !q)
        return false;
    if (!isfinite(input->x) || !isfinite(input->y) ||
        !isfinite(input->z) || !isfinite(input->w))
        return false;
    norm = (double)input->x * input->x + (double)input->y * input->y +
           (double)input->z * input->z + (double)input->w * input->w;
    if (!isfinite(norm) || norm <= 0.0)
        return false;
    norm = 1.0 / sqrt(norm);
    q[0] = input->x * norm;
    q[1] = input->y * norm;
    q[2] = input->z * norm;
    q[3] = input->w * norm;
    return true;
}

bool zrep_quantize_quaternion(const struct zrep_quat *input, unsigned bits,
                              uint32_t *largest, uint32_t components[3])
{
    double q[4];
    uint32_t local[3];
    unsigned big = 0;
    unsigned i;
    unsigned n = 0;
    if (!largest || !components || !quat_components(input, q))
        return false;
    if (!range_ok(-k_quat_limit, k_quat_limit, bits))
        return false;
    for (i = 1; i < 4; i++) {
        if (fabs(q[i]) > fabs(q[big]))
            big = i;
    }
    if (q[big] < 0.0) {
        for (i = 0; i < 4; i++)
            q[i] = -q[i];
    }
    for (i = 0; i < 4; i++) {
        if (i == big)
            continue;
        if (!zrep_quantize_f32((float)q[i], -k_quat_limit, k_quat_limit,
                               bits, &local[n++]))
            return false;
    }
    *largest = big;
    memcpy(components, local, sizeof local);
    return true;
}

bool zrep_dequantize_quaternion(uint32_t largest, const uint32_t components[3],
                                unsigned bits, struct zrep_quat *out)
{
    double q[4] = {0.0, 0.0, 0.0, 0.0};
    double sum = 0.0;
    unsigned i;
    unsigned n = 0;
    if (!out || !components || largest > 3)
        return false;
    if (!range_ok(-k_quat_limit, k_quat_limit, bits))
        return false;
    for (i = 0; i < 4; i++) {
        float component;
        if (i == largest)
            continue;
        if (!zrep_dequantize_f32(components[n++], -k_quat_limit, k_quat_limit,
                                 bits, &component))
            return false;
        q[i] = component;
        sum += q[i] * q[i];
    }
    if (sum > 1.0) {
        double scale = 1.0 / sqrt(sum);
        for (i = 0; i < 4; i++)
            q[i] *= scale;
    } else {
        q[largest] = sqrt(1.0 - sum);
    }
    out->x = (float)q[0];
    out->y = (float)q[1];
    out->z = (float)q[2];
    out->w = (float)q[3];
    return true;
}

bool zrep_encode_quaternion(struct zrep_bitbuf *stream,
                            const struct zrep_quat *input, unsigned bits)
{
    uint32_t largest;
    uint32_t components[3];
    unsigned i;
    if (!stream || !zrep_quantize_quaternion(input, bits, &largest, components))
        return false;
    if (2 + 3 * bits > zrep_bitbuf_remaining(stream))
        return false;
    if (!zrep_bitbuf_put(stream, largest, 2))
        return false;
    for (i = 0; i < 3; i++) {
        if (!zrep_bitbuf_put(stream, components[i], bits))
            return false;
    }
    return true;
}

bool zrep_decode_quaternion(struct zrep_bitbuf *stream, unsigned bits,
                            struct zrep_quat *out)
{
    uint32_t largest;
    uint32_t components[3];
    struct zrep_quat decoded;
    unsigned i;
    if (!stream || !out || bits < 1 || bits > 32)
        return false;
    if (2 + 3 * bits > zrep_bitbuf_remaining(stream))
        return false;
    if (!zrep_bitbuf_get(stream, 2, &largest))
        return false;
    for (i = 0; i < 3; i++) {
        if (!zrep_bitbuf_get(stream, bits, &components[i]))
            return false;
    }
    if (!zrep_dequantize_quaternion(largest, components, bits, &decoded))
        return false;
    *out = decoded;
    return true;
}

bool zrep_record_vec_ok(struct zrep_vec3 value)
{
    return isfinite(value.x) && isfinite(value.y) && isfinite(value.z);
}

bool zrep_record_state_ok(const struct zrep_entity_state *state)
{
    struct zrep_quat q;
    if (!state || !zrep_record_vec_ok(state->transform.position) ||
        !zrep_record_vec_ok(state->transform.scale) || !zrep_record_vec_ok(state->velocity))
        return false;
    q = state->transform.rotation;
    return quat_components(&q, (double[4]){0.0, 0.0, 0.0, 0.0});
}

bool zrep_record_codec_ok(const struct zrep_codec *codec)
{
    if (!codec)
        return false;
    if (!range_ok(codec->position_min, codec->position_max, codec->position_bits))
        return false;
    if (!range_ok(codec->scale_min, codec->scale_max, codec->scale_bits))
        return false;
    if (!range_ok(codec->velocity_min, codec->velocity_max, codec->velocity_bits))
        return false;
    return range_ok(-k_quat_limit, k_quat_limit, codec->quaternion_bits);
}
