/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREPLICATE_H
#define ZREPLICATE_H

#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct { double v[3]; } zrep_vec;
typedef struct { double v[4]; } zrep_rotation;
typedef struct {
    zrep_vec position, velocity;
    zrep_rotation rotation;
    uint32_t flags;
} zrep_state;

typedef struct { double limit; unsigned bits; } zrep_range;
typedef struct { zrep_range position, velocity; } zrep_config;

bool zrep_pack_quat(zrep_rotation q, uint32_t *word);
bool zrep_unpack_quat(uint32_t word, zrep_rotation *q);
bool zrep_pack_vec(uint8_t *data, size_t bytes, size_t *bit, zrep_range range, zrep_vec v);
bool zrep_unpack_vec(const uint8_t *data, size_t bytes, size_t *bit, zrep_range range, zrep_vec *v);
uint32_t zrep_digest(const uint8_t *data, size_t bytes);

/* Shared ordered slots. A null baseline requests a full snapshot at base tick 0.
 * Keep packet storage disjoint from states and tick.
 * Encode returns bytes or zero. Decode validates before publishing any state. */
typedef struct {
    const zrep_state *base;
    size_t count;
    uint32_t base_tick;
    zrep_config config;
} zrep_context;
size_t zrep_delta_encode(zrep_context ctx, const zrep_state *now, uint32_t tick,
                         uint8_t *data, size_t capacity);
bool zrep_delta_decode(zrep_context ctx, const uint8_t *data, size_t bytes,
                       zrep_state *out, uint32_t *tick);

enum { ZREP_HISTORY = 128 };
typedef struct { zrep_state state; zrep_vec input; } zrep_frame;
typedef struct {
    zrep_frame frames[ZREP_HISTORY];
    uint32_t tick;
    unsigned count;
} zrep_history;
/* History states must be finite with unit rotations. */
/* The callback advances exactly one tick. It must be deterministic and pure. */
typedef void (*zrep_step)(zrep_state *state, zrep_vec input);
void zrep_init(zrep_history *h, uint32_t tick, zrep_state state);
const zrep_state *zrep_predict(zrep_history *h, zrep_vec input, zrep_step step);
/* Returns replay count or -1 on a stale or invalid acknowledgment. */
int zrep_reconcile(zrep_history *h, uint32_t ack, zrep_state authority,
                   double epsilon, zrep_step step);
bool zrep_interpolate(zrep_state a, zrep_state b, double seconds, double fraction,
                      zrep_state *out);

typedef struct {
    double credit;
    double priority;
    size_t bytes;
} zrep_budget;
/* Reserve any packet overhead before calling. Returns number of selected slots. */
size_t zrep_interest(const zrep_state *world, zrep_budget *budget, size_t count,
                     zrep_vec eye, double radius, size_t max_packet_bytes,
                     size_t *indices, size_t capacity);

enum {
    ZREP_FIELD_POSITION = 1u << 0,
    ZREP_FIELD_ROTATION = 1u << 1,
    ZREP_FIELD_SCALE = 1u << 2,
    ZREP_FIELD_VELOCITY = 1u << 3,
    ZREP_FIELD_FLAGS = 1u << 4,
    ZREP_FIELD_ANIMATION = 1u << 5,
    ZREP_FIELD_HEALTH = 1u << 6,
    ZREP_FIELD_ALL = (1u << 7) - 1u,
    ZREP_MAX_STATE_BYTES = 65,
    ZREP_MAX_DELTA_BYTES = 81
};

struct zrep_vec3 {
    float x;
    float y;
    float z;
};

struct zrep_quat {
    float x;
    float y;
    float z;
    float w;
};

struct zrep_transform {
    struct zrep_vec3 position;
    struct zrep_quat rotation;
    struct zrep_vec3 scale;
};

struct zrep_entity_state {
    uint32_t id;
    struct zrep_transform transform;
    struct zrep_vec3 velocity;
    uint32_t flags;
    uint16_t animation;
    uint16_t health;
};

/* Uniform bounds are shared by sender and receiver. Each bit width is 1..32. */
struct zrep_codec {
    float position_min;
    float position_max;
    float scale_min;
    float scale_max;
    float velocity_min;
    float velocity_max;
    uint8_t position_bits;
    uint8_t scale_bits;
    uint8_t velocity_bits;
    uint8_t quaternion_bits;
};

/* Round to nearest after clamping to the finite range. Outputs are unchanged
 * on invalid arguments, non-finite input, or a bit width outside 1..32. */
bool zrep_quantize_f32(float value, float min_value, float max_value,
                       unsigned bits, uint32_t *out);
bool zrep_dequantize_f32(uint32_t value, float min_value, float max_value,
                         unsigned bits, float *out);

/* Angles wrap to [0, 2*pi). Rounding 2*pi wraps to zero. */
bool zrep_quantize_angle(float radians, unsigned bits, uint32_t *out);
bool zrep_dequantize_angle(uint32_t value, unsigned bits, float *out);

/* A single value type for both input and output bit streams. Input and output
 * are selected by the corresponding initializer. Bits are packed LSB-first. */
struct zrep_bitbuf {
    uint8_t *output;
    const uint8_t *input;
    size_t capacity;
    size_t bit_position;
};

bool zrep_bitbuf_init_write(struct zrep_bitbuf *stream, uint8_t *bytes,
                            size_t capacity);
bool zrep_bitbuf_init_read(struct zrep_bitbuf *stream, const uint8_t *bytes,
                           size_t capacity);
bool zrep_bitbuf_put(struct zrep_bitbuf *stream, uint32_t value, unsigned bits);
bool zrep_bitbuf_get(struct zrep_bitbuf *stream, unsigned bits, uint32_t *value);
size_t zrep_bitbuf_bytes(const struct zrep_bitbuf *stream);
size_t zrep_bitbuf_remaining(const struct zrep_bitbuf *stream);

/* Smallest-three rotation encoding: two largest-index bits followed by three
 * unsigned components. Inputs are normalized; the largest component is made
 * non-negative. Decoding reconstructs it and always returns a unit quaternion. */
bool zrep_quantize_quaternion(const struct zrep_quat *input, unsigned bits,
                              uint32_t *largest, uint32_t components[3]);
bool zrep_dequantize_quaternion(uint32_t largest, const uint32_t components[3],
                                unsigned bits, struct zrep_quat *out);
bool zrep_encode_quaternion(struct zrep_bitbuf *stream,
                            const struct zrep_quat *input, unsigned bits);
bool zrep_decode_quaternion(struct zrep_bitbuf *stream, unsigned bits,
                            struct zrep_quat *out);

/* A state record is id:32, dirty-mask:32 (ZREP_FIELD_ALL), then every field.
 * A delta adds tick:64 and acked-baseline-tick:64 before that record. Integers
 * are little-endian; a 64-bit value is its low word followed by its high word.
 * Field order is position, rotation, scale, velocity, flags:32, animation:16,
 * health:16. Only dirty fields are present. Unused final-byte bits are zero. */
struct zrep_delta_header {
    uint64_t tick;
    uint64_t baseline_tick;
    uint32_t entity_id;
    uint32_t dirty_mask;
};

bool zrep_encode_state(const struct zrep_entity_state *state,
                       const struct zrep_codec *codec, uint8_t *out,
                       size_t out_cap, size_t *written);
bool zrep_decode_state(const uint8_t *bytes, size_t size,
                       const struct zrep_codec *codec,
                       struct zrep_entity_state *target, size_t *consumed);

/* Fixed-stride caller storage: frames[frame_cap] and
 * states[frame_cap * states_per_frame]. Ticks strictly increase. Oldest frames
 * are overwritten after wrap. Entity order within a frame is unrestricted. */
struct zrep_snapshot {
    uint64_t tick;
    uint32_t count;
};

struct zrep_ring {
    struct zrep_snapshot *frames;
    struct zrep_entity_state *states;
    uint32_t frame_cap;
    uint32_t states_per_frame;
    uint32_t head;
    uint32_t count;
    uint64_t last_tick;
    bool has_tick;
};

bool zrep_ring_init(struct zrep_ring *ring, struct zrep_snapshot *frames,
                    uint32_t frame_cap, struct zrep_entity_state *states,
                    uint32_t states_per_frame);
bool zrep_ring_push(struct zrep_ring *ring, uint64_t tick,
                    const struct zrep_entity_state *states, uint32_t count);
bool zrep_ring_snapshot(const struct zrep_ring *ring, uint64_t tick,
                        const struct zrep_entity_state **states, size_t *count);
bool zrep_ring_get(const struct zrep_ring *ring, uint64_t tick, uint32_t id,
                   struct zrep_entity_state *out);

/* Encode one entity against an acknowledged tick. A missing baseline frame or
 * entity emits a full-state record. UINT64_MAX means no acknowledged baseline
 * and the record mask must be ZREP_FIELD_ALL. The target of decode must contain
 * the acknowledged state and matching id; with a full-state mask, all other
 * target fields may be uninitialized-by-zero. Decoding is transactional and
 * rejects truncation, bad padding, reserved mask bits, future baselines, a
 * partial mask with no baseline, invalid quaternions, and id mismatches. */
bool zrep_encode_delta(const struct zrep_ring *ring, uint64_t tick,
                       uint64_t baseline_tick, uint32_t entity_id,
                       const struct zrep_codec *codec, uint8_t *out,
                       size_t out_cap, size_t *written, uint32_t *dirty_mask);
bool zrep_decode_delta(const uint8_t *bytes, size_t size,
                       const struct zrep_codec *codec,
                       struct zrep_entity_state *target,
                       struct zrep_delta_header *header, size_t *consumed);

struct zrep_interest_item {
    struct zrep_entity_state state;
    float priority;
    size_t encoded_bytes;
};

struct zrep_interest_config {
    struct zrep_vec3 observer;
    float radius;
    size_t byte_budget;
};

struct zrep_interest_result {
    size_t source_index;
    uint32_t entity_id;
    double score;
    double distance_squared;
};

/* Keep in-radius items ordered by priority/(1+distance^2) descending, distance
 * ascending, then entity id and input index. An item that exceeds the remaining
 * byte budget is skipped, not allowed to block smaller updates. A zero budget
 * selects nothing. A zero-byte update is skipped. result_cap must hold every
 * in-radius item; sizing it for item_count is always sufficient. */
bool zrep_interest_filter(const struct zrep_interest_item *items,
                          size_t item_count,
                          const struct zrep_interest_config *config,
                          struct zrep_interest_result *results,
                          size_t result_cap, size_t *result_count,
                          size_t *bytes_used);

#ifdef __cplusplus
}
#endif

#endif /* ZREPLICATE_H */
