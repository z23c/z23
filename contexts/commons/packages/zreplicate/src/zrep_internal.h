/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREP_INTERNAL_H
#define ZREP_INTERNAL_H
#include "zreplicate/zreplicate.h"
#include <math.h>

bool zrep_valid_range(zrep_range range);
bool zrep_normalize(zrep_rotation *q);
bool zrep_put(uint8_t *data, size_t bytes, size_t *bit, unsigned n, uint32_t value);
bool zrep_get(const uint8_t *data, size_t bytes, size_t *bit, unsigned n, uint32_t *value);
double zrep_distance(zrep_vec a, zrep_vec b);

bool zrep_record_codec_ok(const struct zrep_codec *codec);
bool zrep_record_state_ok(const struct zrep_entity_state *state);
bool zrep_record_padding_ok(const struct zrep_bitbuf *stream);
bool zrep_record_vec_ok(struct zrep_vec3 value);
bool zrep_put_record(struct zrep_bitbuf *stream, const struct zrep_entity_state *state,
                     const struct zrep_codec *codec, uint32_t mask);
bool zrep_get_record(struct zrep_bitbuf *stream, struct zrep_entity_state *state,
                     const struct zrep_codec *codec, uint32_t *mask);
#endif
