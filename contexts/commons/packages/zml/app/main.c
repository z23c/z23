/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zml/zml.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

/* Round-trip a tiny model and decode one token at a time. */
int main(void)
{
    const float weights[] = {1, 0, 0, 1, 1, 1, -1, 1};
    zml_model model = {1, {{"keys", ZML_I8, 2, {4, 2}, 0, 8}}}, parsed;
    uint8_t bytes[ZML_PREFIX + ZML_RECORD + 8];
    int8_t codes[8];
    float restored[8], keys[8], values[8], row[2], batch[8];
    double scale, work[4];
    zml_error error;
    if (!zml_quant_i8(weights, 8, ZML_TENSOR, codes, &scale, 1, &error) ||
        !zml_model_header_encode(&model, bytes, sizeof bytes))
        return 1;
    memcpy(bytes + ZML_PREFIX + ZML_RECORD, codes, sizeof codes);
    if (!zml_model_header_parse(bytes, sizeof bytes, &parsed))
        return 1;
    const zml_tensor *t = &parsed.tensors[0];
    if (t->dtype != ZML_I8 || t->byte_len != sizeof codes)
        return 1;
    memcpy(codes, bytes + ZML_PREFIX + ZML_RECORD + t->byte_offset, sizeof codes);
    if (!zml_dequant_i8(codes, 8, ZML_TENSOR, &scale, 1, restored) ||
        !zml_attention_sdpa(weights, restored, weights, 4, 2, work, batch))
        return 1;
    zml_kv cache = {keys, values, 4, 2, 0};
    uint64_t digest = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < 8; i += 2) {
        if (!zml_kv_append(&cache, restored + i, weights + i) ||
            !zml_kv_attend(&cache, weights + i, work, row))
            return 1;
        for (size_t j = 0; j < 2; j++) {
            if (fabs(row[j] - batch[i + j]) >= 1e-6)
                return 1;
            uint16_t h = zml_f32_to_f16(row[j]);
            digest = (digest ^ (h & 255u)) * UINT64_C(1099511628211);
            digest = (digest ^ (h >> 8)) * UINT64_C(1099511628211);
        }
    }
    printf("zml steps=%zu rms=%.6g FNV-1a-64 %016" PRIx64 "\n", cache.used, error.rms, digest);
    return 0;
}
