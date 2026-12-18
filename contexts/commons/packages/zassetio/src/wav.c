/* SPDX-License-Identifier: Apache-2.0 */
#include "zassetio/zassetio.h"
#include <string.h>
static uint16_t zio_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t zio_le32(const uint8_t *p)
{
    return (uint32_t)zio_le16(p) | ((uint32_t)zio_le16(p + 2u) << 16);
}

struct zio_wav_chunks {
    size_t data_offset;
    size_t data_size;
    bool have_fmt;
    bool have_data;
};

static void zio_wav_reset(struct zassetio_wav *wav)
{
    wav->sample_count = 0;
    wav->sample_rate = 0;
    wav->channels = 0;
    wav->bits_per_sample = 0;
}

static bool zio_wav_header(const uint8_t *bytes, size_t length)
{
    uint32_t riff_size;
    if (length < 12u)
        return false;
    if (memcmp(bytes, "RIFF", 4u) != 0 || memcmp(bytes + 8u, "WAVE", 4u) != 0)
        return false;
    riff_size = zio_le32(bytes + 4u);
    if (riff_size < 4u || riff_size != length - 8u)
        return false;
    return true;
}

static bool zio_wav_fmt(const uint8_t *data, size_t size,
                        struct zassetio_wav *wav)
{
    uint16_t format, channels, block_align, bits;
    uint32_t rate, byte_rate;
    if (size < 16u)
        return false;
    format = zio_le16(data);
    channels = zio_le16(data + 2u);
    rate = zio_le32(data + 4u);
    byte_rate = zio_le32(data + 8u);
    block_align = zio_le16(data + 12u);
    bits = zio_le16(data + 14u);
    if (format != 1u || (channels != 1u && channels != 2u))
        return false;
    if ((bits != 8u && bits != 16u) || rate == 0u)
        return false;
    if (block_align != channels * (bits / 8u))
        return false;
    if (byte_rate != (uint64_t)rate * block_align)
        return false;
    wav->sample_rate = rate;
    wav->channels = channels;
    wav->bits_per_sample = bits;
    return true;
}

static bool zio_wav_record(const uint8_t *id, const uint8_t *data, size_t size,
                           size_t data_offset, struct zassetio_wav *wav,
                           struct zio_wav_chunks *chunks)
{
    if (memcmp(id, "fmt ", 4u) == 0) {
        if (chunks->have_fmt || chunks->have_data)
            return false;
        if (!zio_wav_fmt(data, size, wav))
            return false;
        chunks->have_fmt = true;
        return true;
    }
    if (memcmp(id, "data", 4u) == 0) {
        if (chunks->have_data || !chunks->have_fmt)
            return false;
        chunks->data_offset = data_offset;
        chunks->data_size = size;
        chunks->have_data = true;
    }
    return true;
}

static bool zio_wav_next(const uint8_t *bytes, size_t length, size_t *offset,
                         size_t *payload, size_t *size)
{
    size_t next;
    if (length - *offset < 8u)
        return false;
    *payload = *offset + 8u;
    *size = zio_le32(bytes + *offset + 4u);
    if (*size > length - *payload)
        return false;
    next = *payload + *size;
    if ((*size & 1u) != 0u) {
        if (next == length)
            return false;
        next++;
    }
    *offset = next;
    return true;
}

static bool zio_wav_walk(const uint8_t *bytes, size_t length,
                         struct zassetio_wav *wav,
                         struct zio_wav_chunks *chunks)
{
    size_t offset = 12u;
    *chunks = (struct zio_wav_chunks){ 0 };
    while (offset < length) {
        size_t payload, size;
        if (!zio_wav_next(bytes, length, &offset, &payload, &size))
            return false;
        if (!zio_wav_record(bytes + payload - 8u, bytes + payload, size,
                            payload, wav, chunks))
            return false;
    }
    return chunks->have_fmt && chunks->have_data;
}

static int16_t zio_wav_sample(const uint8_t *data, bool wide)
{
    uint16_t value;
    if (!wide)
        return (int16_t)(((int)data[0] - 128) * 256);
    value = zio_le16(data);
    if (value <= INT16_MAX)
        return (int16_t)value;
    return (int16_t)((int32_t)value - 65536);
}

static bool zio_wav_convert(const uint8_t *bytes,
                            const struct zio_wav_chunks *chunks,
                            struct zassetio_wav *wav)
{
    size_t width = wav->bits_per_sample / 8u;
    size_t frame_size = width * wav->channels;
    size_t count;
    size_t i;
    if (chunks->data_size % frame_size != 0)
        return false;
    count = chunks->data_size / width;
    if (count > wav->sample_capacity)
        return false;
    for (i = 0; i < count; i++)
        wav->samples[i] = zio_wav_sample(bytes + chunks->data_offset + i * width,
                                         width == 2u);
    wav->sample_count = count;
    return true;
}

bool zassetio_parse_wav(const uint8_t *bytes, size_t length,
                        struct zassetio_wav *wav)
{
    struct zio_wav_chunks chunks;
    if (wav == NULL)
        return false;
    zio_wav_reset(wav);
    if (bytes == NULL || wav->samples == NULL
        || wav->sample_capacity > SIZE_MAX / sizeof *wav->samples)
        return false;
    if (!zio_wav_header(bytes, length))
        return false;
    if (!zio_wav_walk(bytes, length, wav, &chunks)
        || !zio_wav_convert(bytes, &chunks, wav)) {
        zio_wav_reset(wav);
        return false;
    }
    return true;
}
