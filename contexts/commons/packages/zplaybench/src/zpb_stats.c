/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpb_internal.h"

struct u128 {
    uint64_t hi;
    uint64_t lo;
};

static struct u128 mul64(uint64_t a, uint64_t b)
{
    const uint64_t mask = UINT32_MAX;
    uint64_t a0 = a & mask, a1 = a >> 32;
    uint64_t b0 = b & mask, b1 = b >> 32;
    uint64_t t = a0 * b0;
    uint64_t w0 = t & mask;
    uint64_t k = t >> 32;
    t = a1 * b0 + k;
    uint64_t w1 = t & mask;
    uint64_t w2 = t >> 32;
    t = a0 * b1 + w1;
    k = t >> 32;
    return (struct u128){a1 * b1 + w2 + k, (t << 32) | w0};
}

static struct u128 add128(struct u128 a, struct u128 b)
{
    struct u128 out = {a.hi + b.hi, a.lo + b.lo};
    out.hi += out.lo < a.lo;
    return out;
}

static struct u128 sub128(struct u128 a, struct u128 b)
{
    return (struct u128){a.hi - b.hi - (a.lo < b.lo), a.lo - b.lo};
}

static int cmp128(struct u128 a, struct u128 b)
{
    if (a.hi != b.hi)
        return a.hi > b.hi ? 1 : -1;
    if (a.lo != b.lo)
        return a.lo > b.lo ? 1 : -1;
    return 0;
}

static uint64_t div128(struct u128 *value, uint64_t divisor)
{
    struct u128 quotient = {0, 0};
    uint64_t remainder = 0;
    for (unsigned i = 128; i-- > 0;) {
        unsigned bit = i < 64 ? (unsigned)((value->lo >> i) & 1u)
                              : (unsigned)((value->hi >> (i - 64)) & 1u);
        bool high = (remainder >> 63) != 0;
        remainder = (remainder << 1) | bit;
        if (high || remainder >= divisor) {
            remainder -= divisor;
            if (i < 64)
                quotient.lo |= UINT64_C(1) << i;
            else
                quotient.hi |= UINT64_C(1) << (i - 64);
        }
    }
    *value = quotient;
    return remainder;
}

static uint64_t sqrt128(struct u128 value)
{
    uint64_t lo = 0, hi = UINT64_MAX;
    while (lo < hi) {
        uint64_t distance = hi - lo;
        uint64_t mid = lo + distance / 2 + (distance & 1u);
        if (cmp128(mul64(mid, mid), value) <= 0)
            lo = mid;
        else
            hi = mid - 1;
    }
    return lo;
}

static void sift(uint64_t *values, size_t root, size_t count)
{
    uint64_t value = values[root];
    while (root < count / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < count && values[child] < values[child + 1])
            ++child;
        if (value >= values[child])
            break;
        values[root] = values[child];
        root = child;
    }
    values[root] = value;
}

static void sort(uint64_t *values, size_t count)
{
    for (size_t i = count / 2; i > 0; --i)
        sift(values, i - 1, count);
    while (count > 1) {
        uint64_t top = values[0];
        values[0] = values[--count];
        values[count] = top;
        sift(values, 0, count);
    }
}

size_t zplaybench_rank_index(size_t count, unsigned percentile)
{
    if (!count || !percentile)
        return 0;
    if (percentile > 100)
        percentile = 100;
    size_t whole = count / 100;
    size_t part = count % 100;
    size_t rank = whole * percentile + (part * percentile + 99) / 100;
    if (!rank)
        rank = 1;
    return rank - 1;
}

static bool hitch(uint64_t sample, uint64_t budget)
{
    return sample > budget && sample - budget > budget / 2;
}

static bool accumulate(const uint64_t *samples, size_t count,
                       uint64_t budget, uint64_t *scratch,
                       struct zpb_stats *out, uint64_t *sum)
{
    *sum = 0;
    for (size_t i = 0; i < count; ++i) {
        uint64_t value = samples[i];
        if (value > UINT64_MAX - *sum)
            return false;
        *sum += value;
        scratch[i] = value;
        out->hitches += hitch(value, budget);
    }
    return true;
}

static bool deviations(const uint64_t *samples, size_t count, uint64_t mean,
                       uint64_t *square_sum)
{
    *square_sum = 0;
    for (size_t i = 0; i < count; ++i) {
        uint64_t delta = samples[i] >= mean ? samples[i] - mean
                                            : mean - samples[i];
        if (delta && delta > UINT64_MAX / delta)
            return false;
        uint64_t square = delta * delta;
        if (square > UINT64_MAX - *square_sum)
            return false;
        *square_sum += square;
    }
    return true;
}

static bool jitter(struct zpb_stats *out, uint64_t square_sum)
{
    uint64_t n = out->count;
    uint64_t remainder = out->mean_remainder;
    uint64_t denominator = n * n;
    struct u128 central = sub128(mul64(square_sum, n),
                                 (struct u128){0, remainder * remainder});
    struct u128 whole = central;
    uint64_t fraction = div128(&whole, denominator);
    if (whole.hi)
        return false;
    out->jitter_variance_us2 = whole.lo;
    out->jitter_variance_remainder = fraction;
    struct u128 scaled = mul64(whole.lo, UINT64_C(1000000));
    struct u128 part = mul64(fraction, UINT64_C(1000000));
    (void)div128(&part, denominator);
    scaled = add128(scaled, part);
    out->jitter_stddev_milli_us = sqrt128(scaled);
    out->jitter_stddev_us = out->jitter_stddev_milli_us / 1000;
    return true;
}

static bool args_ok(const uint64_t *samples, size_t count,
                    const uint64_t *scratch, size_t scratch_capacity,
                    const struct zpb_stats *out)
{
    if (!samples || !scratch || !out || !count || count > UINT32_MAX)
        return false;
    if (scratch_capacity < count || count > SIZE_MAX / sizeof *samples)
        return false;
    return true;
}

bool zplaybench_stats(const uint64_t *samples, size_t count,
                      uint64_t budget_us, uint64_t *scratch,
                      size_t scratch_capacity, struct zpb_stats *out)
{
    if (!args_ok(samples, count, scratch, scratch_capacity, out))
        return false;
    size_t bytes = count * sizeof *samples;
    if (zpb_overlap(samples, bytes, scratch, bytes) ||
        zpb_overlap(samples, bytes, out, sizeof *out) ||
        zpb_overlap(scratch, bytes, out, sizeof *out))
        return false;
    struct zpb_stats result = {.count = count};
    uint64_t sum, square_sum;
    if (!accumulate(samples, count, budget_us, scratch, &result, &sum))
        return false;
    result.mean_us = sum / count;
    result.mean_remainder = sum % count;
    if (!deviations(samples, count, result.mean_us, &square_sum) ||
        !jitter(&result, square_sum))
        return false;
    sort(scratch, count);
    result.min_us = scratch[0];
    result.max_us = scratch[count - 1];
    result.p50_us = scratch[zplaybench_rank_index(count, 50)];
    result.p95_us = scratch[zplaybench_rank_index(count, 95)];
    result.p99_us = scratch[zplaybench_rank_index(count, 99)];
    *out = result;
    return true;
}
