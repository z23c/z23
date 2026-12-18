/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zbench/zbench.h>

#include <math.h>
#include <time.h>

static const uint64_t billion = 1000000000;

static bool utc_ns(void *context, uint64_t *ns)
{
    (void)context;
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC || ts.tv_sec < 0 ||
        ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000 ||
        (long double)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec) / billion)
        return false;
    *ns = (uint64_t)ts.tv_sec * billion + (uint64_t)ts.tv_nsec;
    return true;
}

static void batch(const zbench_config *config)
{
    for (uint32_t i = 0; i < config->operations; ++i)
        config->operation(config->context);
}

bool zbench_run(const zbench_config *config, uint64_t *ring, size_t capacity,
                zbench_summary *out)
{
    if (!config || !config->operation || !config->operations || !config->samples ||
        !ring || !capacity || !out)
        return false;
    zbench_clock now = config->clock ? config->clock : utc_ns;
    for (size_t i = 0; i < config->warmup; ++i)
        batch(config);
    for (size_t i = 0; i < config->samples; ++i) {
        uint64_t begin, end;
        if (!now(config->clock_context, &begin))
            return false;
        batch(config);
        if (!now(config->clock_context, &end) || end < begin)
            return false;
        ring[i % capacity] = end - begin;
    }
    size_t count = config->samples < capacity ? config->samples : capacity;
    return zbench_summarize(ring, count, config->operations, out);
}

static void sift(uint64_t *a, size_t root, size_t n)
{
    uint64_t value = a[root];
    while (root < n / 2) {
        size_t child = root * 2 + 1;
        if (child + 1 < n && a[child] < a[child + 1])
            ++child;
        if (value >= a[child])
            break;
        a[root] = a[child];
        root = child;
    }
    a[root] = value;
}

static void sort_samples(uint64_t *a, size_t n)
{
    for (size_t i = n / 2; i > 0; --i)
        sift(a, i - 1, n);
    while (n > 1) {
        uint64_t top = a[0];
        a[0] = a[--n];
        a[n] = top;
        sift(a, 0, n);
    }
}

/* Sum quotient and remainder separately so even a full-width sum fits. */
static long double average(const uint64_t *a, size_t n)
{
    uint64_t whole = 0;
    size_t rem = 0;
    for (size_t i = 0; i < n; ++i) {
        whole += a[i] / n;
        size_t part = a[i] % n;
        if (part >= n - rem) {
            ++whole;
            rem = part - (n - rem);
        } else {
            rem += part;
        }
    }
    return whole + (long double)rem / n;
}

/* Center before converting to preserve small differences near UINT64_MAX. */
static long double deviation(const uint64_t *a, size_t n)
{
    long double mean = 0, m2 = 0;
    for (size_t i = 0; i < n; ++i) {
        long double x = a[i] - a[0];
        long double delta = x - mean;
        mean += delta / (i + 1);
        m2 += delta * (x - mean);
    }
    return sqrtl(m2 / n);
}

bool zbench_summarize(uint64_t *samples, size_t count, uint32_t operations,
                      zbench_summary *out)
{
    if (!samples || !count || !operations || !out)
        return false;
    sort_samples(samples, count);
    size_t trim = count / 10;
    long double ops = operations;
    long double median = average(samples + (count - 1) / 2, 2 - count % 2);
    uint64_t lo = samples[(count - 1) / 2], hi = samples[count / 2];
    uint64_t twice_rate = 2 * billion * operations;
    uint64_t floor_rate = hi && hi <= twice_rate ? twice_rate / (lo + hi) : 0;
    long double rate = median ? billion * ops / median : 0;
    *out = (zbench_summary){
        .count = count,
        .min = samples[0] / ops,
        .p50 = median / ops,
        .p95 = samples[count - 1 - count / 20] / ops,
        .p99 = samples[count - 1 - count / 100] / ops,
        .max = samples[count - 1] / ops,
        .trimmed_mean = average(samples + trim, count - 2 * trim) / ops,
        .stddev = deviation(samples, count) / ops,
        .ops_sec = rate,
        .ops_sec_floor = floor_rate,
    };
    return true;
}

bool zbench_compare(long double baseline_ns, long double current_ns,
                    uint32_t threshold_bp, zbench_comparison *out)
{
    if (!out || !(baseline_ns > 0) || !(current_ns >= 0) ||
        baseline_ns > 0x1p64L || current_ns > 0x1p64L)
        return false;
    long double scaled = (current_ns - baseline_ns) * 10000;
    if (scaled >= baseline_ns * 0x1p63L)
        return false;
    long double change = scaled / baseline_ns;
    long double rounded = roundl(change);
    if (rounded >= 0x1p63L)
        return false;
    *out = (zbench_comparison){(int64_t)rounded, change > threshold_bp};
    return true;
}

typedef struct {
    char *next;
    size_t left;
} output;

static void put(output *dst, char c)
{
    if (dst->left) {
        *dst->next++ = c;
        --dst->left;
    }
}

static void literal(output *dst, const char *s)
{
    while (*s)
        put(dst, *s++);
}

static void number(output *dst, uint64_t value)
{
    char digits[20];
    size_t n = 0;
    do {
        digits[n++] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    while (n)
        put(dst, digits[--n]);
}

/* Locale-independent decimal output with up to twelve fractional places. */
static void metric(output *dst, const char *key, long double value)
{
    if (!(value >= 0 && value < 0x1p64L)) {
        dst->left = 0;
        return;
    }
    literal(dst, key);
    uint64_t whole = (uint64_t)value;
    const uint64_t scale = 1000000000000;
    uint64_t frac = (uint64_t)roundl((value - whole) * scale);
    number(dst, whole + frac / scale);
    frac %= scale;
    if (frac)
        put(dst, '.');
    for (uint64_t place = scale / 10; frac; place /= 10) {
        put(dst, (char)('0' + frac / place));
        frac %= place;
    }
}

static void comparison_json(output *dst, const zbench_comparison *c)
{
    literal(dst, ",\"change_bp\":");
    uint64_t magnitude = (uint64_t)c->change_bp;
    if (c->change_bp < 0) {
        put(dst, '-');
        magnitude = 0 - magnitude;
    }
    number(dst, magnitude);
    literal(dst, c->regression ? ",\"regression\":true" : ",\"regression\":false");
}

bool zbench_report_json(char *buffer, size_t capacity, const zbench_summary *summary,
                        const zbench_comparison *comparison)
{
    if (!buffer || !capacity)
        return false;
    buffer[0] = '\0';
    if (!summary || !summary->count)
        return false;
    output dst = {buffer, capacity};
    literal(&dst, "{\"count\":");
    number(&dst, summary->count);
    metric(&dst, ",\"ns_per_op\":{\"min\":", summary->min);
    metric(&dst, ",\"p50\":", summary->p50);
    metric(&dst, ",\"p95\":", summary->p95);
    metric(&dst, ",\"p99\":", summary->p99);
    metric(&dst, ",\"max\":", summary->max);
    metric(&dst, ",\"trimmed_mean\":", summary->trimmed_mean);
    metric(&dst, ",\"stddev\":", summary->stddev);
    metric(&dst, "},\"ops_sec\":", summary->ops_sec);
    literal(&dst, ",\"ops_sec_floor\":");
    number(&dst, summary->ops_sec_floor);
    if (comparison)
        comparison_json(&dst, comparison);
    put(&dst, '}');
    if (!dst.left) {
        buffer[0] = '\0';
        return false;
    }
    *dst.next = '\0';
    return true;
}
