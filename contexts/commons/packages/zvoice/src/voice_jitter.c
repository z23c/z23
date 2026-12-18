/* SPDX-License-Identifier: Apache-2.0 */
#include "zvoice_internal.h"
#include <string.h>

bool zvc_init(zvc_jitter *q, size_t count)
{
    if (!q || !valid_count(count)) return false;
    *q = (zvc_jitter){.count = count, .delay = 2, .target = 2};
    return true;
}

static void measure(zvc_jitter *q, uint16_t seq, uint32_t ms)
{
    if (!q->started) {
        q->started = true;
        q->next = seq;
    } else {
        int delta = seq - q->last;
        if (delta > 32767) delta -= 65536;
        if (delta < -32768) delta += 65536;
        double d = (double)(uint32_t)(ms - q->arrival_ms) - delta * 20;
        if (d < 0) d = -d;
        q->jitter_ms += (d - q->jitter_ms) / 16;
        double extra = q->jitter_ms / 5;
        q->target = 2 + (extra > 4 ? 4 : (unsigned)extra);
    }
    q->last = seq;
    q->arrival_ms = ms;
}

/* Rewind before the first playout only if no buffered tail would be evicted. */
static bool can_rewind(const zvc_jitter *q, uint16_t seq)
{
    unsigned back = (uint16_t)(q->next - seq);
    if (q->playing || back >= ZVC_SLOTS) return false;
    for (unsigned i = ZVC_SLOTS - back; i < ZVC_SLOTS; ++i)
        if (q->slots[(q->next + i) % ZVC_SLOTS].full) return false;
    return true;
}

bool zvc_push(zvc_jitter *q, uint16_t seq, uint32_t ms,
              const uint8_t *packet, size_t bytes)
{
    if (!q || !valid_count(q->count) || bytes != q->count / 2 + 4) return false;
    bool rewind = q->started && (uint16_t)(seq - q->next) >= ZVC_SLOTS;
    if (rewind && !can_rewind(q, seq)) return false;
    zvc_slot *slot = &q->slots[seq % ZVC_SLOTS];
    if (slot->full || !zvc_decode(packet, bytes, slot->samples, q->count)) return false;
    slot->full = true;
    if (rewind) q->next = seq;
    measure(q, seq, ms);
    return true;
}

/* Compare equal-length windows using normalized squared autocorrelation.
 * Stride three keeps the search cost comparable at both sample rates. */
static size_t pitch(const int16_t *x, size_t n)
{
    size_t stride = n / ZVC_NARROW;
    size_t best = n / 4;
    double score = 0;
    for (size_t lag = n / 8; lag <= n / 2; ++lag) {
        double a = 0, b = 0, dot = 0;
        for (size_t i = n / 2; i < n; i += stride) {
            double u = x[i], v = x[i-lag];
            dot += u * v;
            a += u * u;
            b += v * v;
        }
        if (dot > 0 && dot * dot > score * a * b) {
            score = dot * dot / (a * b);
            best = lag;
        }
    }
    return best;
}

static void conceal(zvc_jitter *q, int16_t *out)
{
    size_t n = q->count;
    if (!q->concealed) q->lag = pitch(q->history, n);
    double fade = 1, factor = 1 - 0.45 / n;
    for (size_t i = 0; i < n; ++i) {
        double x = q->history[n - q->lag + i % q->lag];
        if (i < n / 40)
            x = q->history[n-1] + (x - q->history[n-1]) * (i + 1) / (n / 40);
        out[i] = (int16_t)(x * (fade *= factor));
    }
    q->concealed = true;
}

static void recover(zvc_jitter *q, int16_t *out)
{
    size_t ramp = q->count / 10;
    for (size_t i = 0; i < ramp; ++i) {
        double x = q->history[q->count - q->lag + i % q->lag];
        out[i] = (int16_t)(x + (out[i] - x) * (i + 1) / ramp);
    }
    q->concealed = false;
}

/* Grow one tick at a time. Shrink after sustained headroom, blending
 * across the skipped packet and only when its successor is available. */
static bool adjust_delay(zvc_jitter *q)
{
    if (q->delay <= q->target) q->stable = 0;
    if (q->delay < q->target) {
        ++q->delay;
        return true;
    }
    if (q->delay > q->target && ++q->stable >= 50 &&
        q->slots[(q->next + 1) % ZVC_SLOTS].full) {
        q->stable = 0;
        --q->delay;
        q->slots[q->next++ % ZVC_SLOTS].full = false;
        q->lag = pitch(q->history, q->count);
        q->concealed = true;
    }
    return false;
}

zvc_result zvc_pull(zvc_jitter *q, int16_t *out, size_t capacity)
{
    if (!q || !out || !valid_count(q->count) || capacity < q->count) return ZVC_ERROR;
    size_t bytes = q->count * sizeof *out;
    if (!q->started || (!q->playing && q->startup < q->target)) {
        if (q->started) {
            ++q->startup;
        }
        memset(out, 0, bytes);
        return ZVC_WAIT;
    }
    if (!q->playing) {
        q->delay = q->startup;
        q->playing = true;
    }
    bool extend = adjust_delay(q);
    zvc_slot *slot = &q->slots[q->next % ZVC_SLOTS];
    if (extend || !slot->full) {
        conceal(q, out);
    } else {
        memcpy(out, slot->samples, bytes);
        if (q->concealed) recover(q, out);
        slot->full = false;
    }
    if (!extend) ++q->next;
    memcpy(q->history, out, bytes);
    return q->concealed ? ZVC_PLC : ZVC_AUDIO;
}
