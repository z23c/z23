/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgpu/zgpu.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool cpu_dispatch(void *context, const struct zgpu_job *job);

static void *cpu_map(void *context, size_t offset, size_t bytes)
{
    (void)bytes;
    return (unsigned char *)context + offset;
}

static bool cpu_recover(void *context)
{
    return context != NULL;
}

static const struct zgpu_backend_ops cpu_ops = {cpu_dispatch, cpu_map, cpu_recover};

struct zgpu_caps zgpu_cpu_caps(void)
{
    return (struct zgpu_caps){
        .backend = ZGPU_BACKEND_CPU_REF, .vendor = ZGPU_VENDOR_CPU,
        .device_name = "CPU reference", .max_buffer_bytes = SIZE_MAX,
        .max_workgroup_x = 1, .max_workgroup_y = 1, .max_workgroup_z = 1,
        .available = true, .supports_compute = true, .unified_memory = true
    };
}

static bool caps_match(const struct zgpu_caps *c, const struct zgpu_requirements *r)
{
    return c->vram_bytes >= r->min_vram_bytes &&
           (!r->supports_compute || c->supports_compute) &&
           (!r->supports_f16 || c->supports_f16) &&
           (!r->supports_bf16 || c->supports_bf16) &&
           (!r->supports_int8_dp4a || c->supports_int8_dp4a) &&
           (!r->supports_video_decode || c->supports_video_decode) &&
           (!r->supports_video_encode || c->supports_video_encode) &&
           (!r->unified_memory || c->unified_memory);
}

static unsigned feature_count(const struct zgpu_caps *c)
{
    return (unsigned)c->supports_compute + c->supports_f16 + c->supports_bf16 +
           c->supports_int8_dp4a + c->supports_video_decode + c->supports_video_encode +
           c->unified_memory;
}

static bool higher_capability(const struct zgpu_caps *a, const struct zgpu_caps *b)
{
    unsigned af = feature_count(a), bf = feature_count(b);
    if (af != bf) return af > bf;
    if (a->vram_bytes != b->vram_bytes) return a->vram_bytes > b->vram_bytes;
    if (a->max_buffer_bytes != b->max_buffer_bytes) return a->max_buffer_bytes > b->max_buffer_bytes;
    if (a->max_workgroup_x != b->max_workgroup_x) return a->max_workgroup_x > b->max_workgroup_x;
    if (a->max_workgroup_y != b->max_workgroup_y) return a->max_workgroup_y > b->max_workgroup_y;
    if (a->max_workgroup_z != b->max_workgroup_z) return a->max_workgroup_z > b->max_workgroup_z;
    return a->hardware_qualified && !b->hardware_qualified;
}

static bool hardware_kind(enum zgpu_backend_kind backend)
{
    return backend >= ZGPU_BACKEND_VULKAN && backend <= ZGPU_BACKEND_ROCM;
}

static bool hardware_match(const struct zgpu_caps *c, const struct zgpu_requirements *r)
{
    return hardware_kind(c->backend) && c->available && caps_match(c, r) &&
           (!r->require_qualified || c->hardware_qualified);
}

bool zgpu_select_best_device(const struct zgpu_caps *devices, size_t count,
                             const struct zgpu_requirements *r, struct zgpu_caps *out)
{
    if (!r || !out || (count && !devices)) return false;
    const struct zgpu_caps *best = NULL;
    for (size_t i = 0; i < count; ++i) {
        const struct zgpu_caps *c = &devices[i];
        if (!hardware_match(c, r)) continue;
        if (!best || higher_capability(c, best)) best = c;
    }
    struct zgpu_caps cpu = zgpu_cpu_caps();
    if (!best && r->allow_cpu_fallback && caps_match(&cpu, r)) best = &cpu;
    if (!best) return false;
    *out = *best;
    return true;
}

static bool device_init(struct zgpu_device *device, const struct zgpu_caps *caps,
                        const struct zgpu_backend_ops *ops, void *context,
                        size_t budget, struct zgpu_slot *slots, size_t count)
{
    if (!device || !caps->available || !ops || !ops->dispatch || !ops->recover) return false;
    if (!budget || !slots || !count || count > UINT16_MAX ||
        count > SIZE_MAX / sizeof(*slots)) return false;
    memset(slots, 0, count * sizeof(*slots));
    *device = (struct zgpu_device){
        .caps = *caps, .state = ZGPU_DEVICE_READY, .epoch = 1,
        .vram_budget_bytes = budget, .slots = slots, .slot_count = count,
        .ops = ops, .context = context
    };
    return true;
}

bool zgpu_device_init_cpu(struct zgpu_device *device, void *arena, size_t arena_bytes,
                          size_t budget, struct zgpu_slot *slots, size_t count)
{
    if (!arena || budget > arena_bytes) return false;
    struct zgpu_caps caps = zgpu_cpu_caps();
    caps.max_buffer_bytes = budget;
    return device_init(device, &caps, &cpu_ops, arena, budget, slots, count);
}

bool zgpu_device_init_backend(struct zgpu_device *device, const struct zgpu_caps *caps,
                              const struct zgpu_backend_ops *ops, void *context,
                              size_t budget, struct zgpu_slot *slots, size_t count)
{
    if (!caps || !hardware_kind(caps->backend) || budget > caps->vram_bytes) return false;
    return device_init(device, caps, ops, context, budget, slots, count);
}

static bool ready(const struct zgpu_device *device)
{
    return device && device->epoch != 0 && device->state == ZGPU_DEVICE_READY;
}

bool zgpu_device_mark_lost(struct zgpu_device *device)
{
    if (!ready(device)) return false;
    device->state = ZGPU_DEVICE_LOST;
    memset(device->slots, 0, device->slot_count * sizeof(*device->slots));
    device->used_bytes = 0;
    return true;
}

bool zgpu_device_recover(struct zgpu_device *device)
{
    if (!device || device->state != ZGPU_DEVICE_LOST) return false;
    device->state = ZGPU_DEVICE_RECOVERING;
    if (device->epoch == UINT32_MAX || !device->ops->recover(device->context)) {
        device->state = ZGPU_DEVICE_FAILED;
        return false;
    }
    ++device->epoch;
    device->state = ZGPU_DEVICE_READY;
    return true;
}

static struct zgpu_slot *resolve(const struct zgpu_device *device, zgpu_buf_t handle)
{
    if (!ready(device) || (handle >> 32) != device->epoch) return NULL;
    size_t index = handle & UINT16_MAX;
    uint16_t generation = (uint16_t)(handle >> 16);
    if (index >= device->slot_count) return NULL;
    struct zgpu_slot *slot = &device->slots[index];
    return slot->bytes && slot->generation == generation ? slot : NULL;
}

static size_t free_slot(const struct zgpu_device *device)
{
    for (size_t i = 0; i < device->slot_count; ++i) {
        const struct zgpu_slot *slot = &device->slots[i];
        if (!slot->bytes && slot->generation != UINT16_MAX) return i;
    }
    return device->slot_count;
}

static size_t blocking_end(const struct zgpu_device *device, size_t start, size_t end)
{
    size_t next = start;
    for (size_t i = 0; i < device->slot_count; ++i) {
        const struct zgpu_slot *s = &device->slots[i];
        if (!s->bytes || s->offset >= end || s->offset + s->bytes <= start) continue;
        if (s->offset + s->bytes > next) next = s->offset + s->bytes;
    }
    return next;
}

static bool first_fit(const struct zgpu_device *device, size_t bytes,
                      size_t alignment, size_t *offset)
{
    size_t mask = alignment - 1;
    size_t base = device->ops == &cpu_ops ? (uintptr_t)device->context & mask : 0;
    size_t start = 0;
    size_t limit = device->vram_budget_bytes - bytes;
    while (start <= limit) {
        size_t padding = ((size_t)0 - base - start) & mask;
        if (padding > limit - start) return false;
        start += padding;
        size_t next = blocking_end(device, start, start + bytes);
        if (next == start) {
            *offset = start;
            return true;
        }
        start = next;
    }
    return false;
}

zgpu_buf_t zgpu_alloc(struct zgpu_device *device, size_t bytes, size_t alignment, bool host_visible)
{
    if (!ready(device) || !bytes || alignment < 16 || (alignment & (alignment - 1))) return 0;
    if (bytes > device->caps.max_buffer_bytes ||
        bytes > device->vram_budget_bytes - device->used_bytes) return 0;
    if (host_visible && !device->ops->map) return 0;
    size_t index = free_slot(device), offset;
    if (index == device->slot_count || !first_fit(device, bytes, alignment, &offset)) return 0;
    struct zgpu_slot *slot = &device->slots[index];
    *slot = (struct zgpu_slot){offset, bytes, (uint16_t)(slot->generation + 1), host_visible};
    device->used_bytes += bytes;
    return ((uint64_t)device->epoch << 32) | ((uint64_t)slot->generation << 16) | index;
}

bool zgpu_free(struct zgpu_device *device, zgpu_buf_t handle)
{
    struct zgpu_slot *slot = resolve(device, handle);
    if (!slot) return false;
    device->used_bytes -= slot->bytes;
    slot->bytes = 0;
    return true;
}

void *zgpu_map(const struct zgpu_device *device, zgpu_buf_t handle)
{
    const struct zgpu_slot *slot = resolve(device, handle);
    if (!slot || !slot->host_visible) return NULL;
    return device->ops->map(device->context, slot->offset, slot->bytes);
}

static bool utf8_second_valid(unsigned char lead, unsigned char second)
{
    switch (lead) {
    case 0xe0: return second >= 0xa0;
    case 0xed: return second < 0xa0;
    case 0xf0: return second >= 0x90;
    case 0xf4: return second < 0x90;
    default: return true;
    }
}

static size_t utf8_width(const unsigned char *bytes, size_t remaining)
{
    unsigned char lead = bytes[0];
    if (lead < 0xc2 || lead > 0xf4) return 0;
    size_t width = lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
    if (remaining < width) return 0;
    if (!utf8_second_valid(lead, bytes[1])) return 0;
    for (size_t i = 1; i < width; ++i) {
        if ((bytes[i] & 0xc0) != 0x80) return 0;
    }
    return width;
}

static void escape_name(const char name[64], char *escaped)
{
    static const char hex[] = "0123456789abcdef";
    size_t length = 0;
    for (size_t i = 0; i < 64 && name[i]; ++i) {
        unsigned char byte = (unsigned char)name[i];
        size_t width = byte > 127 ? utf8_width((const unsigned char *)name + i, 64 - i) : 0;
        if (width) {
            memcpy(escaped + length, name + i, width);
            length += width;
            i += width - 1;
        } else if (byte < 32 || byte >= 127) {
            memcpy(escaped + length, "\\u00", 4);
            escaped[length + 4] = hex[byte >> 4];
            escaped[length + 5] = hex[byte & 15];
            length += 6;
        } else {
            if (byte == '"' || byte == '\\') escaped[length++] = '\\';
            escaped[length++] = (char)byte;
        }
    }
    escaped[length] = '\0';
}

static const char *json_bool(bool value)
{
    return value ? "true" : "false";
}

bool zgpu_caps_json(const struct zgpu_device *device, char *buf, size_t capacity)
{
    if (!buf || !capacity) return false;
    buf[0] = '\0';
    if (!device || !device->epoch) return false;
    const struct zgpu_caps *c = &device->caps;
    char name[64 * 6 + 1];
    escape_name(c->device_name, name);
    int length = snprintf(buf, capacity,
        "{\"backend\":%d,\"vendor\":%d,\"device_name\":\"%s\","
        "\"vram_bytes\":%" PRIu64 ",\"max_buffer_bytes\":%" PRIu64 ","
        "\"max_workgroup_x\":%" PRIu32 ",\"max_workgroup_y\":%" PRIu32 ","
        "\"max_workgroup_z\":%" PRIu32 ",\"available\":%s,\"hardware_qualified\":%s,"
        "\"supports_compute\":%s,\"supports_f16\":%s,\"supports_bf16\":%s,"
        "\"supports_int8_dp4a\":%s,\"supports_video_decode\":%s,\"supports_video_encode\":%s,"
        "\"unified_memory\":%s,\"state\":%d,\"epoch\":%" PRIu32 ","
        "\"vram_budget_bytes\":%zu,\"used_bytes\":%zu}",
        (int)c->backend, (int)c->vendor, name, c->vram_bytes, c->max_buffer_bytes,
        c->max_workgroup_x, c->max_workgroup_y, c->max_workgroup_z,
        json_bool(c->available), json_bool(c->hardware_qualified),
        json_bool(c->supports_compute), json_bool(c->supports_f16), json_bool(c->supports_bf16),
        json_bool(c->supports_int8_dp4a), json_bool(c->supports_video_decode),
        json_bool(c->supports_video_encode), json_bool(c->unified_memory),
        (int)device->state, device->epoch, device->vram_budget_bytes, device->used_bytes);
    if (length >= 0 && (size_t)length < capacity) return true;
    buf[0] = '\0';
    return false;
}

static bool product(size_t a, size_t b, size_t *out)
{
    if (!a || !b || a > SIZE_MAX / b) return false;
    *out = a * b;
    return true;
}

static const struct zgpu_slot *float_slot(const struct zgpu_device *device, zgpu_buf_t handle,
                                          size_t count)
{
    const struct zgpu_slot *slot = resolve(device, handle);
    return slot && count <= slot->bytes / sizeof(float) ? slot : NULL;
}

static bool dispatch(struct zgpu_device *device, struct zgpu_job job,
                     zgpu_buf_t dst, size_t dst_count, zgpu_buf_t a, size_t a_count,
                     zgpu_buf_t b, size_t b_count)
{
    const struct zgpu_slot *output = float_slot(device, dst, dst_count);
    const struct zgpu_slot *left = float_slot(device, a, a_count);
    const struct zgpu_slot *right = b_count ? float_slot(device, b, b_count) : NULL;
    if (!output || !left || output == left || output == right) return false;
    if (b_count && !right) return false;
    if (!device->caps.supports_compute || !isfinite(job.parameter)) return false;
    job.dst = output->offset;
    job.a = left->offset;
    if (right) job.b = right->offset;
    return device->ops->dispatch(device->context, &job);
}

bool zgpu_dispatch_vec_add_f32(struct zgpu_device *device, zgpu_buf_t dst,
                              zgpu_buf_t a, zgpu_buf_t b, size_t n)
{
    if (!n) return false;
    struct zgpu_job job = {.operation = ZGPU_OP_VEC_ADD, .n = n};
    return dispatch(device, job, dst, n, a, n, b, n);
}

bool zgpu_dispatch_saxpy_f32(struct zgpu_device *device, zgpu_buf_t y,
                            zgpu_buf_t x, size_t n, float alpha)
{
    if (!n) return false;
    struct zgpu_job job = {.operation = ZGPU_OP_SAXPY, .n = n, .parameter = alpha};
    return dispatch(device, job, y, n, x, n, 0, 0);
}

bool zgpu_dispatch_gemm_f32(struct zgpu_device *device, zgpu_buf_t c,
                           zgpu_buf_t a, zgpu_buf_t b, size_t m, size_t n, size_t k)
{
    size_t mn, mk, kn;
    if (!product(m, n, &mn) || k > SIZE_MAX / mn ||
        !product(m, k, &mk) || !product(k, n, &kn)) return false;
    struct zgpu_job job = {.operation = ZGPU_OP_GEMM, .m = m, .n = n, .k = k};
    return dispatch(device, job, c, mn, a, mk, b, kn);
}

bool zgpu_dispatch_layernorm_f32(struct zgpu_device *device, zgpu_buf_t dst,
                                zgpu_buf_t x, size_t rows, size_t cols, float epsilon)
{
    size_t count;
    if (!(epsilon > 0) || !product(rows, cols, &count)) return false;
    struct zgpu_job job = {.operation = ZGPU_OP_LAYERNORM, .m = rows, .n = cols,
                           .parameter = epsilon};
    return dispatch(device, job, dst, count, x, count, 0, 0);
}

bool zgpu_dispatch_particle_step_f32(struct zgpu_device *device, zgpu_buf_t positions,
                                    zgpu_buf_t velocities, size_t count, float dt)
{
    size_t components;
    if (!product(count, 3, &components)) return false;
    struct zgpu_job job = {.operation = ZGPU_OP_PARTICLE_STEP, .n = components, .parameter = dt};
    return dispatch(device, job, positions, components, velocities, components, 0, 0);
}

static float load_float(const unsigned char *p, size_t i)
{
    float value;
    memcpy(&value, p + i * sizeof(value), sizeof(value));
    return value;
}

static bool store_result(unsigned char *p, size_t i, double value, bool write)
{
    if (!isfinite(value) || value < -FLT_MAX || value > FLT_MAX) return false;
    if (write) {
        float rounded = (float)value;
        memcpy(p + i * sizeof(rounded), &rounded, sizeof(rounded));
    }
    return true;
}

static bool cpu_vector(unsigned char *arena, const struct zgpu_job *job, bool write)
{
    unsigned char *dst = arena + job->dst;
    bool add = job->operation == ZGPU_OP_VEC_ADD;
    const unsigned char *rhs = add ? arena + job->b : dst;
    double scale = add ? 1.0 : job->parameter;
    for (size_t i = 0; i < job->n; ++i) {
        double x = load_float(arena + job->a, i), y = load_float(rhs, i);
        if (!isfinite(x) || !isfinite(y)) return false;
        if (!store_result(dst, i, y + scale * x, write)) return false;
    }
    return true;
}

enum { GEMM_TILE = 16 };

static size_t tile_size(size_t remaining)
{
    return remaining < GEMM_TILE ? remaining : GEMM_TILE;
}

static void gemm_accumulate(double sums[GEMM_TILE][GEMM_TILE], const unsigned char *arena,
                            const struct zgpu_job *job, size_t row, size_t col)
{
    size_t rows = tile_size(job->m - row), cols = tile_size(job->n - col);
    for (size_t block = 0; block < job->k; block += GEMM_TILE) {
        size_t depth = tile_size(job->k - block);
        for (size_t i = 0; i < rows; ++i) {
            for (size_t p = block; p < block + depth; ++p) {
                double a = load_float(arena + job->a, (row + i) * job->k + p);
                for (size_t j = 0; j < cols; ++j)
                    sums[i][j] += a * load_float(arena + job->b, p * job->n + col + j);
            }
        }
    }
}

static bool cpu_gemm(unsigned char *arena, const struct zgpu_job *job, bool write)
{
    unsigned char *c = arena + job->dst;
    for (size_t row = 0; row < job->m; row += GEMM_TILE) {
        for (size_t col = 0; col < job->n; col += GEMM_TILE) {
            double sums[GEMM_TILE][GEMM_TILE] = {0};
            size_t rows = tile_size(job->m - row), cols = tile_size(job->n - col);
            for (size_t i = 0; i < rows; ++i) {
                for (size_t j = 0; j < cols; ++j)
                    sums[i][j] = load_float(c, (row + i) * job->n + col + j);
            }
            gemm_accumulate(sums, arena, job, row, col);
            for (size_t i = 0; i < rows; ++i) {
                for (size_t j = 0; j < cols; ++j) {
                    size_t index = (row + i) * job->n + col + j;
                    if (!store_result(c, index, sums[i][j], write)) return false;
                }
            }
        }
    }
    return true;
}

static bool normalize_row(unsigned char *dst, const unsigned char *x,
                          size_t cols, double epsilon, bool write)
{
    double mean = 0, squares = 0;
    for (size_t i = 0; i < cols; ++i) {
        double value = load_float(x, i);
        if (!isfinite(value)) return false;
        mean += value;
    }
    mean /= (double)cols;
    for (size_t i = 0; i < cols; ++i) {
        double delta = load_float(x, i) - mean;
        squares += delta * delta;
    }
    double divisor = sqrt(squares / (double)cols + epsilon);
    if (!isfinite(divisor) || divisor <= 0) return false;
    for (size_t i = 0; i < cols; ++i) {
        if (!store_result(dst, i, (load_float(x, i) - mean) / divisor, write)) return false;
    }
    return true;
}

static bool cpu_layernorm(unsigned char *arena, const struct zgpu_job *job, bool write)
{
    for (size_t row = 0; row < job->m; ++row) {
        size_t offset = row * job->n * sizeof(float);
        if (!normalize_row(arena + job->dst + offset, arena + job->a + offset,
                           job->n, job->parameter, write)) return false;
    }
    return true;
}

static bool cpu_run(unsigned char *arena, const struct zgpu_job *job, bool write)
{
    if (job->operation == ZGPU_OP_GEMM) return cpu_gemm(arena, job, write);
    if (job->operation == ZGPU_OP_LAYERNORM) return cpu_layernorm(arena, job, write);
    return cpu_vector(arena, job, write);
}

static bool cpu_dispatch(void *context, const struct zgpu_job *job)
{
    /* Finish validation before modifying any output, including in-place updates. */
    return cpu_run(context, job, false) && cpu_run(context, job, true);
}

static enum zgpu_quality_tier thermal_floor(int32_t temp, unsigned battery, bool ac)
{
    if (temp >= 90000 || (!ac && battery <= 10)) return ZGPU_QUALITY_POWER_SAVE;
    if (temp >= 80000 || (!ac && battery <= 25)) return ZGPU_QUALITY_LOW;
    return ZGPU_QUALITY_ULTRA;
}

enum zgpu_quality_tier zgpu_governor_update(struct zgpu_governor *g,
                                           uint32_t frame, uint32_t target, int32_t temp,
                                           unsigned battery, bool ac)
{
    if (!g) return ZGPU_QUALITY_POWER_SAVE;
    enum zgpu_quality_tier floor = thermal_floor(temp, battery, ac);
    if (g->tier < floor) {
        *g = (struct zgpu_governor){.tier = floor};
        return g->tier;
    }
    bool slow = target && frame > target && frame - target > target / 10;
    bool cool = target && frame < target - target / 5 && temp < 75000 &&
                (ac || battery > 30);
    g->slow_samples = slow ? g->slow_samples + 1 : 0;
    g->cool_samples = cool ? g->cool_samples + 1 : 0;
    if (g->slow_samples >= 3) {
        if (g->tier < ZGPU_QUALITY_POWER_SAVE) ++g->tier;
        g->slow_samples = 0;
    }
    if (g->cool_samples >= 8) {
        if (g->tier > floor) --g->tier;
        g->cool_samples = 0;
    }
    return g->tier;
}

static bool verify_sample(double ref, double got, double abs_tol, double rel_tol,
                          struct zgpu_verify_report *out)
{
    if (!isfinite(ref) || !isfinite(got)) {
        out->max_abs_err = INFINITY;
        out->max_rel_err = INFINITY;
        return false;
    }
    double scale = fabs(ref), abs_err = fabs(got - ref);
    double rel_err = scale > 0 ? abs_err / scale : (abs_err > 0 ? INFINITY : 0);
    if (abs_err > out->max_abs_err) out->max_abs_err = abs_err;
    if (rel_err > out->max_rel_err) out->max_rel_err = rel_err;
    return abs_err <= abs_tol + rel_tol * scale;
}

bool zgpu_verify_f32(const float *ref, const float *got, size_t n, float abs_tol, float rel_tol,
                     struct zgpu_verify_report *out)
{
    if (!out) return false;
    *out = (struct zgpu_verify_report){.first_mismatch_idx = SIZE_MAX};
    if ((n && (!ref || !got)) || n > SIZE_MAX / sizeof(float) ||
        !isfinite(abs_tol) || !isfinite(rel_tol) || abs_tol < 0 || rel_tol < 0) return false;
    for (size_t i = 0; i < n; ++i) {
        if (verify_sample(ref[i], got[i], abs_tol, rel_tol, out)) continue;
        if (out->mismatch_count == 0) out->first_mismatch_idx = i;
        ++out->mismatch_count;
    }
    return out->mismatch_count == 0;
}
