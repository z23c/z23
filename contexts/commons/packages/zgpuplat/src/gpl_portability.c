// SPDX-License-Identifier: Apache-2.0
#include "zgpl_internal.h"

static bool supported(zgpl_command c, const zgpl_profile *p)
{
    if (c.op != ZGPL_BIND && c.offset)
        return false;
    switch (c.op) {
    case ZGPL_BEGIN: return c.arg && c.arg <= p->attachments;
    case ZGPL_BIND: return c.arg < p->descriptors && c.offset % p->alignment == 0;
    case ZGPL_PUSH: return c.arg && c.arg % 4 == 0 && c.arg <= p->push_bytes;
    case ZGPL_DRAW: return c.arg != 0;
    case ZGPL_END: return c.arg == 0;
    default: return false;
    }
}

typedef struct { bool begun, bound, drawn, ended; } pass;

static bool accept(pass *state, zgpl_command c)
{
    if (state->ended || (c.op == ZGPL_BEGIN) == state->begun)
        return false;
    // Checking every modulus is equivalent to requiring the LCM.
    for (unsigned i = 0; i < ZGPL_API_COUNT; ++i)
        if (!supported(c, zgpl_backend(i)))
            return false;
    switch (c.op) {
    case ZGPL_BEGIN: state->begun = true; break;
    case ZGPL_BIND: state->bound = true; break;
    case ZGPL_DRAW: state->drawn = state->bound; return state->bound;
    case ZGPL_END: state->ended = state->drawn; return state->drawn;
    default: break;
    }
    return true;
}

static bool replay(const zgpl_stream *stream, pass *state)
{
    if (!stream || stream->count > ZGPL_CAPACITY)
        return false;
    for (unsigned i = 0; i < stream->count; ++i)
        if (!accept(state, stream->commands[i]))
            return false;
    return true;
}

bool zgpl_encode(zgpl_stream *stream, zgpl_command command)
{
    pass state = {};
    if (!replay(stream, &state) || stream->count == ZGPL_CAPACITY || !accept(&state, command))
        return false;
    stream->commands[stream->count++] = command;
    return true;
}

bool zgpl_validate(const zgpl_stream *stream)
{
    pass state = {};
    return replay(stream, &state) && state.ended;
}

bool zgpl_submit(zgpl_queue *queue, const zgpl_stream *stream)
{
    if (!queue || !stream || !disjoint(queue, sizeof *queue, stream, sizeof *stream))
        return false;
    if (queue->completed > queue->submitted || queue->submitted == UINT64_MAX ||
        !zgpl_validate(stream))
        return false;
    for (unsigned i = 0; i < ZGPL_API_COUNT; ++i)
        if (queue->submitted - queue->completed >= zgpl_backend(i)->frames_in_flight)
            return false;
    ++queue->submitted;
    return true;
}
