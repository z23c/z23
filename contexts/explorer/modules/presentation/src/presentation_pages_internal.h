/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private pages-window session shared by the software surface. */

#ifndef ZCL_PRESENTATION_PAGES_INTERNAL_H
#define ZCL_PRESENTATION_PAGES_INTERNAL_H

#include "presentation/presentation.h"

struct RGFW_window;
struct RGFW_surface;
union RGFW_event;

bool present_clipboard_write_image(const struct zcl_present_window_v1 *page);
bool present_show_copy_feedback(
    struct RGFW_window *window, const struct zcl_present_window_v1 *page,
    const struct zcl_present_window_copy_v1 *copy,
    struct RGFW_surface **surface, uint8_t *scaled_pixels);
bool present_replace_surface(
    struct RGFW_window *window, const struct zcl_present_window_v1 *page,
    int32_t width, int32_t height, struct RGFW_surface **surface,
    uint8_t **scaled_pixels, uint32_t action_count,
    uint32_t focused_control,
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    const struct zcl_present_window_hover_v1 *hover,
    uint32_t hover_index, bool required_invalid);
bool present_redraw(
    struct RGFW_window *window, const struct zcl_present_window_v1 *page,
    struct RGFW_surface **surface, uint8_t **scaled_pixels,
    uint32_t action_count, uint32_t focused_control,
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    const struct zcl_present_window_hover_v1 *hover,
    uint32_t hover_index, bool required_invalid);

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
/* Everything one native pages window needs while its event loop runs. */
struct present_pages_run {
    struct RGFW_window *window;
    struct RGFW_surface *surface;
    uint8_t *scaled_pixels;
    const struct zcl_present_window_pages_v1 *pages;
    uint32_t action_count;
    struct zcl_present_window_form_v1 *form;
    struct zcl_present_window_canvas_v1 *canvas;
    const struct zcl_present_window_hover_v1 *hovers;
    bool hovers_first_page_only;
    const struct zcl_present_window_copy_v1 *copy;
    const struct zcl_present_window_live_view_v1 *live;
    struct zcl_present_window_event_v1 *result;
    const struct zcl_present_window_v1 *request;
    const struct zcl_present_window_hover_v1 *hover;
    uint32_t current_page;
    uint32_t hover_index;
    uint32_t focused_control;
    bool required_invalid;
    bool redraw_failed;
    bool exit_down;
};

const char *present_pages_open(struct present_pages_run *run);
void present_pages_loop(struct present_pages_run *run);
bool present_pages_form_edit(struct present_pages_run *run,
                             const union RGFW_event *event);
void present_pages_copy_image(struct present_pages_run *run);
void present_pages_number_keys(struct present_pages_run *run,
                               const union RGFW_event *event);
void present_pages_plain_key(struct present_pages_run *run,
                             const union RGFW_event *event);
bool present_pages_poll_event(struct RGFW_window *window,
                              union RGFW_event *event);
#endif

#endif /* ZCL_PRESENTATION_PAGES_INTERNAL_H */
