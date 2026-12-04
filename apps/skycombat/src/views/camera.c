/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Sky Combat: camera placement.
 */

#include <raylib.h>
#include <raymath.h>
#include <stdio.h>

static bool camera_follow_finite(Vector3 value) {
    if (!isfinite(value.x) || !isfinite(value.y) || !isfinite(value.z)) {
        fprintf(stderr, "camera follow: nonfinite vector\n");
        return false;
    }
    return true;
}

void camera_follow_aircraft(Camera3D* camera, Vector3 aircraft_pos, float yaw, float speed, float dt) {
    if (!camera || !isfinite(yaw) || !isfinite(speed) || !isfinite(dt) || dt < 0) {
        fprintf(stderr, "camera follow: null camera or invalid flight input\n");
        return;
    }
    if (!camera_follow_finite(aircraft_pos) || !camera_follow_finite(camera->position) ||
        !camera_follow_finite(camera->target)) return;
    float cam_dist = 60 + speed * 0.5f;
    float cam_angle = yaw * DEG2RAD;
    
    Vector3 cam_offset = {
        -sinf(cam_angle) * cam_dist,
        30,
        -cosf(cam_angle) * cam_dist
    };
    
    Vector3 position = Vector3Lerp(camera->position,
                                  Vector3Add(aircraft_pos, cam_offset),
                                  3 * dt);
    Vector3 target = Vector3Lerp(camera->target, aircraft_pos, 5 * dt);
    if (!camera_follow_finite(position) || !camera_follow_finite(target)) return;
    camera->position = position;
    camera->target = target;
}
