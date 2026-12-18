/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_VIEWS_FIREWALL_H
#define SKY_COMBAT_VIEWS_FIREWALL_H

#include "sky_combat/models/aircraft_manager.h"
#include "sky_combat/models/match_rules.h"
#include <math.h>
#include <rlgl.h>

#define SKY_FIREWALL_TITLE "SKYCOMBAT: FULL NODE FIREWALL FLYOVER"

/* Mirrored facets are visible from both sides during rolls. */
static void fighter_panel(Vector3 a, Vector3 b, Vector3 c, Color paint)
{
    DrawTriangle3D(a, b, c, paint);
    DrawTriangle3D(c, b, a, paint);
}

static void fighter_wing(float side, Color paint, float thrust)
{
    Vector3 root = {side, 0, 3}, tip = {6*side, -0.3f, -3.6f};
    Vector3 aft = {side, 0, -2.6f}, rail = {4.2f*side, -0.2f, -2.2f};
    fighter_panel(root, tip, aft, paint);
    rail.y += 0.12f;
    fighter_panel(root, tip, rail, LIGHTGRAY);
    DrawLine3D(root, tip, SKYBLUE);
    DrawCube((Vector3){4*side, 0, -1.7f}, 0.25f, 0.3f, 2.8f, DARKBLUE);
    DrawSphere((Vector3){4*side, 0, -0.3f}, 0.18f, SKYBLUE);
    fighter_panel((Vector3){side,0,-1}, (Vector3){side,0,-3.5f},
                  (Vector3){2*side,2,-4}, paint);

    Vector3 nozzle = {1.15f*side, 0, -3.2f};
    Vector3 exhaust = nozzle;
    exhaust.z -= thrust;
    DrawCylinderEx((Vector3){side,0,1}, nozzle, 0.36f, 0.66f, 8, DARKGRAY);
    DrawCylinderEx(nozzle, exhaust, 0.38f, 0.04f, 8, WHITE);
    DrawCylinderEx(nozzle, exhaust, 0.56f, 0.08f, 8, Fade(SKYBLUE, 0.8f));
    DrawSphere(nozzle, 0.76f, Fade(BLUE, 0.35f));
}

static void render_aircraft_ultimate(const managed_aircraft_t *ship, float time)
{
    if (!ship || !ship->aircraft) return;
    const aircraft_t *a = ship->aircraft;
    rlPushMatrix();
    rlTranslatef(a->position.x, a->position.y, a->position.z);
    rlRotatef(a->yaw, 0, 1, 0);
    rlRotatef(a->pitch, 1, 0, 0);
    rlRotatef(a->roll, 0, 0, 1);
    /* Forward is local +Z. Keep team paint across the capture probe. */
    Vector3 nose = {0,0,6}, stern = {0,0,-3};
    DrawCube((Vector3){0,0,-1}, 1.6f, 1.5f, 4, ship->color);
    DrawCylinderEx(stern, nose, 1.45f, 0.12f, 6, ship->color);
    DrawCylinderEx((Vector3){0,0.86f,1}, (Vector3){0,0.35f,3.8f}, 0.6f, 0.1f, 6, DARKBLUE);
    DrawLine3D((Vector3){0,1.46f,1}, (Vector3){0,0.46f,3.8f}, SKYBLUE);
    float thrust = (a->speed > AIRCRAFT_BASE_SPEED ? 6 : 3.5f) + 0.35f*sinf(time*16);
    fighter_wing(-1, ship->color, thrust);
    fighter_wing(1, ship->color, thrust);
    if (ship->powerup_effects.shield_active) {
        Vector3 center = {0};
        DrawSphere(center, 7.5f, Fade(SKYBLUE, 0.2f + sinf(time*5)*0.1f));
        DrawCircle3D(center, 7.5f, (Vector3){1,0,0}, 90, Fade(SKYBLUE, 0.5f));
        DrawCircle3D(center, 7.5f, (Vector3){0,1,0}, 90, Fade(SKYBLUE, 0.5f));
    }
    rlPopMatrix();
}

static void firewall_scores(const match_state_t *match)
{
    int x = GetScreenWidth() - 185;
    int seconds = (int)match->elapsed_time;
    DrawRectangle(x-12, 12, 185, 96, Fade(BLACK, 0.68f));
    DrawText(TextFormat("SCORE   %02d:%02d", seconds/60, seconds%60), x, 20, 20, WHITE);
    const Color teams[] = {RED, BLUE, GREEN, YELLOW};
    for (int i = 0; i < match->rules.team_count && i < 4; ++i) {
        int y = 48 + 28*i;
        int points = match->team_scores[i];
        DrawRectangle(x, y, 155, 23, Fade(teams[i], 0.42f));
        float ratio = match->rules.score_limit > 0 ? (float)points / match->rules.score_limit : 0;
        DrawRectangle(x, y, (int)(155 * fminf(1, fmaxf(0, ratio))), 23, teams[i]);
        DrawText(TextFormat("TEAM %d", i+1), x+5, y+3, 16, WHITE);
        DrawText(TextFormat("%d", points), x+120, y+3, 16, WHITE);
    }
}

static void firewall_telemetry(const managed_aircraft_t *player, float boost, float flash)
{
    const aircraft_t *a = player->aircraft;
    int y = GetScreenHeight() - 122;
    Color ice = {82, 234, 255, 255};
    DrawRectangle(12, 66, 442, 62, Fade(BLACK, 0.68f));
    DrawRectangle(12, 66, 3, 62, ice);
    DrawText(SKY_FIREWALL_TITLE, 24, 76, 18, WHITE);
    DrawText("Z23  /  CORE ONLINE     FIREWALL RING", 24, 102, 16, ice);
    DrawRectangle(12, y, 346, 82, Fade(BLACK, 0.7f));
    DrawText(TextFormat("ALT %.0f M    SPEED %.0f M/S", (double)a->position.y,
                        (double)a->speed), 22, y+8, 18, WHITE);
    if (player->weapons) {
        const char *names[WEAPON_COUNT] = {"PLASMA GUN", "MISSILES", "LASER", "PLASMA", "RAILGUN", "SPREAD"};
        unsigned weapon = (unsigned)player->weapons->current_weapon;
        if (weapon < WEAPON_COUNT) DrawText(TextFormat("WEAPONS   %s", names[weapon]), 22, y+34, 16, ice);
    }
    float hull = player->max_health > 0 ? player->health / player->max_health : 0;
    hull = fminf(1, fmaxf(0, hull));
    DrawText("HULL", 22, y+58, 16, WHITE);
    DrawRectangle(78, y+60, 260, 10, DARKGRAY);
    DrawRectangle(78, y+60, (int)(260*hull), 10, hull > 0.3f ? GREEN : (flash > 0 ? WHITE : RED));
    if (player->powerup_effects.shield_active) DrawText("SHIELD", 210, y-24, 18, ice);
    if (boost > 0) {
        DrawText("BOOST", 22, y-24, 18, ORANGE);
        DrawRectangle(95, y-18, (int)(100*boost/0.75f), 6, ORANGE);
    }
}
#endif
