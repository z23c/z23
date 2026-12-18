/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: live-editable GLSL 330 core look & material hook for Z23 Redshift.
 *
 * TRY IT LIVE:
 *   Edit any color, lighting, cloud, or aircraft material line below and save!
 *   Z23 recompiles and hot-swaps the live sky & PBR shaders on the main OpenGL
 *   thread with zero restart. Syntax errors keep the last working shader active.
 */

void rs_live_look_sky(inout vec3 sunColor, inout vec3 skyZenith,
                      inout vec3 skyHorizon, inout float cloudDensity,
                      inout float cloudShadowStrength, float timeSec)
{
    /* Uncomment Golden Sunset preset and save to transform the sky LIVE:
     *   sunColor            = vec3(1.38, 0.72, 0.34);
     *   skyZenith           = vec3(0.06, 0.12, 0.36);
     *   skyHorizon          = vec3(1.10, 0.56, 0.28);
     *   cloudDensity        = 1.15;
     *   cloudShadowStrength = 0.48;
     *
     * Or try Crisp Alpine Morning:
     *   sunColor            = vec3(1.06, 1.08, 1.16);
     *   skyZenith           = vec3(0.02, 0.13, 0.50);
     *   skyHorizon          = vec3(0.52, 0.74, 0.94);
     *   cloudDensity        = 0.85;
     */
    sunColor            *= vec3(1.0);
    skyZenith           *= vec3(1.0);
    skyHorizon          *= vec3(1.0);
    cloudDensity        *= 1.0;
    cloudShadowStrength *= 1.0;
    if (timeSec < -1.0) { sunColor = vec3(1.0); }
}

void rs_live_look_material(int matClass, inout vec3 albedo,
                           inout float metallic, inout float roughness,
                           inout vec3 sunTint, float timeSec)
{
    /* matClass == 0 : Aircraft fuselage & wings
     * matClass == 1 : Terrain & meadows
     * matClass == 2 : Viaduct & bridge stone
     * matClass == 3 : Forest canopy & foliage
     * matClass == 4 : Brass trim & checkpoint rings
     *
     * Try Royal Blue Metallic Aircraft (uncomment & save):
     *   if (matClass == 0) {
     *       albedo    = vec3(0.06, 0.22, 0.72);
     *       metallic  = 0.65;
     *       roughness = 0.18;
     *   }
     */
    if (matClass == 0) {
        albedo *= vec3(1.0);
    }
    metallic  *= 1.0;
    roughness *= 1.0;
    sunTint   *= vec3(1.0);
    if (timeSec < -1.0) { sunTint = vec3(1.0); }
}
