# zsurfacegrip

Caller-owned C23 tire and road grip for an open-world vehicle. The package
does not request heap memory. Speeds are metres per second, loads are
newtons, standing water is millimetres, and temperatures are Celsius.

## Surfaces

Each surface carries a dry peak friction, a metadata sliding friction (stored
for table completeness; `zsg_evaluate` blends peak friction), an optimal
slip ratio, a rolling-resistance coefficient, a sinkage factor, and a
roughness amplitude. The library is dry asphalt, concrete, cobblestone,
gravel, dirt, grass, mud, sand, packed snow, and ice.

## Weather

Wetness in `[0, 1]` scales the peak down by that surface's wet loss.
Snow cover blends the road toward packed snow and saturates at 5 cm when
imported from a weather surface. A wet road below freezing blends toward
ice; at -5 C and full wetness the blend is ice.

`zsg_weather_import` reads wetness, puddle depth, and snow depth. Puddle
depth in `[0, 1]` becomes 0 to 12 mm of standing water.

## Hydroplaning

The critical speed follows the pinned tire model's hydro coefficient times
the square root of contact pressure on a 0.024 m^2 patch. Fresh tread raises
that speed. Deeper water lowers it. The reported ratio is zero on a dry
road and rises smoothly with speed and water depth. Above the critical
speed the ratio approaches `1 - exp(-depth_mm / 4)`, peak friction falls, and spray drag grows
with depth and speed squared.

## Compounds

Street, sport, all-terrain, studded winter, and slick compounds scale each
surface and carry their own temperature window. Grip is a Gaussian about
the compound optimum with a floor, so a slick is weak at 15 C, strongest
at 85 C, and lower again at 140 C. Worn tread, `tread_depth` near 0, cuts
the peak and brings hydroplaning on sooner. One evaluation also steps the
carcass temperature for one second of flex heating and weather cooling.

## Result

`zsg_evaluate` writes longitudinal and lateral peaks, rolling drag,
hydroplane ratio, effective slip peak, and the updated carcass temperature.
Both peaks stay in `(0, 2.5]`. A null pointer, a non-finite input, a
negative load, speed, or water depth, a fraction outside `[0, 1]`, or an
unknown enum returns a contract error and does not write the output.

Chassis dry and wet both map to dry asphalt; the request's wetness carries
the water film. Gravel and ice map to those surfaces.

## Build

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zsurfacegrip/include \
  -Icontexts/commons/packages/zcontract/include \
  -Icontexts/commons/packages/zchassis/include \
  -Icontexts/commons/packages/ztire/include \
  -Icontexts/commons/packages/zweather/include \
  contexts/commons/packages/zsurfacegrip/src/*.c \
  contexts/commons/packages/ztire/src/ztire.c \
  contexts/commons/packages/zsurfacegrip/tests/test_zsurfacegrip.c \
  -lm -o /tmp/test_zsurfacegrip
```

From the checkout root, `./build/bin/z23-capsule check zsurfacegrip --root=.`.

Apache-2.0. See [LICENSE](LICENSE).
