# zdds

DDS container reader for legacy fourcc block formats and the 20-byte DX10
extended header. The parser is little-endian, checks sizes with uint64
arithmetic, and returns a pointer into the caller buffer for one mip of
one face or array layer.

No private buffer. The caller owns the input bytes.

## Formats

Legacy fourcc: DXT1, DXT3, DXT5, ATI1, ATI2.

Extended header format codes: BC1 through BC7, including the signed and
sRGB variants named by the public header, plus R8G8B8A8_UNORM,
R8G8B8A8_SRGB, R16G16B16A16_FLOAT, and R32G32B32A32_FLOAT.

## Layout

A file is a 4-byte magic, a 124-byte header, and an optional 20-byte
extended header when the fourcc is DX10. Payload bytes follow. Cubemaps
store six faces in +X, -X, +Y, -Y, +Z, -Z order. Each face or array layer
stores its mip chain from largest to smallest. Block formats use 4 by 4
blocks. Linear formats are tightly packed.

## License

Apache-2.0. See LICENSE.
