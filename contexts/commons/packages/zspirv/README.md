# zspirv

Volume III.6 builds, structurally validates, and disassembles SPIR-V shader
modules in ISO C23. It supports binary versions 1.0 through 1.6 and uses
caller-owned storage throughout.

1. Pass five disjoint word spans to `zspv_builder_init`. The spans can
   partition one array. Keep the builder and its section contents intact
   between calls.
2. Allocate IDs with `zspv_alloc_id` and emit declarations with the typed
   helpers. Use `zspv_emit_op` for instructions without a typed helper.
   Emit function instructions in block order. Finalization orders the
   module sections and resolves dependencies among types, constants, and globals.
3. Finalize into a separate word array. Operands passed to emitters use
   native integer values. Finalized words are stored as little-endian bytes
   and can be written directly to a binary stream. The header bound is one
   greater than the largest emitted result ID.
4. Validate with a disjoint scratch table of at least `bound` bytes. Check
   the diagnostic for the error, instruction word offset, and offending ID.
   Disassembly uses the same scratch and also needs a separate character
   buffer. The returned text length excludes its terminating NUL. Scalar
   constant literals display their raw words in hexadecimal.

The validator checks the shader instruction set declared in the public
header, including logical sections, instruction sizes, unique result
IDs, reference scope, function and block boundaries, and branch targets.
It rejects unsupported instructions and operand forms. Vulkan environment
rules, operand type compatibility, and cross-block dominance are outside
this structural profile.

The acceptance fixture builds a vertex shader that multiplies a location-0
position by a push-constant matrix and writes the Position built-in. It also
builds a fragment shader that adds a constant tint to a location-0 shaded
input and writes the location-0 color. The combined FNV-1a-64 digest covers
the vertex binary, fragment binary, vertex assembly and fragment assembly,
in that order and without text terminators. The golden digest is
`e60d4f314059273f`.
