// gram-miner WGSL probe shader (NOT Argon2d).
//
// This tiny compute shader exists only so WgpuBackend::new() can exercise the
// local wgpu + naga WGSL compiler through a real validation error scope. It
// is not used for mining and must not be presented as the Argon2d v1.3 kernel:
// the exact GPU kernel is not implemented in this landing. See src/gpu.rs and
// the crate README ("GPU feature status").
//
// Bind group 0, binding 0: read_write storage buffer of u32 words. Each
// invocation writes its linear index to the buffer, which is enough to prove
// that entry-point resolution and code generation succeed on the adapter.

@group(0) @binding(0)
var<storage, read_write> probe_out: array<u32>;

@compute @workgroup_size(1)
fn main(@builtin(global_invocation_id) global_id: vec3<u32>) {
    probe_out[global_id.x] = global_id.x;
}
