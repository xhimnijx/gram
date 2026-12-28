//! GPU feature compile/syntax harness.
//!
//! * Default build (`cfg(not(feature = "gpu"))`): proves the optional module
//!   is not compiled at all and the CPU path is unaffected.
//! * `--features gpu`: tries to acquire a real wgpu adapter and validates the
//!   WGSL probe shader. With no adapter (headless VM/CI) the test prints a
//!   clear "skipped gracefully" line and passes; it never hangs or panics.
//!   If an adapter exists, the stub must refuse to produce tags (honest
//!   status: no GPU Argon2d kernel in this build).

#[cfg(feature = "gpu")]
#[test]
fn wgpu_probe_either_validates_or_skips_gracefully() {
    use gram_miner::gpu::WgpuBackend;
    use gram_miner::{CpuBackend, MinerBackend, MinerError};
    use gram_pow::{Header, MAX_TARGET};

    match WgpuBackend::new() {
        Ok(backend) => {
            eprintln!(
                "gpu harness: adapter acquired: {} (shader_validated={})",
                backend.info(),
                backend.shader_validated()
            );
            assert!(backend.shader_validated());
            assert!(!WgpuBackend::argon2d_kernel_available());
            assert_eq!(backend.name(), "wgpu-argon2d-stub");
            assert_eq!(backend.recommended_threads(), Some(1));

            // The stub must refuse to emit proof-of-work tags; only the CPU
            // backend may be used for consensus tags in this build.
            let g = [0x67u8; 64];
            let header = Header::new(
                g,
                1,
                [0u8; 64],
                1_800_000_000,
                MAX_TARGET,
                [2u8; 64],
                [3u8; 64],
            )
            .encode();
            match backend.pow_tag(&header, &g) {
                Err(MinerError::Backend(message)) => {
                    assert!(message.contains("not implemented"), "{message}");
                }
                other => panic!("wgpu stub must not return a tag: {other:?}"),
            }
            // CPU parity remains available on the same machine.
            let cpu = CpuBackend.pow_tag(&header, &g).expect("cpu tag");
            assert_eq!(
                cpu,
                gram_pow::argon2d_profile(&header, &g).expect("frozen tag")
            );
        }
        Err(error) => {
            // Expected on a headless VM: no adapter is not a test failure.
            eprintln!("gpu harness skipped gracefully (no usable wgpu adapter): {error}");
        }
    }
}

#[cfg(not(feature = "gpu"))]
#[test]
fn default_build_does_not_compile_the_gpu_module() {
    // `gram_miner::gpu` does not exist without the feature; this test simply
    // documents that the default build is CPU-only and keeps the same shape
    // as the gpu-enabled harness.
    let backend = gram_miner::CpuBackend;
    assert_eq!(gram_miner::MinerBackend::name(&backend), "cpu-argon2d");
}
