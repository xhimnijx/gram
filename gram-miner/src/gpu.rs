//! Optional `wgpu` backend (non-default `gpu` cargo feature).
//!
//! **Status: feature-gated scaffolding + honest stub — no GPU Argon2d kernel
//! is shipped in this build.** `WgpuBackend::new()` really opens a `wgpu`
//! adapter/device and validates a WGSL compute module through the driver's
//! shader compiler; if no adapter exists it returns a descriptive error and
//! callers are expected to skip GPU use gracefully. `pow_tag()` then returns
//! an explicit "not implemented" backend error rather than a fabricated tag,
//! so it can never contribute a share or a block.
//!
//! Why no exact WGSL Argon2d v1.3 here: the frozen profile needs 64-bit
//! arithmetic, an 8 MiB memory matrix and a 32-byte Blake2b-derived H0, none
//! of which WGSL offers portably on its own (WGSL has no 64-bit integers on
//! most WebGPU adapters; the memory matrix exceeds workgroup storage). A
//! correct implementation therefore means emulating u64 as two u32s,
//! implementing Blake2b-512 and the Argon2d indexing/compression in WGSL, plus
//! a parity harness on real hardware. That work is not part of this landing;
//! see the crate README "GPU feature status". The host-side CPU cross-check in
//! the engine (`gram_pow::argon2d_profile` on every candidate before it is
//! emitted) is already in place, so any future GPU backend plugged into
//! [`crate::Miner`] is automatically cross-checked before submission.
//!
//! Everything in this module and the `wgpu` dependency itself is compiled
//! only when `--features gpu` is enabled. Default builds never resolve, build
//! or link `wgpu`.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

use gram_pow::HEADER_LEN;
use gram_types::Hash;

use crate::backend::MinerBackend;
use crate::error::MinerError;

/// WGSL probe shader: validates that the local wgpu stack can compile a
/// compute shader. It is deliberately **not** an Argon2d implementation.
pub const PROBE_WGSL: &str = include_str!("shaders/probe.wgsl");

/// Lightweight description of the adapter chosen by [`WgpuBackend::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgpuAdapterInfo {
    /// Adapter name reported by wgpu.
    pub name: String,
    /// Backend label (`vulkan`, `dx12`, `metal`, `gl`, ...).
    pub backend: String,
    /// Device type (`discrete`, `integrated`, `virtual`, `cpu`, ...).
    pub device_type: String,
    /// Driver name + info string.
    pub driver: String,
}

impl fmt::Display for WgpuAdapterInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{} / {}] driver: {}",
            self.name, self.backend, self.device_type, self.driver
        )
    }
}

/// A single-threaded future executor built only on `std::task::Wake`.
///
/// wgpu's `request_adapter` / `request_device` / `pop_error_scope` return
/// futures. `gram-miner` does not pull an async runtime for this optional
/// feature, so this minimal park/unpark block-on is used instead. It is safe
/// code and never blocks more than one thread.
fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker(thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let mut future = Box::pin(future);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

/// `wgpu` device probe + explicit "no GPU kernel" backend.
///
/// Constructing this type verifies that an adapter and logical device can be
/// created and that a WGSL compute module passes validation. It does not
/// allocate the 8 MiB Argon2d matrix, and [`MinerBackend::pow_tag`] always
/// fails with a clear message so this stub can never emit a share.
pub struct WgpuBackend {
    info: WgpuAdapterInfo,
    shader_validated: bool,
    // Kept alive so a future kernel implementation can reuse the device; the
    // stub holds them to prove acquisition really succeeded.
    device: wgpu::Device,
    queue: wgpu::Queue,
}

impl fmt::Debug for WgpuBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgpuBackend")
            .field("info", &self.info)
            .field("shader_validated", &self.shader_validated)
            .finish()
    }
}

impl WgpuBackend {
    /// Try to acquire a wgpu adapter + device and validate the probe shader.
    ///
    /// Returns a descriptive [`MinerError::Backend`] when no adapter is
    /// available (headless VM, no driver, unsupported backend) or device
    /// creation / WGSL validation fails. Callers (CLI, parity harness) treat
    /// this as "skip GPU" and continue with the CPU backend.
    pub fn new() -> Result<Self, MinerError> {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let adapter = block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            compatible_surface: None,
            force_fallback_adapter: false,
        }))
        .map_err(|error| {
            MinerError::Backend(format!("wgpu: no adapter available (skipped): {error}"))
        })?;
        let raw = adapter.get_info();
        let info = WgpuAdapterInfo {
            name: raw.name.clone(),
            backend: format!("{:?}", raw.backend),
            device_type: format!("{:?}", raw.device_type),
            driver: format!("{} {}", raw.driver, raw.driver_info),
        };
        let (device, queue) = block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("gram-miner-wgpu"),
            ..Default::default()
        }))
        .map_err(|error| {
            MinerError::Backend(format!(
                "wgpu: adapter '{}' found but device creation failed: {error}",
                raw.name
            ))
        })?;

        // Validate the WGSL compute module through the real shader compiler
        // under an error scope so a syntax/toolchain problem is reported
        // instead of panicking.
        device.push_error_scope(wgpu::ErrorFilter::Validation);
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("gram-miner-probe-wgsl"),
            source: wgpu::ShaderSource::Wgsl(PROBE_WGSL.into()),
        });
        drop(module);
        if let Some(error) = block_on(device.pop_error_scope()) {
            return Err(MinerError::Backend(format!(
                "wgpu: WGSL probe shader failed validation on '{}': {error}",
                raw.name
            )));
        }
        Ok(Self {
            info,
            shader_validated: true,
            device,
            queue,
        })
    }

    /// Adapter description of the acquired device.
    pub fn info(&self) -> &WgpuAdapterInfo {
        &self.info
    }

    /// True when the probe WGSL module validated on the acquired device.
    pub fn shader_validated(&self) -> bool {
        self.shader_validated
    }

    /// The wgpu device (for a future GPU kernel / external parity harness).
    pub fn device(&self) -> &wgpu::Device {
        &self.device
    }

    /// The wgpu queue (for a future GPU kernel / external parity harness).
    pub fn queue(&self) -> &wgpu::Queue {
        &self.queue
    }

    /// Honest capability flag. Always `false` in this landing: the exact
    /// Argon2d v1.3 WGSL kernel is not implemented.
    pub const fn argon2d_kernel_available() -> bool {
        false
    }
}

impl MinerBackend for WgpuBackend {
    fn name(&self) -> &'static str {
        "wgpu-argon2d-stub"
    }

    fn pow_tag(&self, _header: &[u8; HEADER_LEN], _g: &Hash) -> Result<[u8; 32], MinerError> {
        // Refuse to produce a tag: the exact Argon2d v1.3 WGSL kernel is not
        // implemented. Returning an error means the engine cancels the job
        // with `MinerEvent::Failed` instead of submitting anything.
        Err(MinerError::Backend(
            "wgpu backend: the exact Argon2d v1.3 WGSL kernel is not implemented in this \
             build (feature-gated stub); use CpuBackend"
                .to_string(),
        ))
    }

    fn recommended_threads(&self) -> Option<usize> {
        // A future single-device kernel would serialize candidates through one
        // queue; keep the worker count at one so each device gets one job.
        Some(1)
    }
}
